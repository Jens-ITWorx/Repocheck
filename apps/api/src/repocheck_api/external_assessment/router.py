"""Bounded human assessment API and separate qualified-executor authentication."""

from __future__ import annotations

import json
import re
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.governance.policy_router import (
    _bounded_int,
    _query,
    _uuid,
    policy_actor,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.runtime.service import _lock_org
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import jobs, profiles, qualification, schemas
from .common import AssessmentError

router = APIRouter(tags=["external-assessments"])
BASE = "/api/v1/external-assessments"
MACHINE = "/api/v1/external-assessment-executor"


def is_assessment_path(path):
    return (
        path == BASE
        or path.startswith(BASE + "/")
        or path == MACHINE
        or path.startswith(MACHINE + "/")
    )


def error_handler(request, exc):
    status, code = (
        (exc.status_code, exc.code)
        if isinstance(exc, AssessmentError)
        else (503, "EXTERNAL_REQUEST_UNAVAILABLE")
    )
    if isinstance(exc, StarletteHTTPException):
        status, code = exc.status_code, "EXTERNAL_INVALID_REQUEST"
    identifier = str(uuid4())
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": "The external assessment request could not be completed.",
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def _store(request, required=False):
    value = request.app.state.evidence_store
    return (
        S3EvidenceStore.from_settings(request.app.state.settings)
        if value is None
        and (
            required or request.app.state.settings.external_assessment_dispatch_enabled
        )
        else value
    )


def _run(request, operation, actor=None, *, storage=False):
    try:
        with request.app.state.session_factory() as session, session.begin():
            if actor is not None:
                _lock_org(session, actor.organisation_id)
            return operation(
                session, request.app.state.settings, _store(request, storage)
            )
    except AssessmentError:
        raise
    except Exception as exc:
        from repocheck_api.evidence import EvidenceError
        from repocheck_api.scan_provenance.service import ProvenanceError
        from repocheck_api.scans import ScanError

        if isinstance(exc, ProvenanceError):
            raise AssessmentError(
                exc.status_code, "EXTERNAL_PROVENANCE_REJECTED"
            ) from None
        if isinstance(exc, ScanError):
            raise AssessmentError(exc.status_code, "EXTERNAL_REPORT_INVALID") from None
        if isinstance(exc, EvidenceError):
            raise AssessmentError(
                exc.status_code, "EXTERNAL_EVIDENCE_UNAVAILABLE"
            ) from None
        raise AssessmentError(503, "EXTERNAL_REQUEST_UNAVAILABLE") from None


def _headers(response):
    response.headers["Cache-Control"] = "no-store"


def _page(request):
    values = _query(request, frozenset({"limit", "offset"}))
    return _bounded_int(
        values.get("limit"), default=25, minimum=1, maximum=100
    ), _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100000)


def _token(request, value):
    if (
        len(request.headers.getlist("authorization")) != 1
        or value is None
        or re.fullmatch(r"Bearer vwae_[A-Za-z0-9_-]{43}", value) is None
    ):
        raise AssessmentError(401, "EXTERNAL_EXECUTOR_AUTHENTICATION_REQUIRED")
    return value[7:]


def _json(raw, model):
    try:

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        return model.model_validate(
            json.loads(
                raw,
                object_pairs_hook=unique,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
            )
        )
    except ValueError, TypeError, RecursionError, ValidationError:
        raise AssessmentError(400, "EXTERNAL_INVALID_REQUEST") from None


async def _body(request, model, maximum=32768):
    _query(request, frozenset())
    if (
        request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "application/json"
    ):
        raise AssessmentError(400, "EXTERNAL_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > maximum:
            raise AssessmentError(413, "EXTERNAL_BODY_TOO_LARGE")
        body.extend(chunk)
    return _json(body, model)


@router.get(BASE + "/profiles")
def list_profiles(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    limit, offset = _page(request)
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: profiles.list_profiles(
            s, actor, settings, store, limit, offset
        ),
        actor,
    )


@router.post(BASE + "/profiles", status_code=201)
async def approve_profile(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    from .common import scope

    scope(actor, admin=True)
    body = await _body(request, schemas.Approval)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: profiles.approve(
            s, actor, body.manifest, settings, store, str(uuid4())
        ),
        actor,
    )


@router.post(BASE + "/profiles/{profile_id}/revoke")
async def revoke_profile(
    profile_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    from .common import scope

    scope(actor, admin=True)
    await _body(request, schemas.Revoke)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: profiles.revoke(
            s, actor, _uuid(profile_id), settings, store, str(uuid4())
        ),
        actor,
    )


@router.post(BASE + "/qualifications", status_code=201)
async def import_qualification(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    from .common import scope

    scope(actor, admin=True)
    body = await _body(request, schemas.ImportQualification)
    _headers(response)
    return await run_in_threadpool(
        lambda: _run(
            request,
            lambda s, settings, store: qualification.import_qualification(
                s, actor, body.envelope, settings, store, str(uuid4())
            ),
            actor,
            storage=True,
        )
    )


@router.get(BASE + "/qualifications")
def list_qualifications(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    from repocheck_api.models import AssessmentQualification
    from sqlalchemy import select

    from .common import scope

    scope(actor)
    limit, offset = _page(request)
    _headers(response)

    def operation(session, settings, store):
        rows = session.scalars(
            select(AssessmentQualification)
            .where(AssessmentQualification.organisation_id == actor.organisation_id)
            .order_by(
                AssessmentQualification.created_at.desc(),
                AssessmentQualification.id.desc(),
            )
            .offset(offset)
            .limit(limit + 1)
        ).all()
        items = []
        for row in rows[:limit]:
            try:
                qualification.verified(session, row, settings, store, dispatch=True)
                active = True
            except AssessmentError:
                active = False
            items.append(qualification.dto(row, active=active))
        return {
            "schemaVersion": "assessment-qualification-list-v1",
            "items": items,
            "nextOffset": offset + limit if len(rows) > limit else None,
        }

    return _run(request, operation, actor)


@router.post(BASE + "/qualifications/{qualification_id}/revoke")
async def revoke_qualification(
    qualification_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    from repocheck_api.governance.policy import _audit
    from repocheck_api.models import AssessmentQualification

    from .common import scope

    scope(actor, admin=True)
    await _body(request, schemas.Revoke)
    _headers(response)

    def operation(session, settings, store):
        row = session.get(AssessmentQualification, _uuid(qualification_id))
        if row is None or row.organisation_id != actor.organisation_id:
            raise AssessmentError(404, "EXTERNAL_QUALIFICATION_NOT_FOUND")
        if row.revoked_at is None:
            row.revoked_at = jobs.now(session)
            _audit(
                session,
                organisation_id=actor.organisation_id,
                actor_type="user",
                actor_id=actor.actor_id,
                action="external.qualification_revoked",
                target_type="assessment_qualification",
                target_id=row.id,
                request_id=str(uuid4()),
                payload={},
                now=row.revoked_at,
            )
        return qualification.dto(row, active=False)

    return await run_in_threadpool(_run, request, operation, actor)


@router.post(BASE, status_code=201)
async def create_job(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    from .common import scope

    scope(actor, write=True)
    body = await _body(request, schemas.RequestBody)
    _headers(response)
    key = request.headers.get("idempotency-key", str(uuid4()))
    if (
        len(request.headers.getlist("idempotency-key")) > 1
        or re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", key) is None
    ):
        raise AssessmentError(400, "EXTERNAL_INVALID_REQUEST")
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.create(
            s, actor, body, settings, store, key, str(uuid4())
        ),
        actor,
    )


@router.get(BASE)
def list_jobs(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    limit, offset = _page(request)
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: jobs.list_jobs(
            s, actor, settings, store, limit, offset
        ),
        actor,
    )


@router.get(BASE + "/{job_id}")
def detail(
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _query(request, frozenset())
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: jobs.detail(
            s, actor, _uuid(job_id), settings, store
        ),
        actor,
    )


@router.get(BASE + "/{job_id}/findings")
def findings(
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    limit, offset = _page(request)
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: jobs.findings(
            s, actor, _uuid(job_id), settings, store, limit, offset
        ),
        actor,
    )


@router.post(BASE + "/{job_id}/cancel")
async def cancel(
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    from .common import scope

    scope(actor, write=True)
    await _body(request, schemas.Cancel)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.mutate(
            s, actor, _uuid(job_id), settings, store, str(uuid4())
        ),
        actor,
    )


@router.post(BASE + "/{job_id}/retry")
async def retry(
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    from .common import scope

    scope(actor, write=True)
    await _body(request, schemas.Retry)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.mutate(
            s, actor, _uuid(job_id), settings, store, str(uuid4()), retry=True
        ),
        actor,
    )


@router.post(MACHINE + "/connect")
async def connect(
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    body = await _body(request, schemas.Connect)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.connect(s, token, body, settings, store),
        storage=True,
    )


@router.post(MACHINE + "/claim")
async def claim(
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    body = await _body(request, schemas.Claim)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.claim(
            s, token, body, settings, store, str(uuid4())
        ),
        storage=True,
    )


@router.post(MACHINE + "/jobs/{job_id}/resolve")
async def resolve(
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.authenticate(s, token, settings, store),
        storage=True,
    )
    body = await _body(request, schemas.Resolve, 16777216)
    _headers(response)
    return await run_in_threadpool(
        lambda: _run(
            request,
            lambda s, settings, store: jobs.resolve(
                s, token, _uuid(job_id), body, settings, store, str(uuid4())
            ),
            storage=True,
        )
    )


@router.post(MACHINE + "/jobs/{job_id}/renew")
async def renew(
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    body = await _body(request, schemas.Renew)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.renew(
            s, token, _uuid(job_id), body, settings, store
        ),
        storage=True,
    )


@router.post(MACHINE + "/jobs/{job_id}/fail")
async def fail(
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    body = await _body(request, schemas.Failure)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.fail(
            s, token, _uuid(job_id), body, settings, store
        ),
        storage=True,
    )


@router.post(MACHINE + "/jobs/{job_id}/report")
async def report(
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    token = _token(request, authorization)
    _query(request, frozenset())
    await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: jobs.authenticate(
            s, token, settings, store, dispatch=False
        ),
        storage=True,
    )
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16777216 + 32768:
            raise AssessmentError(413, "EXTERNAL_BODY_TOO_LARGE")
        raw.extend(chunk)
    request._body = bytes(raw)
    try:
        form = await request.form(max_files=1, max_fields=1, max_part_size=16384)
    except Exception:
        raise AssessmentError(400, "EXTERNAL_INVALID_REQUEST") from None
    try:
        if (
            len(form.multi_items()) != 2
            or set(form) != {"metadata", "report"}
            or not isinstance(form["metadata"], str)
            or not isinstance(form["report"], UploadFile)
        ):
            raise AssessmentError(400, "EXTERNAL_INVALID_REQUEST")
        metadata = _json(form["metadata"], schemas.Upload)
        upload = form["report"]
        _headers(response)
        return await run_in_threadpool(
            lambda: _run(
                request,
                lambda s, settings, store: jobs.upload(
                    s,
                    token,
                    _uuid(job_id),
                    metadata,
                    upload.file,
                    settings,
                    store,
                    str(uuid4()),
                ),
                storage=True,
            )
        )
    finally:
        await form.close()
