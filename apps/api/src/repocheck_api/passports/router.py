"""Bounded tenant-scoped Passport metadata API."""

from __future__ import annotations

import re
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.governance import policy_router as permissions
from repocheck_api.governance.policy import PolicyError
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.identity.auth import Actor

from .service import PassportError, get_passport, issue_passport, list_passports

router = APIRouter(tags=["security-passports"])
MAX_EXPORT_BYTES = 2 * 1024 * 1024
_PATH = re.compile(
    r"/api/v1/passports(?:/[^/]+(?:/export|/(?:evidence-snapshots|supplements)(?:/[^/]+(?:/export)?)?)?)?\Z"
)


def is_passport_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


class PassportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schemaVersion: Literal["security-passport-request-v1"]
    evaluationId: str = Field(min_length=36, max_length=36)


class PassportActor(BaseModel):
    actorType: str
    actorId: str


class PassportSummary(BaseModel):
    passportId: str
    artifactDigest: str
    evaluationId: str
    createdAt: str
    manifestDigest: str
    decision: str
    version: str
    gapCount: int


class PassportDetail(BaseModel):
    schemaVersion: Literal["security-passport-v1"]
    passportId: str
    artifactDigest: str
    evaluationId: str
    createdAt: str
    createdBy: PassportActor
    manifestDigest: str
    manifest: dict[str, object]


class PassportList(BaseModel):
    schemaVersion: Literal["security-passport-list-v1"]
    evaluationId: str | None = None
    items: list[PassportSummary]
    nextOffset: int | None


def passport_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, (PassportError, permissions.PolicyApiError)):
        status, code = exc.status_code, exc.code
    elif isinstance(exc, HTTPException):
        status = exc.status_code
        code = (
            "PASSPORT_METHOD_NOT_ALLOWED"
            if status == 405
            else "PASSPORT_INVALID_REQUEST"
        )
    else:
        status, code = 500, "PASSPORT_INTERNAL_ERROR"
    messages = {
        "PASSPORT_NOT_FOUND": "The requested resource was not found.",
        "PASSPORT_INTEGRITY_FAILED": "Retained passport data could not be verified.",
        "PASSPORT_METADATA_MISSING": "Referenced retained metadata is unavailable.",
        "PASSPORT_TOO_LARGE": "Passport metadata exceeds the export limit.",
    }
    request_id = permissions._request_id(request)
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": messages.get(
                    code, "The passport request could not be completed."
                ),
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": request_id},
    )


def _bounded(payload: dict[str, object]) -> bytes:
    result = canonical_json(payload).encode("utf-8")
    if len(result) > MAX_EXPORT_BYTES:
        raise PassportError(409, "PASSPORT_TOO_LARGE")
    return result


def _run(request: Request, operation, *, write: bool = False):
    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    payload = operation(session)
                    _bounded(payload)
                    return payload
            payload = operation(session)
            _bounded(payload)
            return payload
    except IntegrityError:
        raise PassportError(409, "PASSPORT_ISSUANCE_CONFLICT") from None


@router.post(
    "/api/v1/passports",
    status_code=201,
    response_model=PassportDetail,
    openapi_extra=permissions._schema(PassportBody),
)
async def create(
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    permissions._require_evaluate(actor)
    permissions._query(request, frozenset())
    body = await permissions._body(request, PassportBody)
    evaluation_id = permissions._uuid(body.evaluationId)
    permissions._response_headers(request, response)
    return _run(
        request,
        lambda session: issue_passport(
            session,
            organisation_id=actor.organisation_id,
            evaluation_id=evaluation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            request_id=permissions._request_id(request),
        ),
        write=True,
    )


@router.get(
    "/api/v1/passports",
    response_model=PassportList,
    response_model_exclude_unset=True,
)
def listing(
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    permissions._require_read(actor)
    query = permissions._query(
        request, frozenset({"artifactDigest", "evaluationId", "limit", "offset"})
    )
    evaluation_id = query.get("evaluationId")
    if evaluation_id is not None:
        permissions._uuid(evaluation_id)
    try:
        limit = int(query.get("limit", "25"))
        offset = int(query.get("offset", "0"))
        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError
    except ValueError:
        raise PassportError(400, "PASSPORT_INVALID_REQUEST") from None
    permissions._response_headers(request, response)
    return _run(
        request,
        lambda session: list_passports(
            session,
            organisation_id=actor.organisation_id,
            artifact_digest=query.get("artifactDigest"),
            evaluation_id=evaluation_id,
            limit=limit,
            offset=offset,
        ),
    )


@router.get("/api/v1/passports/{passport_id}", response_model=PassportDetail)
def detail(
    passport_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    permissions._require_read(actor)
    permissions._query(request, frozenset())
    permissions._uuid(passport_id)
    permissions._response_headers(request, response)
    return _run(
        request,
        lambda session: get_passport(
            session, organisation_id=actor.organisation_id, passport_id=passport_id
        ),
    )


@router.get("/api/v1/passports/{passport_id}/export")
def export(
    passport_id: str, request: Request, actor: Actor = Depends(permissions.policy_actor)
):
    permissions._require_read(actor)
    permissions._query(request, frozenset())
    permissions._uuid(passport_id)
    payload = _run(
        request,
        lambda session: get_passport(
            session, organisation_id=actor.organisation_id, passport_id=passport_id
        ),
    )
    return Response(
        content=_bounded(payload),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="security-passport-{passport_id}.json"',
            "Cache-Control": "no-store",
            "X-Request-ID": permissions._request_id(request),
        },
    )


class EvidenceSnapshotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schemaVersion: Literal["security-passport-evidence-snapshot-request-v1"]
    requestId: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )


def _snapshot_run(request, operation, *, write=False):
    from . import evidence_snapshots

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    result = operation(session)
                    evidence_snapshots._canonical(result)
                return result
            result = operation(session)
            evidence_snapshots._canonical(result)
            return result
    except IntegrityError:
        raise PassportError(409, "PASSPORT_SNAPSHOT_CONFLICT") from None
    except PolicyError as exc:
        # The tenant mutex is shared with policy; keep its error inside the
        # Passport contract instead of surfacing an unhandled failure.
        if exc.status_code != 404:
            raise
        raise PassportError(404, "PASSPORT_NOT_FOUND") from None


def _snapshot_reader(request):
    value = request.app.state.evidence_store
    return (
        S3EvidenceStore.from_settings(request.app.state.settings)
        if value is None
        else value
    )


@router.post("/api/v1/passports/{passport_id}/evidence-snapshots", status_code=201)
async def create_evidence_snapshot(
    passport_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    from . import evidence_snapshots

    if actor.actor_type != "user" or actor.role not in {
        "security_analyst",
        "administrator",
    }:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    permissions._query(request, frozenset())
    identifier = permissions._uuid(passport_id)
    body = await permissions._body(request, EvidenceSnapshotRequest)
    permissions._response_headers(request, response)
    return await run_in_threadpool(
        _snapshot_run,
        request,
        lambda session: evidence_snapshots.create_snapshot(
            session,
            actor,
            identifier,
            permissions._uuid(body.requestId),
            lambda: _snapshot_reader(request),
        ),
        write=True,
    )


@router.get("/api/v1/passports/{passport_id}/evidence-snapshots")
def list_evidence_snapshots(
    passport_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    from . import evidence_snapshots

    permissions._require_read(actor)
    query = permissions._query(request, frozenset({"limit", "offset"}))
    values = [query.get("limit", "25"), query.get("offset", "0")]
    if any(re.fullmatch(r"[0-9]{1,6}", value) is None for value in values):
        raise PassportError(400, "PASSPORT_INVALID_REQUEST")
    limit, offset = map(int, values)
    if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
        raise PassportError(400, "PASSPORT_INVALID_REQUEST")
    identifier = permissions._uuid(passport_id)
    permissions._response_headers(request, response)
    return _snapshot_run(
        request,
        lambda session: evidence_snapshots.list_snapshots(
            session,
            organisation_id=actor.organisation_id,
            passport_id=identifier,
            limit=limit,
            offset=offset,
        ),
    )


@router.get("/api/v1/passports/{passport_id}/evidence-snapshots/{snapshot_id}")
def evidence_snapshot_detail(
    passport_id: str,
    snapshot_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(permissions.policy_actor),
):
    from . import evidence_snapshots

    permissions._require_read(actor)
    permissions._query(request, frozenset())
    parent, identifier = permissions._uuid(passport_id), permissions._uuid(snapshot_id)
    permissions._response_headers(request, response)
    return _snapshot_run(
        request,
        lambda session: evidence_snapshots.get_snapshot(
            session,
            organisation_id=actor.organisation_id,
            passport_id=parent,
            snapshot_id=identifier,
        ),
    )


@router.get("/api/v1/passports/{passport_id}/evidence-snapshots/{snapshot_id}/export")
def export_evidence_snapshot(
    passport_id: str,
    snapshot_id: str,
    request: Request,
    actor: Actor = Depends(permissions.policy_actor),
):
    from . import evidence_snapshots

    permissions._require_read(actor)
    permissions._query(request, frozenset())
    parent, identifier = permissions._uuid(passport_id), permissions._uuid(snapshot_id)
    result = _snapshot_run(
        request,
        lambda session: evidence_snapshots.get_snapshot(
            session,
            organisation_id=actor.organisation_id,
            passport_id=parent,
            snapshot_id=identifier,
        ),
    )
    return Response(
        content=evidence_snapshots._canonical(result),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="passport-evidence-{identifier}.json"',
            "Cache-Control": "no-store",
            "X-Request-ID": permissions._request_id(request),
            "X-Content-Type-Options": "nosniff",
        },
    )
