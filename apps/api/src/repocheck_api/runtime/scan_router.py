from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, Header, Request, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from repocheck_api.identity.auth import Actor
from repocheck_api.scans.router import _resolve_store

from . import read_model, scan_jobs, scan_profiles
from .inventory_router import _page
from .router import (
    _body,
    _headers,
    _query,
    _request_id,
    _run,
    _schema,
    _uuid,
    human_actor,
)
from .scan_schemas import (
    ApprovalBody,
    AttemptReference,
    CancelBody,
    ClaimBody,
    ConnectBody,
    FailureBody,
    GrantBody,
    GrantRevokeBody,
    JobReference,
    ProfileRevokeBody,
    RenewBody,
    RequestBody,
    UploadBody,
)
from .service import CollectorError

router = APIRouter(tags=["runtime-scans"])
PROFILE = "/api/v1/runtime/scan-profiles"
BASE = "/api/v1/collectors/{collector_id}"


def _token(request: Request, value: str | None) -> str:
    if (
        len(request.headers.getlist("authorization")) != 1
        or value is None
        or re.fullmatch(r"Bearer vwcs_[A-Za-z0-9_-]{43}", value) is None
    ):
        raise CollectorError(401, "RUNTIME_SCAN_AUTHENTICATION_REQUIRED")
    return value.removeprefix("Bearer ")


@router.get(PROFILE)
def profiles(request: Request, response: Response, actor: Actor = Depends(human_actor)):
    limit, offset = _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: scan_profiles.list_profiles(session, actor, limit, offset),
    )


@router.post(PROFILE, status_code=201, openapi_extra=_schema(ApprovalBody))
async def approve(
    request: Request, response: Response, actor: Actor = Depends(human_actor)
):
    _query(request)
    body = await _body(request, ApprovalBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_profiles.approve(
            session, actor, body.manifest, _request_id(request)
        ),
        write=True,
    )


@router.post(PROFILE + "/{profile_id}/revoke", openapi_extra=_schema(ProfileRevokeBody))
async def revoke_profile(
    profile_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(profile_id)
    await _body(request, ProfileRevokeBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_profiles.revoke_profile(
            session, actor, identifier, _request_id(request)
        ),
        write=True,
    )


@router.post(BASE + "/scan-grants", status_code=201, openapi_extra=_schema(GrantBody))
async def grant(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(collector_id)
    body = await _body(request, GrantBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_profiles.grant(
            session, actor, identifier, body.profileId, _request_id(request)
        ),
        write=True,
    )


@router.post(BASE + "/scans", status_code=201, openapi_extra=_schema(RequestBody))
async def request_scans(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(collector_id)
    body = await _body(request, RequestBody, limit=65536)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.request_scans(
            session, actor, identifier, body, _request_id(request)
        ),
        write=True,
    )


@router.get(BASE + "/scan-grants")
def list_grants(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: scan_profiles.list_grants(
            session, actor, identifier, limit, offset
        ),
    )


@router.post(
    BASE + "/scan-grants/{grant_id}/revoke", openapi_extra=_schema(GrantRevokeBody)
)
async def revoke_grant(
    collector_id: str,
    grant_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier, grant_identifier = _uuid(collector_id), _uuid(grant_id)
    await _body(request, GrantRevokeBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_profiles.revoke_grant(
            session, actor, identifier, grant_identifier, _request_id(request)
        ),
        write=True,
    )


@router.get(BASE + "/scans")
def list_jobs(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: scan_jobs.list_jobs(session, actor, identifier, limit, offset),
    )


@router.get(BASE + "/inventory/snapshots/{snapshot_id}/scans")
def observation_scans(
    collector_id: str,
    snapshot_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    query = _query(
        request, frozenset({"configDigest", "manifestDigest", "offset", "focusScanId"})
    )
    config, manifest = query.get("configDigest", ""), query.get("manifestDigest", "")
    raw_offset = query.get("offset", "0")
    if (
        re.fullmatch(r"sha256:[0-9a-f]{64}", config) is None
        or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest) is None
        or re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", raw_offset) is None
        or int(raw_offset) > read_model.MAX_OBSERVATION_SCAN_OFFSET
        or int(raw_offset) % read_model.OBSERVATION_SCAN_PAGE_SIZE != 0
    ):
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
    collector, snapshot = _uuid(collector_id), _uuid(snapshot_id)
    focus_scan = _uuid(query["focusScanId"]) if "focusScanId" in query else None
    _headers(request, response)
    return _run(
        request,
        lambda session: read_model.scans_for_observation(
            session,
            actor,
            collector,
            snapshot,
            config,
            manifest,
            int(raw_offset),
            focus_scan_id=focus_scan,
        ),
    )


@router.get("/api/v1/runtime/scan-jobs/{job_id}/reference", response_model=JobReference)
def get_job_reference(
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(job_id)
    _headers(request, response)
    return _run(
        request, lambda session: scan_jobs.get_job_reference(session, actor, identifier)
    )


@router.get(
    "/api/v1/runtime/scan-attempts/{attempt_id}/reference",
    response_model=AttemptReference,
)
def get_attempt_reference(
    attempt_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(attempt_id)
    _headers(request, response)
    return _run(
        request,
        lambda session: scan_jobs.get_attempt_reference(session, actor, identifier),
    )


@router.get(BASE + "/scans/{job_id}")
def get_job(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier, job = _uuid(collector_id), _uuid(job_id)
    _headers(request, response)
    return _run(
        request, lambda session: scan_jobs.get_job(session, actor, identifier, job)
    )


@router.post(BASE + "/scans/{job_id}/cancel", openapi_extra=_schema(CancelBody))
async def cancel(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier, job = _uuid(collector_id), _uuid(job_id)
    await _body(request, CancelBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.cancel(
            session, actor, identifier, job, _request_id(request)
        ),
        write=True,
    )


@router.get(BASE + "/runtime-findings")
def findings(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: scan_jobs.findings(session, actor, identifier, limit, offset),
    )


@router.post(BASE + "/scan-connect", openapi_extra=_schema(ConnectBody))
async def connect(
    collector_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier, token = _uuid(collector_id), _token(request, authorization)
    body = await _body(request, ConnectBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.connect(session, identifier, token, body),
        write=True,
    )


@router.post(BASE + "/scan-jobs/claim", openapi_extra=_schema(ClaimBody))
async def claim(
    collector_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier, token = _uuid(collector_id), _token(request, authorization)
    body = await _body(request, ClaimBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.claim(
            session, identifier, token, body.manifestDigest, _request_id(request)
        ),
        write=True,
    )


@router.post(BASE + "/scan-jobs/{job_id}/renew", openapi_extra=_schema(RenewBody))
async def renew(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier, job, token = (
        _uuid(collector_id),
        _uuid(job_id),
        _token(request, authorization),
    )
    body = await _body(request, RenewBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.renew(session, identifier, token, job, body),
        write=True,
    )


@router.post(BASE + "/scan-jobs/{job_id}/fail", openapi_extra=_schema(FailureBody))
async def fail(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier, job, token = (
        _uuid(collector_id),
        _uuid(job_id),
        _token(request, authorization),
    )
    body = await _body(request, FailureBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.fail(session, identifier, token, job, body),
        write=True,
    )


@router.post(BASE + "/scan-jobs/{job_id}/report")
async def report(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier, job, token = (
        _uuid(collector_id),
        _uuid(job_id),
        _token(request, authorization),
    )
    await run_in_threadpool(
        _run,
        request,
        lambda session: scan_jobs.authenticate(
            session, identifier, token, allow_history=True
        ),
    )
    # Bound the entire multipart stream before Starlette can spool a file. The
    # report remains private evidence and never passes through the web proxy.
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16777216 + 32768:
            raise CollectorError(413, "RUNTIME_SCAN_REPORT_TOO_LARGE")
        raw.extend(chunk)
    request._body = bytes(raw)
    try:
        form = await request.form(max_files=1, max_fields=1, max_part_size=16384)
        if len(form.multi_items()) != 2:
            raise ValueError
        metadata, upload = form.get("metadata"), form.get("report")
        if (
            not isinstance(metadata, str)
            or len(metadata.encode()) > 16384
            or not isinstance(upload, UploadFile)
        ):
            raise ValueError

        def unique(pairs):
            if len({k for k, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        body = UploadBody.model_validate(json.loads(metadata, object_pairs_hook=unique))
        await upload.seek(0)
    except ValueError, TypeError, RecursionError:
        raise CollectorError(400, "RUNTIME_SCAN_UPLOAD_INVALID") from None
    _headers(request, response)
    try:
        return await run_in_threadpool(
            _run,
            request,
            lambda session: scan_jobs.upload(
                session,
                identifier,
                token,
                job,
                body,
                upload.file,
                store_factory=lambda: _resolve_store(request.app),
                settings=request.app.state.settings,
                request_id=_request_id(request),
            ),
            write=True,
        )
    finally:
        await form.close()
