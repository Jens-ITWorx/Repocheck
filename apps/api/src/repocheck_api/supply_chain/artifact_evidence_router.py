"""Metadata-only artifact/test attribution API; claims confer no trust."""

from __future__ import annotations

import json
import re
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.supply_chain import artifact_evidence as service
from repocheck_api.supply_chain.artifact_evidence import ArtifactEvidenceError

BASE = "/api/v1/artifact-evidence"
router = APIRouter(tags=["artifact-evidence"])


def is_artifact_evidence_path(path: str) -> bool:
    return path == BASE or path.startswith(BASE + "/")


def _request_id(request):
    if not hasattr(request.state, "artifact_evidence_request_id"):
        request.state.artifact_evidence_request_id = str(uuid4())
    return request.state.artifact_evidence_request_id


def artifact_evidence_error_handler(request, exc):
    if isinstance(exc, ArtifactEvidenceError):
        status, code = exc.status_code, exc.code
    elif isinstance(exc, StarletteHTTPException):
        status = exc.status_code
        code = (
            "ARTIFACT_EVIDENCE_METHOD_NOT_ALLOWED"
            if status == 405
            else "ARTIFACT_EVIDENCE_NOT_FOUND"
            if status == 404
            else "ARTIFACT_EVIDENCE_INVALID"
        )
    else:
        status, code = 503, "ARTIFACT_EVIDENCE_UNAVAILABLE"
    identifier = _request_id(request)
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": "The artifact evidence request could not be completed.",
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def artifact_evidence_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        raise ArtifactEvidenceError(
            exc.status_code,
            "ARTIFACT_EVIDENCE_AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "ARTIFACT_EVIDENCE_ACCESS_DENIED",
        ) from None
    except Exception:
        raise ArtifactEvidenceError(
            503, "ARTIFACT_EVIDENCE_AUTHENTICATION_UNAVAILABLE"
        ) from None


def _headers(request, response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def _run(request, actor, operation, *, write=False):
    try:
        with request.app.state.session_factory() as session, session.begin():
            service.require_access(session, actor, write=write)
            return operation(session)
    except IntegrityError:
        raise ArtifactEvidenceError(409, "ARTIFACT_EVIDENCE_CONFLICT") from None


def _query(request, allowed):
    pairs = request.query_params.multi_items()
    if (
        len({key for key, _ in pairs}) != len(pairs)
        or not set(request.query_params) <= allowed
    ):
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID")
    return dict(pairs)


@router.post(BASE, status_code=201)
async def register(
    request: Request,
    response: Response,
    actor: Actor = Depends(artifact_evidence_actor),
):
    _query(request, frozenset())
    if not request.app.state.settings.provenance_ingest_enabled:
        raise ArtifactEvidenceError(503, "ARTIFACT_EVIDENCE_INGEST_PAUSED")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 4096:
            raise ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
        data.extend(chunk)
    try:

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        body = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=unique)
        if (
            type(body) is not dict
            or set(body) != {"schemaVersion", "requestId", "evidenceId", "provenanceId"}
            or body["schemaVersion"] != "artifact-evidence-registration-v1"
        ):
            raise ValueError
        if any(
            type(body[key]) is not str or service.UUID.fullmatch(body[key]) is None
            for key in ("requestId", "evidenceId", "provenanceId")
        ):
            raise ValueError
    except ValueError, UnicodeError, RecursionError:
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID") from None
    from repocheck_api.scans.router import _resolve_store

    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session: service.register_record(
            session,
            actor,
            body["evidenceId"],
            body["provenanceId"],
            body["requestId"],
            lambda: _resolve_store(request.app),
            _request_id(request),
        ),
        write=True,
    )


@router.get(BASE)
def listing(
    request: Request,
    response: Response,
    actor: Actor = Depends(artifact_evidence_actor),
):
    query = _query(
        request, frozenset({"artifactDigest", "provenanceId", "limit", "offset"})
    )
    limit, offset = query.get("limit", "25"), query.get("offset", "0")
    if (
        re.fullmatch(r"[0-9]{1,6}", limit) is None
        or re.fullmatch(r"[0-9]{1,6}", offset) is None
    ):
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID")
    _headers(request, response)
    return _run(
        request,
        actor,
        lambda session: service.list_records(
            session,
            actor.organisation_id,
            query.get("artifactDigest"),
            int(limit),
            int(offset),
            provenance_id=query.get("provenanceId"),
        ),
    )


@router.get(BASE + "/{record_id}")
def detail(
    record_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(artifact_evidence_actor),
):
    _query(request, frozenset())
    if service.UUID.fullmatch(record_id) is None:
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID")
    _headers(request, response)
    return _run(
        request,
        actor,
        lambda session: service.get_record(session, actor.organisation_id, record_id),
    )
