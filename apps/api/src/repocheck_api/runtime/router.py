"""Collector-only bootstrap/heartbeat and human administration endpoints."""

from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import new_id

from . import service
from .schemas import (
    HOST_PATTERN,
    CancelEnrollmentBody,
    CollectorListResponse,
    CollectorResponse,
    EnrolledResponse,
    EnrolledResponseV2,
    EnrollmentHeartbeat,
    EnrollmentRequest,
    EnrollmentResponse,
    EnrollmentResponseV2,
    EnrollmentStatus,
    EnrollRequest,
    HeartbeatBody,
    RevokeBody,
)
from .service import CollectorError

router = APIRouter(tags=["collectors"])
BODY_LIMIT = 8192


def is_collector_path(path: str) -> bool:
    return (
        path == "/api/v1/collectors"
        or path.startswith("/api/v1/collectors/")
        or path == "/api/v1/runtime/scan-profiles"
        or path.startswith("/api/v1/runtime/scan-profiles/")
    )


def _request_id(request: Request) -> str:
    if not hasattr(request.state, "collector_request_id"):
        request.state.collector_request_id = new_id()
    return str(request.state.collector_request_id)


def _headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def collector_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, CollectorError):
        status, code = exc.status_code, exc.code
    elif isinstance(exc, StarletteHTTPException):
        status = exc.status_code
        code = (
            "COLLECTOR_METHOD_NOT_ALLOWED"
            if status == 405
            else "COLLECTOR_NOT_FOUND"
            if status == 404
            else "COLLECTOR_INVALID_REQUEST"
        )
    else:
        status, code = 500, "COLLECTOR_INTERNAL_ERROR"
    messages = {
        "COLLECTOR_AUTHENTICATION_REQUIRED": "Authentication required.",
        "COLLECTOR_ENROLLMENT_INVALID": "Enrollment token is invalid or no longer usable.",
        "COLLECTOR_ACCESS_DENIED": "Collector access is not permitted.",
        "COLLECTOR_HOST_SCOPE_MISMATCH": "The credential or enrollment is not bound to this host.",
        "COLLECTOR_NOT_FOUND": "The requested resource was not found.",
        "RUNTIME_OBSERVATION_SCAN_NOT_FOUND": "The scan is unavailable in the completed pages for this observation.",
        "COLLECTOR_HOST_ALREADY_ENROLLED": "This host already has an active Collector.",
        "COLLECTOR_SEQUENCE_CONFLICT": "Heartbeat sequence is stale or conflicts with retained data.",
        "COLLECTOR_BUSY": "The organisation is busy. Retry the request.",
    }
    identifier = _request_id(request)
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": messages.get(
                    code, "The Collector request could not be completed."
                ),
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def human_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        actor = current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        raise CollectorError(
            exc.status_code,
            "COLLECTOR_AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "COLLECTOR_ACCESS_DENIED",
        ) from None
    except Exception:
        raise CollectorError(503, "COLLECTOR_AUTHENTICATION_UNAVAILABLE") from None
    service.require_human(actor)
    return actor


def _uuid(value: str) -> str:
    if (
        re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value
        )
        is None
    ):
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
    return value


def _query(request: Request, allowed: frozenset[str] = frozenset()) -> dict[str, str]:
    items = request.query_params.multi_items()
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys) or not set(keys) <= allowed:
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
    return dict(items)


async def _body[T: BaseModel](
    request: Request, model: type[T], *, limit: int = BODY_LIMIT
) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > limit:
            raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
        data.extend(chunk)
    try:

        def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        return model.model_validate(json.loads(data, object_pairs_hook=unique))
    except ValueError, RecursionError:
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST") from None


def _schema(model: type[BaseModel]) -> dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


def _run(request: Request, operation, *, write: bool = False):
    from repocheck_api.evidence import EvidenceError
    from repocheck_api.scan_provenance.service import ProvenanceError
    from repocheck_api.scans import ScanError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except IntegrityError:
        raise CollectorError(409, "COLLECTOR_STATE_CONFLICT") from None
    except (EvidenceError, ScanError, ProvenanceError) as exc:
        raise CollectorError(exc.status_code, exc.code) from None


@router.get("/api/v1/collectors", response_model=CollectorListResponse)
def listing(request: Request, response: Response, actor: Actor = Depends(human_actor)):
    query = _query(request, frozenset({"limit", "offset", "hostIdentity"}))
    host = query.get("hostIdentity")
    try:
        limit, offset = int(query.get("limit", "25")), int(query.get("offset", "0"))
        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError
    except ValueError:
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST") from None
    if host is not None and re.fullmatch(HOST_PATTERN, host) is None:
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST")
    _headers(request, response)
    return _run(
        request,
        lambda session: service.list_collectors(
            session, actor, limit=limit, offset=offset, host_identity=host
        ),
    )


@router.post(
    "/api/v1/collectors/enrollments",
    response_model=EnrollmentResponse | EnrollmentResponseV2,
    status_code=201,
    openapi_extra=_schema(EnrollmentRequest),
)
async def enrollment(
    request: Request, response: Response, actor: Actor = Depends(human_actor)
):
    service.require_human(actor, admin=True)
    _query(request)
    body = (await _body(request, EnrollmentRequest)).root
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: service.create_enrollment(
            session, actor, body, request_id=_request_id(request)
        ),
        write=True,
    )


@router.get(
    "/api/v1/collectors/enrollments/{enrollment_id}", response_model=EnrollmentStatus
)
def enrollment_status(
    enrollment_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(enrollment_id)
    _headers(request, response)
    return _run(
        request, lambda session: service.enrollment_status(session, actor, identifier)
    )


@router.get(
    "/api/v1/collectors/enrollments/{enrollment_id}/heartbeat",
    response_model=EnrollmentHeartbeat,
)
def enrollment_heartbeat(
    enrollment_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(enrollment_id)
    _headers(request, response)
    return _run(
        request,
        lambda session: service.enrollment_heartbeat(session, actor, identifier),
    )


@router.post(
    "/api/v1/collectors/enrollments/{enrollment_id}/cancel",
    response_model=EnrollmentStatus,
    openapi_extra=_schema(CancelEnrollmentBody),
)
async def cancel_enrollment(
    enrollment_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    service.require_human(actor, admin=True)
    _query(request)
    identifier = _uuid(enrollment_id)
    await _body(request, CancelEnrollmentBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: service.cancel_enrollment(
            session, actor, identifier, request_id=_request_id(request)
        ),
        write=True,
    )


@router.post(
    "/api/v1/collectors/enroll",
    response_model=EnrolledResponse | EnrolledResponseV2,
    status_code=201,
    openapi_extra=_schema(EnrollRequest),
)
async def enroll(request: Request, response: Response):
    _query(request)
    # Bootstrap is an explicit token exchange. Cookies/other bearer identities
    # never confer enrollment authority or change the token's tenant binding.
    body = (await _body(request, EnrollRequest)).root
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: service.enroll(session, body, request_id=_request_id(request)),
        write=True,
    )


@router.get("/api/v1/collectors/{collector_id}", response_model=CollectorResponse)
def detail(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(collector_id)
    _headers(request, response)
    return _run(
        request, lambda session: service.get_collector(session, actor, identifier)
    )


@router.post(
    "/api/v1/collectors/{collector_id}/heartbeat",
    response_model=CollectorResponse,
    openapi_extra=_schema(HeartbeatBody),
)
async def heartbeat(
    collector_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier = _uuid(collector_id)
    if (
        len(request.headers.getlist("authorization")) != 1
        or authorization is None
        or re.fullmatch(r"Bearer vwc[ci]_[A-Za-z0-9_-]{43}", authorization) is None
    ):
        raise CollectorError(401, "COLLECTOR_AUTHENTICATION_REQUIRED")
    body = await _body(request, HeartbeatBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: service.heartbeat(
            session,
            identifier,
            authorization.removeprefix("Bearer "),
            body,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/collectors/{collector_id}/revoke",
    response_model=CollectorResponse,
    openapi_extra=_schema(RevokeBody),
)
async def revoke(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    service.require_human(actor, admin=True)
    _query(request)
    identifier = _uuid(collector_id)
    await _body(request, RevokeBody)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: service.revoke(
            session, actor, identifier, request_id=_request_id(request)
        ),
        write=True,
    )
