"""Finding exception reads and versioned, audited decisions (T02)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["finding-exceptions"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 8192
_EXCEPTION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_PATH = re.compile(
    r"/api/v1/(?:findings/[^/]+/exceptions(?:/[^/]+)?|exceptions/[^/]+/(?:decision|revoke))\Z"
)
type Kind = Literal["accepted_risk", "not_affected", "false_positive", "suppression"]
type Vex = Literal[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]


class ExceptionApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "EXCEPTION_AUTHENTICATION_REQUIRED": "Authentication required.",
    "EXCEPTION_ACCESS_DENIED": "Exception access is not permitted.",
    "EXCEPTION_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "EXCEPTION_INVALID_REQUEST": "The exception request is invalid.",
    "EXCEPTION_EXPIRY_INVALID": "Expiry must be in the future and at most 365 days away; a review date must fall before it.",
    "EXCEPTION_EVIDENCE_INVALID": "Linked evidence must be retained evidence of this organisation.",
    "EXCEPTION_OWNER_INVALID": "The owner is not an active member of this organisation.",
    "EXCEPTION_NOT_FOUND": "The requested resource was not found.",
    "EXCEPTION_PENDING": "This Finding already has a pending exception request.",
    "EXCEPTION_VERSION_CONFLICT": "The exception changed; reload and try again.",
    "EXCEPTION_NOT_PENDING": "Only a pending request can be decided.",
    "EXCEPTION_NOT_REVOCABLE": "Only a pending or effective exception can be revoked.",
    "EXCEPTION_EXPIRED": "This exception has expired and cannot change.",
    "EXCEPTION_SELF_APPROVAL": "The requester cannot decide their own exception.",
    "EXCEPTION_REQUESTS_PAUSED": "New exception requests are temporarily paused.",
    "EXCEPTION_INTERNAL_ERROR": "The exception request could not be completed.",
    "EXCEPTION_METHOD_NOT_ALLOWED": "The exception endpoint does not support this method.",
}


def is_exception_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "exception_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.exception_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def exception_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, ExceptionApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "EXCEPTION_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "EXCEPTION_INVALID_REQUEST"
        )
    else:
        code, status_code = "EXCEPTION_INTERNAL_ERROR", 500
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": _MESSAGES[code],
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ExceptionPerson(_Dto):
    userId: str
    displayName: str | None
    member: bool


class ExceptionHistoryItem(_Dto):
    sequence: int = Field(ge=1)
    kind: Literal["requested", "approved", "rejected", "revoked"]
    actorId: str
    note: str | None
    occurredAt: str


class FindingExceptionResponse(_Dto):
    exceptionId: str
    findingId: str
    kind: Kind
    status: Literal["requested", "active", "rejected", "revoked"]
    effectiveStatus: Literal["requested", "active", "rejected", "revoked", "expired"]
    justification: str
    vexJustification: Vex | None
    compensatingControls: str | None
    evidenceIds: list[str]
    owner: ExceptionPerson
    requestedBy: ExceptionPerson
    requestedAt: str
    reviewOn: str | None
    expiresAt: str
    decidedBy: ExceptionPerson | None
    decidedAt: str | None
    revokedBy: ExceptionPerson | None
    revokedAt: str | None
    renewsExceptionId: str | None
    version: int = Field(ge=1)
    history: list[ExceptionHistoryItem]


class FindingExceptionsResponse(_Dto):
    findingId: str
    assessedAt: str
    effective: FindingExceptionResponse | None
    items: list[FindingExceptionResponse]
    truncated: bool


class ExceptionRequestBody(_Dto):
    schemaVersion: Literal["finding-exception-request-v1"]
    kind: Kind
    justification: str = Field(min_length=1, max_length=2000)
    vexJustification: Vex | None = None
    compensatingControls: str | None = Field(
        default=None, min_length=1, max_length=2000
    )
    evidenceIds: list[str] = Field(default_factory=list, max_length=10)
    ownerUserId: str | None = Field(default=None, min_length=1, max_length=36)
    reviewOn: date | None = None
    expiresAt: AwareDatetime


class ExceptionDecisionBody(_Dto):
    schemaVersion: Literal["finding-exception-decision-v1"]
    expectedVersion: int = Field(strict=True, ge=1)
    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, min_length=1, max_length=500)


class ExceptionRevokeBody(_Dto):
    schemaVersion: Literal["finding-exception-revoke-v1"]
    expectedVersion: int = Field(strict=True, ge=1)
    note: str | None = Field(default=None, min_length=1, max_length=500)


def exception_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise ExceptionApiError(401, "EXCEPTION_AUTHENTICATION_REQUIRED") from None
        raise ExceptionApiError(403, "EXCEPTION_ACCESS_DENIED") from None
    except Exception:
        raise ExceptionApiError(503, "EXCEPTION_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "findings:read" in actor.scopes
    ):
        raise ExceptionApiError(403, "EXCEPTION_ACCESS_DENIED")


def _require_write(actor: Actor) -> None:
    from repocheck_api.governance.exceptions import EXCEPTION_ROLES

    if actor.actor_type != "user" or actor.role not in EXCEPTION_ROLES:
        raise ExceptionApiError(403, "EXCEPTION_ACCESS_DENIED")


def _no_query(request: Request) -> None:
    if request.query_params.multi_items():
        raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST")


def _run(
    request: Request,
    operation: Callable[[Session], dict[str, object]],
    *,
    write: bool = False,
) -> dict[str, object]:
    from repocheck_api.governance.exceptions import FindingExceptionError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except FindingExceptionError as exc:
        raise ExceptionApiError(exc.status_code, exc.code) from None


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST") from None


def _schema(model: type[BaseModel]) -> dict[str, object]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


@router.get(
    "/api/v1/findings/{finding_id}/exceptions",
    response_model=FindingExceptionsResponse,
    openapi_extra={
        "parameters": [
            {
                "name": "before",
                "in": "query",
                "description": "Last exception ID from the previous page for this Finding.",
                "schema": {"type": "string", "format": "uuid"},
            }
        ]
    },
)
def finding_exceptions(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(exception_actor),
) -> dict[str, object]:
    _require_read(actor)
    parameters = request.query_params.multi_items()
    before = None
    if parameters:
        name, before = parameters[0]
        if (
            len(parameters) != 1
            or name != "before"
            or not _EXCEPTION_ID.fullmatch(before)
        ):
            raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST")
    from repocheck_api.governance.exceptions import list_finding_exceptions

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_finding_exceptions(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            before=before,
        ),
    )


@router.get(
    "/api/v1/findings/{finding_id}/exceptions/{exception_id}",
    response_model=FindingExceptionResponse,
)
def finding_exception(
    finding_id: str,
    exception_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(exception_actor),
) -> dict[str, object]:
    _require_read(actor)
    _no_query(request)
    if not (
        _EXCEPTION_ID.fullmatch(finding_id) and _EXCEPTION_ID.fullmatch(exception_id)
    ):
        raise ExceptionApiError(400, "EXCEPTION_INVALID_REQUEST")
    from repocheck_api.governance.exceptions import get_finding_exception

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_finding_exception(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            exception_id=exception_id,
        ),
    )


@router.post(
    "/api/v1/findings/{finding_id}/exceptions",
    response_model=FindingExceptionResponse,
    status_code=201,
    openapi_extra=_schema(ExceptionRequestBody),
)
async def request_exception(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(exception_actor),
) -> dict[str, object]:
    _require_write(actor)
    if not request.app.state.settings.exception_requests_enabled:
        raise ExceptionApiError(503, "EXCEPTION_REQUESTS_PAUSED")
    _no_query(request)
    body = await _body(request, ExceptionRequestBody)
    from repocheck_api.governance.exceptions import (
        ExceptionRequest,
        request_finding_exception,
    )

    change = ExceptionRequest(
        kind=body.kind,
        justification=body.justification,
        expires_at=body.expiresAt,
        vex_justification=body.vexJustification,
        compensating_controls=body.compensatingControls,
        evidence_ids=tuple(body.evidenceIds),
        owner_user_id=body.ownerUserId,
        review_on=body.reviewOn,
    )
    _response_headers(request, response)
    return _run(
        request,
        lambda session: request_finding_exception(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            request=change,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/exceptions/{exception_id}/decision",
    response_model=FindingExceptionResponse,
    openapi_extra=_schema(ExceptionDecisionBody),
)
async def decide_exception(
    exception_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(exception_actor),
) -> dict[str, object]:
    _require_write(actor)
    _no_query(request)
    body = await _body(request, ExceptionDecisionBody)
    from repocheck_api.governance.exceptions import decide_finding_exception

    _response_headers(request, response)
    return _run(
        request,
        lambda session: decide_finding_exception(
            session,
            organisation_id=actor.organisation_id,
            exception_id=exception_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            expected_version=body.expectedVersion,
            approve=body.decision == "approve",
            note=body.note,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/exceptions/{exception_id}/revoke",
    response_model=FindingExceptionResponse,
    openapi_extra=_schema(ExceptionRevokeBody),
)
async def revoke_exception(
    exception_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(exception_actor),
) -> dict[str, object]:
    _require_write(actor)
    _no_query(request)
    body = await _body(request, ExceptionRevokeBody)
    from repocheck_api.governance.exceptions import revoke_finding_exception

    _response_headers(request, response)
    return _run(
        request,
        lambda session: revoke_finding_exception(
            session,
            organisation_id=actor.organisation_id,
            exception_id=exception_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            expected_version=body.expectedVersion,
            note=body.note,
            request_id=_request_id(request),
        ),
        write=True,
    )


__all__ = [
    "ExceptionApiError",
    "exception_error_handler",
    "is_exception_path",
    "router",
]
