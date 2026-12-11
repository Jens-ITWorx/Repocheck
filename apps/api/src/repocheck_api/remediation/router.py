"""Remediation reads and versioned, audited actions (T03)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["finding-remediations"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 8192
_ATTEMPT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_PATH = re.compile(
    r"/api/v1/(?:findings/[^/]+/remediations|remediations/[^/]+/(?:reference|fix|verify|cancel))\Z"
)


class RemediationApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "REMEDIATION_AUTHENTICATION_REQUIRED": "Authentication required.",
    "REMEDIATION_ACCESS_DENIED": "Remediation access is not permitted.",
    "REMEDIATION_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "REMEDIATION_INVALID_REQUEST": "The remediation request is invalid.",
    "REMEDIATION_TARGET_INVALID": "The fix must be a verified commit of the Finding's repository.",
    "REMEDIATION_NOT_FOUND": "The requested resource was not found.",
    "REMEDIATION_UNSUPPORTED_LINEAGE": "Only repository Findings can be remediated and verified.",
    "REMEDIATION_NOT_ACTIVE": "Only an active Finding can get a remediation attempt.",
    "REMEDIATION_OPEN": "This Finding already has an open remediation attempt.",
    "REMEDIATION_NO_BASELINE": "No profile-bound scan observed this Finding, so there is nothing to compare with.",
    "REMEDIATION_VERSION_CONFLICT": "The remediation changed; reload and try again.",
    "REMEDIATION_CLOSED": "This remediation attempt is closed.",
    "REMEDIATION_NOT_PENDING": "Submit a fix commit before verifying.",
    "REMEDIATION_WRITES_PAUSED": "New remediation attempts are temporarily paused.",
    "REMEDIATION_INTERNAL_ERROR": "The remediation request could not be completed.",
    "REMEDIATION_METHOD_NOT_ALLOWED": "The remediation endpoint does not support this method.",
}


def is_remediation_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "remediation_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.remediation_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def remediation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, RemediationApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "REMEDIATION_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "REMEDIATION_INVALID_REQUEST"
        )
    else:
        code, status_code = "REMEDIATION_INTERNAL_ERROR", 500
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


class RemediationPerson(_Dto):
    userId: str
    displayName: str | None
    member: bool


class RemediationVerificationItem(_Dto):
    sequence: int = Field(ge=1)
    result: Literal["verified", "failed", "inconclusive"]
    reason: str
    fixRevision: str
    assessmentId: str | None
    scanId: str | None
    evidence: dict[str, object]
    requestedBy: str
    createdAt: str


class RemediationHistoryItem(_Dto):
    sequence: int = Field(ge=1)
    kind: Literal["created", "fix_submitted", "verification_recorded", "cancelled"]
    actorId: str
    note: str | None
    occurredAt: str


class RemediationRegressionEvent(_Dto):
    eventId: str
    scanId: str | None


class RemediationResponse(_Dto):
    remediationId: str
    findingId: str
    status: Literal[
        "planned", "verification_pending", "verified", "failed", "cancelled"
    ]
    strategy: str
    fixVersions: list[str]
    baselineAssessmentId: str
    baselineScanId: str | None
    baselineObservedAt: str
    fixRevision: str | None
    pullRequestUrl: str | None
    createdBy: RemediationPerson
    createdAt: str
    closedAt: str | None
    version: int = Field(ge=1)
    regressedSinceVerification: bool
    regressionEvent: RemediationRegressionEvent | None = None
    verifications: list[RemediationVerificationItem]
    history: list[RemediationHistoryItem]


class FindingRemediationsResponse(_Dto):
    findingId: str
    supported: bool
    findingState: Literal["active", "resolved", "historical"]
    items: list[RemediationResponse]
    truncated: bool


class RemediationReferenceResponse(_Dto):
    findingId: uuid.UUID
    remediationId: uuid.UUID


class CreateBody(_Dto):
    schemaVersion: Literal["finding-remediation-create-v1"]
    strategy: str = Field(min_length=1, max_length=2000)


class FixBody(_Dto):
    schemaVersion: Literal["finding-remediation-fix-v1"]
    expectedVersion: int = Field(strict=True, ge=1)
    revision: str = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
    pullRequestUrl: str | None = Field(default=None, min_length=9, max_length=500)


class VerifyBody(_Dto):
    schemaVersion: Literal["finding-remediation-verify-v1"]
    expectedVersion: int = Field(strict=True, ge=1)


class CancelBody(_Dto):
    schemaVersion: Literal["finding-remediation-cancel-v1"]
    expectedVersion: int = Field(strict=True, ge=1)
    note: str | None = Field(default=None, min_length=1, max_length=500)


def remediation_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise RemediationApiError(
                401, "REMEDIATION_AUTHENTICATION_REQUIRED"
            ) from None
        raise RemediationApiError(403, "REMEDIATION_ACCESS_DENIED") from None
    except Exception:
        raise RemediationApiError(
            503, "REMEDIATION_AUTHENTICATION_UNAVAILABLE"
        ) from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "findings:read" in actor.scopes
    ):
        raise RemediationApiError(403, "REMEDIATION_ACCESS_DENIED")


def _require_write(actor: Actor) -> None:
    from repocheck_api.remediation.service import REMEDIATION_ROLES

    if actor.actor_type != "user" or actor.role not in REMEDIATION_ROLES:
        raise RemediationApiError(403, "REMEDIATION_ACCESS_DENIED")


def _no_query(request: Request) -> None:
    if request.query_params.multi_items():
        raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST")


def _run(
    request: Request,
    operation: Callable[[Session], dict[str, object]],
    *,
    write: bool = False,
) -> dict[str, object]:
    from repocheck_api.remediation.service import RemediationError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except RemediationError as exc:
        raise RemediationApiError(exc.status_code, exc.code) from None


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST") from None


def _schema(model: type[BaseModel]) -> dict[str, object]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


@router.get(
    "/api/v1/findings/{finding_id}/remediations",
    response_model=FindingRemediationsResponse,
    openapi_extra={
        "parameters": [
            {
                "name": "before",
                "in": "query",
                "description": "Last attempt ID from the previous page for this Finding.",
                "schema": {"type": "string", "format": "uuid"},
            },
            {
                "name": "remediationId",
                "in": "query",
                "description": "Exact attempt for this Finding, exclusive with before.",
                "schema": {"type": "string", "format": "uuid"},
            },
        ]
    },
)
def finding_remediations(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_read(actor)
    parameters = request.query_params.multi_items()
    before = attempt_id = None
    if parameters:
        name, identifier = parameters[0]
        if (
            len(parameters) != 1
            or name not in {"before", "remediationId"}
            or not _ATTEMPT_ID.fullmatch(identifier)
        ):
            raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST")
        if name == "before":
            before = identifier
        else:
            attempt_id = identifier
    from repocheck_api.remediation.service import list_finding_remediations

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_finding_remediations(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            before=before,
            attempt_id=attempt_id,
        ),
    )


@router.get(
    "/api/v1/remediations/{remediation_id}/reference",
    response_model=RemediationReferenceResponse,
)
def resolve_remediation_reference(
    remediation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_read(actor)
    if not _ATTEMPT_ID.fullmatch(remediation_id) or request.query_params:
        raise RemediationApiError(400, "REMEDIATION_INVALID_REQUEST")
    from repocheck_api.remediation.service import remediation_reference

    _response_headers(request, response)
    return _run(
        request,
        lambda session: remediation_reference(
            session,
            organisation_id=actor.organisation_id,
            remediation_id=remediation_id,
        ),
    )


@router.post(
    "/api/v1/findings/{finding_id}/remediations",
    response_model=RemediationResponse,
    status_code=201,
    openapi_extra=_schema(CreateBody),
)
async def create(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_write(actor)
    if not request.app.state.settings.remediation_writes_enabled:
        raise RemediationApiError(503, "REMEDIATION_WRITES_PAUSED")
    _no_query(request)
    body = await _body(request, CreateBody)
    from repocheck_api.remediation.service import create_remediation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: create_remediation(
            session,
            finding_id=finding_id,
            strategy=body.strategy,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/remediations/{remediation_id}/fix",
    response_model=RemediationResponse,
    openapi_extra=_schema(FixBody),
)
async def fix(
    remediation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_write(actor)
    _no_query(request)
    body = await _body(request, FixBody)
    from repocheck_api.remediation.service import submit_fix

    _response_headers(request, response)
    return _run(
        request,
        lambda session: submit_fix(
            session,
            remediation_id=remediation_id,
            expected_version=body.expectedVersion,
            revision=body.revision,
            pull_request_url=body.pullRequestUrl,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/remediations/{remediation_id}/verify",
    response_model=RemediationResponse,
    openapi_extra=_schema(VerifyBody),
)
async def verify(
    remediation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_write(actor)
    _no_query(request)
    body = await _body(request, VerifyBody)
    from repocheck_api.remediation.service import verify_remediation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: verify_remediation(
            session,
            remediation_id=remediation_id,
            expected_version=body.expectedVersion,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/remediations/{remediation_id}/cancel",
    response_model=RemediationResponse,
    openapi_extra=_schema(CancelBody),
)
async def cancel(
    remediation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(remediation_actor),
) -> dict[str, object]:
    _require_write(actor)
    _no_query(request)
    body = await _body(request, CancelBody)
    from repocheck_api.remediation.service import cancel_remediation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: cancel_remediation(
            session,
            remediation_id=remediation_id,
            expected_version=body.expectedVersion,
            note=body.note,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            request_id=_request_id(request),
        ),
        write=True,
    )


__all__ = [
    "RemediationApiError",
    "is_remediation_path",
    "remediation_error_handler",
    "router",
]
