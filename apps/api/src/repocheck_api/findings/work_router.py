"""Authenticated Finding work reads and versioned, audited human changes (T01)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["finding-work"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 4096
_BULK_BODY_LIMIT = 16384
_PATH = re.compile(
    r"/api/v1/(?:findings/[^/]+/work(?:/(?:timeline|assignees))?|finding-work/bulk)\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_SEQUENCE = re.compile(r"[1-9][0-9]{0,9}")
_MAX_SEQUENCE = 2**31 - 1
type Status = Literal[
    "untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"
]


class WorkApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "WORK_AUTHENTICATION_REQUIRED": "Authentication required.",
    "WORK_ACCESS_DENIED": "Finding work access is not permitted.",
    "WORK_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "WORK_INVALID_REQUEST": "The Finding work request is invalid.",
    "WORK_ASSIGNEE_INVALID": "The assignee is not an active member of this organisation.",
    "WORK_DUE_DATE_INVALID": "The due date must not be in the past.",
    "WORK_NOT_FOUND": "The requested resource was not found.",
    "WORK_VERSION_CONFLICT": "The Finding work changed; reload and try again.",
    "WORK_TRANSITION_REFUSED": "This work status change is not allowed.",
    "WORK_NO_CHANGE": "The requested value is already set.",
    "WORK_WRITES_DISABLED": "Finding work changes are temporarily disabled.",
    "WORK_BULK_DISABLED": "Bulk work changes are temporarily disabled.",
    "WORK_INTERNAL_ERROR": "The Finding work request could not be completed.",
    "WORK_METHOD_NOT_ALLOWED": "The Finding work endpoint does not support this method.",
}


def is_work_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "work_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.work_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def work_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, WorkApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "WORK_METHOD_NOT_ALLOWED" if status_code == 405 else "WORK_INVALID_REQUEST"
        )
    else:
        code, status_code = "WORK_INTERNAL_ERROR", 500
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


class WorkAssignee(_Dto):
    userId: str
    displayName: str | None
    member: bool


class FindingWorkResponse(_Dto):
    findingId: str
    status: Status
    assignee: WorkAssignee | None
    dueOn: str | None
    version: int = Field(ge=0)
    lifecycleState: str
    updatedAt: str | None


class WorkAssigneeCandidate(_Dto):
    userId: str
    displayName: str


class WorkAssigneesResponse(_Dto):
    organisationId: str
    findingId: str
    search: str
    after: str | None
    items: list[WorkAssigneeCandidate]
    nextAfter: str | None


class WorkSnapshot(_Dto):
    status: Status
    assigneeUserId: str | None
    dueOn: str | None


class WorkTimelineItem(_Dto):
    sequence: int = Field(ge=1)
    kind: Literal[
        "status_changed",
        "assigned",
        "planned",
        "lifecycle_closed",
        "lifecycle_reopened",
    ]
    actorType: Literal["user", "system"]
    actorId: str | None
    previous: WorkSnapshot
    current: WorkSnapshot
    note: str | None
    occurredAt: str


class WorkTimelineResponse(_Dto):
    findingId: str
    items: list[WorkTimelineItem]
    truncated: bool


class WorkChangeRequest(_Dto):
    schemaVersion: Literal["finding-work-change-v1"]
    expectedVersion: int = Field(strict=True, ge=0)
    action: Literal["set_status", "assign", "plan"]
    status: Literal["triaged", "fix_planned", "remediating", "verifying"] | None = None
    assigneeUserId: str | None = Field(default=None, min_length=1, max_length=36)
    dueOn: date | None = None
    note: str | None = Field(default=None, min_length=1, max_length=500)


_REQUIRED = {"set_status": "status", "assign": "assigneeUserId", "plan": "dueOn"}


class BulkItem(_Dto):
    findingId: str = Field(min_length=36, max_length=36)
    expectedVersion: int = Field(strict=True, ge=0)


class WorkBulkRequest(_Dto):
    schemaVersion: Literal["finding-work-bulk-v1"]
    action: Literal["assign", "plan"]
    assigneeUserId: str | None = Field(default=None, min_length=1, max_length=36)
    dueOn: date | None = None
    note: str | None = Field(default=None, min_length=1, max_length=500)
    items: list[BulkItem] = Field(min_length=1, max_length=100)


class WorkBulkResult(_Dto):
    findingId: str
    outcome: Literal["applied", "refused"]
    code: str | None
    version: int | None


class WorkBulkResponse(_Dto):
    action: Literal["assign", "plan"]
    applied: int = Field(ge=0)
    refused: int = Field(ge=0)
    results: list[WorkBulkResult]


def work_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise WorkApiError(401, "WORK_AUTHENTICATION_REQUIRED") from None
        raise WorkApiError(403, "WORK_ACCESS_DENIED") from None
    except Exception:
        raise WorkApiError(503, "WORK_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "findings:read" in actor.scopes
    ):
        raise WorkApiError(403, "WORK_ACCESS_DENIED")


def _no_query(request: Request) -> None:
    if request.query_params.multi_items():
        raise WorkApiError(400, "WORK_INVALID_REQUEST")


def _run(
    request: Request,
    operation: Callable[[Session], dict[str, object]],
    *,
    write: bool = False,
) -> dict[str, object]:
    from repocheck_api.findings.work import FindingWorkError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except FindingWorkError as exc:
        raise WorkApiError(exc.status_code, exc.code) from None


async def _json[T: BaseModel](request: Request, model: type[T], limit: int) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise WorkApiError(400, "WORK_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise WorkApiError(400, "WORK_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise WorkApiError(400, "WORK_INVALID_REQUEST") from None


async def _change(request: Request) -> WorkChangeRequest:
    change = await _json(request, WorkChangeRequest, _BODY_LIMIT)
    # Exactly the field that belongs to the action; "null" is meaningful for
    # assign/plan (clear), so presence is checked rather than value.
    provided = change.model_fields_set & set(_REQUIRED.values())
    if provided != {_REQUIRED[change.action]} or (
        change.action == "set_status" and change.status is None
    ):
        raise WorkApiError(400, "WORK_INVALID_REQUEST")
    return change


@router.get("/api/v1/findings/{finding_id}/work", response_model=FindingWorkResponse)
def finding_work(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(work_actor),
) -> dict[str, object]:
    _require_read(actor)
    _no_query(request)
    from repocheck_api.findings.work import get_finding_work

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_finding_work(
            session, organisation_id=actor.organisation_id, finding_id=finding_id
        ),
    )


@router.get(
    "/api/v1/findings/{finding_id}/work/timeline",
    response_model=WorkTimelineResponse,
    openapi_extra={
        "parameters": [
            {
                "name": "before",
                "in": "query",
                "description": "Return changes strictly older than this sequence.",
                "schema": {"type": "integer", "minimum": 1, "maximum": _MAX_SEQUENCE},
            }
        ]
    },
)
def finding_work_timeline(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(work_actor),
) -> dict[str, object]:
    _require_read(actor)
    parameters = request.query_params.multi_items()
    before = None
    if parameters:
        name, sequence = parameters[0]
        if (
            len(parameters) != 1
            or name != "before"
            or not _SEQUENCE.fullmatch(sequence)
        ):
            raise WorkApiError(400, "WORK_INVALID_REQUEST")
        before = int(sequence)
        if before > _MAX_SEQUENCE:
            raise WorkApiError(400, "WORK_INVALID_REQUEST")
    from repocheck_api.findings.work import finding_work_timeline as timeline

    _response_headers(request, response)
    return _run(
        request,
        lambda session: timeline(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            before=before,
        ),
    )


@router.get(
    "/api/v1/findings/{finding_id}/work/assignees",
    response_model=WorkAssigneesResponse,
    openapi_extra={
        "parameters": [
            {"name": "q", "in": "query", "schema": {"type": "string", "maxLength": 80}},
            {
                "name": "after",
                "in": "query",
                "schema": {"type": "string", "format": "uuid"},
            },
        ]
    },
)
def finding_work_assignees(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(work_actor),
) -> dict[str, object]:
    from repocheck_api.findings.work import list_work_assignees

    parameters = request.query_params.multi_items()
    values = dict(parameters)
    search = values.get("q", "")
    after = values.get("after")
    if (
        len(parameters) != len(values)
        or values.keys() - {"q", "after"}
        or len(search) > 80
        or (search and not search.isprintable())
        or (after is not None and not _UUID.fullmatch(after))
    ):
        raise WorkApiError(400, "WORK_INVALID_REQUEST")
    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_work_assignees(
            session,
            actor=actor,
            finding_id=finding_id,
            search=search.strip(),
            after=after,
        ),
    )


@router.post(
    "/api/v1/findings/{finding_id}/work",
    response_model=FindingWorkResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": WorkChangeRequest.model_json_schema()}
            },
        }
    },
)
async def change_finding_work(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(work_actor),
) -> dict[str, object]:
    from repocheck_api.findings.work import (
        TRIAGE_ROLES,
        WorkChange,
        apply_finding_work_change,
    )

    # Broad human-role admission only; each Finding is checked under the
    # shared organisation lock by the domain service, including bulk rows.
    if actor.actor_type != "user" or actor.role not in TRIAGE_ROLES:
        raise WorkApiError(403, "WORK_ACCESS_DENIED")
    if not request.app.state.settings.triage_writes_enabled:
        raise WorkApiError(503, "WORK_WRITES_DISABLED")
    _no_query(request)
    body = await _change(request)
    change = WorkChange(
        action=body.action,
        expected_version=body.expectedVersion,
        status=body.status,
        assignee_user_id=body.assigneeUserId,
        due_on=body.dueOn,
        note=body.note,
    )
    _response_headers(request, response)
    return _run(
        request,
        lambda session: apply_finding_work_change(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            change=change,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.post(
    "/api/v1/finding-work/bulk",
    response_model=WorkBulkResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": WorkBulkRequest.model_json_schema()}
            },
        }
    },
)
async def bulk_finding_work(
    request: Request,
    response: Response,
    actor: Actor = Depends(work_actor),
) -> dict[str, object]:
    from repocheck_api.findings.work import TRIAGE_ROLES, apply_bulk_work_change

    # Broad human-role admission only; each Finding is checked under the
    # shared organisation lock by the domain service, including bulk rows.
    if actor.actor_type != "user" or actor.role not in TRIAGE_ROLES:
        raise WorkApiError(403, "WORK_ACCESS_DENIED")
    settings = request.app.state.settings
    if not settings.triage_writes_enabled:
        raise WorkApiError(503, "WORK_WRITES_DISABLED")
    if not settings.triage_bulk_enabled:
        raise WorkApiError(503, "WORK_BULK_DISABLED")
    _no_query(request)
    body = await _json(request, WorkBulkRequest, _BULK_BODY_LIMIT)
    # Exactly the field that belongs to the action, as for single changes.
    field = "assigneeUserId" if body.action == "assign" else "dueOn"
    if body.model_fields_set & {"assigneeUserId", "dueOn"} != {field}:
        raise WorkApiError(400, "WORK_INVALID_REQUEST")
    _response_headers(request, response)
    return _run(
        request,
        lambda session: apply_bulk_work_change(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            action=body.action,
            items=[(item.findingId, item.expectedVersion) for item in body.items],
            assignee_user_id=body.assigneeUserId,
            due_on=body.dueOn,
            note=body.note,
            request_id=_request_id(request),
        ),
        write=True,
    )
