"""Strict bounded management of local human memberships and access metadata."""

from __future__ import annotations

import json
import math
import re
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.identity.human_access import (
    MAX_REVISION,
    ROLES,
    UUID,
    HumanAccessError,
    change_member,
    get_member,
    list_members,
    list_projects,
)
from repocheck_api.identity.project_access import AccessError, finding_permissions

router = APIRouter(tags=["human access"])
_PATH = re.compile(
    r"(?:/api/v1/admin/human-access(?:/[^/]+)?|/api/v1/findings/[^/]+/access)\Z"
)
_MESSAGES = {
    "ACCESS_AUTHENTICATION_REQUIRED": "Authentication required.",
    "ACCESS_DENIED": "This action is not permitted.",
    "ACCESS_NOT_FOUND": "The requested access resource was not found.",
    "ACCESS_INVALID_REQUEST": "The access request is invalid.",
    "ACCESS_REVISION_CONFLICT": "Access changed or the selection is unchanged; refresh and review.",
    "ACCESS_LAST_ADMIN": "Another enabled local administrator is required.",
    "ACCESS_READ_ONLY": "Demo access is read-only.",
    "ACCESS_METHOD_NOT_ALLOWED": "The endpoint does not support this method.",
    "ACCESS_INTERNAL_ERROR": "The access request could not be completed.",
}
type Role = Literal[
    "viewer", "developer", "security_analyst", "project_owner", "administrator"
]
type CanonicalUUID = Annotated[
    str,
    Field(
        min_length=36,
        max_length=36,
        pattern="^" + UUID.pattern.removesuffix(r"\Z") + "$",
    ),
]


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class HumanAccessChange(_Dto):
    schemaVersion: Literal["human-access-change-v1"]
    expectedRevision: int = Field(ge=1, le=MAX_REVISION)
    role: Role
    projectIds: list[CanonicalUUID] = Field(max_length=64)


class HumanMember(_Dto):
    userId: str
    displayName: str
    role: Role
    disabledAt: str | None
    revision: int
    projectIds: list[str]


class HumanOverview(_Dto):
    schemaVersion: Literal["human-access-overview-v1"]
    organisationId: str
    items: list[HumanMember]
    nextOffset: int | None
    search: str | None = None
    projectId: str | None = None


class ProjectOption(_Dto):
    projectId: str
    name: str


class ProjectOptions(_Dto):
    schemaVersion: Literal["human-access-project-list-v1"]
    organisationId: str
    items: list[ProjectOption]
    nextOffset: int | None
    search: str | None = None


class ChangedMember(_Dto):
    schemaVersion: Literal["human-access-member-v1"]
    organisationId: str
    member: HumanMember


class FindingPermissions(_Dto):
    canTriage: bool
    canAssign: bool
    canRequestException: bool
    canDecideException: bool
    canCreateRemediation: bool
    canRecordFix: bool
    canVerifyRemediation: bool
    canCancelRemediation: bool


class FindingAccess(_Dto):
    schemaVersion: Literal["finding-access-v1"]
    organisationId: str
    findingId: str
    permissions: FindingPermissions


def is_human_access_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    if not hasattr(request.state, "human_access_request_id"):
        request.state.human_access_request_id = str(uuid.uuid7())
    return str(request.state.human_access_request_id)


def human_access_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, AccessError):
        status, code = exc.status_code, exc.code
    elif isinstance(exc, HTTPException):
        status = exc.status_code
        code = {
            401: "ACCESS_AUTHENTICATION_REQUIRED",
            403: "ACCESS_DENIED",
            404: "ACCESS_NOT_FOUND",
            405: "ACCESS_METHOD_NOT_ALLOWED",
        }.get(status, "ACCESS_INVALID_REQUEST")
        if status == 422:
            status = 400
    elif isinstance(exc, RequestValidationError):
        status, code = 400, "ACCESS_INVALID_REQUEST"
    else:
        status, code = 500, "ACCESS_INTERNAL_ERROR"
    if code not in _MESSAGES:
        status, code = 500, "ACCESS_INTERNAL_ERROR"
    request_id = _request_id(request)
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": _MESSAGES[code],
                "requestId": request_id,
                "details": {},
            },
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": request_id},
    )


def _reader(actor: Actor = Depends(current_actor)) -> Actor:
    if not (
        (actor.actor_type == "user" and actor.role in ROLES)
        or (actor.actor_type == "service" and "findings:read" in actor.scopes)
    ):
        raise HumanAccessError(403, "ACCESS_DENIED")
    return actor


def _administrator(actor: Actor = Depends(current_actor)) -> Actor:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise HumanAccessError(403, "ACCESS_DENIED")
    return actor


def _headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def _pagination(
    request: Request, *, allow_project: bool = False
) -> tuple[int, int, str | None, str | None]:
    items = request.query_params.multi_items()
    allowed = {"limit", "offset", "search"}
    if allow_project:
        allowed.add("projectId")
    if len({key for key, _ in items}) != len(items) or any(
        key not in allowed for key, _ in items
    ):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    values = dict(items)
    search = values.pop("search", None)
    project_id = values.pop("projectId", None)
    if any(re.fullmatch(r"[0-9]{1,6}", value) is None for value in values.values()):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    return (
        int(values.get("limit", "25")),
        int(values.get("offset", "0")),
        search,
        project_id,
    )


def parse_change(raw: bytes) -> HumanAccessChange:
    def pairs(items):
        if len({key for key, _ in items}) != len(items):
            raise ValueError
        return dict(items)

    def constant(_value):
        raise ValueError

    def number(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError
        return result

    def depth(value, level=0):
        if level > 8:
            raise ValueError
        if isinstance(value, dict):
            for item in value.values():
                depth(item, level + 1)
        elif isinstance(value, list):
            for item in value:
                depth(item, level + 1)

    try:
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=constant,
            parse_float=number,
        )
        depth(value)
        result = HumanAccessChange.model_validate(value)
        if len(set(result.projectIds)) != len(result.projectIds):
            raise ValueError
        if any(UUID.fullmatch(item) is None for item in result.projectIds):
            raise ValueError
        return result
    except ValueError, UnicodeError, RecursionError, ValidationError:
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST") from None


@router.get(
    "/api/v1/admin/human-access",
    response_model=HumanOverview,
    response_model_exclude_unset=True,
)
def human_access(
    request: Request, response: Response, actor: Actor = Depends(_administrator)
) -> dict:
    limit, offset, search, project_id = _pagination(request, allow_project=True)
    _headers(request, response)
    with request.app.state.session_factory() as session:
        return list_members(
            session,
            actor=actor,
            limit=limit,
            offset=offset,
            search=search,
            project_id=project_id,
        )


@router.get(
    "/api/v1/admin/human-access/projects",
    response_model=ProjectOptions,
    response_model_exclude_unset=True,
)
def human_projects(
    request: Request, response: Response, actor: Actor = Depends(_administrator)
) -> dict:
    limit, offset, search, _ = _pagination(request)
    _headers(request, response)
    with request.app.state.session_factory() as session:
        return list_projects(
            session, actor=actor, limit=limit, offset=offset, search=search
        )


@router.get("/api/v1/admin/human-access/{user_id}", response_model=ChangedMember)
def human_member(
    user_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(_administrator),
) -> dict:
    if request.query_params.multi_items():
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    _headers(request, response)
    with request.app.state.session_factory() as session:
        return get_member(session, actor=actor, user_id=user_id)


@router.post("/api/v1/admin/human-access/{user_id}", response_model=ChangedMember)
async def human_change(
    user_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(_administrator),
) -> dict:
    if (
        UUID.fullmatch(user_id) is None
        or request.query_params.multi_items()
        or request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 8192:
            raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
        raw.extend(chunk)
    body = parse_change(bytes(raw))
    _headers(request, response)
    return await run_in_threadpool(
        _change, request, actor, user_id, body, _request_id(request)
    )


def _change(
    request: Request,
    actor: Actor,
    user_id: str,
    body: HumanAccessChange,
    request_id: str,
) -> dict:
    # The complete synchronous transaction, including the organisation mutex,
    # belongs to one worker thread rather than the async request event loop.
    with request.app.state.session_factory() as session, session.begin():
        return change_member(
            session,
            actor=actor,
            user_id=user_id,
            expected_revision=body.expectedRevision,
            role=body.role,
            project_ids=body.projectIds,
            request_id=request_id,
        )


@router.get("/api/v1/findings/{finding_id}/access", response_model=FindingAccess)
def access_for_finding(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(_reader),
) -> dict:
    if UUID.fullmatch(finding_id) is None or request.query_params.multi_items():
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    _headers(request, response)
    try:
        with request.app.state.session_factory() as session:
            permissions = finding_permissions(session, actor, finding_id)
    except AccessError as exc:
        raise HumanAccessError(exc.status_code, exc.code) from None
    return {
        "schemaVersion": "finding-access-v1",
        "organisationId": actor.organisation_id,
        "findingId": finding_id,
        "permissions": permissions,
    }
