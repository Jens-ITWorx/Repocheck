"""Authenticated SLA reads and explicit, human-admin project configuration."""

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

from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.sla.core import QUEUE_RISK_BANDS

router = APIRouter(tags=["sla"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_LIMIT = re.compile(r"[1-9][0-9]{0,2}\Z")
_BODY_LIMIT = 8192
type Band = Literal["low", "moderate", "high", "severe", "immediate"]
type Criticality = Literal["low", "normal", "high", "critical"]
type SlaStatus = Literal[
    "on_track",
    "due",
    "overdue",
    "not_configured",
    "not_evaluated",
    "unscoped",
    "inactive",
]


class SlaApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "SLA_AUTHENTICATION_REQUIRED": "Authentication required.",
    "SLA_ACCESS_DENIED": "SLA access is not permitted.",
    "SLA_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "SLA_INVALID_QUERY": "The SLA request is invalid.",
    "SLA_NOT_FOUND": "The requested resource was not found.",
    "SLA_CONFLICT": "The SLA configuration conflicts with a retained version.",
    "SLA_INTEGRITY_ERROR": "SLA data could not be verified.",
    "SLA_INTERNAL_ERROR": "The SLA request could not be completed.",
    "SLA_METHOD_NOT_ALLOWED": "The SLA endpoint does not support this method.",
}


def is_sla_path(path: str) -> bool:
    return (
        path == "/api/v1/action-queue"
        or path.startswith("/api/v1/admin/projects/")
        and path.endswith("/sla-policy")
        or path.startswith("/api/v1/projects/")
        and (path.endswith("/sla-policy") or "/sla-policy/versions/" in path)
        or path.startswith("/api/v1/findings/")
        and path.endswith("/sla")
    )


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "sla_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.sla_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def sla_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, SlaApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, HTTPException):
        status_code = exc.status_code
        code = "SLA_METHOD_NOT_ALLOWED" if status_code == 405 else "SLA_INVALID_QUERY"
    else:
        code, status_code = "SLA_INTERNAL_ERROR", 500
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


class SlaRiskResponse(_Dto):
    status: Literal["evaluated", "not_evaluated"]
    evaluationId: str | None
    band: Band | None
    score: int | None = Field(ge=0, le=100)


class SlaPolicyReference(_Dto):
    versionId: str
    version: str
    contentDigest: str
    criticality: Criticality


class SlaBandDays(_Dto):
    low: int = Field(strict=True, ge=1, le=3650)
    moderate: int = Field(strict=True, ge=1, le=3650)
    high: int = Field(strict=True, ge=1, le=3650)
    severe: int = Field(strict=True, ge=1, le=3650)
    immediate: int = Field(strict=True, ge=1, le=3650)


class SlaPolicyResponse(SlaPolicyReference):
    bandDays: SlaBandDays


class ProjectSlaResponse(_Dto):
    schemaVersion: Literal["project-sla-policy-v1"]
    projectId: str
    status: Literal["active", "not_configured"]
    policy: SlaPolicyResponse | None
    activatedAt: str | None


class ProjectSlaVersionResponse(_Dto):
    schemaVersion: Literal["project-sla-policy-version-v1"]
    organisationId: str
    projectId: str
    policy: SlaPolicyResponse


class FindingSlaResponse(_Dto):
    schemaVersion: Literal["finding-sla-v1"]
    findingId: str
    projectId: str | None
    assessedAt: str
    firstSeenAt: str
    ageSeconds: int = Field(ge=0)
    operationalState: str
    risk: SlaRiskResponse
    policy: SlaPolicyReference | None
    deadlineAt: str | None
    status: SlaStatus


class ActionQueueResponse(_Dto):
    schemaVersion: Literal["action-queue-v1"]
    assessedAt: str
    items: list[FindingSlaResponse]
    nextCursor: str | None


class SlaPolicyRequest(_Dto):
    schemaVersion: Literal["sla-policy-v1"]
    version: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    criticality: Criticality
    bandDays: SlaBandDays


_POLICY_SCHEMA = SlaPolicyRequest.model_json_schema()
_POLICY_SCHEMA["properties"]["bandDays"] = SlaBandDays.model_json_schema()
_POLICY_SCHEMA.pop("$defs", None)


def sla_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise SlaApiError(401, "SLA_AUTHENTICATION_REQUIRED") from None
        raise SlaApiError(403, "SLA_ACCESS_DENIED") from None
    except Exception:
        raise SlaApiError(503, "SLA_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "findings:read" in actor.scopes
    ):
        raise SlaApiError(403, "SLA_ACCESS_DENIED")


def _require_admin(actor: Actor) -> None:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise SlaApiError(403, "SLA_ACCESS_DENIED")


def _query(request: Request, allowed: frozenset[str]) -> dict[str, str]:
    pairs = request.query_params.multi_items()
    if len(pairs) > len(allowed) or len({key for key, _ in pairs}) != len(pairs):
        raise SlaApiError(400, "SLA_INVALID_QUERY")
    if any(key not in allowed or not value for key, value in pairs):
        raise SlaApiError(400, "SLA_INVALID_QUERY")
    return dict(pairs)


def _run(
    request: Request,
    operation: Callable[[Session], dict[str, object]],
    *,
    write: bool = False,
) -> dict[str, object]:
    from repocheck_api.risk.core import RiskIntegrityError
    from repocheck_api.sla.core import SlaError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except SlaError as exc:
        raise SlaApiError(exc.status_code, exc.code) from None
    except BrowseError:
        raise SlaApiError(400, "SLA_INVALID_QUERY") from None
    except RiskIntegrityError:
        raise SlaApiError(500, "SLA_INTEGRITY_ERROR") from None


@router.get(
    "/api/v1/action-queue",
    response_model=ActionQueueResponse,
    openapi_extra={
        "parameters": [
            {
                "name": "limit",
                "in": "query",
                "required": False,
                "schema": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 250,
                    "default": 50,
                },
            },
            {
                "name": "cursor",
                "in": "query",
                "required": False,
                "schema": {"type": "string", "minLength": 1, "maxLength": 4096},
            },
            {
                "name": "projectId",
                "in": "query",
                "required": False,
                "schema": {"type": "string", "format": "uuid"},
            },
            {
                "name": "status",
                "in": "query",
                "required": False,
                "schema": {
                    "type": "string",
                    "enum": [
                        "on_track",
                        "due",
                        "overdue",
                        "not_configured",
                        "not_evaluated",
                        "unscoped",
                    ],
                },
            },
            {
                "name": "riskBand",
                "in": "query",
                "required": False,
                "schema": {"type": "string", "enum": list(QUEUE_RISK_BANDS)},
            },
        ]
    },
)
def action_queue(
    request: Request, response: Response, actor: Actor = Depends(sla_actor)
) -> dict[str, object]:
    _require_read(actor)
    query = _query(
        request, frozenset({"limit", "cursor", "projectId", "status", "riskBand"})
    )
    limit = query.get("limit", "50")
    if _LIMIT.fullmatch(limit) is None or int(limit) > 250:
        raise SlaApiError(400, "SLA_INVALID_QUERY")
    from repocheck_api.sla.service import list_action_queue

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_action_queue(
            session,
            organisation_id=actor.organisation_id,
            page=PageRequest(limit=int(limit), cursor=query.get("cursor")),
            project_id=query.get("projectId"),
            status=query.get("status"),
            risk_band=query.get("riskBand"),
        ),
    )


@router.get("/api/v1/findings/{finding_id}/sla", response_model=FindingSlaResponse)
def finding_sla(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sla_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.sla.service import get_finding_sla

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_finding_sla(
            session,
            organisation_id=actor.organisation_id,
            finding_id=finding_id,
        ),
    )


@router.get(
    "/api/v1/projects/{project_id}/sla-policy", response_model=ProjectSlaResponse
)
def project_sla(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sla_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.sla.service import get_project_sla

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_project_sla(
            session,
            organisation_id=actor.organisation_id,
            project_id=project_id,
        ),
    )


@router.get(
    "/api/v1/projects/{project_id}/sla-policy/versions/{version_id}",
    response_model=ProjectSlaVersionResponse,
)
def project_sla_version(
    project_id: str,
    version_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sla_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.sla.service import get_project_sla_version

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_project_sla_version(
            session,
            organisation_id=actor.organisation_id,
            project_id=project_id,
            version_id=version_id,
        ),
    )


async def _definition(request: Request) -> SlaPolicyRequest:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise SlaApiError(400, "SLA_INVALID_QUERY")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise SlaApiError(400, "SLA_INVALID_QUERY")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        data = json.loads(body, object_pairs_hook=unique_object)
        return SlaPolicyRequest.model_validate(data)
    except ValueError, ValidationError, RecursionError:
        raise SlaApiError(400, "SLA_INVALID_QUERY") from None


@router.post(
    "/api/v1/admin/projects/{project_id}/sla-policy",
    response_model=ProjectSlaResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": _POLICY_SCHEMA}},
        }
    },
)
async def configure_sla(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sla_actor),
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    body = await _definition(request)
    from repocheck_api.sla.core import SlaPolicyDefinition
    from repocheck_api.sla.service import configure_project_sla

    _response_headers(request, response)
    return _run(
        request,
        lambda session: configure_project_sla(
            session,
            organisation_id=actor.organisation_id,
            project_id=project_id,
            definition=SlaPolicyDefinition.from_dict(body.model_dump()),
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.delete(
    "/api/v1/admin/projects/{project_id}/sla-policy", response_model=ProjectSlaResponse
)
def deactivate_sla(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sla_actor),
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    from repocheck_api.sla.service import deactivate_project_sla

    _response_headers(request, response)
    return _run(
        request,
        lambda session: deactivate_project_sla(
            session,
            organisation_id=actor.organisation_id,
            project_id=project_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            request_id=_request_id(request),
        ),
        write=True,
    )
