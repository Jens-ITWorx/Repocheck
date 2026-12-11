"""Administration API: service identities, tokens and the platform overview."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.identity.access import (
    AccessError,
    access_overview,
    create_identity,
    revoke_identity,
    rotate_identity,
    token_history,
    token_issuance,
)
from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["administration"])
_BODY_LIMIT = 16 * 1024
_PATH = re.compile(
    r"/api/v1/admin/(?:access(?:/identities(?:/[^/]+(?:/[^/]+|/token-issuance/[^/]+)?)?)?|platform|audit-events)\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")

# Operator switches the platform page shows; values come from the environment only.
SWITCHES: tuple[tuple[str, str, str, str], ...] = (
    (
        "lab_execution_enabled",
        "REPOCHECK_LAB_EXECUTION",
        "Agent Lab",
        "Admit provided candidates only with current native execution qualification",
    ),
    (
        "triage_writes_enabled",
        "REPOCHECK_TRIAGE_WRITES",
        "Triage",
        "Assign owners and change work status",
    ),
    ("triage_bulk_enabled", "REPOCHECK_TRIAGE_BULK", "Triage", "Bulk triage actions"),
    (
        "intelligence_refresh_enabled",
        "REPOCHECK_INTELLIGENCE_REFRESH",
        "Intelligence",
        "Refresh fixed public vulnerability feeds and their risk context",
    ),
    (
        "exception_requests_enabled",
        "REPOCHECK_EXCEPTION_REQUESTS",
        "Triage",
        "Request and decide exceptions",
    ),
    (
        "remediation_writes_enabled",
        "REPOCHECK_REMEDIATION_WRITES",
        "Triage",
        "Record remediations and verify fixes",
    ),
    (
        "sbom_ingest_enabled",
        "REPOCHECK_SBOM_INGEST",
        "Supply chain",
        "Accept SBOM uploads",
    ),
    (
        "sbom_graph_enabled",
        "REPOCHECK_SBOM_GRAPH",
        "Supply chain",
        "Dependency paths and blast radius",
    ),
    (
        "provenance_ingest_enabled",
        "REPOCHECK_PROVENANCE_INGEST",
        "Supply chain",
        "Accept build provenance",
    ),
    (
        "policy_evaluation_enabled",
        "REPOCHECK_POLICY_EVALUATION",
        "Governance",
        "Evaluate pull request and release policies",
    ),
    (
        "gitea_integration_enabled",
        "REPOCHECK_GITEA_INTEGRATION",
        "Governance",
        "Receive Gitea webhooks",
    ),
    (
        "gitea_status_publishing_enabled",
        "REPOCHECK_GITEA_STATUS_PUBLISHING",
        "Governance",
        "Publish commit statuses to Gitea",
    ),
    (
        "lesson_retrieval_enabled",
        "REPOCHECK_LESSON_RETRIEVAL",
        "Learning",
        "Serve lessons to people and agents",
    ),
    (
        "lesson_candidates_enabled",
        "REPOCHECK_LESSON_CANDIDATES",
        "Learning",
        "Generate candidate lessons",
    ),
    (
        "lesson_context_enabled",
        "REPOCHECK_LESSON_CONTEXT",
        "Learning",
        "Put lessons into agent task context",
    ),
    (
        "semantic_search_enabled",
        "REPOCHECK_SEMANTIC_SEARCH",
        "Learning",
        "Search lessons by meaning with the local embedder",
    ),
    ("agent_api_enabled", "REPOCHECK_AGENT_API", "Agents", "Agent (MCP) endpoint"),
    (
        "agent_writes_enabled",
        "REPOCHECK_AGENT_WRITES",
        "Agents",
        "Agent task write tools",
    ),
)


class AdminApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "ACCESS_AUTHENTICATION_REQUIRED": "Authentication required.",
    "ACCESS_DENIED": "Only administrators can manage access.",
    "ACCESS_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "ACCESS_INVALID_REQUEST": "The access request is invalid.",
    "ACCESS_SCOPE_NOT_ALLOWED": "This identity kind may not hold one of the requested scopes.",
    "ACCESS_NAME_EXISTS": "An identity with this name already exists.",
    "ACCESS_NOT_FOUND": "The identity was not found.",
    "ACCESS_REVOKED": "The identity is revoked; create a new one instead.",
    "ACCESS_METHOD_NOT_ALLOWED": "The endpoint does not support this method.",
    "ACCESS_INTERNAL_ERROR": "The access request could not be completed.",
}


def is_admin_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "admin_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.admin_request_id = request_id
    return str(request_id)


def admin_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, AdminApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "ACCESS_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "ACCESS_NOT_FOUND"
            if status_code == 404
            else "ACCESS_INVALID_REQUEST"
        )
    else:
        code, status_code = "ACCESS_INTERNAL_ERROR", 500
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


def admin_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        actor = current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise AdminApiError(401, "ACCESS_AUTHENTICATION_REQUIRED") from None
        raise AdminApiError(403, "ACCESS_DENIED") from None
    except Exception:
        raise AdminApiError(503, "ACCESS_AUTHENTICATION_UNAVAILABLE") from None
    if actor.actor_type != "user" or actor.role != "administrator":
        raise AdminApiError(403, "ACCESS_DENIED")
    return actor


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IdentityCreateBody(_Dto):
    schemaVersion: Literal["service-identity-create-v1"]
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["ci", "collector", "agent", "integration"]
    scopes: list[str] = Field(min_length=1, max_length=20)
    projectSummaryId: str | None = Field(
        default=None, min_length=36, max_length=36, pattern=_UUID
    )
    lifetimeDays: int | None = Field(default=None, strict=True)


class IdentityRotateBody(_Dto):
    schemaVersion: Literal["service-identity-rotate-v1"]
    lifetimeDays: int | None = Field(default=None, strict=True)


class IdentityRevokeBody(_Dto):
    schemaVersion: Literal["service-identity-revoke-v1"]


class ServiceTokenHistoryItem(_Dto):
    tokenId: str
    issuedAt: str
    expiresAt: str | None
    lastUsedAt: str | None
    state: Literal["active", "expired", "identity_revoked"]


class ServiceTokenHistoryPage(_Dto):
    schemaVersion: Literal["service-token-history-v1"]
    organisationId: str
    identityId: str
    assessedAt: str
    items: list[ServiceTokenHistoryItem] = Field(max_length=100)
    nextCursor: str | None


class ServiceTokenIssuance(_Dto):
    schemaVersion: Literal["service-token-issuance-v1"]
    organisationId: str
    identityId: str
    eventId: str
    action: Literal["service_identity.created", "service_identity.rotated"]
    requestId: str | None
    assessedAt: str
    item: ServiceTokenHistoryItem | None


class AuditFiltersResponse(_Dto):
    action: str | None
    actorId: str | None
    targetId: str | None
    requestId: str | None
    since: str | None


class AuditItemResponse(_Dto):
    eventId: str
    occurredAt: str
    actorType: str
    actorId: str | None
    action: str
    targetType: str
    targetId: str | None
    requestId: str | None


class AuditPageResponse(_Dto):
    schemaVersion: Literal["audit-log-v1"]
    assessedAt: str
    filters: AuditFiltersResponse
    items: list[AuditItemResponse]
    nextCursor: str | None


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if request.query_params.multi_items():
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST") from None


def _run(
    request: Request,
    response: Response,
    operation: Callable[[Session], dict[str, object]],
) -> dict[str, object]:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)
    try:
        with request.app.state.session_factory() as session, session.begin():
            return operation(session)
    except AccessError as exc:
        raise AdminApiError(exc.status_code, exc.code) from None


def _identity_id(value: str) -> str:
    if not _UUID.fullmatch(value):
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    return value


def _access_page(request: Request, default_limit: int) -> PageRequest | None:
    items = request.query_params.multi_items()
    values = dict(items)
    if len(values) != len(items) or not values.keys() <= {"limit", "cursor"}:
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    if not values:
        return None
    limit = values.get("limit", str(default_limit))
    if re.fullmatch(r"[1-9][0-9]{0,2}", limit) is None or int(limit) > 100:
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    try:
        return PageRequest(limit=int(limit), cursor=values.get("cursor"))
    except BrowseError:
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST") from None


@router.get("/api/v1/admin/access")
def access(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    page = _access_page(request, 50)
    return _run(
        request,
        response,
        lambda session: access_overview(
            session, actor=actor, now=datetime.now(UTC), page=page
        ),
    )


@router.get("/api/v1/admin/access/identities/{identity_id}")
def access_identity(
    identity_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(admin_actor),
) -> dict[str, object]:
    selected = _identity_id(identity_id)
    if request.query_params.multi_items():
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    return _run(
        request,
        response,
        lambda session: access_overview(
            session, actor=actor, now=datetime.now(UTC), identity_id=selected
        ),
    )


@router.get(
    "/api/v1/admin/access/identities/{identity_id}/tokens",
    response_model=ServiceTokenHistoryPage,
)
def access_token_history(
    identity_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(admin_actor),
) -> dict[str, object]:
    selected = _identity_id(identity_id)
    page = _access_page(request, 25) or PageRequest(limit=25)
    return _run(
        request,
        response,
        lambda session: token_history(
            session,
            actor=actor,
            identity_id=selected,
            page=page,
            now=datetime.now(UTC),
        ),
    )


@router.get(
    "/api/v1/admin/access/identities/{identity_id}/token-issuance/{event_id}",
    response_model=ServiceTokenIssuance,
)
def access_token_issuance(
    identity_id: str,
    event_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(admin_actor),
) -> dict[str, object]:
    selected = _identity_id(identity_id)
    event = _identity_id(event_id)
    if request.query_params.multi_items():
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    return _run(
        request,
        response,
        lambda session: token_issuance(
            session,
            actor=actor,
            identity_id=selected,
            event_id=event,
            now=datetime.now(UTC),
        ),
    )


@router.get(
    "/api/v1/admin/audit-events",
    response_model=AuditPageResponse,
    summary="List retained audit metadata for this organisation (administrators only)",
    openapi_extra={
        "parameters": [
            {"name": name, "in": "query", "required": False, "schema": schema}
            for name, schema in (
                ("action", {"type": "string", "maxLength": 120}),
                ("actorId", {"type": "string", "format": "uuid"}),
                ("targetId", {"type": "string", "format": "uuid"}),
                ("requestId", {"type": "string", "format": "uuid"}),
                ("since", {"type": "string", "format": "date-time"}),
                ("asOf", {"type": "string", "format": "date-time"}),
                (
                    "limit",
                    {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
                ),
                ("cursor", {"type": "string", "maxLength": 4096}),
            )
        ]
    },
)
def audit_events(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    from repocheck_api.identity.audit import list_audit_events

    items = request.query_params.multi_items()
    if len({key for key, _ in items}) != len(items):
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    return _run(
        request,
        response,
        lambda session: list_audit_events(
            session, actor=actor, values=dict(items), now=datetime.now(UTC)
        ),
    )


@router.post("/api/v1/admin/access/identities", status_code=201)
async def create(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    body = await _body(request, IdentityCreateBody)
    return _run(
        request,
        response,
        lambda session: create_identity(
            session,
            actor=actor,
            name=body.name,
            kind=body.kind,
            scopes=body.scopes,
            project_summary_id=body.projectSummaryId,
            lifetime_days=body.lifetimeDays,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/admin/access/identities/{identity_id}/rotate")
async def rotate(
    identity_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(admin_actor),
) -> dict[str, object]:
    selected = _identity_id(identity_id)
    body = await _body(request, IdentityRotateBody)
    return _run(
        request,
        response,
        lambda session: rotate_identity(
            session,
            actor=actor,
            identity_id=selected,
            lifetime_days=body.lifetimeDays,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/admin/access/identities/{identity_id}/revoke")
async def revoke(
    identity_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(admin_actor),
) -> dict[str, object]:
    selected = _identity_id(identity_id)
    await _body(request, IdentityRevokeBody)
    return _run(
        request,
        response,
        lambda session: revoke_identity(
            session,
            actor=actor,
            identity_id=selected,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.get("/api/v1/admin/platform")
def platform(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    """Read-only operator configuration; secrets are reported as present, never shown."""
    if request.query_params.multi_items():
        raise AdminApiError(400, "ACCESS_INVALID_REQUEST")
    settings = request.app.state.settings
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)
    return {
        "schemaVersion": "platform-overview-v1",
        "environment": settings.environment,
        "authentication": "oidc" if settings.oidc is not None else "token",
        "switches": [
            {
                "key": key,
                "environmentVariable": variable,
                "area": area,
                "description": description,
                "enabled": bool(getattr(settings, key)),
            }
            for key, variable, area, description in SWITCHES
        ],
        "disabledAgentTools": sorted(settings.agent_tools_disabled),
        "integrations": {
            "giteaBaseUrlConfigured": settings.gitea_base_url is not None,
            "giteaWebhookSecretConfigured": settings.gitea_webhook_secret is not None,
            "giteaStatusTokenConfigured": settings.gitea_status_token is not None,
            "publicOriginConfigured": settings.public_origin is not None,
            "evidenceStoreConfigured": settings.s3_bucket is not None,
            "embedderConfigured": settings.embedder_url is not None,
        },
        "limits": {
            "evidenceMaxBytes": settings.evidence_max_bytes,
            "giteaEvidenceWaitMinutes": settings.gitea_evidence_wait_minutes,
            "scanJobMaxAttempts": settings.scan_job_max_attempts,
        },
        "sbomAdapters": list(settings.sbom_adapters),
    }
