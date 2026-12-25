from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.browse import attention, comparison, findings, inventory, posture
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.comparison_schemas import ScanComparisonResponse
from repocheck_api.browse.schemas import (
    BrowseErrorEnvelope,
    FindingDetailResponse,
    FindingEventPageResponse,
    FindingEvidencePageResponse,
    FindingExportResponse,
    FindingPageResponse,
    OverviewAttentionResponse,
    ProjectPageResponse,
    ProjectResponse,
    ProjectSummaryResponse,
    RepositoryPageResponse,
    RepositoryResponse,
    ScanPageResponse,
    SecurityPostureResponse,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.risk.router import risk_actor

router = APIRouter(prefix="/api/v1", tags=["browse"])

_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_FINDING_ENUMS: dict[str, frozenset[str]] = {
    "state": frozenset({"active", "resolved", "historical"}),
    "severity": frozenset({"unknown", "low", "medium", "high", "critical"}),
    "type": frozenset({"vulnerability", "misconfiguration", "secret", "license"}),
    "change": frozenset({"new", "regressed"}),
    "riskBand": frozenset(
        {"low", "moderate", "high", "severe", "immediate", "not_evaluated"}
    ),
    "workStatus": frozenset(
        {"untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"}
    ),
    "exception": frozenset({"effective", "none"}),
    "overdue": frozenset({"true"}),
    "fixAvailable": frozenset({"true", "false"}),
    "kev": frozenset({"true", "false"}),
    "sort": frozenset(findings.SORT_KEYS),
    "order": frozenset(findings.SORT_ORDERS),
}
_TRIAGE_FILTERS = ("workStatus", "assignee", "overdue", "exception")
_FINDING_SEARCH_FILTERS = ("q", "fixAvailable", "kev", "minAgeDays")
_MIN_AGE_RE = re.compile(r"[1-9][0-9]{0,3}\Z")
_SCAN_STATES = frozenset({"accepted", "processing", "completed", "failed"})
_LIMIT_RE = re.compile(r"[1-9][0-9]{0,2}\Z")
_UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_QUERY_INVALID_MESSAGE = "The browse query is invalid."
_BROWSE_INTERNAL_MESSAGE = "The browse request could not be completed."
_BROWSE_NOT_FOUND_MESSAGE = "The requested resource was not found."
_BROWSE_FORBIDDEN_MESSAGE = "Browse access is not permitted."


class BrowseApiError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        status_code: int,
        request_id: str,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.request_id = request_id


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "browse_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.browse_request_id = request_id
    return request_id


def _is_browse_path(path: str) -> bool:
    if path in {
        "/api/v1/scan-comparisons",
        "/api/v1/posture",
        "/api/v1/posture/attention",
    }:
        return True
    if path in {"/api/v1/projects", "/api/v1/repositories", "/api/v1/scans"}:
        return True
    if path == "/api/v1/findings":
        return True
    prefixes = (
        "/api/v1/projects/",
        "/api/v1/repositories/",
        "/api/v1/findings/",
    )
    if not any(path.startswith(prefix) for prefix in prefixes):
        return False
    # Finding risk explanations and scan details belong to their established APIs.
    return not path.endswith("/risk")


def _error_content(*, code: str, message: str, request_id: str) -> dict[str, object]:
    return {
        "error": {
            "code": code,
            "message": message,
            "requestId": request_id,
            "details": {},
        }
    }


def browse_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, BrowseApiError):
        request_id = exc.request_id
        response_status = exc.status_code
        code = exc.code
        message = exc.message
    else:
        request_id = _request_id(request)
        response_status = status.HTTP_500_INTERNAL_SERVER_ERROR
        code = "BROWSE_INTERNAL_ERROR"
        message = _BROWSE_INTERNAL_MESSAGE
    return JSONResponse(
        status_code=response_status,
        content=_error_content(code=code, message=message, request_id=request_id),
        headers={"X-Request-ID": request_id},
    )


async def browse_http_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    if not isinstance(exc, StarletteHTTPException):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    if not _is_browse_path(request.url.path):
        from fastapi.exception_handlers import http_exception_handler

        return await http_exception_handler(request, exc)

    if exc.status_code == status.HTTP_404_NOT_FOUND:
        code, message = "BROWSE_NOT_FOUND", _BROWSE_NOT_FOUND_MESSAGE
    elif exc.status_code == status.HTTP_405_METHOD_NOT_ALLOWED:
        code, message = (
            "BROWSE_METHOD_NOT_ALLOWED",
            "The browse endpoint does not support this method.",
        )
    else:
        code, message = "BROWSE_REQUEST_REJECTED", _BROWSE_INTERNAL_MESSAGE
    request_id = _request_id(request)
    return JSONResponse(
        status_code=exc.status_code,
        content=_error_content(code=code, message=message, request_id=request_id),
        headers={"X-Request-ID": request_id},
    )


async def browse_unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    del exc
    if not _is_browse_path(request.url.path):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    request_id = _request_id(request)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=_error_content(
            code="BROWSE_INTERNAL_ERROR",
            message=_BROWSE_INTERNAL_MESSAGE,
            request_id=request_id,
        ),
        headers={"X-Request-ID": request_id},
    )


def _require_findings_read(actor: Actor, request_id: str) -> None:
    allowed = (actor.actor_type == "user" and actor.role in _READ_ROLES) or (
        actor.actor_type == "service" and "findings:read" in actor.scopes
    )
    if not allowed:
        raise BrowseApiError(
            "BROWSE_ACCESS_DENIED",
            _BROWSE_FORBIDDEN_MESSAGE,
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


def _require_attention_read(actor: Actor, request_id: str) -> None:
    """The overview combines Findings, scans and policy checks: services need all."""
    allowed = (actor.actor_type == "user" and actor.role in _READ_ROLES) or (
        actor.actor_type == "service"
        and {"findings:read", "policy:read"}.issubset(actor.scopes)
        and bool({"scans:read", "evidence:read"}.intersection(actor.scopes))
    )
    if not allowed:
        raise BrowseApiError(
            "BROWSE_ACCESS_DENIED",
            _BROWSE_FORBIDDEN_MESSAGE,
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


def _require_scans_read(actor: Actor, request_id: str) -> None:
    allowed = (actor.actor_type == "user" and actor.role in _READ_ROLES) or (
        actor.actor_type == "service"
        and bool({"scans:read", "evidence:read"}.intersection(actor.scopes))
    )
    if not allowed:
        raise BrowseApiError(
            "BROWSE_ACCESS_DENIED",
            _BROWSE_FORBIDDEN_MESSAGE,
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


def _invalid_query(request_id: str) -> BrowseApiError:
    return BrowseApiError(
        "BROWSE_INVALID_QUERY",
        _QUERY_INVALID_MESSAGE,
        status.HTTP_400_BAD_REQUEST,
        request_id,
    )


def _not_found(request_id: str) -> BrowseApiError:
    return BrowseApiError(
        "BROWSE_NOT_FOUND",
        _BROWSE_NOT_FOUND_MESSAGE,
        status.HTTP_404_NOT_FOUND,
        request_id,
    )


def _query_values(
    request: Request, allowed: set[str], request_id: str
) -> dict[str, str]:
    values: dict[str, str] = {}
    for name in request.query_params.keys():
        if name not in allowed:
            raise _invalid_query(request_id)
        items = request.query_params.getlist(name)
        if len(items) != 1:
            raise _invalid_query(request_id)
        values[name] = items[0]
    return values


def _page(values: Mapping[str, str], request_id: str) -> PageRequest:
    raw_limit = values.get("limit", "50")
    if not _LIMIT_RE.fullmatch(raw_limit):
        raise _invalid_query(request_id)
    limit = int(raw_limit)
    if limit > 250:
        raise _invalid_query(request_id)
    cursor = values.get("cursor")
    if cursor is not None and (
        not cursor
        or len(cursor) > 4096
        or any(ord(character) < 32 or ord(character) == 127 for character in cursor)
    ):
        raise _invalid_query(request_id)
    try:
        return PageRequest(limit=limit, cursor=cursor)
    except BrowseError:
        raise _invalid_query(request_id) from None


def _canonical_query_uuid(value: str | None, request_id: str) -> str | None:
    if value is None:
        return None
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError, AttributeError:
        raise _invalid_query(request_id) from None
    return value


def _path_uuid(value: str, request_id: str) -> str:
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError, AttributeError:
        raise _not_found(request_id) from None
    return value


def _triage_values(values: Mapping[str, str], request_id: str) -> dict[str, Any]:
    assignee = values.get("assignee")
    if assignee is not None and assignee != "unassigned":
        assignee = _canonical_query_uuid(assignee, request_id)
    return {
        "work_status": _enum_value(
            values, "workStatus", _FINDING_ENUMS["workStatus"], request_id
        ),
        "assignee": assignee,
        "overdue": _enum_value(values, "overdue", _FINDING_ENUMS["overdue"], request_id)
        == "true",
        "exception": _enum_value(
            values, "exception", _FINDING_ENUMS["exception"], request_id
        ),
    }


def _finding_search_values(
    values: Mapping[str, str], request_id: str
) -> dict[str, Any]:
    """Parse the text search, fix, KEV and age filters; the service bounds ``q``."""

    def flag(name: str) -> bool | None:
        value = _enum_value(values, name, _FINDING_ENUMS[name], request_id)
        return None if value is None else value == "true"

    raw_age = values.get("minAgeDays")
    min_age_days: int | None = None
    if raw_age is not None:
        if not _MIN_AGE_RE.fullmatch(raw_age):
            raise _invalid_query(request_id)
        min_age_days = int(raw_age)
        if min_age_days > findings.MIN_AGE_DAYS_MAX:
            raise _invalid_query(request_id)
    query = values.get("q")
    if query is not None and len(query) > findings.SEARCH_MAX_LENGTH:
        raise _invalid_query(request_id)
    return {
        "q": query,
        "fix_available": flag("fixAvailable"),
        "kev": flag("kev"),
        "min_age_days": min_age_days,
    }


def _enum_value(
    values: Mapping[str, str],
    name: str,
    allowed: frozenset[str],
    request_id: str,
) -> str | None:
    value = values.get(name)
    if value is not None and value not in allowed:
        raise _invalid_query(request_id)
    return value


def _browse_error(exc: BrowseError, request_id: str) -> BrowseApiError:
    return BrowseApiError(exc.code, exc.message, exc.status_code, request_id)


def _call_service(
    request: Request,
    actor: Actor,
    request_id: str,
    service: Callable[..., object],
    **kwargs: object,
) -> object:
    try:
        with request.app.state.session_factory() as session:
            return service(
                session,
                organisation_id=actor.organisation_id,
                **kwargs,
            )
    except BrowseError as exc:
        raise _browse_error(exc, request_id) from None
    except BrowseApiError:
        raise
    except Exception:  # noqa: BLE001 - storage details never leave the API boundary
        raise BrowseApiError(
            "BROWSE_INTERNAL_ERROR",
            _BROWSE_INTERNAL_MESSAGE,
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None


def _dto[ModelT: BaseModel](
    model: type[ModelT], value: object, request_id: str
) -> ModelT:
    try:
        return model.model_validate(value)
    except ValidationError, TypeError, ValueError:
        raise BrowseApiError(
            "BROWSE_INTERNAL_ERROR",
            _BROWSE_INTERNAL_MESSAGE,
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None


def _responses() -> dict[int | str, dict[str, Any]]:
    return {
        400: {"model": BrowseErrorEnvelope, "description": "Invalid browse query."},
        401: {"model": BrowseErrorEnvelope, "description": "Authentication required."},
        403: {"model": BrowseErrorEnvelope, "description": "Browse access denied."},
        404: {"model": BrowseErrorEnvelope, "description": "Resource not found."},
        500: {"model": BrowseErrorEnvelope, "description": "Browse request failed."},
        503: {
            "model": BrowseErrorEnvelope,
            "description": "Authentication unavailable.",
        },
        422: {
            "model": BrowseErrorEnvelope,
            "description": "Request validation rejected.",
        },
    }


def _query_parameters(*filters: str) -> list[dict[str, object]]:
    parameters: list[dict[str, object]] = [
        {
            "name": "limit",
            "in": "query",
            "required": False,
            "schema": {"type": "integer", "minimum": 1, "maximum": 250, "default": 50},
        },
        {
            "name": "cursor",
            "in": "query",
            "required": False,
            "schema": {"type": "string", "maxLength": 4096},
            "description": "Opaque tenant and filter bound pagination position.",
        },
    ]
    for name in filters:
        if name in {
            "projectId",
            "repositoryId",
            "findingId",
            "eventId",
            "scanId",
            "baselineScanId",
            "targetScanId",
        }:
            schema: dict[str, object] = {
                "type": "string",
                "format": "uuid",
                "pattern": _UUID_PATTERN,
            }
        elif name in _FINDING_ENUMS:
            schema = {"type": "string", "enum": sorted(_FINDING_ENUMS[name])}
        elif name == "transition":
            schema = {
                "type": "string",
                "maxLength": findings.TRANSITION_FILTER_MAX_LENGTH,
                "description": "UTC day, event kind and assessment cutoff as YYYY-MM-DD/kind/assessedAt.",
            }
        elif name == "q":
            schema = {
                "type": "string",
                "minLength": 1,
                "maxLength": findings.SEARCH_MAX_LENGTH,
                "description": "Case-insensitive text in the rule or CVE id, component or title.",
            }
        elif name == "minAgeDays":
            schema = {
                "type": "integer",
                "minimum": 1,
                "maximum": findings.MIN_AGE_DAYS_MAX,
                "description": "First seen at least this many days ago.",
            }
        elif name == "scanState":
            schema = {"type": "string", "enum": sorted(_SCAN_STATES)}
        elif name == "assignee":
            schema = {
                "type": "string",
                "description": "'unassigned' or a member's user id.",
                "pattern": f"^(?:unassigned|{_UUID_PATTERN[1:-1]})$",
            }
        else:
            continue
        parameter_name = "state" if name == "scanState" else name
        parameters.append(
            {
                "name": parameter_name,
                "in": "query",
                "required": False,
                "schema": schema,
            }
        )
    return parameters


@router.get(
    "/projects",
    response_model=ProjectPageResponse,
    responses=_responses(),
    openapi_extra={"parameters": _query_parameters()},
)
def list_projects(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> ProjectPageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"limit", "cursor"}, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        inventory.list_projects,
        page=_page(values, request_id),
    )
    return _dto(ProjectPageResponse, result, request_id)


@router.get(
    "/projects/{project_id}",
    response_model=ProjectResponse,
    responses=_responses(),
)
def get_project(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> ProjectResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    _query_values(request, set(), request_id)
    resource_id = _path_uuid(project_id, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        inventory.get_project,
        project_id=resource_id,
    )
    if result is None:
        raise _not_found(request_id)
    return _dto(ProjectResponse, result, request_id)


@router.get(
    "/projects/{project_id}/security-summary",
    response_model=ProjectSummaryResponse,
    responses=_responses(),
)
def get_project_security_summary(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> ProjectSummaryResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    _query_values(request, set(), request_id)
    resource_id = _path_uuid(project_id, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.get_project_summary,
        project_id=resource_id,
    )
    if result is None:
        raise _not_found(request_id)
    return _dto(ProjectSummaryResponse, result, request_id)


def _window_days(values: Mapping[str, str], request_id: str) -> int:
    raw = values.get("windowDays", "30")
    if raw not in {str(days) for days in posture.WINDOW_DAYS}:
        raise _invalid_query(request_id)
    return int(raw)


@router.get(
    "/posture",
    response_model=SecurityPostureResponse,
    responses=_responses(),
)
def get_portfolio_posture(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> SecurityPostureResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"windowDays"}, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        posture.get_portfolio_posture,
        window_days=_window_days(values, request_id),
    )
    return _dto(SecurityPostureResponse, result, request_id)


@router.get(
    "/posture/attention",
    response_model=OverviewAttentionResponse,
    responses=_responses(),
)
def get_overview_attention(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> OverviewAttentionResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_attention_read(actor, request_id)
    values = _query_values(request, {"windowDays"}, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        attention.get_overview_attention,
        window_days=_window_days(values, request_id),
    )
    return _dto(OverviewAttentionResponse, result, request_id)


@router.get(
    "/projects/{project_id}/posture",
    response_model=SecurityPostureResponse,
    responses=_responses(),
)
def get_project_posture(
    project_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> SecurityPostureResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"windowDays"}, request_id)
    resource_id = _path_uuid(project_id, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        posture.get_project_posture,
        project_id=resource_id,
        window_days=_window_days(values, request_id),
    )
    if result is None:
        raise _not_found(request_id)
    return _dto(SecurityPostureResponse, result, request_id)


@router.get(
    "/repositories",
    response_model=RepositoryPageResponse,
    responses=_responses(),
    openapi_extra={"parameters": _query_parameters("projectId")},
)
def list_repositories(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> RepositoryPageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"limit", "cursor", "projectId"}, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        inventory.list_repositories,
        page=_page(values, request_id),
        project_id=_canonical_query_uuid(values.get("projectId"), request_id),
    )
    return _dto(RepositoryPageResponse, result, request_id)


@router.get(
    "/repositories/{repository_id}",
    response_model=RepositoryResponse,
    responses=_responses(),
)
def get_repository(
    repository_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> RepositoryResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    _query_values(request, set(), request_id)
    resource_id = _path_uuid(repository_id, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        inventory.get_repository,
        repository_id=resource_id,
    )
    if result is None:
        raise _not_found(request_id)
    return _dto(RepositoryResponse, result, request_id)


@router.get(
    "/scan-comparisons",
    response_model=ScanComparisonResponse,
    responses=_responses(),
    openapi_extra={
        "parameters": [
            {
                **parameter,
                "required": parameter["name"] in {"baselineScanId", "targetScanId"},
            }
            for parameter in _query_parameters("baselineScanId", "targetScanId")
        ]
    },
)
def compare_scans(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> ScanComparisonResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    _require_findings_read(actor, request_id)
    _require_scans_read(actor, request_id)
    values = _query_values(
        request, {"baselineScanId", "targetScanId", "limit", "cursor"}, request_id
    )
    baseline_id = _canonical_query_uuid(values.get("baselineScanId"), request_id)
    target_id = _canonical_query_uuid(values.get("targetScanId"), request_id)
    if baseline_id is None or target_id is None or baseline_id == target_id:
        raise _invalid_query(request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        comparison.compare_scans,
        baseline_scan_id=baseline_id,
        target_scan_id=target_id,
        page=_page(values, request_id),
    )
    return _dto(ScanComparisonResponse, result, request_id)


@router.get(
    "/scans",
    response_model=ScanPageResponse,
    responses=_responses(),
    openapi_extra={
        "parameters": _query_parameters(
            "projectId", "repositoryId", "findingId", "scanState"
        )
    },
)
def list_scans(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> ScanPageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_scans_read(actor, request_id)
    allowed = {
        "limit",
        "cursor",
        "projectId",
        "repositoryId",
        "findingId",
        "state",
    }
    values = _query_values(request, allowed, request_id)
    state_value = _enum_value(values, "state", _SCAN_STATES, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        inventory.list_scans,
        page=_page(values, request_id),
        project_id=_canonical_query_uuid(values.get("projectId"), request_id),
        repository_id=_canonical_query_uuid(values.get("repositoryId"), request_id),
        finding_id=_canonical_query_uuid(values.get("findingId"), request_id),
        state=state_value,
    )
    return _dto(ScanPageResponse, result, request_id)


@router.get(
    "/findings",
    response_model=FindingPageResponse,
    responses=_responses(),
    openapi_extra={
        "parameters": _query_parameters(
            "state",
            "severity",
            "type",
            "projectId",
            "repositoryId",
            "scanId",
            "change",
            "transition",
            "riskBand",
            *_TRIAGE_FILTERS,
            *_FINDING_SEARCH_FILTERS,
            "sort",
            "order",
        )
    },
)
def list_findings(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingPageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    allowed = {
        "limit",
        "cursor",
        "state",
        "severity",
        "type",
        "projectId",
        "repositoryId",
        "scanId",
        "change",
        "transition",
        "riskBand",
        *_TRIAGE_FILTERS,
        *_FINDING_SEARCH_FILTERS,
        "sort",
        "order",
    }
    values = _query_values(request, allowed, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.list_findings,
        page=_page(values, request_id),
        state=_enum_value(values, "state", _FINDING_ENUMS["state"], request_id),
        severity=_enum_value(
            values, "severity", _FINDING_ENUMS["severity"], request_id
        ),
        finding_type=_enum_value(values, "type", _FINDING_ENUMS["type"], request_id),
        project_id=_canonical_query_uuid(values.get("projectId"), request_id),
        repository_id=_canonical_query_uuid(values.get("repositoryId"), request_id),
        scan_id=_canonical_query_uuid(values.get("scanId"), request_id),
        change=_enum_value(values, "change", _FINDING_ENUMS["change"], request_id),
        transition=values.get("transition"),
        risk_band=_enum_value(
            values, "riskBand", _FINDING_ENUMS["riskBand"], request_id
        ),
        **_triage_values(values, request_id),
        **_finding_search_values(values, request_id),
        sort=_enum_value(values, "sort", _FINDING_ENUMS["sort"], request_id),
        order=_enum_value(values, "order", _FINDING_ENUMS["order"], request_id),
    )
    return _dto(FindingPageResponse, result, request_id)


@router.get(
    "/findings/export",
    response_model=FindingExportResponse,
    responses=_responses(),
    openapi_extra={
        "parameters": _query_parameters(
            "state",
            "severity",
            "type",
            "projectId",
            "repositoryId",
            "scanId",
            "change",
            "transition",
            "riskBand",
            *_TRIAGE_FILTERS,
            *_FINDING_SEARCH_FILTERS,
        )[2:]
    },
)
def export_findings(
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingExportResponse:
    """Bounded, redacted snapshot of the Explorer projection for one filter set."""

    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    _require_findings_read(actor, request_id)
    allowed = {
        "state",
        "severity",
        "type",
        "projectId",
        "repositoryId",
        "scanId",
        "change",
        "transition",
        "riskBand",
        *_TRIAGE_FILTERS,
        *_FINDING_SEARCH_FILTERS,
    }
    values = _query_values(request, allowed, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.export_findings,
        state=_enum_value(values, "state", _FINDING_ENUMS["state"], request_id),
        severity=_enum_value(
            values, "severity", _FINDING_ENUMS["severity"], request_id
        ),
        finding_type=_enum_value(values, "type", _FINDING_ENUMS["type"], request_id),
        project_id=_canonical_query_uuid(values.get("projectId"), request_id),
        repository_id=_canonical_query_uuid(values.get("repositoryId"), request_id),
        scan_id=_canonical_query_uuid(values.get("scanId"), request_id),
        change=_enum_value(values, "change", _FINDING_ENUMS["change"], request_id),
        transition=values.get("transition"),
        risk_band=_enum_value(
            values, "riskBand", _FINDING_ENUMS["riskBand"], request_id
        ),
        **_triage_values(values, request_id),
        **_finding_search_values(values, request_id),
    )
    return _dto(FindingExportResponse, result, request_id)


@router.get(
    "/findings/{finding_id}",
    response_model=FindingDetailResponse,
    responses=_responses(),
)
def get_finding(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingDetailResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    _query_values(request, set(), request_id)
    resource_id = _path_uuid(finding_id, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.get_finding,
        finding_id=resource_id,
    )
    if result is None:
        raise _not_found(request_id)
    return _dto(FindingDetailResponse, result, request_id)


@router.get(
    "/findings/{finding_id}/events",
    response_model=FindingEventPageResponse,
    responses=_responses(),
    openapi_extra={"parameters": _query_parameters("eventId", "scanId")},
)
def list_finding_events(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingEventPageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(
        request, {"limit", "cursor", "eventId", "scanId"}, request_id
    )
    event_id = _canonical_query_uuid(values.get("eventId"), request_id)
    scan_id = _canonical_query_uuid(values.get("scanId"), request_id)
    if (event_id is None) != (scan_id is None) or (
        event_id is not None and "cursor" in values
    ):
        raise _invalid_query(request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.list_finding_events,
        finding_id=_path_uuid(finding_id, request_id),
        page=_page(values, request_id),
        event=(event_id, scan_id)
        if event_id is not None and scan_id is not None
        else None,
    )
    return _dto(FindingEventPageResponse, result, request_id)


@router.get(
    "/findings/{finding_id}/evidence",
    response_model=FindingEvidencePageResponse,
    responses=_responses(),
    openapi_extra={"parameters": _query_parameters()},
)
def list_finding_evidence(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingEvidencePageResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"limit", "cursor"}, request_id)
    result = _call_service(
        request,
        actor,
        request_id,
        findings.list_finding_evidence,
        finding_id=_path_uuid(finding_id, request_id),
        page=_page(values, request_id),
    )
    return _dto(FindingEvidencePageResponse, result, request_id)


__all__ = [
    "BrowseApiError",
    "browse_error_handler",
    "browse_http_exception_handler",
    "browse_unhandled_exception_handler",
    "router",
]
