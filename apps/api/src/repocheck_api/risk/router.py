from __future__ import annotations

import re
import uuid
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["risk"])

_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)


class RiskApiError(Exception):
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


class RiskEvaluationResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    evaluation_id: str = Field(alias="evaluationId")
    organisation_id: str = Field(alias="organisationId")
    finding_id: str = Field(alias="findingId")
    model_version: str = Field(alias="modelVersion")
    model_definition_digest: str = Field(alias="modelDefinitionDigest")
    input_digest: str = Field(alias="inputDigest")
    evaluation_digest: str = Field(alias="evaluationDigest")
    score: int
    band: Literal["low", "moderate", "high", "severe", "immediate"]
    input_snapshot: dict[str, object] = Field(alias="inputSnapshot")
    contributions: list[dict[str, object]]
    evaluated_at: str = Field(alias="evaluatedAt")
    is_current: bool = Field(alias="isCurrent")
    context_sources: dict[str, object] | None = Field(
        default=None, alias="contextSources"
    )


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "risk_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.risk_request_id = request_id
    return request_id


def _is_risk_path(path: str) -> bool:
    return path == "/api/v1/findings" or path.startswith("/api/v1/findings/")


def risk_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RiskApiError):
        request_id = _request_id(request)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "RISK_INTERNAL_ERROR",
                    "message": "The risk request could not be completed.",
                    "requestId": request_id,
                    "details": {},
                }
            },
            headers={"X-Request-ID": request_id},
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "requestId": exc.request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": exc.request_id},
    )


async def risk_http_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    if not isinstance(exc, StarletteHTTPException):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    if not _is_risk_path(request.url.path):
        from fastapi.exception_handlers import http_exception_handler

        return await http_exception_handler(request, exc)

    if exc.status_code == status.HTTP_404_NOT_FOUND:
        code = "RISK_NOT_FOUND"
        message = "Finding risk was not found."
    elif exc.status_code == status.HTTP_405_METHOD_NOT_ALLOWED:
        code = "RISK_METHOD_NOT_ALLOWED"
        message = "The risk endpoint does not support this method."
    else:
        code = "RISK_REQUEST_REJECTED"
        message = "The risk request could not be completed."
    request_id = _request_id(request)
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id},
    )


async def risk_unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    del exc
    if not _is_risk_path(request.url.path):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    request_id = _request_id(request)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": "RISK_INTERNAL_ERROR",
                "message": "The risk request could not be completed.",
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id},
    )


def risk_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        request_id = _request_id(request)
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise RiskApiError(
                "RISK_AUTHENTICATION_REQUIRED",
                "Authentication required.",
                status.HTTP_401_UNAUTHORIZED,
                request_id,
            ) from None
        raise RiskApiError(
            "RISK_ACCESS_DENIED",
            "Risk access is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        ) from None
    except Exception:
        raise RiskApiError(
            "RISK_AUTHENTICATION_UNAVAILABLE",
            "Authentication could not be completed.",
            status.HTTP_503_SERVICE_UNAVAILABLE,
            _request_id(request),
        ) from None


def _require_read(actor: Actor, request_id: str) -> None:
    allowed = (actor.actor_type == "user" and actor.role in _READ_ROLES) or (
        actor.actor_type == "service" and "findings:read" in actor.scopes
    )
    if not allowed:
        raise RiskApiError(
            "RISK_ACCESS_DENIED",
            "Risk access is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


@router.get("/api/v1/findings/{finding_id}/risk/history")
def risk_history(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> dict[str, object]:
    request_id = _request_id(request)
    _require_read(actor, request_id)
    pairs = request.query_params.multi_items()
    query = dict(pairs)
    limit_text, offset_text = query.get("limit", "10"), query.get("offset", "0")
    if (
        len(query) != len(pairs)
        or set(query) - {"limit", "offset"}
        or re.fullmatch(r"[0-9]{1,6}", limit_text) is None
        or re.fullmatch(r"[0-9]{1,6}", offset_text) is None
        or not 1 <= int(limit_text) <= 25
        or not 0 <= int(offset_text) <= 100_000
    ):
        raise RiskApiError(
            "RISK_INVALID_REQUEST", "Invalid risk history page.", 400, request_id
        )

    from repocheck_api.risk.service import RiskIntegrityError, list_finding_risk_history

    try:
        with request.app.state.session_factory() as session:
            result = list_finding_risk_history(
                session,
                organisation_id=actor.organisation_id,
                finding_id=finding_id,
                limit=int(limit_text),
                offset=int(offset_text),
            )
    except RiskIntegrityError:
        raise RiskApiError(
            "RISK_INTEGRITY_ERROR",
            "Stored risk data could not be verified.",
            500,
            request_id,
        ) from None
    if result is None:
        raise RiskApiError(
            "RISK_NOT_FOUND", "Finding risk was not found.", 404, request_id
        )
    response.headers["X-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get(
    "/api/v1/findings/{finding_id}/risk",
    response_model=RiskEvaluationResponse,
    responses={
        401: {"description": "Authentication required"},
        403: {"description": "Risk read permission required"},
        404: {"description": "Finding risk was not found"},
        409: {"description": "Finding has not been evaluated"},
        500: {"description": "Risk integrity failure"},
    },
)
def get_finding_risk_route(
    finding_id: str,
    request: Request,
    response: Response,
    evaluation_id: str | None = Query(default=None, alias="evaluationId"),
    actor: Actor = Depends(risk_actor),
) -> RiskEvaluationResponse:
    request_id = _request_id(request)
    _require_read(actor, request_id)

    from repocheck_api.risk.core import RiskIntegrityError
    from repocheck_api.risk.service import (
        RiskNotEvaluatedError,
        get_finding_risk,
    )

    try:
        with request.app.state.session_factory() as session:
            result = get_finding_risk(
                session,
                organisation_id=actor.organisation_id,
                finding_id=finding_id,
                evaluation_id=evaluation_id,
            )
    except RiskNotEvaluatedError:
        raise RiskApiError(
            "RISK_NOT_EVALUATED",
            "Finding risk has not been evaluated.",
            status.HTTP_409_CONFLICT,
            request_id,
        ) from None
    except RiskIntegrityError:
        raise RiskApiError(
            "RISK_INTEGRITY_ERROR",
            "Stored risk data could not be verified.",
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None

    if result is None:
        raise RiskApiError(
            "RISK_NOT_FOUND",
            "Finding risk was not found.",
            status.HTTP_404_NOT_FOUND,
            request_id,
        )
    response.headers["X-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    try:
        return RiskEvaluationResponse.model_validate(result)
    except Exception:
        raise RiskApiError(
            "RISK_INTEGRITY_ERROR",
            "Stored risk data could not be verified.",
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None


__all__ = [
    "RiskApiError",
    "RiskEvaluationResponse",
    "get_finding_risk_route",
    "risk_actor",
    "risk_error_handler",
    "risk_http_exception_handler",
    "risk_unhandled_exception_handler",
    "router",
]
