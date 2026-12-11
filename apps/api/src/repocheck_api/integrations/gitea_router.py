"""Gitea webhook intake, repository bindings and pull request checks (G02)."""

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

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["gitea-checks"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 8192
_WEBHOOK_LIMIT = 1024 * 1024
_PATH = re.compile(
    r"/api/v1/(?:integrations/gitea(?:/[^/]+){0,3}|policy-checks/[^/]+(?:/deliveries)?)\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class GiteaApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "GITEA_AUTHENTICATION_REQUIRED": "Authentication required.",
    "GITEA_ACCESS_DENIED": "Integration access is not permitted.",
    "GITEA_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "GITEA_INVALID_REQUEST": "The integration request is invalid.",
    "GITEA_INTEGRATION_DISABLED": "The Gitea integration is not enabled.",
    "GITEA_SIGNATURE_INVALID": "The webhook signature could not be verified.",
    "GITEA_PAYLOAD_INVALID": "The webhook payload is not a supported pull request event.",
    "GITEA_BINDING_EXISTS": "This Gitea repository is already bound.",
    "GITEA_NOT_FOUND": "The requested resource was not found.",
    "GITEA_INTEGRITY_ERROR": "Integration data could not be verified.",
    "GITEA_INTERNAL_ERROR": "The integration request could not be completed.",
    "GITEA_METHOD_NOT_ALLOWED": "The integration endpoint does not support this method.",
}


def _clock() -> datetime:
    return datetime.now(UTC)


def is_gitea_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "gitea_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.gitea_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def gitea_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, GiteaApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "GITEA_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "GITEA_NOT_FOUND"
            if status_code == 404
            else "GITEA_INVALID_REQUEST"
        )
    else:
        code, status_code = "GITEA_INTERNAL_ERROR", 500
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


class BindingBody(_Dto):
    schemaVersion: Literal["gitea-binding-v1"]
    repositoryId: str = Field(min_length=36, max_length=36)
    giteaRepositoryId: int = Field(strict=True, gt=0, lt=2**62)
    fullName: str = Field(min_length=3, max_length=201)


class DisableBody(_Dto):
    schemaVersion: Literal["gitea-binding-disable-v1"]


def gitea_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise GiteaApiError(401, "GITEA_AUTHENTICATION_REQUIRED") from None
        raise GiteaApiError(403, "GITEA_ACCESS_DENIED") from None
    except Exception:
        raise GiteaApiError(503, "GITEA_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "policy:read" in actor.scopes
    ):
        raise GiteaApiError(403, "GITEA_ACCESS_DENIED")


def _require_admin(actor: Actor) -> None:
    from repocheck_api.integrations.gitea import ADMIN_ROLES

    if actor.actor_type != "user" or actor.role not in ADMIN_ROLES:
        raise GiteaApiError(403, "GITEA_ACCESS_DENIED")


def _uuid(value: str) -> str:
    if not _UUID.fullmatch(value):
        raise GiteaApiError(400, "GITEA_INVALID_REQUEST")
    return value


def _query(request: Request, allowed: frozenset[str]) -> dict[str, str]:
    items = request.query_params.multi_items()
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys) or not set(keys) <= allowed:
        raise GiteaApiError(400, "GITEA_INVALID_REQUEST")
    return dict(items)


def _bounded_int(value: str | None, *, default: int, maximum: int, minimum: int) -> int:
    if value is None:
        return default
    if not value.isdigit() or len(value) > 6 or not minimum <= int(value) <= maximum:
        raise GiteaApiError(400, "GITEA_INVALID_REQUEST")
    return int(value)


def _run(
    request: Request, operation: Callable[[Session], dict[str, object]]
) -> dict[str, object]:
    from repocheck_api.integrations.gitea import GiteaError

    try:
        with request.app.state.session_factory() as session, session.begin():
            return operation(session)
    except GiteaError as exc:
        raise GiteaApiError(exc.status_code, exc.code) from None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("Duplicate key")
    return dict(pairs)


async def _bytes(request: Request, limit: int) -> bytes:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise GiteaApiError(400, "GITEA_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise GiteaApiError(400, "GITEA_INVALID_REQUEST")
        body.extend(chunk)
    return bytes(body)


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    raw = await _bytes(request, _BODY_LIMIT)
    try:
        return model.model_validate(json.loads(raw, object_pairs_hook=_unique_object))
    except ValueError, ValidationError, RecursionError:
        raise GiteaApiError(400, "GITEA_INVALID_REQUEST") from None


def _schema(model: type[BaseModel]) -> dict[str, object]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


@router.post("/api/v1/integrations/gitea/webhook", status_code=202)
async def webhook(request: Request, response: Response) -> dict[str, object]:
    """Authenticated by HMAC over the raw body, not by a Repocheck identity."""
    settings = request.app.state.settings
    _response_headers(request, response)
    if not settings.gitea_integration_enabled or settings.gitea_webhook_secret is None:
        raise GiteaApiError(503, "GITEA_INTEGRATION_DISABLED")
    _query(request, frozenset())
    raw = await _bytes(request, _WEBHOOK_LIMIT)
    from repocheck_api.integrations.gitea import (
        handle_webhook,
        valid_delivery_id,
        verify_signature,
    )

    signatures = request.headers.getlist("x-gitea-signature")
    if len(signatures) != 1 or not verify_signature(
        settings.gitea_webhook_secret.get_secret_value(), raw, signatures[0]
    ):
        raise GiteaApiError(401, "GITEA_SIGNATURE_INVALID")
    delivery = request.headers.get("x-gitea-delivery")
    event = request.headers.get("x-gitea-event", "")
    if not valid_delivery_id(delivery) or not 1 <= len(event) <= 40:
        raise GiteaApiError(400, "GITEA_PAYLOAD_INVALID")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except ValueError, RecursionError:
        raise GiteaApiError(400, "GITEA_PAYLOAD_INVALID") from None
    now = _clock()
    return _run(
        request,
        lambda session: handle_webhook(
            session,
            settings=settings,
            delivery_id=str(delivery),
            event=event,
            payload=payload,
            now=now,
        ),
    )


@router.get("/api/v1/integrations/gitea")
def status(
    request: Request, response: Response, actor: Actor = Depends(gitea_actor)
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.integrations.gitea import integration_status

    _response_headers(request, response)
    return _run(
        request,
        lambda session: integration_status(
            session,
            organisation_id=actor.organisation_id,
            settings=request.app.state.settings,
        ),
    )


@router.get("/api/v1/integrations/gitea/bindings")
def bindings(
    request: Request, response: Response, actor: Actor = Depends(gitea_actor)
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.integrations.gitea import list_bindings

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_bindings(session, organisation_id=actor.organisation_id),
    )


@router.post(
    "/api/v1/integrations/gitea/bindings",
    status_code=201,
    openapi_extra=_schema(BindingBody),
)
async def bind(
    request: Request, response: Response, actor: Actor = Depends(gitea_actor)
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    body = await _body(request, BindingBody)
    repository_id = _uuid(body.repositoryId)
    from repocheck_api.integrations.gitea import create_binding

    _response_headers(request, response)
    now = datetime.now(UTC)
    return _run(
        request,
        lambda session: create_binding(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            repository_id=repository_id,
            gitea_repository_id=body.giteaRepositoryId,
            full_name=body.fullName,
            request_id=_request_id(request),
            now=now,
        ),
    )


@router.post(
    "/api/v1/integrations/gitea/bindings/{binding_id}/disable",
    openapi_extra=_schema(DisableBody),
)
async def unbind(
    binding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(gitea_actor),
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    await _body(request, DisableBody)
    selected = _uuid(binding_id)
    from repocheck_api.integrations.gitea import disable_binding

    _response_headers(request, response)
    now = datetime.now(UTC)
    return _run(
        request,
        lambda session: disable_binding(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            binding_id=selected,
            request_id=_request_id(request),
            now=now,
        ),
    )


@router.get("/api/v1/integrations/gitea/pull-requests")
def pull_requests(
    request: Request, response: Response, actor: Actor = Depends(gitea_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"offset", "limit"}))
    offset = _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100_000)
    limit = _bounded_int(values.get("limit"), default=25, minimum=1, maximum=100)
    from repocheck_api.integrations.gitea import list_pull_requests

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_pull_requests(
            session, organisation_id=actor.organisation_id, offset=offset, limit=limit
        ),
    )


@router.get("/api/v1/integrations/gitea/pull-requests/{pull_request_id}/checks")
def pull_history(
    pull_request_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(gitea_actor),
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"before"}))
    selected = _uuid(pull_request_id)
    before = _uuid(values["before"]) if "before" in values else None
    from repocheck_api.integrations.gitea import pull_check_history

    _response_headers(request, response)
    return _run(
        request,
        lambda session: pull_check_history(
            session,
            organisation_id=actor.organisation_id,
            pull_request_id=selected,
            before=before,
        ),
    )


@router.get("/api/v1/policy-checks/{check_id}")
def check(
    check_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(gitea_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(check_id)
    from repocheck_api.integrations.gitea import get_check

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_check(
            session, organisation_id=actor.organisation_id, check_id=selected
        ),
    )


@router.get("/api/v1/policy-checks/{check_id}/deliveries")
def delivery_history(
    check_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(gitea_actor),
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"before"}))
    selected = _uuid(check_id)
    before = _uuid(values["before"]) if "before" in values else None
    from repocheck_api.integrations.gitea import check_delivery_history

    _response_headers(request, response)
    return _run(
        request,
        lambda session: check_delivery_history(
            session,
            organisation_id=actor.organisation_id,
            check_id=selected,
            before=before,
        ),
    )


__all__ = ["GiteaApiError", "gitea_error_handler", "is_gitea_path", "router"]
