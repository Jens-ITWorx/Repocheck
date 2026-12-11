"""Administrator view of the notification outbox and a test send (X06)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.identity.admin_router import admin_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.notifications.service import (
    LIST_PAGE_SIZE,
    NotificationError,
    enqueue_test,
    list_notifications,
)

router = APIRouter(tags=["notifications"])
_BODY_LIMIT = 1024
_PATH = re.compile(r"/api/v1/notifications(?:/test)?\Z")
_MESSAGES = {
    "NOTIFICATIONS_INVALID_REQUEST": "The notification request is invalid.",
    "NOTIFICATIONS_NOT_CONFIGURED": "No notification channel is configured.",
    "NOTIFICATIONS_NOT_FOUND": "The requested resource was not found.",
    "NOTIFICATIONS_METHOD_NOT_ALLOWED": "The endpoint does not support this method.",
    "NOTIFICATIONS_INTERNAL_ERROR": "The notification request could not be completed.",
}


class NotificationApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def is_notification_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "notification_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.notification_request_id = request_id
    return str(request_id)


def notification_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, (NotificationApiError, NotificationError)):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "NOTIFICATIONS_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "NOTIFICATIONS_NOT_FOUND"
            if status_code == 404
            else "NOTIFICATIONS_INVALID_REQUEST"
        )
    else:
        code, status_code = "NOTIFICATIONS_INTERNAL_ERROR", 500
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


class TestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schemaVersion: Literal["notification-test-request-v1"]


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
    except NotificationError as exc:
        raise NotificationApiError(exc.status_code, exc.code) from None


def _page(request: Request) -> PageRequest:
    items = request.query_params.multi_items()
    values = dict(items)
    if len(values) != len(items) or not values.keys() <= {"limit", "cursor"}:
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST")
    limit = values.get("limit", str(LIST_PAGE_SIZE))
    if re.fullmatch(r"[1-9][0-9]{0,2}", limit) is None or int(limit) > 100:
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST")
    try:
        return PageRequest(limit=int(limit), cursor=values.get("cursor"))
    except BrowseError:
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST") from None


@router.get("/api/v1/notifications")
def notifications(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    """Recent outbox rows; the channel is reported as configured, never shown."""
    page = _page(request)
    settings = request.app.state.settings
    return _run(
        request,
        response,
        lambda session: list_notifications(
            session,
            organisation_id=actor.organisation_id,
            settings=settings,
            page=page,
        ),
    )


@router.post("/api/v1/notifications/test", status_code=202)
async def send_test(
    request: Request, response: Response, actor: Actor = Depends(admin_actor)
) -> dict[str, object]:
    if request.query_params.multi_items():
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST")
        body.extend(chunk)
    try:
        TestBody.model_validate(json.loads(body))
    except ValueError, ValidationError, RecursionError:
        raise NotificationApiError(400, "NOTIFICATIONS_INVALID_REQUEST") from None
    settings = request.app.state.settings
    return _run(
        request,
        response,
        lambda session: enqueue_test(
            session,
            organisation_id=actor.organisation_id,
            actor_id=actor.actor_id,
            request_id=_request_id(request),
            settings=settings,
            now=datetime.now(UTC),
        ),
    )
