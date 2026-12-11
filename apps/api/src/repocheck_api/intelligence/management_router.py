"""Human configuration and status only; no fetch or force-refresh HTTP route."""

from __future__ import annotations

import json
from collections.abc import Callable
from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from repocheck_api.identity.auth import Actor, current_actor

from . import management
from .management_schemas import (
    ConfigurationRequest,
    IntelligenceManagementResponse,
    ProviderSnapshotResponse,
)

router = APIRouter(tags=["intelligence-management"])
_MAX_BODY = 8192


def _error(status: int, code: str) -> JSONResponse:
    messages = {
        "INTELLIGENCE_ACCESS_DENIED": "This action requires human intelligence management access.",
        "INTELLIGENCE_DEMO_READ_ONLY": "The synthetic demo cannot enable live intelligence feeds.",
        "INTELLIGENCE_CONFIGURATION_CONFLICT": "The feed configuration changed. Refresh and review it before saving again.",
        "INTELLIGENCE_CONFIGURATION_INVALID": "The fixed-provider configuration is invalid or unavailable.",
        "INTELLIGENCE_NOT_FOUND": "The intelligence configuration was not found.",
        "INTELLIGENCE_UNAVAILABLE": "Intelligence configuration is temporarily unavailable.",
    }
    return JSONResponse(
        status_code=status,
        headers={"Cache-Control": "no-store"},
        content={
            "error": {
                "code": code,
                "message": messages.get(
                    code, "Intelligence configuration is unavailable."
                ),
                "requestId": None,
                "details": {},
            }
        },
    )


def _run(
    request: Request, operation: Callable[[Session], dict[str, object]]
) -> dict[str, object] | JSONResponse:
    try:
        with request.app.state.session_factory() as session, session.begin():
            result = operation(session)
        return result
    except management.IntelligenceManagementError as error:
        return _error(error.status_code, error.code)
    except SQLAlchemyError:
        return _error(503, "INTELLIGENCE_UNAVAILABLE")


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate configuration field")
        result[key] = value
    return result


def _constant(_value: str) -> object:
    raise ValueError("Non-JSON configuration value")


@router.get(
    "/api/v1/intelligence/providers", response_model=IntelligenceManagementResponse
)
def providers(
    request: Request, response: Response, actor: Actor = Depends(current_actor)
):
    response.headers["Cache-Control"] = "no-store"
    if request.query_params:
        return _error(400, "INTELLIGENCE_CONFIGURATION_INVALID")
    return _run(
        request,
        lambda session: management.read_configurations(
            session, actor, request.app.state.settings
        ),
    )


@router.get(
    "/api/v1/intelligence/providers/{provider}/snapshots/{snapshot_id}",
    response_model=ProviderSnapshotResponse,
)
def snapshot_metadata(
    provider: str,
    snapshot_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(current_actor),
):
    response.headers["Cache-Control"] = "no-store"
    if request.query_params or provider not in management.PROVIDERS:
        return _error(400, "INTELLIGENCE_CONFIGURATION_INVALID")
    return _run(
        request,
        lambda session: management.read_snapshot_metadata(
            session, actor, provider, snapshot_id
        ),
    )


@router.post(
    "/api/v1/intelligence/providers/{provider}/configuration",
    response_model=IntelligenceManagementResponse,
)
async def configure(
    provider: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(current_actor),
):
    response.headers["Cache-Control"] = "no-store"
    if request.query_params or provider not in management.PROVIDERS:
        return _error(400, "INTELLIGENCE_CONFIGURATION_INVALID")
    if actor.actor_type != "user" or actor.role != "administrator":
        return _error(403, "INTELLIGENCE_ACCESS_DENIED")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        return _error(415, "INTELLIGENCE_CONFIGURATION_INVALID")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > _MAX_BODY:
            return _error(413, "INTELLIGENCE_CONFIGURATION_INVALID")
        raw.extend(chunk)
    try:
        body = ConfigurationRequest.model_validate(
            json.loads(
                raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant
            )
        )
    except ValueError, RecursionError:
        return _error(400, "INTELLIGENCE_CONFIGURATION_INVALID")
    return await run_in_threadpool(
        _run,
        request,
        lambda session: management.update_configuration(
            session, actor, request.app.state.settings, provider, body, str(uuid4())
        ),
    )
