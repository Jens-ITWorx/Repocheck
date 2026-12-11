"""Human-only, bounded estate preview, record, replay and action routes."""

from __future__ import annotations

import re
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor

from . import estate
from .policy import PolicyError, _lock_organisation
from .policy_router import (
    _body,
    _bounded_int,
    _query,
    _require_evaluate,
    _require_read,
    _uuid,
    policy_actor,
)

router = APIRouter(tags=["estate"])
_PATH = re.compile(
    r"/api/v1/(?:collectors/[^/]+/estate-(?:readiness|actions|evaluations(?:/[^/]+){0,2})"
    r"|runtime/estate-evaluations/[^/]+/reference)\Z"
)


class EstateApiError(Exception):
    def __init__(self, status_code: int, code: str):
        self.status_code, self.code = status_code, code
        super().__init__(code)


def is_estate_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def estate_error_handler(request: Request, exc: Exception) -> JSONResponse:
    code, status = "ESTATE_INTERNAL_ERROR", 503
    if isinstance(exc, EstateApiError):
        code, status = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status = exc.status_code
        code = "ESTATE_NOT_FOUND" if status == 404 else "ESTATE_INVALID_REQUEST"
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": "The estate request could not be completed.",
                "requestId": str(uuid4()),
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store"},
    )


def _run(request: Request, actor: Actor, operation):
    try:
        with request.app.state.session_factory() as session, session.begin():
            _lock_organisation(session, actor.organisation_id)
            return estate.safely(lambda: operation(session))
    except PolicyError as exc:
        raise EstateApiError(exc.status_code, exc.code) from None


def _scope(actor: Actor, response: Response, *, evaluate: bool = False):
    if actor.actor_type != "user":
        raise EstateApiError(403, "ESTATE_ACCESS_DENIED")
    _require_evaluate(actor) if evaluate else _require_read(actor)
    response.headers["Cache-Control"] = "no-store"


def _page(request: Request):
    values = _query(request, frozenset({"limit", "offset"}))
    return (
        _bounded_int(values.get("limit"), default=25, minimum=1, maximum=100),
        _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100000),
    )


class EvaluationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schemaVersion: Literal["estate-evaluation-request-v1"]


class EvaluationReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schemaVersion: Literal["estate-evaluation-reference-v1"]
    organisationId: str
    collectorId: str
    evaluationId: str
    evaluationDigest: str


@router.get(
    "/api/v1/runtime/estate-evaluations/{evaluation_id}/reference",
    response_model=EvaluationReference,
)
def resolve_evaluation(
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    identifier = _uuid(evaluation_id)
    return _run(
        request,
        actor,
        lambda session: estate.evaluation_reference(session, actor, identifier),
    )


@router.get("/api/v1/collectors/{collector_id}/estate-readiness")
def readiness(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    return _run(
        request,
        actor,
        lambda session: estate.readiness(session, actor, _uuid(collector_id)),
    )


@router.post("/api/v1/collectors/{collector_id}/estate-evaluations")
async def record(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response, evaluate=True)
    _query(request, frozenset())
    await _body(request, EvaluationBody)
    if not request.app.state.settings.policy_evaluation_enabled:
        raise EstateApiError(503, "POLICY_EVALUATION_PAUSED")
    identifier = _uuid(collector_id)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session: estate.evaluate(session, actor, identifier, str(uuid4())),
    )


@router.get("/api/v1/collectors/{collector_id}/estate-evaluations")
def history(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    limit, offset = _page(request)
    return _run(
        request,
        actor,
        lambda session: estate.history(
            session, actor, _uuid(collector_id), limit, offset
        ),
    )


@router.get("/api/v1/collectors/{collector_id}/estate-evaluations/{evaluation_id}")
def detail(
    collector_id: str,
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    return _run(
        request,
        actor,
        lambda session: estate.detail(
            session, actor, _uuid(collector_id), _uuid(evaluation_id)
        ),
    )


@router.get(
    "/api/v1/collectors/{collector_id}/estate-evaluations/{evaluation_id}/replay"
)
def replay(
    collector_id: str,
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    return _run(
        request,
        actor,
        lambda session: estate.replay(
            session, actor, _uuid(collector_id), _uuid(evaluation_id)
        ),
    )


@router.get("/api/v1/collectors/{collector_id}/estate-actions")
def actions(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    limit, offset = _page(request)
    return _run(
        request,
        actor,
        lambda session: estate.actions(
            session, actor, _uuid(collector_id), limit, offset
        ),
    )
