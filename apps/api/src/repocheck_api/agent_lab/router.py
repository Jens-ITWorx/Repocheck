"""Human-only bounded challenge management. No execution or score submission."""

from __future__ import annotations

import json
import re
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.evidence import EvidenceError
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.runtime.service import _lock_org

from . import challenges, core, schemas
from .core import LabError

BASE = "/api/v1/lab/challenges"
router = APIRouter(tags=["agent-lab"])


def is_lab_path(path):
    return path == "/api/v1/lab" or path.startswith("/api/v1/lab/")


def lab_error_handler(request, exc):
    status, code = (
        (exc.status_code, exc.code)
        if isinstance(exc, LabError)
        else (503, "LAB_REQUEST_UNAVAILABLE")
    )
    if isinstance(exc, StarletteHTTPException):
        status, code = exc.status_code, "LAB_INVALID_REQUEST"
    identifier = str(uuid4())
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": "The Agent Lab request could not be completed.",
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def lab_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        actor = current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        raise LabError(
            exc.status_code,
            "LAB_AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "LAB_ACCESS_DENIED",
        ) from None
    except Exception:
        raise LabError(503, "LAB_AUTHENTICATION_UNAVAILABLE") from None
    challenges.scope(actor)
    return actor


def _uuid(value):
    if (
        re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value
        )
        is None
    ):
        raise LabError(400, "LAB_INVALID_REQUEST")
    return value


def _query(request, allowed=frozenset()):
    items = request.query_params.multi_items()
    if (
        len({key for key, _ in items}) != len(items)
        or not set(request.query_params) <= allowed
    ):
        raise LabError(400, "LAB_INVALID_REQUEST")
    return dict(items)


def _store(request):
    store = request.app.state.evidence_store
    return (
        S3EvidenceStore.from_settings(request.app.state.settings)
        if store is None
        else store
    )


def _run(request, actor, operation, *, write=False):
    try:
        with request.app.state.session_factory() as session, session.begin():
            if write:
                _lock_org(session, actor.organisation_id)
            return operation(session, lambda: _store(request))
    except LabError:
        raise
    except EvidenceError:
        raise LabError(503, "LAB_EVIDENCE_UNAVAILABLE") from None
    except IntegrityError:
        raise LabError(409, "LAB_STATE_CONFLICT") from None
    except Exception:
        raise LabError(503, "LAB_REQUEST_UNAVAILABLE") from None


def _headers(response):
    response.headers["Cache-Control"] = "no-store"


async def _body(request, model):
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise LabError(400, "LAB_INVALID_REQUEST")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > core.MAX_BODY_BYTES:
            raise LabError(413, "LAB_BODY_TOO_LARGE")
        data.extend(chunk)
    try:

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        document = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        return model.model_validate(document)
    except ValueError, TypeError, RecursionError:
        raise LabError(400, "LAB_INVALID_REQUEST") from None


@router.get(BASE, response_model=schemas.ChallengeList)
def listing(request: Request, response: Response, actor: Actor = Depends(lab_actor)):
    challenges.scope(actor)
    values = _query(request, frozenset({"limit", "offset"}))
    limit, offset = values.get("limit", "25"), values.get("offset", "0")
    if (
        re.fullmatch(r"[0-9]{1,6}", limit) is None
        or re.fullmatch(r"[0-9]{1,6}", offset) is None
    ):
        raise LabError(400, "LAB_INVALID_REQUEST")
    limit, offset = int(limit), int(offset)
    if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
        raise LabError(400, "LAB_INVALID_REQUEST")
    _headers(response)
    return _run(
        request,
        actor,
        lambda s, store: challenges.listing(s, actor, store, limit, offset),
    )


@router.post(BASE, response_model=schemas.Challenge, status_code=201)
async def register(
    request: Request, response: Response, actor: Actor = Depends(lab_actor)
):
    challenges.scope(actor, admin=True)
    _query(request)
    body = await _body(request, schemas.Registration)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: challenges.register(s, actor, body, store, str(uuid4())),
        write=True,
    )


@router.get(BASE + "/{challenge_id}", response_model=schemas.Challenge)
def detail(
    challenge_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lab_actor),
):
    _query(request)
    identifier = _uuid(challenge_id)
    _headers(response)
    return _run(
        request, actor, lambda s, store: challenges.detail(s, actor, identifier, store)
    )


@router.post(BASE + "/{challenge_id}/withdraw", response_model=schemas.Challenge)
async def withdraw(
    challenge_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lab_actor),
):
    challenges.scope(actor, admin=True)
    _query(request)
    identifier = _uuid(challenge_id)
    await _body(request, schemas.Withdraw)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: challenges.withdraw(s, actor, identifier, store, str(uuid4())),
        write=True,
    )
