"""Human-only immutable capture API; selectors are the only caller-supplied data."""

from __future__ import annotations

import json
import re
from datetime import datetime
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.browse.common import BrowseError
from repocheck_api.db import postgres_transaction_aborted
from repocheck_api.evidence import EvidenceError, EvidencePersistenceError
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.runtime.service import _lock_org

from . import capture_schemas as schemas
from . import captures
from .history_core import CaptureError, canonical, diff, instant

router = APIRouter(tags=["nexus-history"])
BASE = "/api/v1/nexus/captures"
SCENES = {
    "security_universe",
    "runtime_constellation",
    "blast_radius",
    "remediation_flow",
    "learning_convergence",
}


def is_capture_path(path):
    return path == BASE or path.startswith(BASE + "/")


def capture_error_handler(request, exc):
    status, code = (
        (exc.status_code, exc.code)
        if isinstance(exc, CaptureError)
        else (503, "NEXUS_CAPTURE_UNAVAILABLE")
    )
    if isinstance(exc, StarletteHTTPException):
        status, code = exc.status_code, "NEXUS_CAPTURE_INVALID_REQUEST"
    identifier = str(uuid4())
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": "The historical capture request could not be completed.",
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def capture_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        actor = current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        raise CaptureError(
            exc.status_code,
            "NEXUS_CAPTURE_AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "NEXUS_CAPTURE_ACCESS_DENIED",
        ) from None
    except Exception:
        raise CaptureError(503, "NEXUS_CAPTURE_AUTHENTICATION_UNAVAILABLE") from None
    captures.scope(actor)
    return actor


def _store(request):
    store = request.app.state.evidence_store
    return (
        S3EvidenceStore.from_settings(request.app.state.settings)
        if store is None
        else store
    )


MAX_WRITE_ATTEMPTS = 3


def _retryable_write_error(exc, request_uuid):
    """Only known PostgreSQL transaction aborts and our request-key collision.

    The creation route supplies its validated, stable body request UUID. No
    other unique constraint or unclassified integrity error authorizes retry.
    """
    if isinstance(exc, EvidencePersistenceError):
        return exc.transaction_aborted
    if postgres_transaction_aborted(exc):
        return True
    state = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
    return (
        state == "23505"
        and isinstance(exc, IntegrityError)
        and isinstance(request_uuid, str)
        and re.fullmatch(schemas.UUID_PATTERN, request_uuid) is not None
        and getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        == "uq_nexus_captures_request"
    )


def _run(request, actor, operation, *, write=False, request_uuid=None):
    try:
        for attempt in range(MAX_WRITE_ATTEMPTS if write else 1):
            postgres = False
            try:
                # A retry must reacquire a connection/snapshot in a new session,
                # after both rollback and close have completed for the old one.
                with request.app.state.session_factory() as session:
                    postgres = session.get_bind().dialect.name == "postgresql"
                    with session.begin():
                        if write:
                            if postgres:
                                session.connection(
                                    execution_options={
                                        "isolation_level": "SERIALIZABLE"
                                    }
                                )
                            _lock_org(session, actor.organisation_id)
                        result = operation(session, lambda: _store(request))
                # Do not expose an ACK whose transaction failed at COMMIT.
                return result
            except (DBAPIError, EvidencePersistenceError) as exc:
                if not (
                    write and postgres and _retryable_write_error(exc, request_uuid)
                ):
                    raise
                if attempt + 1 == MAX_WRITE_ATTEMPTS:
                    raise CaptureError(409, "NEXUS_CAPTURE_BUSY") from None
    except CaptureError:
        raise
    except EvidenceError:
        raise CaptureError(503, "NEXUS_CAPTURE_EVIDENCE_UNAVAILABLE") from None
    except BrowseError as exc:
        raise CaptureError(
            exc.status_code if exc.status_code in {400, 404} else 503,
            "NEXUS_CAPTURE_NOT_FOUND"
            if exc.status_code == 404
            else "NEXUS_CAPTURE_INVALID_REQUEST"
            if exc.status_code == 400
            else "NEXUS_CAPTURE_INTEGRITY_ERROR",
        ) from None
    except Exception as exc:
        status = getattr(exc, "status_code", None)
        code = getattr(exc, "code", "")
        if status == 404:
            raise CaptureError(404, "NEXUS_CAPTURE_NOT_FOUND") from None
        if code in {"NEXUS_BUDGET_EXCEEDED", "RUNTIME_FINDINGS_TOO_LARGE"}:
            raise CaptureError(409, "NEXUS_CAPTURE_BUDGET_EXCEEDED") from None
        raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR") from None


def _query(request, allowed):
    items = request.query_params.multi_items()
    if len({k for k, _ in items}) != len(items) or not set(request.query_params) <= set(
        allowed
    ):
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    return dict(items)


def _uuid(value):
    if re.fullmatch(schemas.UUID_PATTERN, value) is None:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    return value


def _scene(value):
    if value not in SCENES:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    return value


def _scope_digest(value):
    if re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    return value


def _headers(response):
    response.headers["Cache-Control"] = "no-store"


async def _body(request):
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 8192:
            raise CaptureError(413, "NEXUS_CAPTURE_BODY_TOO_LARGE")
        raw.extend(chunk)
    try:

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        return schemas.CaptureRequest.model_validate(value)
    except ValueError, TypeError, RecursionError:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST") from None


@router.post(BASE, response_model=schemas.CaptureDetail, status_code=201)
async def create(
    request: Request, response: Response, actor: Actor = Depends(capture_actor)
):
    captures.scope(actor, create=True)
    _query(request, set())
    body = await _body(request)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session, store: captures.create(
            session, actor, body, store, str(uuid4())
        ),
        write=True,
        request_uuid=body.requestId,
    )


@router.get(BASE)
def listing(
    request: Request, response: Response, actor: Actor = Depends(capture_actor)
):
    values = _query(request, {"sceneType", "scopeDigest", "limit", "cursor"})
    scene = _scene(values["sceneType"]) if "sceneType" in values else None
    scope_digest = (
        _scope_digest(values["scopeDigest"]) if "scopeDigest" in values else None
    )
    limit = values.get("limit", "25")
    if re.fullmatch(r"[0-9]{1,3}", limit) is None or not 1 <= int(limit) <= 100:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    cursor = values.get("cursor")
    if cursor is not None and not 1 <= len(cursor) <= 4096:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: captures.listing(
            session,
            actor,
            store,
            scene_type=scene,
            scope_digest=scope_digest,
            limit=int(limit),
            cursor=cursor,
        ),
    )


@router.get(BASE + "/select")
def select_at(
    request: Request, response: Response, actor: Actor = Depends(capture_actor)
):
    values = _query(request, {"sceneType", "scopeDigest", "at"})
    if set(values) != {"sceneType", "scopeDigest", "at"}:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    scene, hashed = _scene(values["sceneType"]), _scope_digest(values["scopeDigest"])
    try:
        when = datetime.fromisoformat(values["at"].replace("Z", "+00:00"))
        if when.tzinfo is None or len(values["at"]) > 64:
            raise ValueError
        when = instant(when)
    except ValueError, OverflowError:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST") from None
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: captures.select_at(
            session,
            actor,
            store,
            scene_type=scene,
            scope_digest=hashed,
            requested_at=when,
        ),
    )


@router.get(BASE + "/diff")
def compare(
    request: Request, response: Response, actor: Actor = Depends(capture_actor)
):
    values = _query(request, {"baselineId", "targetId"})
    if set(values) != {"baselineId", "targetId"}:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    before, after = _uuid(values["baselineId"]), _uuid(values["targetId"])
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: diff(
            captures.verified(session, actor.organisation_id, before, store)[1],
            captures.verified(session, actor.organisation_id, after, store)[1],
        ),
    )


@router.get(BASE + "/{capture_id}/export")
def export(capture_id: str, request: Request, actor: Actor = Depends(capture_actor)):
    _query(request, set())
    identifier = _uuid(capture_id)
    value = _run(
        request,
        actor,
        lambda session, store: captures.verified(
            session, actor.organisation_id, identifier, store
        )[1],
    )
    return Response(
        content=canonical(value),
        media_type="application/json",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="nexus-capture-{identifier}.json"',
        },
    )


@router.get(BASE + "/{capture_id}", response_model=schemas.CaptureDetail)
def detail(
    capture_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(capture_actor),
):
    _query(request, set())
    identifier = _uuid(capture_id)
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: captures.detail(session, actor, identifier, store),
    )
