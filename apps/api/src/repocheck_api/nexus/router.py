from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Request, Response
from starlette.exceptions import HTTPException

from repocheck_api.identity.auth import Actor
from repocheck_api.runtime.router import (
    _headers,
    _run,
    collector_error_handler,
    human_actor,
)
from repocheck_api.runtime.service import CollectorError

from .overview import overview
from .overview_schemas import RuntimeOverview
from .schemas import RuntimeFacts
from .service import NexusError, facts

router = APIRouter(tags=["nexus"])
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def is_nexus_path(path: str) -> bool:
    return path == "/api/v1/nexus" or path.startswith("/api/v1/nexus/")


def nexus_error_handler(request: Request, exc: Exception):
    if isinstance(exc, NexusError):
        error = exc
    elif isinstance(exc, HTTPException):
        error = NexusError(
            exc.status_code,
            "NEXUS_INVALID_REQUEST"
            if exc.status_code == 400
            else "NEXUS_NOT_FOUND"
            if exc.status_code == 404
            else "NEXUS_METHOD_NOT_ALLOWED",
        )
    else:
        error = NexusError(500, "NEXUS_INTERNAL_ERROR")
    return collector_error_handler(request, error)


def _uuid(value: str) -> str:
    if UUID.fullmatch(value) is None:
        raise NexusError(400, "NEXUS_INVALID_REQUEST")
    return value


@router.get("/api/v1/nexus/runtime", response_model=RuntimeFacts)
def runtime(request: Request, response: Response, actor: Actor = Depends(human_actor)):
    params = request.query_params
    if not set(params) <= {"collectorId", "findingId", "snapshot"}:
        raise NexusError(400, "NEXUS_INVALID_REQUEST")
    ids = params.getlist("collectorId")
    findings = params.getlist("findingId")
    selectors = params.getlist("snapshot")
    if (
        not 1 <= len(ids) <= 5
        or len(set(ids)) != len(ids)
        or len(findings) > 1
        or len(selectors) > 5
    ):
        raise NexusError(400, "NEXUS_INVALID_REQUEST")
    ids = [_uuid(value) for value in ids]
    finding = None if not findings else _uuid(findings[0])
    snapshots = {}
    for selector in selectors:
        parts = selector.split(":")
        if len(parts) != 2:
            raise NexusError(400, "NEXUS_INVALID_REQUEST")
        collector, snapshot = map(_uuid, parts)
        if collector not in ids or collector in snapshots:
            raise NexusError(400, "NEXUS_INVALID_REQUEST")
        snapshots[collector] = snapshot
    _headers(request, response)
    try:
        return _run(
            request, lambda session: facts(session, actor, ids, finding, snapshots)
        )
    except NexusError:
        raise
    except CollectorError as exc:
        if exc.status_code in {401, 403}:
            raise
        if exc.status_code == 404:
            raise NexusError(404, "NEXUS_NOT_FOUND") from None
        if exc.code == "RUNTIME_FINDINGS_TOO_LARGE":
            raise NexusError(409, "NEXUS_BUDGET_EXCEEDED") from None
        raise NexusError(503, "NEXUS_INTEGRITY_ERROR") from None
    except Exception:
        # Scanner, retained evidence and DB diagnostics never enter public DTOs.
        raise NexusError(503, "NEXUS_INTEGRITY_ERROR") from None


@router.get("/api/v1/nexus/runtime/overview", response_model=RuntimeOverview)
def runtime_overview(
    request: Request, response: Response, actor: Actor = Depends(human_actor)
):
    params = request.query_params
    if not set(params) <= {"collectorId", "snapshot"}:
        raise NexusError(400, "NEXUS_INVALID_REQUEST")
    ids = params.getlist("collectorId")
    selectors = params.getlist("snapshot")
    if not 1 <= len(ids) <= 5 or len(set(ids)) != len(ids) or len(selectors) > 5:
        raise NexusError(400, "NEXUS_INVALID_REQUEST")
    ids = [_uuid(value) for value in ids]
    snapshots = {}
    for selector in selectors:
        parts = selector.split(":")
        if len(parts) != 2:
            raise NexusError(400, "NEXUS_INVALID_REQUEST")
        collector, snapshot = map(_uuid, parts)
        if collector not in ids or collector in snapshots:
            raise NexusError(400, "NEXUS_INVALID_REQUEST")
        snapshots[collector] = snapshot
    _headers(request, response)
    try:
        return _run(request, lambda session: overview(session, actor, ids, snapshots))
    except NexusError:
        raise
    except CollectorError as exc:
        if exc.status_code in {401, 403}:
            raise
        if exc.status_code == 404:
            raise NexusError(404, "NEXUS_NOT_FOUND") from None
        raise NexusError(503, "NEXUS_INTEGRITY_ERROR") from None
    except Exception:
        raise NexusError(503, "NEXUS_INTEGRITY_ERROR") from None
