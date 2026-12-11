"""Human-only bounded descriptions of explicitly selected provided candidates."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response

from . import comparison
from .core import LabError
from .router import _headers, _run, _uuid, lab_actor

router = APIRouter(tags=["lab-run-comparison"])


@router.get("/api/v1/lab/run-comparison")
def compare_runs(request: Request, response: Response, actor=Depends(lab_actor)):
    if len(request.scope.get("query_string", b"")) > 1024:
        raise LabError(400, "LAB_INVALID_REQUEST")
    pairs = request.query_params.multi_items()
    if any(key != "runId" for key, _ in pairs) or not 2 <= len(pairs) <= 4:
        raise LabError(400, "LAB_INVALID_REQUEST")
    identifiers = [_uuid(value) for _, value in pairs]
    if len(set(identifiers)) != len(identifiers):
        raise LabError(400, "LAB_INVALID_REQUEST")
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: comparison.compare(session, actor, identifiers, store),
    )
