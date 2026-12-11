"""Human plan declarations and reads; no executor or provider protocol."""

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from . import plan_schemas as schemas
from . import plans
from .core import LabError
from .execution_router import _body, _page
from .router import _headers, _query, _run, _uuid, lab_actor

router = APIRouter(tags=["lab-candidate-plans"])
BASE = "/api/v1/lab/candidate-plans"


@router.post(BASE, status_code=201)
async def create_plan(request: Request, response: Response, actor=Depends(lab_actor)):
    body = await _body(request, schemas.Create, maximum=8192)
    _headers(response)
    value, created = await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session, store: plans.create(session, actor, body, store),
        write=True,
    )
    response.status_code = 201 if created else 200
    return value


@router.get(BASE)
def list_plans(request: Request, response: Response, actor=Depends(lab_actor)):
    limit, offset = _page(request)
    if limit > 25:
        raise LabError(400, "LAB_INVALID_REQUEST")
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: plans.listing(session, actor, store, limit, offset),
    )


@router.get(BASE + "/{identifier}")
def get_plan(
    identifier: str, request: Request, response: Response, actor=Depends(lab_actor)
):
    _query(request)
    identifier = _uuid(identifier)
    _headers(response)
    return _run(
        request,
        actor,
        lambda session, store: plans.detail(session, actor, identifier, store),
    )
