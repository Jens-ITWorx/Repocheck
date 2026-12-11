"""Human repository-watch routes; registered before the assessment job routes.

Readers of external assessments may list watches. Creating, changing, removing
and "scan now" need the same roles as requesting an assessment (administrator
or security analyst); registering a new inventory repository on the way still
needs an administrator. Mutations are POST so the web proxy keeps one change
method.
"""

from __future__ import annotations

from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from repocheck_api.governance.policy_router import (
    _bounded_int,
    _query,
    _uuid,
    policy_actor,
)
from repocheck_api.identity.auth import Actor
from starlette.concurrency import run_in_threadpool

from . import schemas, watches
from .common import scope
from .router import BASE, _body, _headers, _run

router = APIRouter(tags=["repository-watches"])
WATCHES = BASE + "/watches"


@router.get(WATCHES)
def list_watches(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    values = _query(request, frozenset({"limit", "offset", "projectId"}))
    project_id = values.get("projectId")
    if project_id is not None:
        project_id = _uuid(project_id)
    limit = _bounded_int(values.get("limit"), default=25, minimum=1, maximum=100)
    offset = _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100000)
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: watches.list_watches(
            s, actor, settings, store, limit, offset, project_id
        ),
        actor,
    )


@router.post(WATCHES, status_code=201)
async def create_watch(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
):
    scope(actor, write=True)
    body = await _body(request, schemas.WatchCreate)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: watches.create(
            s, actor, body, settings, store, str(uuid4())
        ),
        actor,
    )


@router.get(WATCHES + "/{watch_id}")
def watch_detail(
    watch_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _query(request, frozenset())
    _headers(response)
    return _run(
        request,
        lambda s, settings, store: watches.detail(
            s, actor, _uuid(watch_id), settings, store
        ),
        actor,
    )


@router.post(WATCHES + "/{watch_id}/settings")
async def update_watch(
    watch_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    scope(actor, write=True)
    body = await _body(request, schemas.WatchUpdate)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: watches.update(
            s, actor, _uuid(watch_id), body, settings, store, str(uuid4())
        ),
        actor,
    )


@router.post(WATCHES + "/{watch_id}/scan")
async def scan_watch(
    watch_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    scope(actor, write=True)
    await _body(request, schemas.WatchScan)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: watches.scan_now(
            s, actor, _uuid(watch_id), settings, store, str(uuid4())
        ),
        actor,
    )


@router.post(WATCHES + "/{watch_id}/remove")
async def remove_watch(
    watch_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    scope(actor, write=True)
    await _body(request, schemas.WatchRemove)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        lambda s, settings, store: watches.remove(
            s, actor, _uuid(watch_id), settings, store, str(uuid4())
        ),
        actor,
    )
