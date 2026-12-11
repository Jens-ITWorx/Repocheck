from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Header, Request, Response
from starlette.concurrency import run_in_threadpool

from repocheck_api.identity.auth import Actor

from . import inventory
from .inventory_schemas import (
    MAX_INVENTORY_BYTES,
    EnrollmentInventory,
    ImageList,
    InventoryAck,
    InventoryBody,
    InventoryDetail,
    InventoryEvents,
    InventoryList,
    InventoryStatus,
    WorkloadList,
)
from .router import (
    _body,
    _headers,
    _query,
    _request_id,
    _run,
    _schema,
    _uuid,
    human_actor,
)
from .service import CollectorError

router = APIRouter(tags=["runtime-inventory"])
PREFIX = "/api/v1/collectors/{collector_id}/inventory"


def _page(request: Request, *, snapshot: bool = False) -> tuple[int, int]:
    query = _query(
        request,
        frozenset(
            {"limit", "offset", "snapshotId"} if snapshot else {"limit", "offset"}
        ),
    )
    try:
        limit, offset = int(query.get("limit", "25")), int(query.get("offset", "0"))
        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError
        return limit, offset
    except ValueError:
        raise CollectorError(400, "COLLECTOR_INVALID_REQUEST") from None


@router.post(PREFIX, response_model=InventoryAck, openapi_extra=_schema(InventoryBody))
async def submit(
    collector_id: str,
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
):
    _query(request)
    identifier = _uuid(collector_id)
    if (
        len(request.headers.getlist("authorization")) != 1
        or authorization is None
        or re.fullmatch(r"Bearer vwci_[A-Za-z0-9_-]{43}", authorization) is None
    ):
        raise CollectorError(401, "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED")
    body = await _body(request, InventoryBody, limit=MAX_INVENTORY_BYTES)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: inventory.submit(
            session,
            identifier,
            authorization.removeprefix("Bearer "),
            body,
            request_id=_request_id(request),
        ),
        write=True,
    )


@router.get(PREFIX, response_model=InventoryStatus)
def status(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(collector_id)
    _headers(request, response)
    return _run(request, lambda session: inventory.status(session, actor, identifier))


@router.get(
    "/api/v1/collectors/enrollments/{enrollment_id}/inventory",
    response_model=EnrollmentInventory,
)
def enrollment_inventory(
    enrollment_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(enrollment_id)
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory.enrollment_inventory(session, actor, identifier),
    )


@router.get(PREFIX + "/snapshots", response_model=InventoryList)
def history(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory.history(
            session, actor, identifier, limit=limit, offset=offset
        ),
    )


@router.get(PREFIX + "/snapshots/{snapshot_id}", response_model=InventoryDetail)
def detail(
    collector_id: str,
    snapshot_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier, snapshot = _uuid(collector_id), _uuid(snapshot_id)
    _headers(request, response)
    return _run(
        request, lambda session: inventory.detail(session, actor, identifier, snapshot)
    )


@router.get(PREFIX + "/workloads", response_model=WorkloadList)
def workloads(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request, snapshot=True)
    snapshot_id = (
        None
        if "snapshotId" not in request.query_params
        else _uuid(request.query_params["snapshotId"])
    )
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory.view(
            session,
            actor,
            identifier,
            "workloads",
            limit=limit,
            offset=offset,
            snapshot_id=snapshot_id,
        ),
    )


@router.get(PREFIX + "/images", response_model=ImageList)
def images(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request, snapshot=True)
    snapshot_id = (
        None
        if "snapshotId" not in request.query_params
        else _uuid(request.query_params["snapshotId"])
    )
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory.view(
            session,
            actor,
            identifier,
            "images",
            limit=limit,
            offset=offset,
            snapshot_id=snapshot_id,
        ),
    )


@router.get(PREFIX + "/events", response_model=InventoryEvents)
def events(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    identifier, (limit, offset) = _uuid(collector_id), _page(request)
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory.events(
            session, actor, identifier, limit=limit, offset=offset
        ),
    )
