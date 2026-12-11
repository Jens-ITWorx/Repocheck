"""Human-only exact normalized history and administrator retirement metadata."""

from typing import Literal

from fastapi import APIRouter, Depends, Request, Response

from repocheck_api.identity.auth import Actor

from . import inventory_history, inventory_retention
from .router import _headers, _query, _run, _uuid, human_actor
from .schemas import Dto

router = APIRouter(tags=["runtime-inventory-history"])
PREFIX = "/api/v1/collectors/{collector_id}/inventory/history/{snapshot_id}"


class InventoryRetirementRead(Dto):
    schemaVersion: Literal["collector-inventory-retirement-read-v1"]
    organisationId: str
    collectorId: str
    snapshotId: str
    retirementId: str
    requestId: str
    manifestDigest: str
    sourceMetadataDigest: str
    projectionDigest: str
    policyVersion: Literal["incomplete-inventory-v1", "complete-inventory-v1"]
    logicalBytesRetired: int
    retiredAt: str
    physicalStorageReclaimed: None


@router.get(PREFIX)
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
        request,
        lambda session: inventory_history.get_receipt(
            session, actor, identifier, snapshot
        ),
    )


@router.get(PREFIX + "/retirement", response_model=InventoryRetirementRead)
def retirement_detail(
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
        request,
        lambda session: inventory_retention.get_retirement(
            session, actor, identifier, snapshot
        ),
    )


@router.get(
    "/api/v1/runtime/inventory-retirements/{retirement_id}",
    response_model=InventoryRetirementRead,
)
def retirement_by_id(
    retirement_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    identifier = _uuid(retirement_id)
    _headers(request, response)
    return _run(
        request,
        lambda session: inventory_retention.get_retirement_by_id(
            session, actor, identifier
        ),
    )
