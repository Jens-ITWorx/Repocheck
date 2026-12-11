"""Existing Passport read permissions; human-only additive issuance."""

from __future__ import annotations

import re
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from repocheck_api.governance import policy_router as permissions
from repocheck_api.governance.policy_core import canonical_json

from . import supplements
from .service import PassportError

router = APIRouter(tags=["security-passports"])
BASE = "/api/v1/passports/{passport_id}/supplements"


class SupplementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schemaVersion: Literal["security-passport-supplement-request-v1"]
    requestId: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    artifactEvidenceId: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )


def _run(request, operation, *, write=False):
    from repocheck_api.supply_chain.artifact_evidence import ArtifactEvidenceError

    from .router import _snapshot_run

    try:
        return _snapshot_run(request, operation, write=write)
    except ArtifactEvidenceError as exc:
        raise PassportError(
            exc.status_code, "PASSPORT_SUPPLEMENT_RECORD_UNAVAILABLE"
        ) from None


@router.post(BASE, status_code=201)
async def create(
    passport_id: str,
    request: Request,
    response: Response,
    actor=Depends(permissions.policy_actor),
):
    if actor.actor_type != "user" or actor.role not in {
        "administrator",
        "security_analyst",
    }:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    permissions._query(request, frozenset())
    parent = permissions._uuid(passport_id)
    body = await permissions._body(request, SupplementRequest)
    permissions._response_headers(request, response)
    from .router import _snapshot_reader

    return await run_in_threadpool(
        _run,
        request,
        lambda session: supplements.create_supplement(
            session,
            actor,
            parent,
            body.artifactEvidenceId,
            body.requestId,
            lambda: _snapshot_reader(request),
        ),
        write=True,
    )


@router.get(BASE)
def listing(
    passport_id: str,
    request: Request,
    response: Response,
    actor=Depends(permissions.policy_actor),
):
    permissions._require_read(actor)
    query = permissions._query(request, frozenset({"limit", "offset"}))
    values = [query.get("limit", "25"), query.get("offset", "0")]
    if any(re.fullmatch(r"[0-9]{1,6}", value) is None for value in values):
        raise PassportError(400, "PASSPORT_INVALID_REQUEST")
    parent = permissions._uuid(passport_id)
    permissions._response_headers(request, response)
    return _run(
        request,
        lambda session: supplements.list_supplements(
            session,
            organisation_id=actor.organisation_id,
            passport_id=parent,
            limit=int(values[0]),
            offset=int(values[1]),
        ),
    )


@router.get(BASE + "/{supplement_id}")
def detail(
    passport_id: str,
    supplement_id: str,
    request: Request,
    response: Response,
    actor=Depends(permissions.policy_actor),
):
    permissions._require_read(actor)
    permissions._query(request, frozenset())
    parent, identifier = (
        permissions._uuid(passport_id),
        permissions._uuid(supplement_id),
    )
    permissions._response_headers(request, response)
    return _run(
        request,
        lambda session: supplements.get_supplement(
            session,
            organisation_id=actor.organisation_id,
            passport_id=parent,
            supplement_id=identifier,
        ),
    )


@router.get(BASE + "/{supplement_id}/export")
def export(
    passport_id: str,
    supplement_id: str,
    request: Request,
    actor=Depends(permissions.policy_actor),
):
    permissions._require_read(actor)
    permissions._query(request, frozenset())
    parent, identifier = (
        permissions._uuid(passport_id),
        permissions._uuid(supplement_id),
    )
    value = _run(
        request,
        lambda session: supplements.get_supplement(
            session,
            organisation_id=actor.organisation_id,
            passport_id=parent,
            supplement_id=identifier,
        ),
    )
    return Response(
        content=canonical_json(value).encode("utf-8"),
        media_type="application/json",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'attachment; filename="security-passport-supplement-{identifier}.json"',
            "X-Request-ID": permissions._request_id(request),
        },
    )
