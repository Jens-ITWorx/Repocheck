"""Read-only Finding intelligence; providers are never contacted by HTTP reads."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from repocheck_api.browse.router import (
    BrowseApiError,
    _call_service,
    _dto,
    _not_found,
    _path_uuid,
    _query_values,
    _request_id,
    _require_findings_read,
    _responses,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.intelligence.core import IntelligenceError
from repocheck_api.intelligence.lookup import get_finding_intelligence
from repocheck_api.intelligence.service import IntelligenceNotFoundError
from repocheck_api.risk.router import risk_actor

router = APIRouter(tags=["intelligence"])


class IntelProviderResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    provider: Literal["cisa-kev", "first-epss"]
    status: Literal["fresh", "stale", "missing"]
    snapshot_id: str | None = Field(alias="snapshotId")
    content_digest: str | None = Field(alias="contentDigest")
    source_time: str | None = Field(alias="sourceTime")
    fetched_at: str | None = Field(alias="fetchedAt")
    last_successful_refresh_at: str | None = Field(alias="lastSuccessfulRefreshAt")
    next_attempt_at: str | None = Field(alias="nextAttemptAt")
    known_exploited: bool | None = Field(alias="knownExploited")
    epss: str | None
    percentile: str | None
    last_error_code: str | None = Field(default=None, alias="lastErrorCode")


class FindingIntelResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_version: Literal["intel-lookup-v1"] = Field(alias="schemaVersion")
    finding_id: str = Field(alias="findingId")
    organisation_id: str = Field(alias="organisationId")
    cve_id: str | None = Field(alias="cveId")
    as_of: str = Field(alias="asOf")
    providers: list[IntelProviderResponse]


@router.get(
    "/api/v1/findings/{finding_id}/intelligence",
    response_model=FindingIntelResponse,
    responses=_responses(),
    openapi_extra={
        "parameters": [
            {
                "name": "snapshotId",
                "in": "query",
                "required": False,
                "schema": {"type": "string", "format": "uuid"},
            }
        ]
    },
)
def finding_intelligence(
    finding_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(risk_actor),
) -> FindingIntelResponse:
    request_id = _request_id(request)
    _require_findings_read(actor, request_id)
    values = _query_values(request, {"snapshotId"}, request_id)
    checked_finding = _path_uuid(finding_id, request_id)
    snapshot_id = values.get("snapshotId")
    if snapshot_id is not None:
        snapshot_id = _path_uuid(snapshot_id, request_id)

    # Translate missing snapshots at the service boundary before the shared
    # browse wrapper turns unexpected storage failures into a fixed safe error.
    def read(session: Session, *, organisation_id: str) -> dict[str, object]:
        try:
            return get_finding_intelligence(
                session,
                organisation_id=organisation_id,
                finding_id=checked_finding,
                now=datetime.now(UTC),
                snapshot_id=snapshot_id,
            )
        except IntelligenceNotFoundError:
            raise _not_found(request_id) from None
        except IntelligenceError:
            raise BrowseApiError(
                "INTELLIGENCE_INTEGRITY_ERROR",
                "Stored intelligence could not be verified.",
                500,
                request_id,
            ) from None

    result = _call_service(request, actor, request_id, read)
    response.headers["X-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    return _dto(FindingIntelResponse, result, request_id)
