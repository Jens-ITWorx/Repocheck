"""Additive host/config structural overview; no individual security entities."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from repocheck_api.runtime.inventory_schemas import InventorySummary
from repocheck_api.runtime.schemas import Dto

from .schemas import LatestAttempt, ScanFact, Semantics, SnapshotSelector

MAX_NODES = 1000
MAX_BYTES = 2 * 1024 * 1024
MAX_SOURCE_RELATIONS = 25000


class SeverityCounts(Dto):
    unknown: int = Field(ge=0)
    info: int = Field(ge=0)
    low: int = Field(ge=0)
    medium: int = Field(ge=0)
    high: int = Field(ge=0)
    critical: int = Field(ge=0)


class ConfigOverview(Dto):
    configDigest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    digestKind: Literal["docker_image_config"]
    workloadCount: int = Field(ge=0, le=512)
    runningWorkloadCount: int = Field(ge=0, le=512)
    latestAttempt: LatestAttempt | None
    scan: ScanFact | None
    assessmentState: Literal["retained", "unassessed", "limited"]
    assessmentReason: (
        Literal[
            "no_verified_scan", "historical_inventory", "not_running", "source_budget"
        ]
        | None
    )
    positiveFindingRelationCount: int | None = Field(ge=0, le=1000)
    severityCounts: SeverityCounts | None


class HostOverview(Dto):
    collectorId: str
    runtimeHostId: str | None
    hostIdentity: str
    credentialGeneration: str | None
    collectorStatus: Literal["healthy", "stale", "offline", "incompatible", "revoked"]
    inventoryFreshness: Literal["never_received", "fresh", "stale"]
    lastAttempt: InventorySummary | None
    lastComplete: InventorySummary | None
    selectedSnapshot: InventorySummary | None
    historical: bool
    workloadCount: int | None = Field(ge=0, le=512)
    runningWorkloadCount: int | None = Field(ge=0, le=512)
    imageCount: int | None = Field(ge=0, le=1024)
    assessmentReason: Literal["detail_budget"] | None
    observedPositiveFindingRelationCount: int = Field(ge=0)
    retainedConfigCount: int = Field(ge=0)
    unassessedConfigCount: int = Field(ge=0)
    limitedConfigCount: int = Field(ge=0)
    configs: list[ConfigOverview] = Field(max_length=MAX_NODES)


class OverviewScope(Dto):
    collectorIds: list[str] = Field(min_length=1, max_length=5)
    snapshots: list[SnapshotSelector] = Field(max_length=5)


class OverviewBounds(Dto):
    loadedHostCount: int = Field(ge=1, le=5)
    loadedConfigCount: int = Field(ge=0, le=MAX_NODES)
    knownWorkloadCount: int = Field(ge=0, le=2560)
    knownImageCount: int = Field(ge=0, le=5120)
    unknownInventoryHostCount: int = Field(ge=0, le=5)
    observedPositiveFindingRelationCount: int = Field(ge=0, le=MAX_SOURCE_RELATIONS)
    projectedNodeCount: int = Field(ge=1, le=MAX_NODES)
    projectedEdgeCount: int = Field(ge=0, le=MAX_NODES)
    partialAssessment: bool
    reasons: list[
        Literal["detail_budget", "source_budget", "unassessed", "incomplete_coverage"]
    ] = Field(max_length=4)


class RuntimeOverview(Dto):
    schemaVersion: Literal["nexus-runtime-overview-v1"]
    organisationId: str
    assessedAt: str
    scope: OverviewScope
    aggregationLevel: Literal["host_config", "host"]
    hosts: list[HostOverview] = Field(min_length=1, max_length=5)
    bounds: OverviewBounds
    semantics: Semantics
