"""Versioned renderer-independent runtime facts; no coordinates or executable metadata."""

from typing import Literal

from pydantic import Field

from repocheck_api.runtime.inventory_schemas import (
    ImageFacts,
    InventorySummary,
    WorkloadFacts,
)
from repocheck_api.runtime.schemas import Dto

MAX_BYTES = 2 * 1024 * 1024
MAX_NODES = 2000
MAX_EDGES = 5000
MAX_FINDINGS = 1000


class SnapshotSelector(Dto):
    collectorId: str
    snapshotId: str


class Scope(Dto):
    collectorIds: list[str] = Field(min_length=1, max_length=5)
    findingId: str | None
    snapshots: list[SnapshotSelector] = Field(max_length=5)


class LatestAttempt(Dto):
    jobId: str
    status: Literal[
        "queued", "leased", "processing", "completed", "failed", "cancelled", "expired"
    ]
    createdAt: str
    scanId: str | None


class ScanFact(Dto):
    scanId: str
    runId: str
    attemptId: str
    grantId: str
    credentialGeneration: str
    inventorySnapshotId: str
    profileDigest: str
    manifestDigest: str
    provenanceDigest: str
    evidenceId: str
    completedAt: str
    vulnerabilityCoverage: Literal["complete", "incomplete", "unsupported"]


class FindingFact(Dto):
    findingId: str
    type: Literal["vulnerability"]
    severity: str
    operationalState: str
    riskBand: None


class Config(Dto):
    configDigest: str
    digestKind: Literal["docker_image_config"]
    workloadIds: list[str] = Field(max_length=512)
    runningWorkloadIds: list[str] = Field(max_length=512)
    latestAttempt: LatestAttempt | None
    scan: ScanFact | None
    findings: list[FindingFact] = Field(max_length=MAX_FINDINGS)
    findingsComplete: bool


class Host(Dto):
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
    findingState: Literal["current", "unassessed"]
    workloads: list[WorkloadFacts] = Field(max_length=512)
    images: list[ImageFacts] = Field(max_length=1024)
    configs: list[Config] = Field(max_length=1024)


class Bounds(Dto):
    partial: Literal[False]
    reasons: list[str] = Field(max_length=0)
    loadedHostCount: int
    loadedWorkloadCount: int
    loadedImageCount: int
    loadedFindingCount: int
    projectedNodeCount: int
    projectedEdgeCount: int


class Semantics(Dto):
    assessmentScope: Literal["vulnerability_only"]
    overallClean: None
    riskBand: None
    reachability: Literal["not_assessed"]
    exposure: Literal["observed_bindings_only"]
    artifactBinding: Literal["unavailable"]


class RuntimeFacts(Dto):
    schemaVersion: Literal["nexus-runtime-facts-v1"]
    organisationId: str
    assessedAt: str
    scope: Scope
    hosts: list[Host] = Field(min_length=1, max_length=5)
    bounds: Bounds
    semantics: Semantics
