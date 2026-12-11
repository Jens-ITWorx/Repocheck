"""V02 server-owned, metadata-only capture protocol. No scene uploads."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
UUID = Annotated[str, Field(pattern=UUID_PATTERN)]
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
SceneType = Literal[
    "security_universe",
    "runtime_constellation",
    "blast_radius",
    "remediation_flow",
    "learning_convergence",
]
PROJECTION_VERSION = "nexus-capture-projection-v1"
OVERVIEW_PROJECTION_VERSION = "nexus-runtime-overview-projection-v1"
REMEDIATION_BASELINE_PROJECTION_VERSION = "nexus-remediation-baseline-projection-v1"
MAX_BYTES = 2097152
MAX_NODES = 2000
MAX_EDGES = 5000
MAX_REFS = 256


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class UniverseSelector(Dto):
    kind: Literal["universe"]
    projectId: UUID | None = None


class _RuntimeFields(Dto):
    collectorIds: list[UUID] = Field(min_length=1, max_length=5)

    @field_validator("collectorIds")
    @classmethod
    def sorted_ids(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("Duplicate Collector")
        return sorted(value)


class RuntimeSelector(_RuntimeFields):
    kind: Literal["runtime"]


class RuntimeOverviewSnapshot(Dto):
    collectorId: UUID
    snapshotId: UUID


class RuntimeOverviewSelector(_RuntimeFields):
    kind: Literal["runtime_overview"]
    schemaVersion: Literal["nexus-runtime-overview-selector-v1"]
    snapshots: list[RuntimeOverviewSnapshot] = Field(max_length=5)

    @model_validator(mode="after")
    def snapshot_scope(self):
        identifiers = [pin.collectorId for pin in self.snapshots]
        if len(set(identifiers)) != len(identifiers) or not set(identifiers) <= set(
            self.collectorIds
        ):
            raise ValueError("Invalid overview snapshot scope")
        self.snapshots = sorted(self.snapshots, key=lambda pin: pin.collectorId)
        return self


class RuntimeBlastSelector(_RuntimeFields):
    kind: Literal["runtime_blast"]
    findingId: UUID


class ComponentSelector(Dto):
    kind: Literal["component_blast"]
    componentId: UUID
    projectId: UUID | None = None
    sbomId: UUID | None = None
    bomRef: str | None = Field(default=None, min_length=1, max_length=512)

    @model_validator(mode="after")
    def path(self):
        if self.bomRef is not None and (
            self.sbomId is None
            or any(ord(c) < 32 or ord(c) == 127 for c in self.bomRef)
        ):
            raise ValueError("Invalid occurrence selector")
        return self


class RemediationSelector(Dto):
    kind: Literal["remediation"]
    findingId: UUID


class RemediationBaselineSelector(Dto):
    kind: Literal["remediation_baseline"]
    findingId: UUID


class LearningSelector(Dto):
    kind: Literal["learning"]
    lessonId: UUID


Selector = Annotated[
    UniverseSelector
    | RuntimeSelector
    | RuntimeOverviewSelector
    | RuntimeBlastSelector
    | ComponentSelector
    | RemediationSelector
    | RemediationBaselineSelector
    | LearningSelector,
    Field(discriminator="kind"),
]


class CaptureRequest(Dto):
    schemaVersion: Literal["nexus-capture-request-v1"]
    requestId: UUID
    sceneType: SceneType
    selector: Selector

    @model_validator(mode="after")
    def scene(self):
        expected = {
            "universe": "security_universe",
            "runtime": "runtime_constellation",
            "runtime_overview": "runtime_constellation",
            "runtime_blast": "blast_radius",
            "component_blast": "blast_radius",
            "remediation": "remediation_flow",
            "remediation_baseline": "remediation_flow",
            "learning": "learning_convergence",
        }
        if expected[self.selector.kind] != self.sceneType:
            raise ValueError("Scene/selector mismatch")
        return self


class EntityRef(Dto):
    type: Literal[
        "organisation",
        "project",
        "repository",
        "finding",
        "collector",
        "runtime_host",
        "runtime_image",
        "runtime_workload",
        "component",
        "sbom",
        "remediation",
        "scan",
        "lesson_version",
        "lesson_candidate",
        "agent_task",
    ]
    id: str = Field(min_length=1, max_length=160)

    @model_validator(mode="after")
    def identity(self):
        import re

        if self.type in {"runtime_image", "runtime_workload"}:
            parts = self.id.split("/")
            suffix = (
                r"sha256:[0-9a-f]{64}"
                if self.type == "runtime_image"
                else r"[0-9a-f]{64}"
            )
            valid = (
                len(parts) == 2
                and re.fullmatch(UUID_PATTERN, parts[0])
                and re.fullmatch(suffix, parts[1])
            )
        else:
            valid = re.fullmatch(UUID_PATTERN, self.id)
        if not valid:
            raise ValueError("Invalid canonical entity identity")
        return self


class Risk(Dto):
    evaluationId: UUID
    modelVersion: str
    modelDefinitionDigest: Digest
    inputDigest: Digest
    evaluationDigest: Digest
    score: int = Field(ge=0, le=100)
    band: Literal["low", "moderate", "high", "severe", "immediate"]
    isCurrentAtCapture: bool
    evaluatedAt: str


class Entity(Dto):
    ref: EntityRef
    label: str = Field(min_length=1, max_length=160)
    state: str = Field(min_length=1, max_length=64)
    riskBand: str | None
    risk: Risk | None


class Relation(Dto):
    source: EntityRef
    target: EntityRef
    kind: Literal[
        "owns",
        "contains",
        "affected_by",
        "depends_on",
        "attempt_for",
        "uses_baseline",
        "assessed_by",
        "derived_from",
        "supersedes",
        "supplied_to",
        "targets",
    ]


class Projection(Dto):
    entities: list[Entity] = Field(max_length=MAX_NODES)
    relations: list[Relation] = Field(max_length=MAX_EDGES)


class SourceRef(Dto):
    kind: Literal[
        "inventory_snapshot",
        "scan",
        "risk_evaluation",
        "lesson_version",
        "remediation_verification",
        "sbom",
        "evidence",
        "agent_outcome",
    ]
    id: UUID
    digest: Digest | None
    observedAt: str | None
    receivedAt: str | None
    pinUntil: str


class Coverage(Dto):
    complete: bool
    partialReasons: list[str] = Field(max_length=32)
    loadedNodeCount: int = Field(ge=0, le=MAX_NODES)
    loadedEdgeCount: int = Field(ge=0, le=MAX_EDGES)


class CapturedBy(Dto):
    actorType: Literal["user"]
    actorId: UUID


class Semantics(Dto):
    mode: Literal["captured_projection"]
    asOfReconstruction: Literal[False]
    sourceRawEvidenceAvailability: Literal["not_checked"]
    riskRecalculated: Literal[False]


class CaptureManifest(Dto):
    schemaVersion: Literal["nexus-capture-manifest-v1"]
    captureId: UUID
    organisationId: UUID
    sceneType: SceneType
    capturedBy: CapturedBy
    projectionVersion: Literal[
        "nexus-capture-projection-v1",
        "nexus-runtime-overview-projection-v1",
        "nexus-remediation-baseline-projection-v1",
    ]
    selector: Selector
    scopeDigest: Digest
    captureStartedAt: str
    capturedAt: str
    factsSchemaVersion: str
    facts: dict[str, object]
    sourceReferences: list[SourceRef] = Field(max_length=MAX_REFS)
    coverage: Coverage
    projection: Projection
    semantics: Semantics

    @model_validator(mode="after")
    def versioned_projection_contract(self):
        if self.selector.kind == "remediation_baseline":
            if (
                self.sceneType != "remediation_flow"
                or self.projectionVersion != REMEDIATION_BASELINE_PROJECTION_VERSION
                or self.factsSchemaVersion != "nexus-remediation-baseline-facts-v1"
                or self.facts.get("schemaVersion") != self.factsSchemaVersion
                or self.facts.get("findingId") != self.selector.findingId
            ):
                raise ValueError("Invalid captured remediation baseline contract")
            rows = self.facts.get("items")
            if not isinstance(rows, list) or len(rows) > 20:
                raise ValueError("Invalid captured remediation attempts")
            baselines = set()
            for row in rows:
                if not isinstance(row, dict) or "baselineScanId" not in row:
                    raise ValueError("Invalid captured remediation attempt")
                scan_id = row["baselineScanId"]
                if scan_id is not None:
                    attempt_id = row.get("remediationId")
                    if not isinstance(scan_id, str) or not isinstance(attempt_id, str):
                        raise ValueError("Invalid captured baseline identity")
                    baselines.add((attempt_id, scan_id))
            edges = [
                edge
                for edge in self.projection.relations
                if edge.kind == "uses_baseline"
            ]
            pins = {ref.id for ref in self.sourceReferences if ref.kind == "scan"}
            if (
                len(edges) != len(baselines)
                or any(
                    edge.source.type != "remediation" or edge.target.type != "scan"
                    for edge in edges
                )
                or {(edge.source.id, edge.target.id) for edge in edges} != baselines
                or not {scan_id for _, scan_id in baselines} <= pins
            ):
                raise ValueError(
                    "Captured baselines must have matching relations and scan pins"
                )
            return self
        if any(edge.kind == "uses_baseline" for edge in self.projection.relations):
            raise ValueError("Baseline edges require the remediation baseline selector")
        if self.selector.kind != "runtime_overview":
            if self.projectionVersion != PROJECTION_VERSION:
                raise ValueError("Projection/selector mismatch")
            return self
        from .overview_schemas import RuntimeOverview

        facts = RuntimeOverview.model_validate(self.facts).model_dump(mode="json")
        expected_scope = {
            "collectorIds": self.selector.collectorIds,
            "snapshots": [
                pin.model_dump(mode="json") for pin in self.selector.snapshots
            ],
        }
        if (
            self.sceneType != "runtime_constellation"
            or self.projectionVersion != OVERVIEW_PROJECTION_VERSION
            or self.factsSchemaVersion != "nexus-runtime-overview-v1"
            or facts != self.facts
            or facts["organisationId"] != self.organisationId
            or facts["scope"] != expected_scope
            or facts["assessedAt"] != self.captureStartedAt
            or len(self.projection.entities) != facts["bounds"]["projectedNodeCount"]
            or len(self.projection.relations) != facts["bounds"]["projectedEdgeCount"]
        ):
            raise ValueError("Invalid captured overview contract")
        return self


class CaptureDetail(Dto):
    schemaVersion: Literal["nexus-capture-v1"]
    captureId: UUID
    organisationId: UUID
    sceneType: SceneType
    selector: Selector
    scopeDigest: Digest
    captureStartedAt: str
    capturedAt: str
    capturedBy: CapturedBy
    manifestDigest: Digest
    payloadAvailableUntil: str
    historyAvailableUntil: str
    manifest: CaptureManifest


class Summary(Dto):
    captureId: UUID
    organisationId: UUID
    sceneType: SceneType
    selector: Selector
    scopeDigest: Digest
    captureStartedAt: str
    capturedAt: str
    manifestDigest: Digest
    payloadAvailableUntil: str
    historyAvailableUntil: str
    available: bool
    partial: bool
    loadedNodeCount: int
    loadedEdgeCount: int
