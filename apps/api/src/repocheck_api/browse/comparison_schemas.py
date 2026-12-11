"""Whitelisted projections for immutable scan comparisons."""

from typing import Literal
from uuid import UUID

from pydantic import Field

from .schemas import BrowseDTO, FindingType

ComparisonReason = Literal[
    "scope_mismatch",
    "order_unproven",
    "target_not_after_baseline",
    "coverage_not_authoritative",
    "transition_not_proven",
]
CoverageReason = Literal[
    "results_missing",
    "results_empty",
    "result_class_unrecognized",
    "scope_filtered",
    "external_config_restrictive",
    "required_analyzer_disabled",
    "analyzer_disabled",
    "analyzer_partial",
    "analyzer_failed",
    "analyzer_outcome_unknown",
    "scan_failed",
    "scan_partial",
    "unsupported_target_type",
    "target_type_disabled",
    "coverage_not_complete_candidate",
    "historical_head",
    "incomparable_legacy_immutable_order",
    "legacy_observational_only",
]


class ScanComparisonCoverageSide(BrowseDTO):
    status: Literal["unproven", "disabled", "partial", "failed", "complete_candidate"]
    reasons: list[CoverageReason] = Field(max_length=18)
    authoritative: bool


class ScanComparisonCoverage(BrowseDTO):
    type: FindingType
    baseline: ScanComparisonCoverageSide
    target: ScanComparisonCoverageSide
    comparable: bool


class ScanComparisonObservation(BrowseDTO):
    scan_id: UUID = Field(alias="scanId")
    evidence_id: UUID = Field(alias="evidenceId")
    observation_ids: list[UUID] = Field(
        alias="observationIds", min_length=1, max_length=100
    )
    observation_count: int = Field(alias="observationCount", ge=1, le=10000)
    observation_ids_truncated: bool = Field(alias="observationIdsTruncated")
    scanner_severity: Literal["unknown", "low", "medium", "high", "critical"] = Field(
        alias="scannerSeverity"
    )
    rule_id: str = Field(alias="ruleId")
    component_identity: str | None = Field(alias="componentIdentity")
    installed_version: str | None = Field(alias="installedVersion")


class ScanComparisonItem(BrowseDTO):
    finding_id: UUID = Field(alias="findingId")
    type: FindingType
    classification: Literal[
        "new", "unchanged", "changed", "resolved", "regressed", "observed_only"
    ]
    reasons: list[ComparisonReason] = Field(max_length=5)
    baseline: ScanComparisonObservation | None
    target: ScanComparisonObservation | None
    event_id: UUID | None = Field(alias="eventId")


class ScanComparisonResponse(BrowseDTO):
    baseline_scan_id: UUID = Field(alias="baselineScanId")
    target_scan_id: UUID = Field(alias="targetScanId")
    status: Literal["authoritative", "observed_only"]
    reasons: list[ComparisonReason] = Field(max_length=5)
    coverage: list[ScanComparisonCoverage] = Field(min_length=4, max_length=4)
    items: list[ScanComparisonItem] = Field(max_length=250)
    next_cursor: str | None = Field(alias="nextCursor", max_length=4096)
