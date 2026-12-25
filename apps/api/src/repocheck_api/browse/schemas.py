from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

FindingType = Literal["vulnerability", "misconfiguration", "secret", "license"]
FindingState = Literal["active", "resolved", "historical"]
RiskBand = Literal[
    "low",
    "moderate",
    "high",
    "severe",
    "immediate",
    "not_evaluated",
]
SlaStatus = Literal[
    "overdue",
    "due",
    "on_track",
    "not_configured",
    "not_evaluated",
    "unscoped",
]


class BrowseDTO(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class BrowseError(BrowseDTO):
    code: str
    message: str
    request_id: UUID = Field(alias="requestId")
    details: dict[str, object]


class BrowseErrorEnvelope(BrowseDTO):
    error: BrowseError


class PageResponse[T](BrowseDTO):
    items: list[T]
    next_cursor: str | None = Field(alias="nextCursor")


class ProjectResponse(BrowseDTO):
    project_id: UUID = Field(alias="projectId")
    organisation_id: UUID = Field(alias="organisationId")
    slug: str
    name: str
    created_at: str = Field(alias="createdAt")


class RepositoryResponse(BrowseDTO):
    repository_id: UUID = Field(alias="repositoryId")
    organisation_id: UUID = Field(alias="organisationId")
    project_id: UUID = Field(alias="projectId")
    display_uri: str | None = Field(alias="displayUri")
    created_at: str = Field(alias="createdAt")


class ScanResponse(BrowseDTO):
    scan_id: UUID = Field(alias="scanId")
    organisation_id: UUID = Field(alias="organisationId")
    project_id: UUID | None = Field(alias="projectId")
    repository_id: UUID | None = Field(alias="repositoryId")
    state: Literal["accepted", "processing", "completed", "failed"]
    stage: str | None
    created_at: str = Field(alias="createdAt")
    started_at: str | None = Field(alias="startedAt")
    completed_at: str | None = Field(alias="completedAt")
    source_kind: str = Field(alias="sourceKind")
    scanner_version: str = Field(alias="scannerVersion")
    report_digest: str = Field(alias="reportDigest")
    evidence_id: UUID = Field(alias="evidenceId")


class LatestTransitionResponse(BrowseDTO):
    kind: Literal["new", "changed", "resolved", "regressed"]
    sequence: int
    created_at: str = Field(alias="createdAt")


class CurrentRiskResponse(BrowseDTO):
    status: Literal["evaluated", "not_evaluated"]
    evaluation_id: UUID | None = Field(alias="evaluationId")
    model_version: str | None = Field(alias="modelVersion")
    score: int | None
    band: Literal["low", "moderate", "high", "severe", "immediate"] | None


WorkStatus = Literal[
    "untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"
]


class FindingWorkSummaryResponse(BrowseDTO):
    status: WorkStatus
    assignee_user_id: UUID | None = Field(alias="assigneeUserId")
    due_on: str | None = Field(alias="dueOn")
    version: int = Field(ge=0)
    overdue: bool


class FindingExceptionSummaryResponse(BrowseDTO):
    kind: Literal["accepted_risk", "not_affected", "false_positive", "suppression"]
    expires_at: str = Field(alias="expiresAt")


class FindingResponse(BrowseDTO):
    finding_id: UUID = Field(alias="findingId")
    organisation_id: UUID = Field(alias="organisationId")
    project_id: UUID | None = Field(alias="projectId")
    repository_id: UUID | None = Field(alias="repositoryId")
    type: FindingType
    state: FindingState
    operational_state: str = Field(alias="operationalState")
    rule_id: str = Field(alias="ruleId")
    component_identity: str | None = Field(alias="componentIdentity")
    installed_version: str | None = Field(alias="installedVersion")
    secret_category: str | None = Field(alias="secretCategory")
    location: dict[str, object]
    title: str
    scanner_severity: Literal["unknown", "low", "medium", "high", "critical"] = Field(
        alias="scannerSeverity"
    )
    fixed_versions: list[str] = Field(alias="fixedVersions")
    first_seen_at: str = Field(alias="firstSeenAt")
    last_seen_at: str = Field(alias="lastSeenAt")
    resolved_at: str | None = Field(alias="resolvedAt")
    latest_transition: LatestTransitionResponse | None = Field(alias="latestTransition")
    current_risk: CurrentRiskResponse = Field(alias="currentRisk")
    work: FindingWorkSummaryResponse
    exception: FindingExceptionSummaryResponse | None


class FindingLineageResponse(BrowseDTO):
    kind: str
    subject_type: str | None = Field(alias="subjectType")
    subject_identity: str | None = Field(alias="subjectIdentity")


class FindingLinksResponse(BrowseDTO):
    risk: str
    events: str
    evidence: str
    scans: str


class FindingDetailResponse(FindingResponse):
    description: str | None
    references: list[str]
    lineage: FindingLineageResponse
    links: FindingLinksResponse


class FindingResolutionProofResponse(BrowseDTO):
    scan_id: UUID = Field(alias="scanId")
    assessment_id: UUID = Field(alias="assessmentId")
    evidence_id: UUID = Field(alias="evidenceId")
    report_digest: str = Field(alias="reportDigest", pattern=r"^sha256:[0-9a-f]{64}$")


class FindingEventResponse(BrowseDTO):
    event_id: UUID = Field(alias="eventId")
    finding_id: UUID = Field(alias="findingId")
    kind: Literal["new", "changed", "resolved", "regressed", "unchanged", "historical"]
    sequence: int
    created_at: str = Field(alias="createdAt")
    assessment_id: UUID | None = Field(alias="assessmentId")
    scan_id: UUID | None = Field(alias="scanId")
    resolution_proof: FindingResolutionProofResponse | None = Field(
        default=None, alias="resolutionProof", exclude_if=lambda value: value is None
    )


class FindingEvidenceResponse(BrowseDTO):
    evidence_id: UUID = Field(alias="evidenceId")
    scan_id: UUID = Field(alias="scanId")
    observation_id: UUID = Field(alias="observationId")
    created_at: str = Field(alias="createdAt")
    metadata_url: str | None = Field(alias="metadataUrl")
    scan_url: str | None = Field(alias="scanUrl")


class FindingCountsResponse(BrowseDTO):
    total: int
    by_state: dict[str, int] = Field(alias="byState")
    by_type: dict[str, int] = Field(alias="byType")
    by_severity: dict[str, int] = Field(alias="bySeverity")
    by_risk_band: dict[str, int] = Field(alias="byRiskBand")


class OverdueResponse(BrowseDTO):
    status: Literal["unavailable"]
    count: None


class ReleaseGateResponse(BrowseDTO):
    status: Literal["not_configured"]


class ProjectSummaryResponse(BrowseDTO):
    project_id: UUID = Field(alias="projectId")
    organisation_id: UUID = Field(alias="organisationId")
    counts: FindingCountsResponse
    new_findings: int = Field(alias="newFindings")
    regressed_findings: int = Field(alias="regressedFindings")
    latest_scan: ScanResponse | None = Field(alias="latestScan")
    top_actionable_findings: list[FindingResponse] = Field(
        alias="topActionableFindings"
    )
    overdue: OverdueResponse
    release_gate: ReleaseGateResponse = Field(alias="releaseGate")


class PostureChangesResponse(BrowseDTO):
    new: int
    resolved: int
    regressed: int


class PostureTotalsResponse(BrowseDTO):
    projects: int
    active_findings: int | None = Field(alias="activeFindings")
    unassigned_active_findings: int | None = Field(alias="unassignedActiveFindings")
    by_risk_band: dict[RiskBand, int] | None = Field(alias="byRiskBand")
    sla_status: dict[SlaStatus, int] | None = Field(alias="slaStatus")
    changes: PostureChangesResponse


class PostureProjectResponse(BrowseDTO):
    project_id: UUID = Field(alias="projectId")
    slug: str
    name: str
    active_findings: int | None = Field(alias="activeFindings")
    by_risk_band: dict[RiskBand, int] | None = Field(alias="byRiskBand")
    sla_status: dict[SlaStatus, int] | None = Field(alias="slaStatus")
    changes: PostureChangesResponse
    latest_completed_scan_at: str | None = Field(alias="latestCompletedScanAt")
    freshness: Literal["current", "stale", "unknown"]


class PostureTrendPointResponse(BrowseDTO):
    date: str
    new: int
    resolved: int
    regressed: int


class SecurityPostureResponse(BrowseDTO):
    schema_version: Literal["security-posture-v1"] = Field(alias="schemaVersion")
    organisation_id: UUID = Field(alias="organisationId")
    project_id: UUID | None = Field(alias="projectId")
    assessed_at: str = Field(alias="assessedAt")
    window_days: Literal[7, 30, 90] = Field(alias="windowDays")
    window_start: str = Field(alias="windowStart")
    stale_after_days: int = Field(alias="staleAfterDays")
    status: Literal["complete", "too_large"]
    totals: PostureTotalsResponse
    projects: list[PostureProjectResponse]
    projects_truncated: bool = Field(alias="projectsTruncated")
    trend: list[PostureTrendPointResponse]


class FindingExportFiltersResponse(BrowseDTO):
    state: FindingState | None
    severity: Literal["unknown", "low", "medium", "high", "critical"] | None
    finding_type: FindingType | None = Field(alias="findingType")
    project_id: UUID | None = Field(alias="projectId")
    repository_id: UUID | None = Field(alias="repositoryId")
    scan_id: UUID | None = Field(alias="scanId")
    change: Literal["new", "regressed"] | None
    transition: str | None = Field(default=None, exclude_if=lambda value: value is None)
    risk_band: (
        Literal["low", "moderate", "high", "severe", "immediate", "not_evaluated"]
        | None
    ) = Field(alias="riskBand")
    work_status: WorkStatus | None = Field(alias="workStatus")
    assignee: str | None
    overdue: bool
    exception: Literal["effective", "none"] | None
    # Added filters are echoed only when the export used them.
    q: str | None = Field(default=None, exclude_if=lambda value: value is None)
    fix_available: bool | None = Field(
        default=None, alias="fixAvailable", exclude_if=lambda value: value is None
    )
    kev: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    min_age_days: int | None = Field(
        default=None, alias="minAgeDays", exclude_if=lambda value: value is None
    )


class FindingExportResponse(BrowseDTO):
    schema_version: Literal["findings-export-v1"] = Field(alias="schemaVersion")
    organisation_id: UUID = Field(alias="organisationId")
    exported_at: str = Field(alias="exportedAt")
    filters: FindingExportFiltersResponse
    order: Literal["firstSeenAt desc, findingId desc"]
    row_limit: int = Field(alias="rowLimit")
    row_count: int = Field(alias="rowCount")
    truncated: bool
    truncation_reason: Literal["rows", "bytes"] | None = Field(alias="truncationReason")
    items: list[FindingResponse]


ProjectPageResponse = PageResponse[ProjectResponse]
RepositoryPageResponse = PageResponse[RepositoryResponse]
ScanPageResponse = PageResponse[ScanResponse]
FindingEventPageResponse = PageResponse[FindingEventResponse]
FindingEvidencePageResponse = PageResponse[FindingEvidenceResponse]


AttentionFreshness = Literal["current", "stale", "unknown"]


class ExpiredExceptionItemResponse(BrowseDTO):
    exception_id: UUID = Field(alias="exceptionId")
    finding_id: UUID = Field(alias="findingId")
    kind: Literal["accepted_risk", "not_affected", "false_positive", "suppression"]
    expires_at: str = Field(alias="expiresAt")


class FailedGateItemResponse(BrowseDTO):
    check_id: UUID = Field(alias="checkId")
    pull_request_id: UUID = Field(alias="pullRequestId")
    repository_full_name: str = Field(alias="repositoryFullName")
    number: int = Field(gt=0)
    status: Literal["evaluated", "evidence_missing"]
    decided_at: str | None = Field(alias="decidedAt")


class FailedScanItemResponse(BrowseDTO):
    scan_id: UUID = Field(alias="scanId")
    project_id: UUID | None = Field(alias="projectId")
    repository_id: UUID | None = Field(alias="repositoryId")
    stage: str | None
    created_at: str = Field(alias="createdAt")


class VerifiedFixItemResponse(BrowseDTO):
    remediation_id: UUID = Field(alias="remediationId")
    finding_id: UUID = Field(alias="findingId")
    verified_at: str = Field(alias="verifiedAt")


class _AttentionSection(BrowseDTO):
    """``unknown`` always has a null count and source time; others never do."""

    count: int | None = Field(ge=0)
    freshness: AttentionFreshness
    source_at: str | None = Field(alias="sourceAt")

    @model_validator(mode="after")
    def _known_values(self) -> _AttentionSection:
        unknown = self.freshness == "unknown"
        if unknown != (self.count is None) or unknown != (self.source_at is None):
            raise ValueError("unknown sections carry no count or source time")
        return self


class ExpiredExceptionsResponse(_AttentionSection):
    items: list[ExpiredExceptionItemResponse] = Field(max_length=5)


class FailedGatesResponse(_AttentionSection):
    items: list[FailedGateItemResponse] = Field(max_length=5)


class FailedScansResponse(_AttentionSection):
    items: list[FailedScanItemResponse] = Field(max_length=5)


class VerifiedFixesResponse(_AttentionSection):
    items: list[VerifiedFixItemResponse] = Field(max_length=5)


class OverviewAttentionResponse(BrowseDTO):
    schema_version: Literal["overview-attention-v1"] = Field(alias="schemaVersion")
    organisation_id: UUID = Field(alias="organisationId")
    assessed_at: str = Field(alias="assessedAt")
    window_days: Literal[7, 30, 90] = Field(alias="windowDays")
    window_start: str = Field(alias="windowStart")
    stale_after_days: int = Field(alias="staleAfterDays")
    expired_exceptions: ExpiredExceptionsResponse = Field(alias="expiredExceptions")
    failed_gates: FailedGatesResponse = Field(alias="failedGates")
    failed_scans: FailedScansResponse = Field(alias="failedScans")
    verified_fixes: VerifiedFixesResponse = Field(alias="verifiedFixes")


class FindingPageResponse(PageResponse[FindingResponse]):
    """A Findings page; the cursors and total are additive to the page envelope."""

    previous_cursor: str | None = Field(default=None, alias="previousCursor")
    total: int | None = Field(default=None, ge=0)
