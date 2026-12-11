"""Public, typed references to canonical records in the opt-in synthetic demo."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[
    str,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
HexDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Decision = Literal["pass", "warn", "block"]


class _Story(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class StoryActors(_Story):
    authorUserId: Identifier
    reviewerUserId: Identifier

    @model_validator(mode="after")
    def independent_review(self) -> StoryActors:
        if self.authorUserId == self.reviewerUserId:
            raise ValueError("Demo review requires separate identities")
        return self


class RemediationStory(_Story):
    findingId: Identifier
    remediationId: Identifier
    status: Literal[
        "planned", "verification_pending", "verified", "failed", "cancelled"
    ]
    regressedSinceVerification: bool
    fixRevision: HexDigest
    fixScanId: Identifier
    regressionScanId: Identifier

    @model_validator(mode="after")
    def distinct_scans(self) -> RemediationStory:
        if self.fixScanId == self.regressionScanId:
            raise ValueError("Demo verification and regression must be separate scans")
        return self


class LearningStory(_Story):
    activeLessonId: Identifier
    activeVersion: int = Field(ge=1, le=1)
    proposedLessonId: Identifier

    @model_validator(mode="after")
    def distinct_lessons(self) -> LearningStory:
        if self.activeLessonId == self.proposedLessonId:
            raise ValueError("Demo active and proposed lessons must be distinct")
        return self


class PolicyStoryDecision(_Story):
    evaluationId: Identifier
    decision: Decision


class PolicyStory(_Story):
    clean: PolicyStoryDecision
    regression: PolicyStoryDecision

    @model_validator(mode="after")
    def distinct_decisions(self) -> PolicyStory:
        if self.clean.evaluationId == self.regression.evaluationId:
            raise ValueError("Demo policy comparisons must be separate evaluations")
        return self


class PassportStory(_Story):
    artifactDigest: Digest
    releaseEvaluationId: Identifier
    releaseDecision: Decision
    passportId: Identifier
    manifestDigest: Digest


class DemoStoryIndex(_Story):
    schemaVersion: Literal["demo-story-index-v1"]
    profile: Literal["canonical-workflows-v1"]
    definitionDigest: Digest
    organisationId: Identifier
    source: Literal["synthetic"]
    actors: StoryActors
    remediation: RemediationStory
    learning: LearningStory
    policy: PolicyStory
    passport: PassportStory


class RuntimeHostStory(_Story):
    collectorId: Identifier
    hostIdentity: Literal["nova-01", "nova-02"]
    snapshotId: Identifier
    previousSnapshotId: Identifier | None
    workloadCount: int = Field(ge=0, le=512)
    configCount: int = Field(ge=0, le=512)

    @model_validator(mode="after")
    def inventory_identity(self) -> RuntimeHostStory:
        if (
            self.snapshotId == self.previousSnapshotId
            or self.configCount > self.workloadCount
        ):
            raise ValueError("Demo runtime snapshots and counts must be consistent")
        return self


class RuntimeStory(_Story):
    assessmentScope: Literal["inventory_only"]
    overallClean: None
    hosts: list[RuntimeHostStory] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def separate_hosts(self) -> RuntimeStory:
        if (
            {host.hostIdentity for host in self.hosts} != {"nova-01", "nova-02"}
            or len({host.collectorId for host in self.hosts}) != 2
            or len({host.snapshotId for host in self.hosts}) != 2
        ):
            raise ValueError("Demo runtime stories require two separate hosts")
        return self


class HistoryStory(_Story):
    beforeCaptureId: Identifier
    afterCaptureId: Identifier
    sceneType: Literal["runtime_constellation"]
    scopeDigest: Digest

    @model_validator(mode="after")
    def distinct_captures(self) -> HistoryStory:
        if self.beforeCaptureId == self.afterCaptureId:
            raise ValueError("Demo history requires two distinct captures")
        return self


class DemoEstateStoryIndex(_Story):
    schemaVersion: Literal["demo-story-index-v2"]
    profile: Literal["canonical-estate-v1"]
    definitionDigest: Digest
    organisationId: Identifier
    source: Literal["synthetic"]
    actors: StoryActors
    remediation: RemediationStory
    learning: LearningStory
    policy: PolicyStory
    passport: PassportStory
    runtime: RuntimeStory
    history: HistoryStory


class AgentStoryOutcome(_Story):
    outcomeId: Identifier
    result: Literal["inconclusive"]
    reason: Literal["pull_request_not_linked"]


class AgentStoryExecution(_Story):
    source: Literal["synthetic"]
    providerInvoked: Literal[False]
    modelInvoked: Literal[False]
    externalConsumerVerified: Literal[False]

    @model_validator(mode="before")
    @classmethod
    def no_execution_claim(cls, value: object) -> object:
        if not isinstance(value, dict) or any(
            value.get(key) is not False
            for key in ("providerInvoked", "modelInvoked", "externalConsumerVerified")
        ):
            raise ValueError("The synthetic prepared task has no execution authority")
        return value


class AgentStory(_Story):
    taskId: Identifier
    agentIdentityId: Identifier
    findingId: Identifier
    contextDigest: Digest
    status: Literal["prepared"]
    outcome: AgentStoryOutcome
    execution: AgentStoryExecution


class DemoPlatformStoryIndex(_Story):
    schemaVersion: Literal["demo-story-index-v3"]
    profile: Literal["canonical-platform-v1"]
    definitionDigest: Digest
    organisationId: Identifier
    source: Literal["synthetic"]
    actors: StoryActors
    remediation: RemediationStory
    learning: LearningStory
    policy: PolicyStory
    passport: PassportStory
    runtime: RuntimeStory
    history: HistoryStory
    agents: AgentStory

    @model_validator(mode="after")
    def matching_finding(self) -> DemoPlatformStoryIndex:
        if self.agents.findingId != self.remediation.findingId:
            raise ValueError("The demo agent task must target its canonical Finding")
        return self


class EvidenceStoryCounts(_Story):
    total: Literal[2]
    passed: Literal[1]
    failed: Literal[1]
    error: Literal[0]
    skipped: Literal[0]

    @model_validator(mode="before")
    @classmethod
    def integer_counts(cls, value: object) -> object:
        if not isinstance(value, dict) or any(
            type(item) is not int for item in value.values()
        ):
            raise ValueError("Synthetic case counts must be integers")
        return value


class EvidenceStory(_Story):
    artifactDigest: Digest
    provenanceId: Identifier
    releaseEvaluationId: Identifier
    releaseDecision: Literal["block"]
    passportId: Identifier
    passportManifestDigest: Digest
    artifactEvidenceId: Identifier
    artifactEvidenceMetadataDigest: Digest
    supplementId: Identifier
    supplementManifestDigest: Digest
    authority: Literal["authenticated_registration_claim"]
    counts: EvidenceStoryCounts
    signed: Literal[False]
    independentlyVerified: Literal[False]

    @model_validator(mode="before")
    @classmethod
    def no_verified_claims(cls, value: object) -> object:
        if (
            not isinstance(value, dict)
            or value.get("signed") is not False
            or value.get("independentlyVerified") is not False
        ):
            raise ValueError(
                "Synthetic evidence cannot establish signature or execution trust"
            )
        return value


class DemoEvidenceStoryIndex(_Story):
    schemaVersion: Literal["demo-story-index-v4"]
    profile: Literal["canonical-evidence-v1"]
    definitionDigest: Digest
    organisationId: Identifier
    source: Literal["synthetic"]
    actors: StoryActors
    remediation: RemediationStory
    learning: LearningStory
    policy: PolicyStory
    passport: PassportStory
    runtime: RuntimeStory
    history: HistoryStory
    agents: AgentStory
    evidence: EvidenceStory

    @model_validator(mode="after")
    def matching_finding(self) -> DemoEvidenceStoryIndex:
        if self.agents.findingId != self.remediation.findingId:
            raise ValueError("The demo agent task must target its canonical Finding")
        if (
            self.evidence.artifactDigest == self.passport.artifactDigest
            or self.evidence.passportId == self.passport.passportId
            or self.evidence.releaseEvaluationId == self.passport.releaseEvaluationId
        ):
            raise ValueError(
                "The additive evidence story needs its separate artifact and Passport"
            )
        return self
