from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, field_serializer, model_validator

from repocheck_api.governance.policy_core import instant_text

from .inventory_schemas import DIGEST_PATTERN, UUID_PATTERN
from .schemas import HOST_PATTERN, Dto

Digest = Annotated[str, Field(pattern=DIGEST_PATTERN)]
Id = Annotated[str, Field(pattern=UUID_PATTERN)]


class JobReference(Dto):
    schemaVersion: Literal["runtime-scan-job-reference-v1"]
    organisationId: Id
    collectorId: Id
    jobId: Id


class AttemptReference(Dto):
    schemaVersion: Literal["runtime-scan-attempt-reference-v1"]
    organisationId: Id
    collectorId: Id
    jobId: Id
    attemptId: Id


class Scanner(Dto):
    kind: Literal["trivy"]
    version: Literal["0.75.0"]
    sourceCommit: Literal["591e9799316a602e703f0b484f6c6d7b234ec8f3"]
    archiveSha256: Literal[
        "sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
    ]
    binarySha256: Digest


class Database(Dto):
    databaseSha256: Digest
    metadataSha256: Digest
    updatedAt: AwareDatetime
    nextUpdate: AwareDatetime

    @field_serializer("updatedAt", "nextUpdate")
    def serialize_time(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def ordered(self):
        if self.nextUpdate <= self.updatedAt:
            raise ValueError("Invalid database time order")
        return self


class Databases(Dto):
    vulnerability: Database
    java: Database


class Limits(Dto):
    timeoutSeconds: Literal[300]
    maximumReportBytes: Literal[16777216]
    maximumOutputBytes: Literal[65536]
    maximumImageBytes: Literal[2147483648]


class Manifest(Dto):
    schemaVersion: Literal["runtime-scan-profile-manifest-v1"]
    profileName: Literal["runtime-vuln-offline-v1"]
    commandTemplateVersion: Literal["trivy-runtime-vuln-v1"]
    scanner: Scanner
    database: Databases
    limits: Limits


class ApprovalBody(Dto):
    schemaVersion: Literal["runtime-scan-profile-approval-v1"]
    manifest: Manifest


class ProfileRevokeBody(Dto):
    schemaVersion: Literal["runtime-scan-profile-revoke-v1"]


class GrantBody(Dto):
    schemaVersion: Literal["runtime-scan-grant-request-v1"]
    profileId: Id


class GrantRevokeBody(Dto):
    schemaVersion: Literal["runtime-scan-grant-revoke-v1"]


class RequestBody(Dto):
    schemaVersion: Literal["runtime-scan-request-v1"]
    profileId: Id
    snapshotId: Id
    selection: Literal["running", "selected"]
    configDigests: list[Digest] = Field(max_length=512)

    @model_validator(mode="after")
    def selection_valid(self):
        if (
            self.configDigests != sorted(set(self.configDigests))
            or (self.selection == "running" and self.configDigests)
            or (self.selection == "selected" and not self.configDigests)
        ):
            raise ValueError("Invalid selection")
        return self


class CancelBody(Dto):
    schemaVersion: Literal["runtime-scan-cancel-v1"]


class ConnectBody(Dto):
    schemaVersion: Literal["runtime-scan-connect-v1"]
    hostIdentity: str = Field(pattern=HOST_PATTERN)
    credentialGeneration: Id
    manifestDigest: Digest


class ClaimBody(Dto):
    schemaVersion: Literal["runtime-scan-claim-v1"]
    manifestDigest: Digest


class RenewBody(Dto):
    schemaVersion: Literal["runtime-scan-renew-v1"]
    attemptId: Id
    leaseToken: str = Field(pattern=r"^vwl_[A-Za-z0-9_-]{43}$")


class FailureBody(Dto):
    schemaVersion: Literal["runtime-scan-fail-v1"]
    attemptId: Id
    leaseToken: str = Field(pattern=r"^vwl_[A-Za-z0-9_-]{43}$")
    errorCode: Literal[
        "RUNTIME_SCANNER_FAILED",
        "RUNTIME_SCANNER_CANCELLED",
        "RUNTIME_SCANNER_UNAVAILABLE",
        "RUNTIME_SCANNER_REPORT_INVALID",
        "RUNTIME_SCANNER_LIMIT",
    ]


class Analyzer(Dto):
    analyzer: Literal["vulnerability_library", "vulnerability_os"]
    outcome: Literal["complete", "partial", "failed"]


class Execution(Dto):
    schemaVersion: Literal["runtime-scan-execution-v1"]
    startedAt: AwareDatetime
    completedAt: AwareDatetime
    configDigest: Digest
    profileDigest: Digest
    manifestDigest: Digest
    scannerArtifactDigest: Digest
    reportSha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    reportSizeBytes: int = Field(strict=True, ge=1, le=16777216)
    outcome: Literal["succeeded", "partial", "failed"]
    analyzerOutcomes: list[Analyzer] = Field(min_length=2, max_length=2)

    @field_serializer("startedAt", "completedAt")
    def serialize_time(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def ordered(self):
        if (
            self.completedAt < self.startedAt
            or (self.completedAt - self.startedAt).total_seconds() > 310
            or [a.analyzer for a in self.analyzerOutcomes]
            != ["vulnerability_library", "vulnerability_os"]
        ):
            raise ValueError("Invalid execution")
        return self


class UploadBody(Dto):
    schemaVersion: Literal["runtime-scan-upload-v1"]
    attemptId: Id
    attemptNonce: Id
    leaseToken: str = Field(pattern=r"^vwl_[A-Za-z0-9_-]{43}$")
    execution: Execution
