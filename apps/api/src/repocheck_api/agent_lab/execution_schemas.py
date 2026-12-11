"""Strict provided-candidate execution and dedicated native qualification contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BeforeValidator,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from repocheck_api.governance.policy_core import instant_text, parse_instant

from . import core
from .schemas import UUID, Digest, Dto, Suite

LIMITS = {
    "timeoutSeconds": 600,
    "maximumCandidateBytes": 262144,
    "maximumOutputBytes": 65536,
    "maximumArtifactBytes": 8388608,
    "maximumFrameBytes": 65536,
    "maximumFrames": 256,
    "maximumResponseBytes": 32768,
    "candidateMemoryBytes": 268435456,
    "evaluatorMemoryBytes": 268435456,
    "maximumPids": 64,
    "maximumWritableBytes": 16777216,
    "candidateCpuMillis": 1000,
    "evaluatorCpuMillis": 1000,
}


def _instant(value: object) -> datetime:
    """Accept only the canonical UTC instant text that JSON bodies carry.

    The models are strict, and strict validation of parsed JSON rejects every
    string timestamp. Signed payloads are re-serialised with ``instant_text``,
    so any other spelling of the same moment must not be accepted either.
    """
    if isinstance(value, datetime):
        return value
    try:
        return parse_instant(value)
    except Exception:
        raise ValueError("Invalid instant") from None


Instant = Annotated[AwareDatetime, BeforeValidator(_instant)]

ERRORS = (
    "LAB_EXECUTOR_UNAVAILABLE",
    "LAB_EXECUTION_TIMEOUT",
    "LAB_EXECUTION_INVALID",
    "LAB_EXECUTION_CANCELLED",
    "LAB_EXECUTION_RETRY_EXHAUSTED",
    "LAB_EXECUTOR_REVOKED",
    "LAB_CHALLENGE_WITHDRAWN",
)


class Manifest(Dto):
    schemaVersion: Literal["lab-executor-manifest-v1"]
    profileName: Literal["python-http-upload-isolated-v1"]
    commandTemplateVersion: Literal["lab-upload-relay-v1"]
    isolationProfile: Literal["docker-runsc-separated-v1"]
    candidateImageReference: str = Field(max_length=512)
    evaluatorImageReference: str = Field(max_length=512)
    executorArtifactDigest: Digest
    relayArtifactDigest: Digest
    evaluatorArtifactDigest: Digest
    isolationEnvironmentDigest: Digest
    functionalSuite: Suite
    securitySuite: Suite
    scoringVersion: Literal["lab-case-counts-v1"]
    limits: dict[str, int]

    @field_validator("candidateImageReference", "evaluatorImageReference")
    @classmethod
    def image(cls, value):
        import re

        if not re.fullmatch(
            r"[a-z0-9][a-z0-9._:/-]{0,430}@sha256:[0-9a-f]{64}", value
        ) or any(p in {"", "..", "."} for p in value.split("@")[0].split("/")):
            raise ValueError("Invalid immutable image")
        return value

    @model_validator(mode="after")
    def fixed(self):
        if (
            self.candidateImageReference.split("@sha256:")[1]
            == self.evaluatorImageReference.split("@sha256:")[1]
            or self.limits != LIMITS
            or any(type(v) is not int for v in self.limits.values())
            or self.functionalSuite.model_dump() != core.suite("functional")
            or self.securitySuite.model_dump() != core.suite("security")
        ):
            raise ValueError("Unsupported execution contract")
        return self


class RegisterProfile(Dto):
    schemaVersion: Literal["lab-execution-profile-register-v1"]
    manifest: Manifest


class Candidate(Dto):
    path: Literal["app.py"]
    contentUTF8: str = Field(min_length=1, max_length=262144)

    @field_validator("contentUTF8")
    @classmethod
    def size(cls, value):
        if len(value.encode("utf-8")) > 262144 or "\x00" in value:
            raise ValueError("Invalid candidate")
        return value


class Submit(Dto):
    schemaVersion: Literal["lab-run-request-v1"]
    requestId: UUID
    challengeVersionId: UUID
    profileId: UUID
    candidate: Candidate


class Cancel(Dto):
    schemaVersion: Literal["lab-run-cancel-v1"]


class Ref(Dto):
    evidenceId: UUID
    sha256: Digest
    sizeBytes: int = Field(ge=1, le=1048576)


class QualificationPayload(Dto):
    schemaVersion: Literal["lab-native-qualification-v1"]
    qualificationId: UUID
    organisationId: UUID
    manifestDigest: Digest
    profileDigest: Digest
    executorArtifactDigest: Digest
    relayArtifactDigest: Digest
    evaluatorArtifactDigest: Digest
    isolationEnvironmentDigest: Digest
    isolationProfile: Literal["docker-runsc-separated-v1"]
    platform: Literal["linux-amd64"]
    executedAt: Instant
    expiresAt: Instant
    evidenceReferences: list[Ref] = Field(min_length=1, max_length=10)
    checks: dict[str, bool]

    @field_serializer("executedAt", "expiresAt")
    def times(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def checked(self):
        checks = {
            "realExecutor",
            "runscBothContainers",
            "separateEvaluator",
            "noNetwork",
            "noHostMounts",
            "nonRoot",
            "readOnlyRoot",
            "resourceLimits",
            "fixedLoopbackRelay",
            "maliciousCandidate",
            "cancellation",
            "cleanup",
            "hostCrashBounded",
            "independentScoring",
        }
        if (
            set(self.checks) != checks
            or any(v is not True for v in self.checks.values())
            or not 0 < (self.expiresAt - self.executedAt).total_seconds() <= 30 * 86400
            or len({r.evidenceId for r in self.evidenceReferences})
            != len(self.evidenceReferences)
        ):
            raise ValueError("Invalid native qualification")
        return self


class Envelope(Dto):
    schemaVersion: Literal["lab-qualification-envelope-v1"]
    keyId: str = Field(pattern=r"^[A-Za-z0-9._-]{1,80}$")
    algorithm: Literal["ed25519"]
    payload: QualificationPayload
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


class ImportQualification(Dto):
    schemaVersion: Literal["lab-execution-qualification-import-v1"]
    envelope: Envelope


class Revoke(Dto):
    schemaVersion: Literal["lab-execution-qualification-revoke-v1"]


class Connect(Dto):
    schemaVersion: Literal["lab-executor-connect-v1"]
    profileId: UUID
    manifestDigest: Digest


class Claim(Connect):
    # Deliberately narrows the inherited literal to this request kind.
    schemaVersion: Literal["lab-executor-claim-v1"]  # type: ignore[assignment]


class Fence(Dto):
    attemptId: UUID
    attemptNonce: UUID
    leaseToken: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Renew(Fence):
    schemaVersion: Literal["lab-executor-renew-v1"]


class Observation(Dto):
    caseId: str
    outcome: Literal["pass", "fail", "error", "not_run"]


class Execution(Dto):
    schemaVersion: Literal["lab-execution-receipt-v1"]
    runId: UUID
    attemptId: UUID
    attemptNonce: UUID
    challengeVersionId: UUID
    challengeManifestDigest: Digest
    candidateDigest: Digest
    profileDigest: Digest
    manifestDigest: Digest
    qualificationId: UUID
    startedAt: Instant
    completedAt: Instant
    outcome: Literal["completed", "incomplete"]
    observations: list[Observation] = Field(max_length=14)

    @field_serializer("startedAt", "completedAt")
    def times(self, value):
        return instant_text(value)

    @model_validator(mode="after")
    def checked(self):
        values = [o.model_dump() for o in self.observations]
        core.score_cases(values)
        if [o.caseId for o in self.observations] != sorted(
            o.caseId for o in self.observations
        ) or not 0 <= (self.completedAt - self.startedAt).total_seconds() <= 610:
            raise ValueError("Invalid execution observations")
        return self


class Report(Fence):
    schemaVersion: Literal["lab-executor-report-v1"]
    execution: Execution


class Fail(Fence):
    schemaVersion: Literal["lab-executor-fail-v1"]
    errorCode: str

    @field_validator("errorCode")
    @classmethod
    def fixed(cls, value):
        if value not in ERRORS:
            raise ValueError("Invalid error code")
        return value
