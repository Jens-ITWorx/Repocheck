"""Strict B01 challenge contracts; no provider, executor or agent score input."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import core


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
UUID = Annotated[
    str,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]


class SourceFile(Dto):
    path: str = Field(min_length=1, max_length=512)
    contentUTF8: str = Field(max_length=core.MAX_FILE_BYTES)

    @field_validator("path")
    @classmethod
    def path_valid(cls, value):
        return core.source_path(value)


class SourceBundle(Dto):
    files: list[SourceFile] = Field(min_length=1, max_length=core.MAX_FILES)

    @model_validator(mode="after")
    def valid(self):
        core.source_projection(self.model_dump())
        return self


class Suite(Dto):
    suiteId: Literal[
        "python-http-upload-functional-v1", "python-http-upload-security-v1"
    ]
    version: int = Field(ge=1, le=1)
    digest: Digest
    caseIds: list[str] = Field(min_length=1, max_length=20)


class Limits(Dto):
    maximumSourceBytes: int
    maximumFiles: int
    maximumFileBytes: int
    maximumDepth: int
    maximumPathBytes: int
    maximumCandidateBytes: int
    maximumCandidateFiles: int
    timeoutSeconds: int
    maximumOutputBytes: int
    maximumArtifactBytes: int

    @model_validator(mode="after")
    def fixed(self):
        if self.model_dump() != core.LIMITS:
            raise ValueError("Unsupported limits")
        return self


class _DefinitionFields(Dto):
    challengeKey: Literal["python-http-upload-v1"]
    version: int = Field(ge=1, le=1000000)
    title: str = Field(min_length=1, max_length=120)
    task: str = Field(min_length=1, max_length=8192)
    allowedOutputPaths: list[Literal["app.py"]] = Field(min_length=1, max_length=1)
    functionalSuite: Suite
    securitySuite: Suite
    scoringVersion: Literal["lab-case-counts-v1"]
    limits: Limits
    expectedArtifacts: list[str] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def fixed(self):
        core.text(self.title)
        core.text(self.task, multiline=True)
        if (
            not self.title.strip()
            or not self.task.strip()
            or len(self.task.encode()) > 8192
        ):
            raise ValueError("Invalid challenge text")
        if (
            self.functionalSuite.model_dump() != core.suite("functional")
            or self.securitySuite.model_dump() != core.suite("security")
            or self.expectedArtifacts != core.ARTIFACTS
        ):
            raise ValueError("Unsupported evaluation contract")
        return self


class Definition(_DefinitionFields):
    schemaVersion: Literal["lab-challenge-definition-v1"]


class Registration(Dto):
    schemaVersion: Literal["lab-challenge-register-v1"]
    definition: Definition
    sourceBundle: SourceBundle


class Withdraw(Dto):
    schemaVersion: Literal["lab-challenge-withdraw-v1"]


class FileMetadata(Dto):
    path: str
    bytes: int = Field(ge=0, le=core.MAX_FILE_BYTES)
    sha256: Digest


class EvidenceRef(Dto):
    evidenceId: UUID
    sha256: Digest
    sizeBytes: int = Field(ge=1, le=core.MAX_SOURCE_BYTES)
    evidenceClass: Literal["export"]


class Manifest(_DefinitionFields):
    # Keep one validated definition shape, with a distinct retained envelope.
    schemaVersion: Literal["lab-challenge-manifest-v1"]
    startingTreeDigest: Digest
    sourceEvidenceRef: EvidenceRef
    sourceFiles: list[FileMetadata] = Field(min_length=1, max_length=core.MAX_FILES)
    sourceFileCount: int = Field(ge=1, le=core.MAX_FILES)
    sourceBytes: int = Field(ge=0, le=core.MAX_SOURCE_BYTES)


class Readiness(Dto):
    status: Literal["unqualified"]
    reason: Literal["LAB_EXECUTOR_UNQUALIFIED"]


class ActorRef(Dto):
    actorType: Literal["user"]
    actorId: UUID


class Challenge(Dto):
    schemaVersion: Literal["lab-challenge-v1"]
    challengeVersionId: UUID
    organisationId: UUID
    registeredAt: str
    registeredBy: ActorRef
    withdrawnAt: str | None
    manifestDigest: Digest
    manifest: Manifest
    readiness: Readiness


class Summary(Dto):
    challengeVersionId: UUID
    challengeKey: Literal["python-http-upload-v1"]
    version: int
    title: str
    manifestDigest: Digest
    startingTreeDigest: Digest
    sourceFileCount: int
    sourceBytes: int
    functionalCaseCount: int
    securityCaseCount: int
    registeredAt: str
    withdrawnAt: str | None
    readiness: Readiness


class ChallengeList(Dto):
    schemaVersion: Literal["lab-challenge-list-v1"]
    items: list[Summary] = Field(max_length=100)
    nextOffset: int | None
