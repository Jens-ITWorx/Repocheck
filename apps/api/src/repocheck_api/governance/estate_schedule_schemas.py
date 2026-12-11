"""Human schedule administration; worker leases are never public capabilities."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ScheduleRequest(Dto):
    schemaVersion: Literal["estate-schedule-request-v1"]
    expectedRevision: int = Field(ge=0)
    enabled: bool
    intervalSeconds: int = Field(ge=3600, le=604800)


class UpdatedBy(Dto):
    actorType: Literal["user"]
    actorId: str


class Schedule(Dto):
    schemaVersion: Literal["estate-schedule-v1"]
    collectorId: str
    scheduleId: str | None
    revision: int
    enabled: bool
    intervalSeconds: int
    nextDueAt: str | None
    updatedAt: str | None
    updatedBy: UpdatedBy | None


class Policy(Dto):
    policyVersionId: str
    kind: Literal["estate"]
    version: str
    definitionDigest: str


class Job(Dto):
    schemaVersion: Literal["estate-job-v1"]
    jobId: str
    collectorId: str
    scheduleId: str
    scheduleRevision: int
    scheduledFor: str
    enqueuedAt: str
    policy: Policy
    activationSequence: int
    status: Literal["queued", "leased", "completed", "failed", "cancelled"]
    attemptCount: int = Field(ge=0, le=3)
    evaluationId: str | None
    startedAt: str | None
    finishedAt: str | None
    errorCode: (
        Literal[
            "ESTATE_JOB_RETRY_EXHAUSTED",
            "ESTATE_JOB_INTEGRITY_ERROR",
            "ESTATE_JOB_INPUT_UNAVAILABLE",
            "ESTATE_JOB_CANCELLED",
        ]
        | None
    )
    workerId: str | None


class JobList(Dto):
    schemaVersion: Literal["estate-job-list-v1"]
    collectorId: str
    items: list[Job] = Field(max_length=100)
    nextOffset: int | None
