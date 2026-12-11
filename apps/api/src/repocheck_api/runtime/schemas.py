from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, RootModel, field_validator

HOST_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
MAX_SEQUENCE = 9007199254740991


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollmentBody(Dto):
    schemaVersion: Literal["collector-enrollment-request-v1"]
    displayName: str = Field(min_length=1, max_length=120)
    hostIdentity: str = Field(pattern=HOST_PATTERN)

    @field_validator("displayName")
    @classmethod
    def display(cls, value: str) -> str:
        if (
            value != value.strip()
            or not value
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
        ):
            raise ValueError("Invalid display name")
        return value


class HeartbeatFacts(Dto):
    hostIdentity: str = Field(pattern=HOST_PATTERN)
    collectorVersion: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$")
    protocolVersion: int = Field(strict=True, ge=1, le=999)
    capabilities: list[Literal["heartbeat"]] = Field(min_length=1, max_length=1)


class EnrollBody(HeartbeatFacts):
    schemaVersion: Literal["collector-enroll-v1"]
    enrollmentToken: str = Field(pattern=r"^vwce_[A-Za-z0-9_-]{43}$")


class EnrollmentBodyV2(Dto):
    schemaVersion: Literal["collector-enrollment-request-v2"]
    displayName: str = Field(min_length=1, max_length=120)
    hostIdentity: str = Field(pattern=HOST_PATTERN)
    inventoryProfile: Literal["docker-list-v1"]

    @field_validator("displayName")
    @classmethod
    def display(cls, value: str) -> str:
        return EnrollmentBody.display(value)


class EnrollBodyV2(HeartbeatFacts):
    schemaVersion: Literal["collector-enroll-v2"]
    enrollmentToken: str = Field(pattern=r"^vwce_[A-Za-z0-9_-]{43}$")
    inventoryProfile: Literal["docker-list-v1"]


class EnrollmentRequest(RootModel[EnrollmentBody | EnrollmentBodyV2]):
    pass


class EnrollRequest(RootModel[EnrollBody | EnrollBodyV2]):
    pass


class HeartbeatBody(HeartbeatFacts):
    schemaVersion: Literal["collector-heartbeat-v1"]
    sequence: int = Field(strict=True, ge=1, le=MAX_SEQUENCE)


class RevokeBody(Dto):
    schemaVersion: Literal["collector-revoke-v1"]


class CollectorResponse(Dto):
    schemaVersion: Literal["collector-v1"]
    collectorId: str
    displayName: str
    hostIdentity: str
    collectorVersion: str
    protocolVersion: int
    capabilities: list[Literal["heartbeat"]]
    status: Literal["healthy", "stale", "offline", "incompatible", "revoked"]
    lastSeenAt: str | None
    lastSequence: int
    createdAt: str
    revokedAt: str | None
    assessedAt: str
    heartbeatIntervalSeconds: Literal[60]
    staleAfterSeconds: Literal[180]
    offlineAfterSeconds: Literal[900]
    inventoryProfile: Literal["docker-list-v1"] | None


class CollectorListResponse(Dto):
    schemaVersion: Literal["collector-list-v1"]
    assessedAt: str
    items: list[CollectorResponse]
    nextOffset: int | None


class EnrollmentResponse(Dto):
    schemaVersion: Literal["collector-enrollment-v1"]
    enrollmentId: str
    hostIdentity: str
    displayName: str
    enrollmentToken: str
    expiresAt: str


class EnrollmentStatus(Dto):
    schemaVersion: Literal["collector-enrollment-status-v1"]
    enrollmentId: str
    hostIdentity: str
    expiresAt: str
    state: Literal["pending", "exchanged", "cancelled", "expired"]


class EnrollmentHeartbeat(Dto):
    schemaVersion: Literal["collector-enrollment-heartbeat-v1"]
    enrollmentId: str
    hostIdentity: str
    state: Literal["unavailable", "superseded", "current"]
    collector: CollectorResponse | None


class CancelEnrollmentBody(Dto):
    schemaVersion: Literal["collector-enrollment-cancel-v1"]


class EnrolledResponse(Dto):
    schemaVersion: Literal["collector-enrolled-v1"]
    collectorId: str
    hostIdentity: str
    credential: str
    protocolVersion: Literal[1]
    heartbeatIntervalSeconds: Literal[60]
    nextSequence: Literal[1]


class EnrollmentResponseV2(Dto):
    schemaVersion: Literal["collector-enrollment-v2"]
    enrollmentId: str
    hostIdentity: str
    displayName: str
    enrollmentToken: str
    expiresAt: str
    inventoryProfile: Literal["docker-list-v1"]


class EnrolledResponseV2(Dto):
    schemaVersion: Literal["collector-enrolled-v2"]
    collectorId: str
    hostIdentity: str
    credential: str
    credentialGeneration: str
    inventoryProfile: Literal["docker-list-v1"]
    protocolVersion: Literal[1]
    heartbeatIntervalSeconds: Literal[60]
    inventoryIntervalSeconds: Literal[300]
    nextSequence: Literal[1]
    nextInventorySequence: Literal[1]
