"""Strict projection: no arbitrary Docker payload or untyped metadata."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from repocheck_api.governance.policy_core import instant_text

from .schemas import HOST_PATTERN, MAX_SEQUENCE, Dto

MAX_INVENTORY_BYTES = 1024 * 1024
UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
DIGEST_PATTERN = r"^sha256:[a-f0-9]{64}$"
IDENTIFIER = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
TAG_PATTERN = r"^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,255}$"
REPO_DIGEST_PATTERN = r"^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,439}@sha256:[a-f0-9]{64}$"
type Gap = Literal[
    "docker_unavailable",
    "docker_api_incompatible",
    "inventory_budget_exceeded",
    "invalid_docker_metadata",
]
Name = Annotated[str, Field(pattern=IDENTIFIER)]
Tag = Annotated[str, Field(pattern=TAG_PATTERN)]
RepoDigest = Annotated[str, Field(pattern=REPO_DIGEST_PATTERN)]


class DockerFacts(Dto):
    apiVersion: Literal["1.44"]
    engineVersion: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$")


class ComposeFacts(Dto):
    project: Name | None
    service: Name | None


class PortFacts(Dto):
    containerPort: int = Field(strict=True, ge=1, le=65535)
    hostPort: int | None = Field(strict=True, ge=1, le=65535)
    hostIp: str | None = Field(max_length=45)
    protocol: Literal["tcp", "udp", "sctp"]

    @field_validator("hostIp")
    @classmethod
    def ip(cls, value: str | None) -> str | None:
        if value is not None:
            if "%" in value or len(value) > 45:
                raise ValueError("Scoped or overlong address")
            if ipaddress.ip_address(value).compressed != value:
                raise ValueError("Noncanonical address")
        return value


class WorkloadFacts(Dto):
    containerId: str = Field(pattern=r"^[a-f0-9]{64}$")
    name: Name
    imageConfigDigest: str = Field(pattern=DIGEST_PATTERN)
    state: Literal[
        "created",
        "restarting",
        "running",
        "removing",
        "paused",
        "exited",
        "dead",
        "unknown",
    ]
    createdAt: AwareDatetime | None
    ports: list[PortFacts] = Field(max_length=64)
    compose: ComposeFacts
    networkNames: list[Name] = Field(max_length=32)

    @field_validator("createdAt")
    @classmethod
    def created(cls, value: datetime | None):
        return None if value is None else value.astimezone(UTC)

    @field_serializer("createdAt")
    def serialize_created(self, value: datetime | None):
        return None if value is None else instant_text(value)

    @model_validator(mode="after")
    def unique(self):
        if self.networkNames != sorted(set(self.networkNames)):
            raise ValueError("Noncanonical networks")
        keys = [
            (item.containerPort, item.protocol, item.hostIp or "", item.hostPort or 0)
            for item in self.ports
        ]
        if keys != sorted(set(keys)):
            raise ValueError("Noncanonical ports")
        return self


class ImageFacts(Dto):
    configDigest: str = Field(pattern=DIGEST_PATTERN)
    repoTags: list[Tag] = Field(max_length=32)
    repoDigests: list[RepoDigest] = Field(max_length=32)
    createdAt: AwareDatetime | None

    @field_validator("createdAt")
    @classmethod
    def created(cls, value: datetime | None):
        return None if value is None else value.astimezone(UTC)

    @field_serializer("createdAt")
    def serialize_created(self, value: datetime | None):
        return None if value is None else instant_text(value)

    @model_validator(mode="after")
    def unique(self):
        if self.repoTags != sorted(set(self.repoTags)) or self.repoDigests != sorted(
            set(self.repoDigests)
        ):
            raise ValueError("Noncanonical references")
        return self


class InventoryBody(Dto):
    schemaVersion: Literal["collector-inventory-v1"]
    snapshotId: str = Field(pattern=UUID_PATTERN)
    hostIdentity: str = Field(pattern=HOST_PATTERN)
    credentialGeneration: str = Field(pattern=UUID_PATTERN)
    sequence: int = Field(strict=True, ge=1, le=MAX_SEQUENCE)
    collectionStartedAt: AwareDatetime
    observedAt: AwareDatetime
    complete: bool = Field(strict=True)
    gaps: list[Gap] = Field(max_length=4)
    docker: DockerFacts | None
    workloads: list[WorkloadFacts] = Field(max_length=512)
    images: list[ImageFacts] = Field(max_length=1024)

    @field_validator("collectionStartedAt", "observedAt")
    @classmethod
    def instant(cls, value: datetime):
        return value.astimezone(UTC)

    @field_serializer("collectionStartedAt", "observedAt")
    def serialize_instant(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.collectionStartedAt > self.observedAt
            or (self.observedAt - self.collectionStartedAt).total_seconds() > 300
        ):
            raise ValueError("Invalid collection window")
        containers = [item.containerId for item in self.workloads]
        images = [item.configDigest for item in self.images]
        if (
            containers != sorted(set(containers))
            or images != sorted(set(images))
            or self.gaps != sorted(set(self.gaps))
        ):
            raise ValueError("Noncanonical identities")
        if self.complete and (
            self.gaps
            or self.docker is None
            or any(item.imageConfigDigest not in images for item in self.workloads)
        ):
            raise ValueError("Incomplete complete snapshot")
        if not self.complete and not self.gaps:
            raise ValueError("Partial snapshot needs a gap")
        return self


class InventorySummary(Dto):
    snapshotId: str
    credentialGeneration: str
    sequence: int
    receivedAt: str
    collectionStartedAt: str
    observedAt: str
    complete: bool
    gaps: list[Gap]
    manifestDigest: str
    workloadCount: int
    imageCount: int
    eventCount: int


class EnrollmentInventory(Dto):
    schemaVersion: Literal["collector-enrollment-inventory-v1"]
    enrollmentId: str
    hostIdentity: str
    state: Literal["unavailable", "superseded", "not_enabled", "current"]
    collectorId: str | None
    lastAttempt: InventorySummary | None
    lastComplete: InventorySummary | None


class InventoryAck(Dto):
    schemaVersion: Literal["collector-inventory-ack-v1"]
    collectorId: str
    snapshotId: str
    credentialGeneration: str
    sequence: int
    manifestDigest: str
    receivedAt: str
    applied: bool
    workloadCount: int
    imageCount: int
    eventCount: int


class InventoryStatus(Dto):
    schemaVersion: Literal["collector-inventory-status-v1"]
    collectorId: str
    hostIdentity: str
    inventoryProfile: Literal["docker-list-v1"] | None
    assessedAt: str
    freshness: Literal["never_received", "fresh", "stale"]
    lastAttempt: InventorySummary | None
    lastComplete: InventorySummary | None


class InventoryList(Dto):
    schemaVersion: Literal["collector-inventory-list-v1"]
    collectorId: str
    hostIdentity: str
    items: list[InventorySummary]
    nextOffset: int | None


class InventoryDetail(Dto):
    schemaVersion: Literal["collector-inventory-snapshot-v1"]
    collectorId: str
    hostIdentity: str
    snapshot: InventorySummary
    manifest: InventoryBody


class WorkloadList(Dto):
    schemaVersion: Literal["runtime-workload-list-v1"]
    collectorId: str
    hostIdentity: str
    snapshotId: str | None
    observedAt: str | None
    receivedAt: str | None
    items: list[WorkloadFacts]
    nextOffset: int | None


class ImageList(Dto):
    schemaVersion: Literal["runtime-image-list-v1"]
    collectorId: str
    hostIdentity: str
    snapshotId: str | None
    observedAt: str | None
    receivedAt: str | None
    items: list[ImageFacts]
    nextOffset: int | None


class InventoryEvent(Dto):
    eventId: str
    snapshotId: str
    snapshotManifestDigest: str
    previousSnapshotId: str | None
    previousSnapshotManifestDigest: str | None
    kind: Literal[
        "workload_appeared",
        "workload_disappeared",
        "workload_changed",
        "image_appeared",
        "image_disappeared",
        "image_changed",
    ]
    subjectId: str
    occurredAt: str


class InventoryEvents(Dto):
    schemaVersion: Literal["collector-inventory-event-list-v1"]
    collectorId: str
    hostIdentity: str
    items: list[InventoryEvent]
    nextOffset: int | None
