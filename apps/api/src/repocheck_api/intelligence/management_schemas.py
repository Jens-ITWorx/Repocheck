"""Fixed-provider administration; no endpoint, secret or refresh-result input."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .core import canonical_cve

Identifier = Annotated[
    str,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
Instant = Annotated[
    str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
]
Provider = Literal["cisa-kev", "first-epss"]


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


def checked_cves(values: list[str]) -> list[str]:
    checked = [canonical_cve(value) for value in values]
    if checked != sorted(set(checked)) or len(",".join(checked)) > 2000:
        raise ValueError("CVE selection must be sorted, unique and bounded")
    return checked


class ConfigurationRequest(_Dto):
    schemaVersion: Literal["intelligence-configuration-request-v1"]
    expectedRevision: int = Field(ge=0, le=9007199254740990)
    enabled: bool
    requestedCves: list[str] = Field(max_length=100)

    @field_validator("requestedCves")
    @classmethod
    def cves(cls, values: list[str]) -> list[str]:
        return checked_cves(values)


class UpdatedBy(_Dto):
    actorType: Literal["user"]
    actorId: Identifier


class ProviderConfiguration(_Dto):
    provider: Provider
    revision: int = Field(ge=0, le=9007199254740991)
    enabled: bool
    requestedCves: list[str] = Field(max_length=100)
    updatedAt: Instant | None
    updatedBy: UpdatedBy | None
    lastSuccessfulRefreshAt: Instant | None
    nextAttemptAt: Instant | None
    refreshInProgress: bool
    snapshotId: Identifier | None
    lastErrorCode: Literal["INTELLIGENCE_PROVIDER_UNAVAILABLE"] | None

    @field_validator("requestedCves")
    @classmethod
    def cves(cls, values: list[str]) -> list[str]:
        return checked_cves(values)

    @field_validator("updatedAt", "lastSuccessfulRefreshAt", "nextAttemptAt")
    @classmethod
    def valid_instant(cls, value: str | None) -> str | None:
        if value is not None:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value

    @model_validator(mode="after")
    def coherent_configuration(self) -> ProviderConfiguration:
        if self.revision == 0:
            if (
                self.enabled
                or self.requestedCves
                or self.updatedAt is not None
                or self.updatedBy is not None
            ):
                raise ValueError("An unconfigured provider must remain disabled")
        elif self.updatedAt is None or self.updatedBy is None:
            raise ValueError("Provider changes require human attribution")
        if self.provider == "cisa-kev" and self.requestedCves:
            raise ValueError("KEV uses its fixed catalog")
        if self.provider == "first-epss" and self.enabled and not self.requestedCves:
            raise ValueError("EPSS requires an explicit CVE selection")
        return self


class IntelligenceManagementResponse(_Dto):
    schemaVersion: Literal["intelligence-management-v1"]
    organisationId: Identifier
    dispatchAvailable: bool
    providers: list[ProviderConfiguration] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def exact_providers(self) -> IntelligenceManagementResponse:
        if [item.provider for item in self.providers] != ["cisa-kev", "first-epss"]:
            raise ValueError("Provider management requires the two fixed providers")
        return self


class ProviderSnapshotResponse(_Dto):
    schemaVersion: Literal["intelligence-provider-snapshot-v1"]
    organisationId: Identifier
    provider: Provider
    snapshotId: Identifier
    contentDigest: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    sourceTime: Instant
    fetchedAt: Instant
    asOf: Instant
    status: Literal["fresh", "stale"]
