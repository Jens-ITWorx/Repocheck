"""Strict versioned operator SLA definitions and pure UTC deadline projection."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import cast
from uuid import UUID

BANDS = ("low", "moderate", "high", "severe", "immediate")
QUEUE_RISK_BANDS = (*BANDS, "not_evaluated")
CRITICALITIES = ("low", "normal", "high", "critical")
QUEUE_STATUSES = (
    "on_track",
    "due",
    "overdue",
    "not_configured",
    "not_evaluated",
    "unscoped",
)
_VERSION = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_ERRORS = {
    "SLA_INVALID_QUERY": (400, "The SLA query is invalid."),
    "SLA_NOT_FOUND": (404, "The requested SLA resource was not found."),
    "SLA_CONFLICT": (409, "The SLA policy version conflicts with retained data."),
    "SLA_INTEGRITY_ERROR": (500, "Stored SLA data could not be verified."),
}


class SlaError(Exception):
    """Only fixed safe codes/messages cross the domain/HTTP boundary."""

    def __init__(self, code: str = "SLA_INVALID_QUERY") -> None:
        if code not in _ERRORS:
            raise ValueError("SlaError requires a recognized code.")
        self.code = code
        self.status_code, self.message = _ERRORS[code]
        super().__init__(self.message)


def _uuid(value: object, *, code: str = "SLA_INVALID_QUERY") -> str:
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError
        return value
    except ValueError, TypeError, AttributeError:
        raise SlaError(code) from None


def _time(
    value: object, *, stored: bool = False, code: str = "SLA_INTEGRITY_ERROR"
) -> datetime:
    if type(value) is not datetime:
        raise SlaError(code)
    try:
        if value.tzinfo is None or value.utcoffset() is None:
            if not stored:
                raise SlaError(code)
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    except ValueError, OverflowError:
        raise SlaError(code) from None


def _text(value: datetime) -> str:
    return (
        _time(value, stored=True)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True, slots=True)
class SlaPolicyDefinition:
    version: str
    criticality: str
    band_days: Mapping[str, int]

    def __post_init__(self) -> None:
        if (
            type(self.version) is not str
            or not _VERSION.fullmatch(self.version)
            or type(self.criticality) is not str
            or self.criticality not in CRITICALITIES
            or type(self.band_days) not in (dict, MappingProxyType)
            or set(self.band_days) != set(BANDS)
            or any(
                type(value) is not int or not 1 <= value <= 3650
                for value in self.band_days.values()
            )
        ):
            raise SlaError()
        object.__setattr__(self, "band_days", MappingProxyType(dict(self.band_days)))

    @classmethod
    def from_dict(cls, value: object) -> SlaPolicyDefinition:
        if type(value) is not dict or set(value) != {
            "schemaVersion",
            "version",
            "criticality",
            "bandDays",
        }:
            raise SlaError()
        if (
            value["schemaVersion"] != "sla-policy-v1"
            or type(value["bandDays"]) is not dict
        ):
            raise SlaError()
        return cls(
            cast(str, value["version"]),
            cast(str, value["criticality"]),
            cast(dict[str, int], value["bandDays"]),
        )

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "schemaVersion": "sla-policy-v1",
            "version": self.version,
            "criticality": self.criticality,
            "bandDays": dict(self.band_days),
        }

    @property
    def content_digest(self) -> str:
        return hashlib.sha256(
            json.dumps(
                self.as_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()


def project_deadline(
    *,
    first_seen_at: datetime,
    assessed_at: datetime,
    operational_state: str,
    scoped: bool,
    policy: SlaPolicyDefinition | None,
    risk_band: str | None,
) -> tuple[int, datetime | None, str]:
    """Project a deadline without altering risk, lifecycle or retained evidence."""
    first_seen = _time(first_seen_at)
    assessed = _time(assessed_at)
    if (
        type(operational_state) is not str
        or operational_state not in ("active", "resolved", "untracked", "historical")
        or type(scoped) is not bool
        or (risk_band is not None and risk_band not in BANDS)
        or (policy is not None and type(policy) is not SlaPolicyDefinition)
    ):
        raise SlaError("SLA_INTEGRITY_ERROR")
    age = max(0, (assessed - first_seen) // timedelta(seconds=1))
    if operational_state != "active":
        return age, None, "inactive"
    if not scoped:
        return age, None, "unscoped"
    if policy is None:
        return age, None, "not_configured"
    if risk_band is None:
        return age, None, "not_evaluated"
    try:
        policy.__post_init__()
        deadline = first_seen + timedelta(days=policy.band_days[risk_band])
        # Comparing a difference avoids overflow near datetime.max.
        status = (
            "overdue"
            if assessed >= deadline
            else "due"
            if deadline - assessed <= timedelta(hours=24)
            else "on_track"
        )
        return age, deadline, status
    except OverflowError, ValueError, KeyError, SlaError:
        raise SlaError("SLA_INTEGRITY_ERROR") from None
