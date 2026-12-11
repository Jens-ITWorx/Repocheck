"""Immutable canonical projections of untrusted threat intelligence."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, DecimalException
from typing import cast

KEV_MAX_BYTES = 8 * 1024 * 1024
EPSS_MAX_BYTES = 1024 * 1024
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_DECIMAL = re.compile(r"(?:0|1)(?:\.[0-9]{1,18})?\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|\+00:00)\Z"
)


class IntelligenceError(ValueError):
    """A stable safe error that never reflects provider payloads or URLs."""

    def __init__(self) -> None:
        super().__init__("Threat intelligence input is invalid or unavailable.")


def canonical_cve(value: object) -> str:
    if not isinstance(value, str) or len(value) > 32 or not _CVE.fullmatch(value):
        raise IntelligenceError()
    return value


def _utc(value: object) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise IntelligenceError()
    if value.utcoffset() != timedelta(0):
        raise IntelligenceError()
    return value.astimezone(UTC)


def _decimal(value: object) -> str:
    if not isinstance(value, str) or not _DECIMAL.fullmatch(value):
        raise IntelligenceError()
    number = Decimal(value)
    if number > 1:
        raise IntelligenceError()
    return format(number, "f").rstrip("0").rstrip(".") if "." in value else value


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise IntelligenceError()
    return cast(dict[str, object], value)


def _version(value: object) -> str:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise IntelligenceError()
    return value


def _date(value: object) -> datetime:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise IntelligenceError()
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        raise IntelligenceError() from None


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 32 or not _TIMESTAMP.fullmatch(value):
        raise IntelligenceError()
    try:
        return _utc(datetime.fromisoformat(value))
    except ValueError:
        raise IntelligenceError() from None


def _requested(value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple) or not 1 <= len(value) <= 100:
        raise IntelligenceError()
    result = tuple(canonical_cve(item) for item in value)
    if len(set(result)) != len(result) or len(",".join(result)) > 2000:
        raise IntelligenceError()
    return tuple(sorted(result))


@dataclass(frozen=True)
class IntelRecord:
    cve_id: str
    known_exploited: bool | None = None
    epss: str | None = None
    percentile: str | None = None

    def __post_init__(self) -> None:
        canonical_cve(self.cve_id)
        if self.known_exploited is not None and type(self.known_exploited) is not bool:
            raise IntelligenceError()
        for value in (self.epss, self.percentile):
            if value is not None and _decimal(value) != value:
                raise IntelligenceError()

    def as_dict(self) -> dict[str, object]:
        return {
            "cveId": self.cve_id,
            "knownExploited": self.known_exploited,
            "epss": self.epss,
            "percentile": self.percentile,
        }


@dataclass(frozen=True)
class IntelFeed:
    provider: str
    source_time: datetime
    source_version: str
    raw_digest: str
    records: tuple[IntelRecord, ...]
    requested_cves: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.provider not in ("cisa-kev", "first-epss"):
            raise IntelligenceError()
        _utc(self.source_time)
        _version(self.source_version)
        if not isinstance(self.raw_digest, str) or not _HEX.fullmatch(self.raw_digest):
            raise IntelligenceError()
        maximum = 10000 if self.provider == "cisa-kev" else 100
        if not isinstance(self.records, tuple) or not 1 <= len(self.records) <= maximum:
            raise IntelligenceError()
        if not all(isinstance(record, IntelRecord) for record in self.records):
            raise IntelligenceError()
        ids = tuple(record.cve_id for record in self.records)
        if ids != tuple(sorted(set(ids))):
            raise IntelligenceError()
        if self.provider == "cisa-kev":
            if self.requested_cves != () or any(
                record.known_exploited is not True
                or record.epss is not None
                or record.percentile is not None
                for record in self.records
            ):
                raise IntelligenceError()
        elif (
            _requested(self.requested_cves) != self.requested_cves
            or not set(ids).issubset(self.requested_cves)
            or any(
                record.known_exploited is not None
                or record.epss is None
                or record.percentile is None
                for record in self.records
            )
        ):
            raise IntelligenceError()

    def as_dict(self) -> dict[str, object]:
        return {
            "schemaVersion": "intel-feed-v1",
            "provider": self.provider,
            "sourceTime": self.source_time.isoformat().replace("+00:00", "Z"),
            "sourceVersion": self.source_version,
            "rawDigest": self.raw_digest,
            "records": [record.as_dict() for record in self.records],
            "requestedCves": list(self.requested_cves),
        }

    @property
    def content_digest(self) -> str:
        return hashlib.sha256(
            json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    @classmethod
    def from_dict(cls, value: object) -> IntelFeed:
        data = _object(value)
        if (
            set(data)
            != {
                "schemaVersion",
                "provider",
                "sourceTime",
                "sourceVersion",
                "rawDigest",
                "records",
                "requestedCves",
            }
            or data["schemaVersion"] != "intel-feed-v1"
        ):
            raise IntelligenceError()
        records = data["records"]
        requested = data["requestedCves"]
        if not isinstance(records, list) or len(records) > 10000:
            raise IntelligenceError()
        if not isinstance(requested, list) or len(requested) > 100:
            raise IntelligenceError()
        projected: list[IntelRecord] = []
        for item in records:
            record = _object(item)
            if set(record) != {"cveId", "knownExploited", "epss", "percentile"}:
                raise IntelligenceError()
            projected.append(
                IntelRecord(
                    cve_id=canonical_cve(record["cveId"]),
                    known_exploited=cast(bool | None, record["knownExploited"]),
                    epss=cast(str | None, record["epss"]),
                    percentile=cast(str | None, record["percentile"]),
                )
            )
        return cls(
            provider=cast(str, data["provider"]),
            source_time=_timestamp(data["sourceTime"]),
            source_version=_version(data["sourceVersion"]),
            raw_digest=cast(str, data["rawDigest"]),
            records=tuple(projected),
            requested_cves=tuple(canonical_cve(item) for item in requested),
        )


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise IntelligenceError()
        result[key] = value
    return result


def _nonfinite(value: str) -> object:
    raise IntelligenceError()


def _float(value: str) -> Decimal:
    if len(value) > 64:
        raise IntelligenceError()
    number = Decimal(value)
    if not number.is_finite() or abs(number.adjusted()) > 1000:
        raise IntelligenceError()
    return number


def _json(data: bytes, maximum: int) -> dict[str, object]:
    if not isinstance(data, bytes) or not 1 <= len(data) <= maximum:
        raise IntelligenceError()
    # Bound nesting before handing even ignored provider fields to the JSON parser.
    depth = 0
    quoted = escaped = False
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > 16:
                raise IntelligenceError()
        elif byte in (93, 125):
            depth -= 1
    try:
        return _object(
            json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_pairs,
                parse_constant=_nonfinite,
                parse_float=_float,
            )
        )
    except ValueError, UnicodeError, RecursionError, DecimalException:
        raise IntelligenceError() from None


def _source_time(source: datetime, fetched_at: datetime) -> datetime:
    if source - _utc(fetched_at) > timedelta(minutes=5):
        raise IntelligenceError()
    return source


def parse_kev(data: bytes, *, fetched_at: datetime) -> IntelFeed:
    payload = _json(data, KEV_MAX_BYTES)
    source = _source_time(_timestamp(payload.get("dateReleased")), fetched_at)
    version = _version(payload.get("catalogVersion"))
    entries = payload.get("vulnerabilities")
    count = payload.get("count")
    if (
        not isinstance(entries, list)
        or not 1 <= len(entries) <= 10000
        or type(count) is not int
        or count != len(entries)
    ):
        raise IntelligenceError()
    records: list[IntelRecord] = []
    for value in entries:
        entry = _object(value)
        if _date(entry.get("dateAdded")).date() > source.date():
            raise IntelligenceError()
        records.append(IntelRecord(canonical_cve(entry.get("cveID")), True))
    return IntelFeed(
        "cisa-kev",
        source,
        version,
        hashlib.sha256(data).hexdigest(),
        tuple(sorted(records, key=lambda record: record.cve_id)),
    )


def parse_epss(
    data: bytes,
    *,
    requested_cves: tuple[str, ...],
    fetched_at: datetime,
) -> IntelFeed:
    requested = _requested(requested_cves)
    payload = _json(data, EPSS_MAX_BYTES)
    entries = payload.get("data")
    if (
        payload.get("status") != "OK"
        or type(payload.get("status-code")) is not int
        or payload["status-code"] != 200
        or payload.get("version") != "1.0"
        or type(payload.get("offset")) is not int
        or payload["offset"] != 0
        or type(payload.get("limit")) is not int
        or not 1 <= cast(int, payload["limit"]) <= 100
        or not isinstance(entries, list)
        or not 1 <= len(entries) <= 100
        or type(payload.get("total")) is not int
        or payload["total"] != len(entries)
        or cast(int, payload["limit"]) < len(entries)
    ):
        raise IntelligenceError()
    records: list[IntelRecord] = []
    dates: set[datetime] = set()
    for value in entries:
        entry = _object(value)
        dates.add(_source_time(_date(entry.get("date")), fetched_at))
        records.append(
            IntelRecord(
                canonical_cve(entry.get("cve")),
                epss=_decimal(entry.get("epss")),
                percentile=_decimal(entry.get("percentile")),
            )
        )
    if len(dates) != 1:
        raise IntelligenceError()
    return IntelFeed(
        "first-epss",
        next(iter(dates)),
        "1.0",
        hashlib.sha256(data).hexdigest(),
        tuple(sorted(records, key=lambda record: record.cve_id)),
        requested,
    )
