"""Golden and adversarial checks for retained intelligence projections."""

import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from repocheck_api.intelligence.core import (
    EPSS_MAX_BYTES,
    KEV_MAX_BYTES,
    IntelFeed,
    IntelligenceError,
    IntelRecord,
    canonical_cve,
    parse_epss,
    parse_kev,
)

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2026-1234"
OTHER = "CVE-2026-5678"


def kev_payload() -> dict[str, object]:
    return {
        "catalogVersion": "2026.10.14",
        "dateReleased": "2026-10-14T00:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": CVE,
                "dateAdded": "2020-01-01",
                "notes": "untrusted private description must not be retained",
            }
        ],
    }


def epss_payload() -> dict[str, object]:
    return {
        "status": "OK",
        "status-code": 200,
        "version": "1.0",
        "total": 1,
        "offset": 0,
        "limit": 100,
        "data": [
            {
                "cve": CVE,
                "epss": "0.050000",
                "percentile": "0.9000",
                "date": "2026-10-14",
            }
        ],
    }


def encode(payload: object) -> bytes:
    return json.dumps(payload).encode()


def test_kev_projection_source_provenance_and_stable_replay() -> None:
    data = encode(kev_payload())
    feed = parse_kev(data, fetched_at=NOW)
    assert feed.records == (IntelRecord(CVE, True),)
    assert feed.source_time == datetime(2026, 10, 14, tzinfo=UTC)
    assert feed.raw_digest == hashlib.sha256(data).hexdigest()
    assert "description" not in json.dumps(feed.as_dict())
    assert feed == IntelFeed.from_dict(feed.as_dict())
    assert (
        feed.content_digest
        == parse_kev(data, fetched_at=NOW + timedelta(days=1)).content_digest
    )
    assert (
        feed.content_digest
        == hashlib.sha256(
            json.dumps(feed.as_dict(), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )


def test_epss_missing_requested_cve_remains_unknown_and_decimals_exact() -> None:
    feed = parse_epss(
        encode(epss_payload()), requested_cves=(OTHER, CVE), fetched_at=NOW
    )
    assert feed.records == (IntelRecord(CVE, epss="0.05", percentile="0.9"),)
    assert feed.requested_cves == (CVE, OTHER)
    assert feed == IntelFeed.from_dict(feed.as_dict())
    assert feed.records[0].known_exploited is None


@pytest.mark.parametrize(
    "value",
    [
        None,
        42,
        "cve-2026-1234",
        "CVE-2026-123",
        "CVE-２０２６-1234",
        " CVE-2026-1234",
        "CVE-2026-1234\n",
        "CVE-2026-" + "1" * 20,
    ],
)
def test_cve_rejects_noncanonical_identifiers(value: object) -> None:
    with pytest.raises(IntelligenceError):
        canonical_cve(value)


@pytest.mark.parametrize(
    "data",
    [
        b'{"count":1,"count":2}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":-Infinity}',
        b'{"x":1e9999}',
        b'{"x":1e999999999999999999999999999999}',
        b"\xff",
        b"[]",
        b"null",
        b'{"x":' + b"[" * 17 + b"0" + b"]" * 17 + b"}",
        b'{"vulnerabilities":[{"cveID":"x","cveID":"y"}]}',
    ],
)
def test_json_rejections_have_safe_errors(data: bytes) -> None:
    with pytest.raises(
        IntelligenceError,
        match="^Threat intelligence input is invalid or unavailable\\.$",
    ):
        parse_kev(data, fetched_at=NOW)


@pytest.mark.parametrize(
    "key,value",
    [
        ("count", 0),
        ("count", True),
        ("count", "1"),
        ("count", 2),
        ("vulnerabilities", []),
        ("vulnerabilities", {}),
        ("catalogVersion", "secret/unsafe"),
        ("catalogVersion", "a" * 65),
        ("dateReleased", "2026-10-15T00:00:00Z"),
        ("dateReleased", "2026-10-14T00:00:00"),
        ("dateReleased", "2026-10-14T00:00:00+02:00"),
        ("dateReleased", "2026-W42-3T00:00:00Z"),
    ],
)
def test_kev_rejects_invalid_critical_envelope(key: str, value: object) -> None:
    payload = kev_payload()
    payload[key] = value
    with pytest.raises(IntelligenceError):
        parse_kev(encode(payload), fetched_at=NOW)


@pytest.mark.parametrize("date_added", ["2026-10-15", "2026-02-30", "2026-1-1", None])
def test_kev_rejects_invalid_entry_date(date_added: object) -> None:
    payload = kev_payload()
    payload["vulnerabilities"] = [{"cveID": CVE, "dateAdded": date_added}]
    with pytest.raises(IntelligenceError):
        parse_kev(encode(payload), fetched_at=NOW)


def test_kev_duplicate_and_count_bounds() -> None:
    payload = kev_payload()
    payload.update(
        count=2, vulnerabilities=[{"cveID": CVE, "dateAdded": "2026-10-14"}] * 2
    )
    with pytest.raises(IntelligenceError):
        parse_kev(encode(payload), fetched_at=NOW)
    payload.update(count=10001, vulnerabilities=[{}] * 10001)
    with pytest.raises(IntelligenceError):
        parse_kev(encode(payload), fetched_at=NOW)


@pytest.mark.parametrize(
    "key,value",
    [
        ("status", "ERROR"),
        ("status-code", "200"),
        ("status-code", 429),
        ("version", "2.0"),
        ("total", 2),
        ("total", True),
        ("offset", 1),
        ("offset", False),
        ("limit", 0),
        ("limit", 101),
        ("limit", "100"),
        ("data", []),
        ("data", {}),
    ],
)
def test_epss_rejects_partial_or_invalid_envelope(key: str, value: object) -> None:
    payload = epss_payload()
    payload[key] = value
    with pytest.raises(IntelligenceError):
        parse_epss(encode(payload), requested_cves=(CVE,), fetched_at=NOW)


@pytest.mark.parametrize(
    "value",
    ["-0.1", "1.1", "NaN", "Infinity", "1e-2", "0." + "1" * 19, "00.1", 0.2, None],
)
def test_epss_rejects_unbounded_or_inexact_decimal(value: object) -> None:
    payload = epss_payload()
    payload["data"] = [
        {"cve": CVE, "epss": value, "percentile": "0.9", "date": "2026-10-14"}
    ]
    with pytest.raises(IntelligenceError):
        parse_epss(encode(payload), requested_cves=(CVE,), fetched_at=NOW)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("0.00000", "0"),
        ("1.00000", "1"),
        ("0.000000000000000001", "0.000000000000000001"),
    ],
)
def test_epss_decimal_boundaries(value: str, expected: str) -> None:
    payload = epss_payload()
    payload["data"] = [
        {"cve": CVE, "epss": value, "percentile": "1", "date": "2026-10-14"}
    ]
    feed = parse_epss(encode(payload), requested_cves=(CVE,), fetched_at=NOW)
    assert feed.records[0].epss == expected


@pytest.mark.parametrize(
    "requested",
    [
        (),
        (CVE, CVE),
        (OTHER,),
        ("cve-2026-1234",),
        tuple(f"CVE-2026-{i:019}" for i in range(100)),
        tuple(f"CVE-2026-{i:04}" for i in range(101)),
    ],
)
def test_epss_query_bounds_and_response_membership(requested: tuple[str, ...]) -> None:
    with pytest.raises(IntelligenceError):
        parse_epss(encode(epss_payload()), requested_cves=requested, fetched_at=NOW)


@pytest.mark.parametrize(
    "second_cve,date",
    [(CVE, "2026-10-14"), (OTHER, "2026-10-13"), (OTHER, "2026-10-15")],
)
def test_epss_duplicate_and_inconsistent_source_dates(
    second_cve: str, date: str
) -> None:
    payload = epss_payload()
    payload.update(
        total=2,
        data=[
            {"cve": CVE, "epss": "0.5", "percentile": "1", "date": "2026-10-14"},
            {"cve": second_cve, "epss": "0.5", "percentile": "1", "date": date},
        ],
    )
    with pytest.raises(IntelligenceError):
        parse_epss(encode(payload), requested_cves=(CVE, OTHER), fetched_at=NOW)


def test_payload_byte_bounds_and_naive_fetch_time() -> None:
    with pytest.raises(IntelligenceError):
        parse_kev(b" " * (KEV_MAX_BYTES + 1), fetched_at=NOW)
    with pytest.raises(IntelligenceError):
        parse_epss(b" " * (EPSS_MAX_BYTES + 1), requested_cves=(CVE,), fetched_at=NOW)
    with pytest.raises(IntelligenceError):
        parse_kev(encode(kev_payload()), fetched_at=NOW.replace(tzinfo=None))


def test_future_source_clock_tolerance_boundary() -> None:
    payload = kev_payload()
    payload["dateReleased"] = "2026-10-14T12:05:00Z"
    assert parse_kev(encode(payload), fetched_at=NOW).source_time == NOW + timedelta(
        minutes=5
    )
    payload["dateReleased"] = "2026-10-14T12:05:01Z"
    with pytest.raises(IntelligenceError):
        parse_kev(encode(payload), fetched_at=NOW)


@pytest.mark.parametrize(
    "key,value",
    [
        ("schemaVersion", "intel-feed-v2"),
        ("provider", "malicious-provider"),
        ("rawDigest", "A" * 64),
        ("rawDigest", None),
        ("records", []),
        ("records", {}),
        ("requestedCves", [CVE]),
        ("unexpected", "secret"),
        ("sourceVersion", None),
        ("sourceTime", "yesterday"),
    ],
)
def test_canonical_snapshot_corruption(key: str, value: object) -> None:
    stored = parse_kev(encode(kev_payload()), fetched_at=NOW).as_dict()
    stored[key] = value
    with pytest.raises(IntelligenceError):
        IntelFeed.from_dict(stored)


def test_feed_rejects_forged_negative_or_cross_provider_facts() -> None:
    stored = parse_kev(encode(kev_payload()), fetched_at=NOW).as_dict()
    for record in [
        {"cveId": CVE, "knownExploited": False, "epss": None, "percentile": None},
        {"cveId": CVE, "knownExploited": 1, "epss": None, "percentile": None},
        {"cveId": CVE, "knownExploited": True, "epss": "0.2", "percentile": None},
        {
            "cveId": CVE,
            "knownExploited": True,
            "epss": None,
            "percentile": None,
            "notes": "unsafe",
        },
    ]:
        candidate = copy.deepcopy(stored)
        candidate["records"] = [record]
        with pytest.raises(IntelligenceError):
            IntelFeed.from_dict(candidate)


def test_canonical_snapshot_rejects_noncanonical_decimal_and_order() -> None:
    stored = parse_epss(
        encode(epss_payload()), requested_cves=(CVE, OTHER), fetched_at=NOW
    ).as_dict()
    stored["records"] = [
        {"cveId": CVE, "knownExploited": None, "epss": "0.050", "percentile": "0.9"}
    ]
    with pytest.raises(IntelligenceError):
        IntelFeed.from_dict(stored)
    stored = parse_epss(
        encode(epss_payload()), requested_cves=(CVE, OTHER), fetched_at=NOW
    ).as_dict()
    stored["requestedCves"] = [OTHER, CVE]
    with pytest.raises(IntelligenceError):
        IntelFeed.from_dict(stored)
