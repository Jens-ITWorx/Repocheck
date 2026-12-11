from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from repocheck_api.scans.schemas import IngestEnvelopeError, parse_envelope

REVISION = "a" * 40
DIGEST = "b" * 64


def envelope_dict(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": "0.58.1",
            "adapterHint": "trivy-json",
        },
        "subject": {
            "type": "repository",
            "revision": REVISION,
        },
        "execution": {
            "environment": "ci",
            "startedAt": "2026-10-01T10:00:00+02:00",
            "completedAt": "2026-10-01T08:01:00Z",
        },
        "report": {
            "format": "trivy-json",
            "sha256": DIGEST,
            "size": 10,
        },
    }
    value.update(overrides)
    return value


def encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def test_parse_envelope_exposes_canonical_values_and_immutable_target() -> None:
    parsed = parse_envelope(encode(envelope_dict()))

    assert parsed.schema_version == "1"
    assert parsed.source.adapter_hint == "trivy-json"
    assert parsed.target_identity == f"git:sha1:{REVISION}"
    assert parsed.execution.started_at == datetime(2026, 10, 1, 8, 0, tzinfo=UTC)
    assert parsed.model_dump(mode="json", by_alias=True, exclude_none=True) == {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": "0.58.1",
            "adapterHint": "trivy-json",
        },
        "subject": {"type": "repository", "revision": REVISION},
        "execution": {
            "environment": "ci",
            "startedAt": "2026-10-01T08:00:00Z",
            "completedAt": "2026-10-01T08:01:00Z",
        },
        "report": {"format": "trivy-json", "sha256": DIGEST, "size": 10},
    }


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schemaVersion":"1","schemaVersion":"1"}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b"\xff",
        b"[]",
    ],
)
def test_parse_envelope_rejects_unsafe_or_non_object_json(raw: bytes) -> None:
    with pytest.raises(IngestEnvelopeError):
        parse_envelope(raw)


def test_parse_envelope_rejects_unknown_fields_without_echoing_input() -> None:
    value = envelope_dict(clientSecret="secret-value-never-echo")

    with pytest.raises(IngestEnvelopeError) as raised:
        parse_envelope(encode(value))

    assert "secret-value-never-echo" not in str(raised.value)


def test_parse_envelope_rejects_nested_duplicate_keys() -> None:
    raw = encode(envelope_dict()).replace(
        b'"kind":"trivy"', b'"kind":"trivy","kind":"evil"'
    )

    with pytest.raises(IngestEnvelopeError):
        parse_envelope(raw)


def test_parse_envelope_rejects_excessive_nesting_before_model_validation() -> None:
    raw = b'{"x":' + (b"[" * 65) + b"0" + (b"]" * 65) + b"}"

    with pytest.raises(IngestEnvelopeError):
        parse_envelope(raw)


def test_parse_envelope_rejects_oversized_metadata() -> None:
    raw = b" " * (256 * 1024 + 1)

    with pytest.raises(IngestEnvelopeError):
        parse_envelope(raw)


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ({"type": "repository", "revision": REVISION.upper()}, f"git:sha1:{REVISION}"),
        (
            {
                "type": "image",
                "artifactDigest": f"sha256:{DIGEST.upper()}",
                "imageReference": "registry.example/a:dev",
            },
            f"sha256:{DIGEST}",
        ),
        ({"type": "sbom", "artifactDigest": f"sha256:{DIGEST}"}, f"sha256:{DIGEST}"),
    ],
)
def test_target_identity_normalizes_immutable_digest(
    subject: dict[str, object], expected: str
) -> None:
    parsed = parse_envelope(encode(envelope_dict(subject=subject)))

    assert parsed.target_identity == expected


@pytest.mark.parametrize(
    "subject",
    [
        {"type": "repository"},
        {"type": "filesystem", "artifactDigest": f"sha256:{DIGEST}"},
        {"type": "image", "revision": REVISION},
        {
            "type": "repository",
            "revision": REVISION,
            "artifactDigest": f"sha256:{DIGEST}",
        },
        {"type": "repository", "revision": REVISION, "projectId": "unverified-id"},
        {
            "type": "image",
            "artifactDigest": f"sha256:{DIGEST}",
            "imageReference": "bad\nref",
        },
    ],
)
def test_parse_envelope_rejects_unverified_or_contradictory_targets(
    subject: dict[str, object],
) -> None:
    with pytest.raises(IngestEnvelopeError):
        parse_envelope(encode(envelope_dict(subject=subject)))


@pytest.mark.parametrize(
    "execution",
    [
        {
            "environment": "unknown",
            "startedAt": "2026-10-01T08:00:00Z",
            "completedAt": "2026-10-01T08:01:00Z",
        },
        {
            "environment": "ci",
            "startedAt": "2026-10-01T08:00:00",
            "completedAt": "2026-10-01T08:01:00Z",
        },
        {
            "environment": "ci",
            "startedAt": "2026-10-01T08:02:00Z",
            "completedAt": "2026-10-01T08:01:00Z",
        },
        {
            "environment": "ci",
            "startedAt": "2026-10-01T08:00:00Z",
            "completedAt": "2026-10-01T08:01:00Z",
            "runId": "bad\x00id",
        },
    ],
)
def test_parse_envelope_rejects_invalid_execution_metadata(
    execution: dict[str, object],
) -> None:
    with pytest.raises(IngestEnvelopeError):
        parse_envelope(encode(envelope_dict(execution=execution)))


@pytest.mark.parametrize(
    ("started_at", "completed_at"),
    [
        ("0001-01-01T00:00:00+01:00", "0001-01-01T00:00:00Z"),
        ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59-01:00"),
    ],
)
def test_parse_envelope_rejects_utc_conversion_overflow(
    started_at: str,
    completed_at: str,
) -> None:
    execution = {
        "environment": "ci",
        "startedAt": started_at,
        "completedAt": completed_at,
    }

    with pytest.raises(IngestEnvelopeError):
        parse_envelope(encode(envelope_dict(execution=execution)))


@pytest.mark.parametrize(
    "report",
    [
        {"format": "other", "sha256": DIGEST, "size": 10},
        {"format": "trivy-json", "sha256": "z" * 64, "size": 10},
        {"format": "trivy-json", "sha256": DIGEST, "size": True},
        {"format": "trivy-json", "sha256": DIGEST, "size": 0},
        {"format": "trivy-json", "sha256": DIGEST, "size": 100 * 1024 * 1024 + 1},
        {"format": "trivy-json", "sha256": DIGEST, "size": 10, "secret": "not allowed"},
    ],
)
def test_parse_envelope_rejects_invalid_report_metadata(
    report: dict[str, object],
) -> None:
    with pytest.raises(IngestEnvelopeError):
        parse_envelope(encode(envelope_dict(report=report)))
