"""The server manifest cannot transfer trust across Scans or evidence objects."""

from copy import deepcopy
from dataclasses import replace
from typing import Any, cast

import pytest
from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterResult,
    ObservationLocation,
    ScanCapabilities,
    SecretProjectionRecord,
)
from repocheck_api.adapters.trivy import secret_observations_from_projection
from repocheck_api.models import Scan
from repocheck_api.scans.observations import (
    ObservationCompletionError,
    _validate_adapter_result,
)
from repocheck_api.scans.secret_manifest import (
    build_secret_manifest,
    report_secret_records,
    validate_secret_manifest,
)

ORG = "11111111-1111-4111-8111-111111111111"
SCAN = "22222222-2222-4222-8222-222222222222"
EVIDENCE = "33333333-3333-4333-8333-333333333333"


def binding() -> dict[str, Any]:
    return {
        "organisation_id": ORG,
        "scan_id": SCAN,
        "evidence_id": EVIDENCE,
        "original_report_digest": "sha256:" + "a" * 64,
        "original_report_size_bytes": 1000,
        "retained_report_digest": "sha256:" + "b" * 64,
        "retained_report_size_bytes": 200,
        "transform_version": "trivy-secret-projection-v1",
        "key_id": "revision-1",
    }


def record() -> SecretProjectionRecord:
    return SecretProjectionRecord(
        rule_id="synthetic-rule",
        category="Synthetic",
        severity="HIGH",
        location=ObservationLocation(path="config.txt", start_line=2, end_line=2),
        value_hmac_sha256="c" * 64,
        key_id="revision-1",
        source_locator="/Results/0/Secrets/0",
    )


@pytest.mark.parametrize("mutation", ["valid", "omit", "change_severity"])
def test_completion_requires_exact_manifest_derived_secret_output(
    mutation: str,
) -> None:
    context = AdapterContext(
        organisation_id=ORG,
        scan_id=SCAN,
        evidence_id=EVIDENCE,
        scanner_version="0.57.1",
        subject_type="image",
        subject_identity="sha256:" + "d" * 64,
        report_digest="sha256:" + "b" * 64,
        original_report_digest="sha256:" + "a" * 64,
        original_report_size_bytes=1000,
        evidence_transform_version="trivy-secret-projection-v1",
        secret_projection=(record(),),
    )
    observations = secret_observations_from_projection(context)
    if mutation == "omit":
        observations = ()
    elif mutation == "change_severity":
        observations = (replace(observations[0], scanner_severity="LOW"),)
    result = AdapterResult(
        adapter_id="trivy-json",
        adapter_version="1",
        scanner_kind="trivy",
        scanner_version="0.57.1",
        capabilities=ScanCapabilities(
            supported_types=("license", "misconfiguration", "secret", "vulnerability"),
            observed_types=("secret",) if observations else (),
        ),
        observations=observations,
    )
    scan = Scan(source_kind="trivy")
    if mutation == "valid":
        _validate_adapter_result(result, context, scan)
    else:
        with pytest.raises(ObservationCompletionError) as caught:
            _validate_adapter_result(result, context, scan)
        assert caught.value.error_code == "SCAN_ADAPTER_INTERNAL_ERROR"


def test_server_manifest_roundtrip_and_decoded_records_are_immutable() -> None:
    expected = (record(),)
    manifest = build_secret_manifest(**binding(), records=expected)
    assert validate_secret_manifest(manifest, **binding()) == expected
    manifest["records"] = []
    assert expected == (record(),)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("organisationId", SCAN),
        ("scanId", ORG),
        ("evidenceId", SCAN),
        ("originalReportDigest", "sha256:" + "d" * 64),
        ("originalReportSizeBytes", 999),
        ("retainedReportDigest", "sha256:" + "d" * 64),
        ("retainedReportSizeBytes", 199),
        ("transformVersion", "untrusted-transform"),
        ("keyId", "revision-2"),
        ("schemaVersion", "unknown-manifest"),
    ],
)
def test_manifest_rejects_changed_binding(field: str, replacement: object) -> None:
    manifest = build_secret_manifest(**binding(), records=(record(),))
    manifest[field] = replacement
    with pytest.raises(ValueError, match="invalid secret manifest"):
        validate_secret_manifest(manifest, **binding())


@pytest.mark.parametrize("records", [None, [], {}, [None]])
def test_manifest_rejects_missing_or_malformed_records(records: object) -> None:
    manifest = build_secret_manifest(**binding(), records=(record(),))
    manifest["records"] = records
    with pytest.raises(ValueError, match="invalid secret manifest"):
        validate_secret_manifest(manifest, **binding())


def test_manifest_rejects_unknown_fields_without_echoing_source_text() -> None:
    manifest = build_secret_manifest(**binding(), records=(record(),))
    canary = "DO_NOT_RETAIN_UNKNOWN_MANIFEST_CANARY"
    manifest[canary] = canary
    with pytest.raises(ValueError) as error:
        validate_secret_manifest(manifest, **binding())
    assert str(error.value) == "invalid secret manifest"
    assert canary not in str(error.value)


def test_manifest_rejects_record_from_different_key_revision() -> None:
    manifest = build_secret_manifest(**binding(), records=(record(),))
    changed = deepcopy(manifest)
    records = cast(list[dict[str, object]], changed["records"])
    records[0]["keyId"] = "revision-2"
    with pytest.raises(ValueError, match="invalid secret manifest"):
        validate_secret_manifest(changed, **binding())


@pytest.mark.parametrize(
    "field", ["original_report_size_bytes", "retained_report_size_bytes"]
)
def test_manifest_does_not_accept_boolean_size_as_integer(field: str) -> None:
    invalid = binding()
    invalid[field] = True
    with pytest.raises(ValueError, match="invalid secret manifest"):
        build_secret_manifest(**invalid, records=(record(),))


def test_identity_report_requires_matching_original_and_retained_bytes() -> None:
    values = binding()
    values.pop("key_id")
    values["retained_report_digest"] = values["original_report_digest"]
    values["retained_report_size_bytes"] = values["original_report_size_bytes"]
    values["transform_version"] = None
    assert report_secret_records(**values, manifest=None) == ()
    values["retained_report_size_bytes"] = 999
    with pytest.raises(ValueError, match="invalid secret manifest"):
        report_secret_records(**values, manifest=None)


def test_identity_report_cannot_claim_secret_manifest_authority() -> None:
    values = binding()
    manifest = build_secret_manifest(**values, records=(record(),))
    values.pop("key_id")
    values["retained_report_digest"] = values["original_report_digest"]
    values["retained_report_size_bytes"] = values["original_report_size_bytes"]
    values["transform_version"] = None
    with pytest.raises(ValueError, match="invalid secret manifest"):
        report_secret_records(**values, manifest=manifest)


def test_transformed_report_requires_saved_manifest_not_active_key() -> None:
    values = binding()
    manifest = build_secret_manifest(**values, records=(record(),))
    values.pop("key_id")
    assert report_secret_records(**values, manifest=manifest) == (record(),)
    with pytest.raises(ValueError, match="invalid secret manifest"):
        report_secret_records(**values, manifest=None)
