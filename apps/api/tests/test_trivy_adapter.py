"""Golden acceptance tests for the built-in Trivy JSON adapter."""

from __future__ import annotations

import hashlib
import json
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterError, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter

FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
GOLDENS = FIXTURES / "expected"
ORGANISATION_ID = "11111111-1111-4111-8111-111111111111"
SCAN_ID = "22222222-2222-4222-8222-222222222222"
EVIDENCE_ID = "33333333-3333-4333-8333-333333333333"
IMAGE_SUBJECT = "sha256:" + "a" * 64
REPOSITORY_SUBJECT = "git:sha1:0123456789abcdef0123456789abcdef01234567"
MIXED_SUBJECT = "git:sha1:89abcdef0123456789abcdef0123456789abcdef"


def _context(
    report: bytes, *, subject_type: str, subject_identity: str
) -> AdapterContext:
    return AdapterContext(
        organisation_id=ORGANISATION_ID,
        scan_id=SCAN_ID,
        evidence_id=EVIDENCE_ID,
        scanner_version="0.57.1",
        subject_type=subject_type,
        subject_identity=subject_identity,
        report_digest="sha256:" + hashlib.sha256(report).hexdigest(),
    )


def _parse(
    name: str,
    *,
    subject_type: str,
    subject_identity: str,
) -> AdapterResult:
    report = (FIXTURES / name).read_bytes()
    context = _context(
        report, subject_type=subject_type, subject_identity=subject_identity
    )
    return TrivyJsonAdapter().parse(BytesIO(report), context)


def _golden(name: str) -> dict[str, Any]:
    return json.loads((GOLDENS / name).read_text(encoding="utf-8"))


def _semantic_observations(result: AdapterResult) -> list[dict[str, Any]]:
    observations = result.as_dict()["observations"]
    assert isinstance(observations, list)
    return [
        {key: value for key, value in item.items() if key != "evidenceLocator"}
        for item in cast(list[dict[str, Any]], observations)
    ]


def test_image_vulnerability_matches_independent_golden() -> None:
    result = _parse(
        "image-vulnerabilities.json",
        subject_type="image",
        subject_identity=IMAGE_SUBJECT,
    )

    assert result.as_dict() == _golden("image-vulnerabilities.expected.json")


def test_repository_findings_match_independent_golden() -> None:
    result = _parse(
        "repository-vulnerabilities.json",
        subject_type="repository",
        subject_identity=REPOSITORY_SUBJECT,
    )

    assert result.as_dict() == _golden("repository-vulnerabilities.expected.json")


def test_identity_text_preserves_exact_json_values() -> None:
    result = _parse(
        "exact-identity-values.json",
        subject_type="repository",
        subject_identity=REPOSITORY_SUBJECT,
    )

    assert result.as_dict() == _golden("exact-identity-values.expected.json")
    by_rule = {item.rule_id: item for item in result.observations}
    padded = by_rule["GHSA-8x2x-7p9g-9q4x "]
    assert padded.component_identity == (
        "ecosystem:%20Poetry%20;name:%20Some%3BPackage%20"
    )
    assert padded.installed_version == " 1.2.3 "
    assert padded.location.path == "  vendor/odd path/  "
    assert by_rule["CVE-2025-99999"].location.path == "  dependency manifest.lock  "


def test_image_package_license_uses_context_not_display_target() -> None:
    result = _parse(
        "image-package-license.json",
        subject_type="image",
        subject_identity=IMAGE_SUBJECT,
    )

    assert result.as_dict() == _golden("image-package-license.expected.json")
    finding = result.observations[0]
    assert finding.component_identity == "ecosystem:python;name:example-package"
    assert finding.location.path is None


def test_duplicate_and_reordered_records_have_stable_semantics() -> None:
    original = _parse(
        "repository-vulnerabilities.json",
        subject_type="repository",
        subject_identity=REPOSITORY_SUBJECT,
    )
    reordered = _parse(
        "repository-vulnerabilities-reordered.json",
        subject_type="repository",
        subject_identity=REPOSITORY_SUBJECT,
    )

    assert _semantic_observations(original) == _semantic_observations(reordered)
    assert len(original.observations) == 2
    assert len(reordered.observations) == 2
    assert original.capabilities == reordered.capabilities
    assert original.capabilities.authoritative_types == ()
    original_locators = {
        item.rule_id: item.evidence_locator for item in original.observations
    }
    reordered_locators = {
        item.rule_id: item.evidence_locator for item in reordered.observations
    }
    assert original_locators["GHSA-8x2x-7p9g-9q4x"] == "/Results/0/Vulnerabilities/0"
    assert reordered_locators["GHSA-8x2x-7p9g-9q4x"] == "/Results/0/Vulnerabilities/1"
    assert original_locators["CVE-2025-22222"] == "/Results/0/Vulnerabilities/2"
    assert reordered_locators["CVE-2025-22222"] == "/Results/0/Vulnerabilities/0"


def test_mixed_findings_emit_only_failures_and_match_golden() -> None:
    result = _parse(
        "mixed-findings.json",
        subject_type="repository",
        subject_identity=MIXED_SUBJECT,
    )

    assert result.as_dict() == _golden("mixed-findings.expected.json")
    assert {item.finding_type for item in result.observations} == {
        "license",
        "misconfiguration",
    }
    assert len(result.observations) == 3
    by_rule = {item.rule_id: item for item in result.observations}
    assert by_rule["GPL-3.0-only"].component_identity == (
        "ecosystem:python;name:example-package"
    )
    assert by_rule["GPL-3.0-only"].location.path == "requirements.lock"
    assert by_rule["Apache-2.0"].component_identity is None
    assert by_rule["Apache-2.0"].location.path == "LICENSES/条件/NOTICE.txt"
    serialized = json.dumps(result.as_dict(), ensure_ascii=False)
    for canary in (
        "VW_MISCONFIG_MESSAGE_CANARY",
        "VW_MISCONFIG_CODE_CANARY",
        "VW_MISCONFIG_TRACE_CANARY",
        "VW_LICENSE_TEXT_CANARY",
        "VW_LICENSE_FILE_TEXT_CANARY",
    ):
        assert canary not in serialized


@pytest.mark.parametrize(
    ("name", "golden"),
    [
        ("empty-results.json", "empty-results.expected.json"),
        ("missing-results.json", "missing-results.expected.json"),
    ],
)
def test_empty_or_missing_results_are_non_authoritative(name: str, golden: str) -> None:
    result = _parse(
        name,
        subject_type="repository",
        subject_identity=REPOSITORY_SUBJECT,
    )

    assert result.observations == ()
    assert result.capabilities.observed_types == ()
    assert result.capabilities.authoritative_types == ()
    assert result.as_dict()["observations"] == []
    assert result.as_dict() == _golden(golden)


@pytest.mark.parametrize(
    ("name", "code", "status"),
    [
        ("malformed-json.json", "malformed_report", 422),
        ("duplicate-json-keys.json", "malformed_report", 422),
        ("null-results.json", "malformed_report", 422),
        ("null-vulnerabilities.json", "malformed_report", 422),
        ("unknown-misconfig-status.json", "malformed_report", 422),
        ("purl-version-mismatch.json", "malformed_report", 422),
        ("unsupported-schema.json", "unsupported_version", 422),
    ],
)
def test_invalid_or_unsupported_reports_fail_safely(
    name: str,
    code: str,
    status: int,
) -> None:
    subject_type, subject_identity = (
        ("image", IMAGE_SUBJECT)
        if name in {"null-vulnerabilities.json", "purl-version-mismatch.json"}
        else ("repository", REPOSITORY_SUBJECT)
    )

    with pytest.raises(AdapterError) as captured:
        _parse(name, subject_type=subject_type, subject_identity=subject_identity)

    assert captured.value.code == code
    assert captured.value.status_code == status
    assert captured.value.as_dict()["message"] == str(captured.value)


def test_positive_secret_canary_is_rejected_without_echoing_content() -> None:
    canary = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"

    with pytest.raises(AdapterError) as captured:
        _parse(
            "positive-secret-canary.json",
            subject_type="repository",
            subject_identity=REPOSITORY_SUBJECT,
        )

    assert captured.value.code == "unsafe_content"
    assert captured.value.status_code == 422
    assert canary not in str(captured.value)
    assert canary not in repr(captured.value)
    assert canary not in json.dumps(captured.value.as_dict())
