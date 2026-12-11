from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from repocheck_api.adapters.sdk import (
    MAX_NORMALIZED_OBSERVATIONS,
    AdapterContext,
    AdapterError,
    AdapterResult,
    NormalizedObservation,
    ObservationLocation,
    ScanCapabilities,
    observation_fingerprint,
    secret_observation_fingerprint,
)

_ORG = "01900000-abcd-7000-8000-000000000001"
_SCAN = "01900000-0000-7000-8000-000000000002"
_EVIDENCE = "01900000-0000-7000-8000-000000000003"
_IMAGE = f"sha256:{'a' * 64}"
_REPORT = f"sha256:{'b' * 64}"


def _context(
    *, subject_type: str = "image", subject_identity: str = _IMAGE
) -> AdapterContext:
    return AdapterContext(
        organisation_id=_ORG,
        scan_id=_SCAN,
        evidence_id=_EVIDENCE,
        scanner_version="0.58.2",
        subject_type=subject_type,
        subject_identity=subject_identity,
        report_digest=_REPORT,
    )


def _observation(
    *,
    title: str = "CVE-2026-0001",
    severity: str = "HIGH",
    path: str = "/workspace/app/package-lock.json",
    start_line: int | None = 17,
    evidence_locator: str = "/Results/0/Vulnerabilities/0",
    references: tuple[str, ...] = ("https://example.test/advisory",),
) -> NormalizedObservation:
    location = ObservationLocation(
        path=path,
        resource="package-lock.json",
        start_line=start_line,
        end_line=start_line,
    )
    fingerprint_version, fingerprint = observation_fingerprint(
        finding_type="vulnerability",
        rule_id="CVE-2026-0001",
        component_identity="pkg:npm/example@1.2.3",
        installed_version="1.2.3",
        subject_type="image",
        subject_identity=_IMAGE,
        location=location,
    )
    return NormalizedObservation(
        finding_type="vulnerability",
        rule_id="CVE-2026-0001",
        component_identity="pkg:npm/example@1.2.3",
        installed_version="1.2.3",
        subject_type="image",
        subject_identity=_IMAGE,
        location=location,
        scanner_severity=severity,  # type: ignore[arg-type]
        title=title,
        description="A bounded description.",
        fixed_versions=("1.2.4",),
        references=references,
        fingerprint_version=fingerprint_version,
        fingerprint=fingerprint,
        evidence_id=_EVIDENCE,
        evidence_locator=evidence_locator,
    )


def test_fingerprint_uses_frozen_canonical_payload_and_excludes_mutable_fields() -> (
    None
):
    location = ObservationLocation(
        path="/app/package.json", resource="pkg/example", start_line=4, end_line=5
    )
    version, fingerprint = observation_fingerprint(
        finding_type="vulnerability",
        rule_id="CVE-2026-0001",
        component_identity="pkg:npm/example@1.2.3",
        installed_version="1.2.3",
        subject_type="image",
        subject_identity=_IMAGE,
        location=location,
    )
    canonical = {
        "version": "vulnerability-v1",
        "findingType": "vulnerability",
        "ruleId": "CVE-2026-0001",
        "componentIdentity": "pkg:npm/example@1.2.3",
        "installedVersion": "1.2.3",
        "subject": {"type": "image", "identity": _IMAGE},
        "location": {"path": "/app/package.json", "resource": "pkg/example"},
    }
    expected = hashlib.sha256(
        json.dumps(
            canonical,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    assert (version, fingerprint) == ("vulnerability-v1", expected)

    moved = ObservationLocation(
        path="/app/package.json", resource="pkg/example", start_line=400, end_line=500
    )
    assert observation_fingerprint(
        finding_type="vulnerability",
        rule_id="CVE-2026-0001",
        component_identity="pkg:npm/example@1.2.3",
        installed_version="1.2.3",
        subject_type="image",
        subject_identity=_IMAGE,
        location=moved,
    ) == (version, fingerprint)

    assert (
        observation_fingerprint(
            finding_type="vulnerability",
            rule_id="CVE-2026-0001",
            component_identity="pkg:npm/example@1.2.3",
            installed_version="1.2.3",
            subject_type="image",
            subject_identity=f"sha256:{'c' * 64}",
            location=location,
        )[1]
        != fingerprint
    )


@pytest.mark.parametrize(
    ("subject_type", "subject_identity"),
    [
        ("image", _IMAGE),
        ("artifact", _IMAGE),
        ("sbom", _IMAGE),
        ("repository", f"git:sha1:{'c' * 40}"),
        ("filesystem", f"git:sha256:{'d' * 64}"),
    ],
)
def test_context_accepts_exact_immutable_subject_shapes(
    subject_type: str, subject_identity: str
) -> None:
    context = _context(subject_type=subject_type, subject_identity=subject_identity)
    assert context.subject_identity == subject_identity


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("organisation_id", _ORG.upper()),
        ("scan_id", "{01900000-0000-7000-8000-000000000002}"),
        ("report_digest", f"sha256:{'A' * 64}"),
        ("scanner_version", "0.58.2\nunsafe"),
        ("subject_identity", "alpine:latest"),
    ],
)
def test_context_rejects_noncanonical_or_mutable_context(
    field: str, value: str
) -> None:
    fields: dict[str, str] = {
        "organisation_id": _ORG,
        "scan_id": _SCAN,
        "evidence_id": _EVIDENCE,
        "scanner_version": "0.58.2",
        "subject_type": "image",
        "subject_identity": _IMAGE,
        "report_digest": _REPORT,
    }
    fields[field] = value
    with pytest.raises(ValueError):
        AdapterContext(**fields)  # type: ignore[arg-type]


def test_observation_location_is_lexical_and_rejects_bool_line_numbers() -> None:
    location = ObservationLocation(
        path="/container/root/C:\\app\\file.json", resource="image layer", start_line=1
    )
    assert location.path is not None and location.path.startswith("/")
    with pytest.raises(ValueError):
        ObservationLocation(start_line=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ObservationLocation(start_line=4, end_line=3)
    with pytest.raises(ValueError):
        ObservationLocation(path="bad\npath")


def test_observation_serialization_is_versioned_camel_case_and_json_safe() -> None:
    observation = _observation()
    payload = observation.as_dict()
    assert payload["schemaVersion"] == "normalized-observation-v1"
    assert payload["findingType"] == "vulnerability"
    assert payload["fixedVersions"] == ["1.2.4"]
    assert "finding_type" not in payload
    encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    assert "CVE-2026-0001" in encoded


def test_description_allows_bounded_plain_markdown_lines_and_tabs() -> None:
    observation = _observation()
    values = {
        name: getattr(observation, name) for name in observation.__dataclass_fields__
    }
    values["description"] = "First line.\n\tSecond line.\r\n"
    parsed = NormalizedObservation(**values)  # type: ignore[arg-type]
    assert parsed.description == "First line.\n\tSecond line.\r\n"
    values["description"] = "Contains\x00control"
    with pytest.raises(ValueError, match="description"):
        NormalizedObservation(**values)  # type: ignore[arg-type]


def test_observation_rejects_bad_fingerprint_and_references() -> None:
    observation = _observation()
    values = {
        name: getattr(observation, name) for name in observation.__dataclass_fields__
    }
    values["fingerprint"] = "0" * 64
    with pytest.raises(ValueError, match="fingerprint"):
        NormalizedObservation(**values)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="reference"):
        _observation(references=("https://user:secret@example.test/path",))
    with pytest.raises(ValueError, match="reference"):
        _observation(references=("https://example.test/path\nunsafe",))


def test_secret_observation_is_rejected_before_plaintext_can_be_serialized() -> None:
    observation = _observation()
    values = {
        name: getattr(observation, name) for name in observation.__dataclass_fields__
    }
    values.update(
        {
            "finding_type": "secret",
            "rule_id": "GENERIC-SECRET",
            "description": "PLAINTEXT_SECRET_CANARY",
            "fingerprint_version": "secret-v1",
            "fingerprint": "0" * 64,
        }
    )

    with pytest.raises(ValueError, match="secret") as raised:
        NormalizedObservation(**values)  # type: ignore[arg-type]

    assert "PLAINTEXT_SECRET_CANARY" not in str(raised.value)


def _secret_observation() -> NormalizedObservation:
    location = ObservationLocation(path="/workspace/config.env")
    value_hmac = "c" * 64
    fingerprint_version, fingerprint = secret_observation_fingerprint(
        organisation_id=_ORG,
        rule_id="GENERIC-SECRET",
        category="Generic",
        value_hmac_sha256=value_hmac,
        key_id="tenant-hmac-v1",
        subject_type="image",
        subject_identity=_IMAGE,
        location=location,
    )
    return NormalizedObservation(
        finding_type="secret",
        rule_id="GENERIC-SECRET",
        component_identity=None,
        installed_version=None,
        subject_type="image",
        subject_identity=_IMAGE,
        location=location,
        scanner_severity="HIGH",
        title="Detected secret",
        description=None,
        fixed_versions=(),
        references=(),
        fingerprint_version=fingerprint_version,
        fingerprint=fingerprint,
        evidence_id=_EVIDENCE,
        evidence_locator="manifest:/records/0",
        secret_category="Generic",
        secret_value_hmac_sha256=value_hmac,
        secret_key_id="tenant-hmac-v1",
        secret_scope_organisation_id=_ORG,
        original_report_digest=_REPORT,
        source_locator="/Results/0/Secrets/0",
    )


def test_scan_capabilities_sort_deduplicate_and_never_claim_authority() -> None:
    capabilities = ScanCapabilities(
        supported_types=("license", "secret", "vulnerability", "license"),
        observed_types=("secret", "vulnerability", "secret"),
    )
    assert capabilities.supported_types == (
        "license",
        "secret",
        "vulnerability",
    )
    assert capabilities.observed_types == ("secret", "vulnerability")
    with pytest.raises(ValueError, match="empty"):
        ScanCapabilities(
            supported_types=("vulnerability",),
            observed_types=(),
            authoritative_types=("vulnerability",),
        )


def test_scan_capabilities_allow_supported_secret_without_authority() -> None:
    capabilities = ScanCapabilities(supported_types=("secret",), observed_types=())
    assert capabilities.supported_types == ("secret",)
    assert capabilities.authoritative_types == ()


def test_adapter_result_accepts_projected_secret_observation() -> None:
    observation = _secret_observation()
    result = AdapterResult(
        adapter_id="trivy-json",
        adapter_version="1",
        scanner_kind="trivy",
        scanner_version="0.58.2",
        capabilities=ScanCapabilities(
            supported_types=("secret",), observed_types=("secret",)
        ),
        observations=(observation,),
    )

    assert result.capabilities.observed_types == ("secret",)
    assert result.capabilities.authoritative_types == ()
    serialized = json.dumps(result.as_dict(), ensure_ascii=False, allow_nan=False)
    assert "secretValueHmacSha256" in serialized
    assert "Match" not in serialized


def test_adapter_result_requires_observed_secret_type_to_have_observation() -> None:
    capabilities = object.__new__(ScanCapabilities)
    object.__setattr__(capabilities, "supported_types", ("secret",))
    object.__setattr__(capabilities, "observed_types", ("secret",))
    object.__setattr__(capabilities, "authoritative_types", ())

    with pytest.raises(ValueError, match="observed_types"):
        AdapterResult(
            adapter_id="trivy-json",
            adapter_version="1",
            scanner_kind="trivy",
            scanner_version="0.58.2",
            capabilities=capabilities,
            observations=(),
        )


def test_result_deduplicates_deterministically_preferring_higher_severity() -> None:
    low = _observation(title="Z title", severity="LOW", evidence_locator="/Results/1")
    high = _observation(
        title="A title", severity="CRITICAL", evidence_locator="/Results/0"
    )

    def result(items: tuple[NormalizedObservation, ...]) -> AdapterResult:
        return AdapterResult(
            adapter_id="trivy-json",
            adapter_version="1",
            scanner_kind="trivy",
            scanner_version="0.58.2",
            capabilities=ScanCapabilities(
                supported_types=("vulnerability",),
                observed_types=("vulnerability",),
            ),
            observations=items,
        )

    forward = result((low, high))
    reverse = result((high, low))
    assert len(forward.observations) == 1
    assert forward.observations == reverse.observations
    assert forward.observations[0].scanner_severity == "CRITICAL"
    assert forward.as_dict() == reverse.as_dict()
    assert forward.as_dict()["schemaVersion"] == "adapter-result-v1"


def test_adapter_result_uses_locator_only_after_semantic_tie() -> None:
    first = _observation(title="Same", evidence_locator="/Results/1")
    second = _observation(title="Same", evidence_locator="/Results/0")
    capabilities = ScanCapabilities(
        supported_types=("vulnerability",), observed_types=("vulnerability",)
    )

    def result(items: tuple[NormalizedObservation, ...]) -> AdapterResult:
        return AdapterResult(
            adapter_id="trivy-json",
            adapter_version="1",
            scanner_kind="trivy",
            scanner_version="0.58.2",
            capabilities=capabilities,
            observations=items,
        )

    left = result((first, second))
    right = result((second, first))
    assert left.observations == right.observations
    assert left.observations[0].evidence_locator == "/Results/0"


def test_adapter_result_rejects_limit_without_truncating() -> None:
    observation = _observation()
    capabilities = ScanCapabilities(
        supported_types=("vulnerability",), observed_types=("vulnerability",)
    )
    with pytest.raises(ValueError, match="limit"):
        AdapterResult(
            adapter_id="trivy-json",
            adapter_version="1",
            scanner_kind="trivy",
            scanner_version="0.58.2",
            capabilities=capabilities,
            observations=(observation,) * (MAX_NORMALIZED_OBSERVATIONS + 1),
        )


def test_diagnostics_are_fixed_codes_and_canonical() -> None:
    empty = AdapterResult(
        adapter_id="trivy-json",
        adapter_version="1",
        scanner_kind="trivy",
        scanner_version="unknown",
        capabilities=ScanCapabilities(
            supported_types=("vulnerability", "license", "misconfiguration"),
            observed_types=(),
        ),
        observations=(),
        diagnostics=(
            "coverage_unproven",
            "scanner_version_missing",
            "coverage_unproven",
        ),
    )
    assert empty.diagnostics == ("coverage_unproven", "scanner_version_missing")
    with pytest.raises(ValueError, match="diagnostic"):
        AdapterResult(
            adapter_id="trivy-json",
            adapter_version="1",
            scanner_kind="trivy",
            scanner_version="unknown",
            capabilities=empty.capabilities,
            observations=(),
            diagnostics=("raw scanner response: secret",),
        )


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("unsupported_format", 415),
        ("malformed_report", 422),
        ("unsupported_version", 422),
        ("resource_limit", 413),
        ("unsafe_content", 422),
        ("internal_adapter_error", 500),
    ],
)
def test_adapter_errors_are_allowlisted_safe_and_keep_tracebacks(
    code: str, status: int
) -> None:
    error = AdapterError(code, adapter_id="trivy-json", adapter_version="1")
    assert error.status_code == status
    assert error.adapter_id == "trivy-json"
    assert "secret-value" not in str(error)
    with pytest.raises(ValueError):
        AdapterError("malformed_report: secret-value")

    @contextmanager
    def failing_scope() -> Iterator[None]:
        yield
        raise error

    with pytest.raises(AdapterError) as raised:
        with failing_scope():
            pass
    assert raised.value is error
