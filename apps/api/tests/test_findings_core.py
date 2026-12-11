from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

import pytest
from repocheck_api.adapters.sdk import (
    FINDING_TYPES,
    FindingType,
    NormalizedObservation,
    ObservationLocation,
    Severity,
    observation_fingerprint,
    secret_observation_fingerprint,
)
from repocheck_api.findings.core import (
    FindingCorrelationError,
    FindingIdentityV1,
    build_finding_identity,
    finding_metadata_digest,
    finding_metadata_snapshot,
)

_ORGANISATION_ID = "12345678-1234-5678-9234-567812345678"
_OTHER_ORGANISATION_ID = "12345678-1234-5678-9234-567812345679"
_REPOSITORY_ID = "22345678-1234-5678-9234-567812345678"
_OTHER_REPOSITORY_ID = "22345678-1234-5678-9234-567812345679"
_EVIDENCE_ID = "32345678-1234-5678-9234-567812345678"
_SOURCE_A = "git:sha1:" + "a" * 40
_SOURCE_B = "git:sha1:" + "b" * 40
_LOCATION = ObservationLocation(
    path="src/main.py", resource="pkg:example/widget", start_line=12, end_line=15
)
_FINGERPRINT_VERSIONS = {
    "vulnerability": "canonical-vulnerability-v1",
    "misconfiguration": "canonical-misconfiguration-v1",
    "secret": "canonical-secret-v1",
    "license": "canonical-license-v1",
}


def _make_observation(
    *,
    finding_type: FindingType = "vulnerability",
    rule_id: str = "CVE-2026-1234",
    component_identity: str | None = "pkg:pypi/example@1.2.3",
    installed_version: str | None = "1.2.3",
    subject_type: str = "repository",
    subject_identity: str = _SOURCE_A,
    location: ObservationLocation = _LOCATION,
    scanner_severity: Severity = "HIGH",
    title: str = "Example finding",
    description: str | None = "A bounded test description.",
    fixed_versions: tuple[str, ...] = ("1.2.4",),
    references: tuple[str, ...] = ("https://example.test/advisory",),
    secret_category: str | None = None,
    secret_value_hmac_sha256: str = "a" * 64,
    secret_key_id: str | None = None,
    secret_scope_organisation_id: str = _ORGANISATION_ID,
) -> NormalizedObservation:
    if finding_type == "secret":
        resolved_secret_category = (
            secret_category if secret_category is not None else "PrivateKey"
        )
        resolved_secret_key_id = (
            secret_key_id if secret_key_id is not None else "secret-hmac-2026-01"
        )
        title = "Detected secret"
        description = None
        component_identity = None
        installed_version = None
        fixed_versions = ()
        references = ()
        fingerprint_version, fingerprint = secret_observation_fingerprint(
            organisation_id=secret_scope_organisation_id,
            rule_id=rule_id,
            category=resolved_secret_category,
            value_hmac_sha256=secret_value_hmac_sha256,
            key_id=resolved_secret_key_id,
            subject_type=subject_type,
            subject_identity=subject_identity,
            location=location,
        )
        secret_category_value: str | None = resolved_secret_category
        secret_value_hmac_value: str | None = secret_value_hmac_sha256
        secret_key_id_value: str | None = resolved_secret_key_id
        secret_scope_organisation_value: str | None = secret_scope_organisation_id
        original_report_digest: str | None = "sha256:" + "d" * 64
        source_locator: str | None = "/Results/0/Secrets/0"
    else:
        fingerprint_version, fingerprint = observation_fingerprint(
            finding_type=finding_type,
            rule_id=rule_id,
            component_identity=component_identity,
            installed_version=installed_version,
            subject_type=subject_type,
            subject_identity=subject_identity,
            location=location,
        )
        secret_category_value = None
        secret_value_hmac_value = None
        secret_key_id_value = None
        secret_scope_organisation_value = None
        original_report_digest = None
        source_locator = None
    return NormalizedObservation(
        finding_type=finding_type,
        rule_id=rule_id,
        component_identity=component_identity,
        installed_version=installed_version,
        subject_type=subject_type,
        subject_identity=subject_identity,
        location=location,
        scanner_severity=scanner_severity,
        title=title,
        description=description,
        fixed_versions=fixed_versions,
        references=references,
        fingerprint_version=fingerprint_version,
        fingerprint=fingerprint,
        evidence_id=_EVIDENCE_ID,
        evidence_locator="manifest:/records/0"
        if finding_type == "secret"
        else "report:/Results/0/Packages/0",
        secret_category=secret_category_value,
        secret_value_hmac_sha256=secret_value_hmac_value,
        secret_key_id=secret_key_id_value,
        secret_scope_organisation_id=secret_scope_organisation_value,
        original_report_digest=original_report_digest,
        source_locator=source_locator,
    )


def _canonical_digest(value: dict[str, object]) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@pytest.mark.parametrize("finding_type", FINDING_TYPES)
def test_all_finding_types_have_frozen_canonical_identity_snapshots(
    finding_type: FindingType,
) -> None:
    observation = _make_observation(finding_type=finding_type)
    identity = build_finding_identity(
        observation,
        organisation_id=_ORGANISATION_ID,
        repository_id=_REPOSITORY_ID,
    )
    secret = finding_type == "secret"
    license = finding_type == "license"
    expected: dict[str, object] = {
        "schemaVersion": "finding-identity-v1",
        "organisationId": _ORGANISATION_ID,
        "findingType": finding_type,
        "lineage": {"kind": "repository", "repositoryId": _REPOSITORY_ID},
        "ruleId": observation.rule_id,
        "componentIdentity": (
            None
            if secret or finding_type == "misconfiguration"
            else observation.component_identity
        ),
        "installedVersion": (
            None
            if secret or finding_type == "misconfiguration"
            else observation.installed_version
        ),
        "location": observation.location.fingerprint_dict(),
        "secretCategory": observation.secret_category if secret else None,
        "secretValueHmacSha256": observation.secret_value_hmac_sha256
        if secret
        else None,
        "secretKeyId": observation.secret_key_id if secret else None,
        "licensePolicyIdentity": "scanner-license-observation-v1" if license else None,
    }
    assert type(identity) is FindingIdentityV1
    assert identity.finding_type == finding_type
    assert identity.fingerprint_version == _FINGERPRINT_VERSIONS[finding_type]
    assert identity.fingerprint == _canonical_digest(expected)
    assert identity.as_dict() == expected
    assert identity.lineage_kind == "repository"
    assert identity.repository_id == _REPOSITORY_ID
    assert identity.subject_type is None
    assert identity.subject_identity is None


def test_repository_identity_correlates_revisions_and_excludes_observation_metadata() -> (
    None
):
    first = _make_observation(subject_identity=_SOURCE_A)
    second = _make_observation(
        subject_identity=_SOURCE_B,
        scanner_severity="CRITICAL",
        title="Changed scanner title",
        description="Changed scanner description.",
        fixed_versions=("2.0.0",),
        references=("https://example.test/other",),
        location=ObservationLocation(
            path="src/main.py",
            resource="pkg:example/widget",
            start_line=88,
            end_line=90,
        ),
    )
    left = build_finding_identity(
        first, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    right = build_finding_identity(
        second, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    assert left.fingerprint == right.fingerprint
    assert left.as_dict() == right.as_dict()


def test_repository_lineage_is_separate_from_branch_and_profile_presence() -> None:
    observation = _make_observation()
    identity = build_finding_identity(
        observation,
        organisation_id=_ORGANISATION_ID,
        repository_id=_REPOSITORY_ID,
    )
    assert set(identity.as_dict()) == {
        "schemaVersion",
        "organisationId",
        "findingType",
        "lineage",
        "ruleId",
        "componentIdentity",
        "installedVersion",
        "location",
        "secretCategory",
        "secretValueHmacSha256",
        "secretKeyId",
        "licensePolicyIdentity",
    }
    assert "branch" not in json.dumps(identity.as_dict())
    assert "profile" not in json.dumps(identity.as_dict())


def test_immutable_fallback_keeps_exact_subject_and_never_guesses_source_lineage() -> (
    None
):
    first = _make_observation(subject_identity=_SOURCE_A)
    second = _make_observation(subject_identity=_SOURCE_B)
    first_identity = build_finding_identity(first, organisation_id=_ORGANISATION_ID)
    second_identity = build_finding_identity(second, organisation_id=_ORGANISATION_ID)
    assert first_identity.lineage_kind == "immutable"
    assert first_identity.repository_id is None
    assert first_identity.subject_type == "repository"
    assert first_identity.subject_identity == _SOURCE_A
    assert first_identity.fingerprint != second_identity.fingerprint
    assert first_identity.as_dict()["lineage"] == {
        "kind": "immutable",
        "subjectType": "repository",
        "subjectIdentity": _SOURCE_A,
    }


def test_immutable_image_lineage_uses_exact_digest() -> None:
    first = _make_observation(
        subject_type="image", subject_identity="sha256:" + "1" * 64
    )
    second = _make_observation(
        subject_type="image", subject_identity="sha256:" + "2" * 64
    )
    first_identity = build_finding_identity(first, organisation_id=_ORGANISATION_ID)
    second_identity = build_finding_identity(second, organisation_id=_ORGANISATION_ID)
    assert first_identity.as_dict()["lineage"] == {
        "kind": "immutable",
        "subjectType": "image",
        "subjectIdentity": "sha256:" + "1" * 64,
    }
    assert first_identity.fingerprint != second_identity.fingerprint


@pytest.mark.parametrize(
    ("change", "expected_different"),
    [
        (lambda _obs: _make_observation(rule_id="CVE-2026-9999"), True),
        (
            lambda _obs: _make_observation(component_identity="pkg:pypi/other@1.2.3"),
            True,
        ),
        (lambda _obs: _make_observation(installed_version="1.2.4"), True),
        (
            lambda _obs: _make_observation(
                location=ObservationLocation(
                    path="other.py", resource="pkg:example/widget"
                )
            ),
            True,
        ),
        (
            lambda _obs: _make_observation(
                location=ObservationLocation(
                    path="src/main.py", resource="other-resource"
                )
            ),
            True,
        ),
        (
            lambda _obs: _make_observation(
                finding_type="misconfiguration",
                rule_id="AVD-DS-0001",
                component_identity=None,
                installed_version=None,
            ),
            True,
        ),
        (
            lambda _obs: _make_observation(
                scanner_severity="LOW", title="Other title", fixed_versions=()
            ),
            False,
        ),
    ],
)
def test_identity_uses_only_type_specific_identity_fields(
    change: Callable[[NormalizedObservation], NormalizedObservation],
    expected_different: bool,
) -> None:
    original = _make_observation()
    changed = change(original)
    original_identity = build_finding_identity(
        original, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    changed_identity = build_finding_identity(
        changed, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    assert (
        original_identity.fingerprint != changed_identity.fingerprint
    ) is expected_different


@pytest.mark.parametrize(
    ("organisation_id", "repository_id"),
    [
        (_OTHER_ORGANISATION_ID, _REPOSITORY_ID),
        (_ORGANISATION_ID, _OTHER_REPOSITORY_ID),
    ],
)
def test_tenant_and_repository_are_identity_namespaces(
    organisation_id: str,
    repository_id: str,
) -> None:
    observation = _make_observation()
    base = build_finding_identity(
        observation,
        organisation_id=_ORGANISATION_ID,
        repository_id=_REPOSITORY_ID,
    )
    changed = build_finding_identity(
        observation,
        organisation_id=organisation_id,
        repository_id=repository_id,
    )
    assert base.fingerprint != changed.fingerprint


@pytest.mark.parametrize("key_id", ("secret-hmac-2026-01", "secret-hmac-2026-02"))
def test_secret_identity_binds_organization_scoped_hmac_key_revision(
    key_id: str,
) -> None:
    observation = _make_observation(finding_type="secret", secret_key_id=key_id)
    identity = build_finding_identity(observation, organisation_id=_ORGANISATION_ID)
    assert identity.fingerprint_version == "canonical-secret-v1"
    assert identity.as_dict()["secretKeyId"] == key_id


def test_secret_key_rotation_creates_distinct_identity() -> None:
    first = _make_observation(finding_type="secret", secret_key_id="secret-key-v1")
    second = _make_observation(finding_type="secret", secret_key_id="secret-key-v2")
    left = build_finding_identity(first, organisation_id=_ORGANISATION_ID)
    right = build_finding_identity(second, organisation_id=_ORGANISATION_ID)
    assert left.fingerprint != right.fingerprint


def test_metadata_snapshot_and_digest_track_changes_separately_from_identity() -> None:
    first = _make_observation()
    changed = _make_observation(
        scanner_severity="CRITICAL",
        title="Updated title",
        description="Updated description.",
        fixed_versions=("1.2.5", "1.2.4"),
        references=("https://example.test/z", "https://example.test/a"),
        location=ObservationLocation(
            path="src/main.py",
            resource="pkg:example/widget",
            start_line=30,
            end_line=31,
        ),
    )
    first_identity = build_finding_identity(
        first, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    changed_identity = build_finding_identity(
        changed, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    assert first_identity.fingerprint == changed_identity.fingerprint

    snapshot = finding_metadata_snapshot(changed)
    assert snapshot == {
        "schemaVersion": "finding-metadata-v1",
        "scannerSeverity": "CRITICAL",
        "title": "Updated title",
        "description": "Updated description.",
        "fixedVersions": ["1.2.4", "1.2.5"],
        "references": ["https://example.test/a", "https://example.test/z"],
        "location": {
            "path": "src/main.py",
            "resource": "pkg:example/widget",
            "startLine": 30,
            "endLine": 31,
        },
    }
    assert finding_metadata_digest(changed) == _canonical_digest(snapshot)
    assert finding_metadata_digest(first) != finding_metadata_digest(changed)


def test_metadata_snapshot_and_identity_dict_are_fresh_defensive_values() -> None:
    observation = _make_observation()
    identity = build_finding_identity(
        observation, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    identity_dict = identity.as_dict()
    identity_dict["lineage"] = {
        "kind": "repository",
        "repositoryId": _OTHER_REPOSITORY_ID,
    }
    metadata = finding_metadata_snapshot(observation)
    metadata["fixedVersions"] = ["injected"]
    assert identity.as_dict()["lineage"] == {
        "kind": "repository",
        "repositoryId": _REPOSITORY_ID,
    }
    assert finding_metadata_snapshot(observation)["fixedVersions"] == ["1.2.4"]


def test_invalid_repository_lineage_inputs_fail_with_fixed_safe_error() -> None:
    non_source = _make_observation(
        subject_type="image", subject_identity="sha256:" + "1" * 64
    )
    with pytest.raises(FindingCorrelationError) as exc_info:
        build_finding_identity(
            non_source,
            organisation_id=_ORGANISATION_ID,
            repository_id=_REPOSITORY_ID,
        )
    assert str(exc_info.value) == "Finding correlation input is invalid."
    assert _REPOSITORY_ID not in str(exc_info.value)

    with pytest.raises(FindingCorrelationError):
        build_finding_identity(_make_observation(), organisation_id="not-a-uuid")
    with pytest.raises(FindingCorrelationError):
        build_finding_identity(
            _make_observation(),
            organisation_id=_ORGANISATION_ID,
            repository_id="not-a-uuid",
        )
    with pytest.raises(FindingCorrelationError):
        build_finding_identity(object(), organisation_id=_ORGANISATION_ID)  # type: ignore[arg-type]


def test_secret_cross_tenant_scope_is_rejected_without_reflecting_values() -> None:
    secret = _make_observation(
        finding_type="secret",
        secret_scope_organisation_id=_OTHER_ORGANISATION_ID,
    )
    with pytest.raises(FindingCorrelationError) as exc_info:
        build_finding_identity(secret, organisation_id=_ORGANISATION_ID)
    assert str(exc_info.value) == "Finding correlation input is invalid."
    assert _OTHER_ORGANISATION_ID not in str(exc_info.value)


def test_invalid_or_rebound_observation_is_rejected_safely() -> None:
    observation = _make_observation()
    object.__setattr__(observation, "fingerprint", "f" * 64)
    with pytest.raises(FindingCorrelationError) as exc_info:
        finding_metadata_snapshot(observation)
    assert str(exc_info.value) == "Finding correlation input is invalid."
    assert "f" * 64 not in str(exc_info.value)


def test_direct_identity_construction_rejects_invalid_snapshot_tenant() -> None:
    observation = _make_observation()
    identity = build_finding_identity(
        observation, organisation_id=_ORGANISATION_ID, repository_id=_REPOSITORY_ID
    )
    snapshot = identity.as_dict()
    snapshot["organisationId"] = "invalid-tenant-value"
    snapshot_json = json.dumps(
        snapshot,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    with pytest.raises(FindingCorrelationError) as exc_info:
        FindingIdentityV1(
            finding_type="vulnerability",
            fingerprint_version="canonical-vulnerability-v1",
            fingerprint=_canonical_digest(snapshot),
            lineage_kind="repository",
            repository_id=_REPOSITORY_ID,
            subject_type=None,
            subject_identity=None,
            _snapshot_json=snapshot_json,
        )
    assert str(exc_info.value) == "Finding correlation input is invalid."
    assert "invalid-tenant-value" not in str(exc_info.value)
