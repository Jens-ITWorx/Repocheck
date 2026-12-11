from __future__ import annotations

import hashlib
import io
import json

import pytest
from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterError,
    SecretProjectionRecord,
)
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.scans.secret_projection import (
    SecretProjectionError,
    inspect_secret_projection,
    prepare_secret_projection,
)

_ORG = "01900000-abcd-7000-8000-000000000001"
_SCAN = "01900000-0000-7000-8000-000000000002"
_EVIDENCE = "01900000-0000-7000-8000-000000000003"
_SUBJECT = f"sha256:{'a' * 64}"
_KEY = b"test-only dedicated hmac key material 32 bytes minimum"
_KEY_ID = "secret-key-2026-01"
_CANARY = "CANARY-secret-token-value-987654321"


def _encode(document: object) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _envelope(
    *, subject_type: str = "image", extra: object = None
) -> dict[str, object]:
    envelope: dict[str, object] = {
        "subject": {"type": subject_type, "identity": _SUBJECT}
    }
    if extra is not None:
        envelope["execution"] = extra
    return envelope


def _report(
    *,
    match: str = _CANARY,
    secret_target: str | None = None,
    artifact_name: str = "DROP_ARTIFACT_CANARY",
    secret_extras: dict[str, object] | None = None,
    result_extras: dict[str, object] | None = None,
) -> bytes:
    finding: dict[str, object] = {
        "RuleID": "generic-api-key",
        "Category": "cloud",
        "Severity": "HIGH",
        "Title": f"Secret title contains {match}",
        "Match": match,
        "StartLine": 7,
        "EndLine": 7,
        "Code": {"Lines": [{"Content": f"access_key={match}"}]},
        "Layer": {"Digest": f"sha256:{'c' * 64}"},
        "Offset": 125,
    }
    if secret_extras:
        finding.update(secret_extras)
    secret_result: dict[str, object] = {
        "Target": secret_target or "/workspace/app/.env",
        "Class": "secret",
        "Type": "filesystem",
        "Secrets": [finding],
        "UnknownResultField": "DROP_RESULT_CANARY",
    }
    vulnerability_result: dict[str, object] = {
        "Target": "registry.example.test/team/api:mutable-tag",
        "Class": "os-pkgs",
        "Type": "debian",
        "Vulnerabilities": [
            {
                "VulnerabilityID": "CVE-2026-1234",
                "PkgName": "libssl3",
                "InstalledVersion": "3.0.14-1~deb12u1",
                "Severity": "HIGH",
                "Title": "A safe vulnerability",
            }
        ],
    }
    if result_extras:
        vulnerability_result.update(result_extras)
    return _encode(
        {
            "SchemaVersion": 2,
            "Trivy": {"Version": "0.58.2", "Context": "DROP_CONTEXT_CANARY"},
            "ArtifactName": artifact_name,
            "Results": [secret_result, vulnerability_result],
        }
    )


def _context(
    payload: bytes,
    *,
    records: tuple[SecretProjectionRecord, ...] = (),
    original_report_digest: str | None = None,
    original_report_size_bytes: int | None = None,
    evidence_transform_version: str | None = None,
) -> AdapterContext:
    return AdapterContext(
        organisation_id=_ORG,
        scan_id=_SCAN,
        evidence_id=_EVIDENCE,
        scanner_version="0.58.2",
        subject_type="image",
        subject_identity=_SUBJECT,
        report_digest=f"sha256:{hashlib.sha256(payload).hexdigest()}",
        secret_projection=records,
        original_report_digest=original_report_digest,
        original_report_size_bytes=original_report_size_bytes,
        evidence_transform_version=evidence_transform_version,
    )


def test_no_positive_secrets_preserves_exact_bytes_without_a_key() -> None:
    payload = (
        b'{ "SchemaVersion": 2, "Results": '
        b'[{"Class":"secret","Target":"/workspace/no-secrets","Secrets":[]}]}\n'
    )
    assert not inspect_secret_projection(payload, envelope_data=_envelope())

    result = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(),
        hmac_key=None,
        key_id=None,
    )

    assert result.retained_payload == payload
    assert result.transform_version is None
    assert result.records == ()
    assert result.key_id is None


def test_positive_projection_drops_secret_text_and_unknown_fields() -> None:
    payload = _report()
    assert inspect_secret_projection(payload, envelope_data=_envelope())

    result = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(),
        hmac_key=_KEY,
        key_id=_KEY_ID,
    )

    retained = result.retained_payload.decode("utf-8")
    record = result.records[0].as_dict()
    assert result.transform_version == "trivy-secret-projection-v1"
    assert result.key_id == _KEY_ID
    assert _CANARY not in retained
    assert "DROP_CONTEXT_CANARY" not in retained
    assert "DROP_ARTIFACT_CANARY" not in retained
    assert "DROP_RESULT_CANARY" not in retained
    assert "Secrets" not in retained
    assert record == {
        "ruleId": "generic-api-key",
        "category": "cloud",
        "severity": "HIGH",
        "location": {
            "path": "/workspace/app/.env",
            "resource": None,
            "startLine": 7,
            "endLine": 7,
        },
        "valueHmacSha256": record["valueHmacSha256"],
        "keyId": _KEY_ID,
        "sourceLocator": "/Results/0/Secrets/0",
    }
    assert record["valueHmacSha256"] != _CANARY
    assert len(str(record["valueHmacSha256"])) == 64


def test_secret_hmac_is_tenant_scoped_and_keyed() -> None:
    payload = _report()
    first = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(),
        hmac_key=_KEY,
        key_id=_KEY_ID,
    )
    other_org = prepare_secret_projection(
        payload,
        organisation_id="01900000-abcd-7000-8000-000000000099",
        envelope_data=_envelope(),
        hmac_key=_KEY,
        key_id=_KEY_ID,
    )
    rotated = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(),
        hmac_key=b"a different dedicated key material of sufficient length",
        key_id="secret-key-2026-02",
    )

    assert first.records[0].value_hmac_sha256 != other_org.records[0].value_hmac_sha256
    assert first.records[0].value_hmac_sha256 != rotated.records[0].value_hmac_sha256
    assert first.records[0].key_id == _KEY_ID
    assert rotated.records[0].key_id == "secret-key-2026-02"


def test_missing_key_is_reported_only_after_candidate_validation() -> None:
    with pytest.raises(SecretProjectionError) as unavailable:
        prepare_secret_projection(
            _report(),
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=None,
            key_id=None,
        )
    assert unavailable.value.code == "key_unavailable"

    with pytest.raises(SecretProjectionError) as malformed:
        prepare_secret_projection(
            _report(match="short"),
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=None,
            key_id=None,
        )
    assert malformed.value.code == "malformed_report"


def test_short_candidate_is_rejected_without_persistence_payload() -> None:
    payload = _report(match="short")
    with pytest.raises(SecretProjectionError) as raised:
        prepare_secret_projection(
            payload,
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=_KEY,
            key_id=_KEY_ID,
        )
    assert raised.value.code == "malformed_report"
    assert "short" not in str(raised.value)


def test_reflection_in_required_report_field_is_rejected() -> None:
    payload = _report(
        result_extras={
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-1234",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.14-1~deb12u1",
                    "Severity": "HIGH",
                    "Title": f"{_CANARY} reflected into a required finding",
                }
            ]
        }
    )
    with pytest.raises(SecretProjectionError) as raised:
        prepare_secret_projection(
            payload,
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=_KEY,
            key_id=_KEY_ID,
        )
    assert raised.value.code == "unsafe_content"
    assert _CANARY not in str(raised.value)


def test_reflection_in_validated_envelope_is_rejected() -> None:
    with pytest.raises(SecretProjectionError) as raised:
        prepare_secret_projection(
            _report(),
            organisation_id=_ORG,
            envelope_data=_envelope(extra={"pipeline": _CANARY}),
            hmac_key=_KEY,
            key_id=_KEY_ID,
        )
    assert raised.value.code == "unsafe_content"
    assert _CANARY not in str(raised.value)


def test_candidate_reflected_by_configured_key_id_is_rejected() -> None:
    candidate = "configured-key-id-reflection-candidate"
    with pytest.raises(SecretProjectionError) as raised:
        prepare_secret_projection(
            _report(match=candidate),
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=_KEY,
            key_id=candidate,
        )
    assert raised.value.code == "unsafe_content"
    assert candidate not in str(raised.value)


@pytest.mark.parametrize(
    "result_extras",
    [
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-1234",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.14-1~deb12u1",
                    "Severity": "HIGH",
                    "Title": {"Code": "unmatched-source-canary"},
                }
            ]
        },
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-1234",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.14-1~deb12u1",
                    "Severity": "HIGH",
                    "PkgIdentifier": {"PURL": {"Code": "unmatched-source-canary"}},
                }
            ]
        },
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-1234",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.14-1~deb12u1",
                    "Severity": "HIGH",
                    "References": [{"Code": "unmatched-source-canary"}],
                }
            ]
        },
        {
            "Misconfigurations": [
                {
                    "ID": "AVD-EXAMPLE-0001",
                    "CauseMetadata": {"Resource": {"Code": "unmatched-source-canary"}},
                }
            ]
        },
        {"Vulnerabilities": {"Title": "unmatched-source-canary"}},
    ],
    ids=(
        "nested-title",
        "nested-purl",
        "nested-reference",
        "nested-misconfiguration-resource",
        "wrong-collection-shape",
    ),
)
def test_positive_projection_rejects_wrong_shapes_in_retained_fields(
    result_extras: dict[str, object],
) -> None:
    payload = _report(result_extras=result_extras)

    with pytest.raises(SecretProjectionError) as raised:
        inspect_secret_projection(payload, envelope_data=_envelope())

    assert raised.value.code == "malformed_report"
    assert "unmatched-source-canary" not in str(raised.value)


def test_image_config_secret_target_does_not_become_file_identity() -> None:
    projections = []
    fingerprints = []
    for image_name in (
        "registry.example.test/team/api:tag-one",
        "registry.example.test/team/api:tag-two",
    ):
        payload = _report(secret_target=image_name, artifact_name=image_name)
        result = prepare_secret_projection(
            payload,
            organisation_id=_ORG,
            envelope_data=_envelope(subject_type="image"),
            hmac_key=_KEY,
            key_id=_KEY_ID,
        )
        projections.append(result)
        context = _context(
            result.retained_payload,
            records=result.records,
            original_report_digest=f"sha256:{hashlib.sha256(payload).hexdigest()}",
            original_report_size_bytes=len(payload),
            evidence_transform_version=result.transform_version,
        )
        normalized = TrivyJsonAdapter().parse(
            io.BytesIO(result.retained_payload), context
        )
        fingerprints.append(
            next(
                item.fingerprint
                for item in normalized.observations
                if item.finding_type == "secret"
            )
        )

    assert all(item.records[0].location.path is None for item in projections)
    assert fingerprints[0] == fingerprints[1]


def test_client_cannot_supply_reserved_manifest_marker() -> None:
    payload = _encode(
        {
            "SchemaVersion": 2,
            "Results": [],
            "VulnWeaveSecretManifest": {"records": []},
        }
    )
    with pytest.raises(SecretProjectionError) as raised:
        inspect_secret_projection(payload, envelope_data=_envelope())
    assert raised.value.code == "unsafe_content"


def test_secret_observations_are_emitted_only_from_typed_server_projection() -> None:
    payload = _report()
    projected = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(),
        hmac_key=_KEY,
        key_id=_KEY_ID,
    )
    retained = projected.retained_payload
    context = _context(
        retained,
        records=projected.records,
        original_report_digest=f"sha256:{hashlib.sha256(payload).hexdigest()}",
        original_report_size_bytes=len(payload),
        evidence_transform_version=projected.transform_version,
    )

    result = TrivyJsonAdapter().parse(io.BytesIO(retained), context)

    secrets = [item for item in result.observations if item.finding_type == "secret"]
    assert len(secrets) == 1
    finding = secrets[0]
    assert finding.title == "Detected secret"
    assert finding.description is None
    assert finding.fixed_versions == ()
    assert finding.references == ()
    assert finding.evidence_locator == "manifest:/records/0"
    assert finding.source_locator == "/Results/0/Secrets/0"
    assert finding.original_report_digest == context.original_report_digest
    assert finding.secret_key_id == _KEY_ID
    assert finding.secret_value_hmac_sha256 == projected.records[0].value_hmac_sha256
    assert result.capabilities.supported_types == (
        "license",
        "misconfiguration",
        "secret",
        "vulnerability",
    )
    assert result.capabilities.observed_types == ("secret", "vulnerability")
    assert result.capabilities.authoritative_types == ()
    assert _CANARY not in json.dumps(result.as_dict())


def test_secret_identity_excludes_line_hints_and_uses_org_key_id() -> None:
    payload = _report()
    projected = prepare_secret_projection(
        payload,
        organisation_id=_ORG,
        envelope_data=_envelope(subject_type="repository"),
        hmac_key=_KEY,
        key_id=_KEY_ID,
    )
    assert projected.records[0].location.path == "/workspace/app/.env"

    # The exact recipe is exercised through the public helper so that line
    # movement and source-record ordering cannot change identity.
    from repocheck_api.adapters.sdk import secret_observation_fingerprint

    first_version, first = secret_observation_fingerprint(
        organisation_id=_ORG,
        rule_id="generic-api-key",
        category="cloud",
        value_hmac_sha256="a" * 64,
        key_id=_KEY_ID,
        subject_type="repository",
        subject_identity=f"git:sha1:{'b' * 40}",
        location=projected.records[0].location,
    )
    second_version, second = secret_observation_fingerprint(
        organisation_id=_ORG,
        rule_id="generic-api-key",
        category="cloud",
        value_hmac_sha256="a" * 64,
        key_id=_KEY_ID,
        subject_type="repository",
        subject_identity=f"git:sha1:{'b' * 40}",
        location=type(projected.records[0].location)(
            path=projected.records[0].location.path,
            start_line=99,
            end_line=100,
        ),
    )
    assert first_version == second_version == "secret-v1"
    assert first == second


def test_image_secret_file_paths_remain_distinct_but_display_tags_do_not() -> None:
    def normalized(payload: bytes):
        projection = prepare_secret_projection(
            payload,
            organisation_id=_ORG,
            envelope_data=_envelope(),
            hmac_key=_KEY,
            key_id=_KEY_ID,
        )
        context = _context(
            projection.retained_payload,
            records=projection.records,
            original_report_digest=f"sha256:{hashlib.sha256(payload).hexdigest()}",
            original_report_size_bytes=len(payload),
            evidence_transform_version=projection.transform_version,
        )
        return TrivyJsonAdapter().parse(
            io.BytesIO(projection.retained_payload), context
        )

    first = normalized(
        _report(secret_target="/app/.env", artifact_name="team/app:tag-a")
    )
    second = normalized(
        _report(secret_target="/app/config.json", artifact_name="team/app:tag-b")
    )
    first_secret = next(
        item for item in first.observations if item.finding_type == "secret"
    )
    second_secret = next(
        item for item in second.observations if item.finding_type == "secret"
    )
    assert first_secret.location.path == "/app/.env"
    assert second_secret.location.path == "/app/config.json"
    assert first_secret.fingerprint != second_secret.fingerprint

    same_path_a = normalized(
        _report(secret_target="/app/.env", artifact_name="team/app:tag-a")
    )
    same_path_b = normalized(
        _report(secret_target="/app/.env", artifact_name="team/app:tag-b")
    )
    same_a = next(
        item for item in same_path_a.observations if item.finding_type == "secret"
    )
    same_b = next(
        item for item in same_path_b.observations if item.finding_type == "secret"
    )
    assert same_a.fingerprint == same_b.fingerprint


def test_adapter_rejects_a_positive_secret_in_retained_report() -> None:
    payload = _report()
    with pytest.raises(AdapterError) as raised:
        TrivyJsonAdapter().parse(io.BytesIO(payload), _context(payload))
    assert raised.value.code == "unsafe_content"
    assert _CANARY not in str(raised.value)
