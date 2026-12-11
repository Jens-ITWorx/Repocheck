from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import test_findings_processing as scans
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from repocheck_api.governance.policy import activate_policy_version
from repocheck_api.governance.policy_core import PolicyDefinitionError, builtin_id
from repocheck_api.governance.release import (
    build_release_input,
    replay_release_evaluation,
)
from repocheck_api.governance.release_core import (
    RELEASE_BUILTINS,
    VERIFIED_RELEASE_POLICY,
    ReleaseDefinitionV1,
    ReleaseInputV1,
    evaluate_release,
)
from repocheck_api.models import (
    AuditEvent,
    PolicyVersion,
    ProvenanceVerification,
    new_id,
)
from sqlalchemy import func, select
from test_evidence_api import ADMIN_HEADERS
from test_provenance_trust import ROOTS, add_root, sign
from test_release_readiness import Artifact, _input
from test_sbom_components import upload

ID = "0199e5a0-0000-7000-8000-000000000099"
HASH = "sha256:" + "a" * 64
BUILDER = "https://ci.example.test/builder"


def facts(**changes: Any) -> dict[str, Any]:
    value = {
        "provenanceId": ID,
        "evidenceId": ID,
        "statementDigest": HASH,
        "evidenceDigest": HASH,
        "subjectBinding": "statement_subject",
        "builderId": BUILDER,
        "verificationId": ID,
        "verificationResult": "trusted",
        "signatureValid": True,
        "verifiedAt": "2026-10-24T11:00:00.000000Z",
        "verifierVersion": "dsse-key-v1",
        "trustRootId": ID,
        "keyId": HASH,
        "rootState": "active",
        "rootBuilderAllowed": True,
        "rootKeyMatches": True,
    }
    value.update(changes)
    return value


def result(trust: dict[str, Any] | None) -> dict[str, Any]:
    inputs = ReleaseInputV1.from_dict(
        _input(schemaVersion="release-input-v2", trust=trust)
    )
    return evaluate_release(VERIFIED_RELEASE_POLICY, inputs)


def rule(result: dict[str, Any], name: str) -> dict[str, Any]:
    return next(item for item in result["rules"] if item["rule"] == name)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"rootState": "key_revoked"}, "key_revoked"),
        ({"rootState": "key_expired"}, "key_expired"),
        ({"rootState": "key_not_yet_valid"}, "key_not_yet_valid"),
        ({"rootState": "missing"}, "trust_root_missing"),
        ({"rootBuilderAllowed": False}, "builder_not_allowed"),
        ({"rootKeyMatches": False}, "trust_root_mismatch"),
        ({"verificationResult": "untrusted"}, "signature_untrusted"),
        (
            {"signatureValid": False, "verificationResult": "untrusted"},
            "signature_invalid_or_unknown",
        ),
        ({"subjectBinding": "uploader_declared"}, "provenance_subject_unbound"),
        ({"verifiedAt": "2026-10-25T00:00:00.000000Z"}, "verification_in_future"),
        ({"verifierVersion": "future-unknown-v1"}, "signature_profile_unsupported"),
    ],
)
def test_trust_failure_cannot_be_waived(changes, reason) -> None:
    checked = rule(result(facts(**changes)), "signature")
    assert checked["assessed"] is True and checked["outcome"] == "block"
    assert checked["waivable"] is False and checked["waivedCount"] == 0
    assert [item["reason"] for item in checked["violations"]] == [reason]


def test_bound_current_trust_passes_and_missing_provenance_blocks() -> None:
    assert result(facts())["decision"] == "pass"
    assert result(None)["decision"] == "block"
    assert rule(result(facts(builderId=None)), "provenance")["outcome"] == "block"


def test_v1_definitions_digests_and_input_shape_stay_unchanged() -> None:
    for definition in RELEASE_BUILTINS:
        raw = definition.as_dict()
        assert raw["schemaVersion"] == "vulnweave-release-policy-v1"
        assert ReleaseDefinitionV1.from_dict(raw).digest == definition.digest
        inputs = ReleaseInputV1.from_dict(_input())
        assert "trust" not in inputs.as_dict()
        assert (
            rule(evaluate_release(definition, inputs), "signature")["assessed"] is False
        )
        rules = raw["rules"]
        assert isinstance(rules, dict) and isinstance(rules["signature"], dict)
        rules["signature"]["effect"] = "block"
        with pytest.raises(PolicyDefinitionError):
            ReleaseDefinitionV1.from_dict(raw)
    with pytest.raises(PolicyDefinitionError):
        evaluate_release(VERIFIED_RELEASE_POLICY, ReleaseInputV1.from_dict(_input()))


@pytest.mark.parametrize(
    "change",
    [
        {"provenanceId": "other"},
        {"evidenceDigest": "tag:latest"},
        {"rootKeyMatches": 1},
        {"verificationId": None},
        {"signatureValid": False},
        {"trustRootId": None},
        {"rootState": "unknown"},
        {"extra": "ignored?"},
    ],
)
def test_malformed_trust_facts_fail_closed(change) -> None:
    with pytest.raises(PolicyDefinitionError):
        result(facts(**change))


@pytest.fixture
def artifact(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Artifact:
    fixture = Artifact(client, monkeypatch)
    fixture.register_sbom()
    return fixture


def activate(artifact: Artifact, version: str, sequence: int) -> None:
    with artifact.sessions() as session, session.begin():
        activate_policy_version(
            session,
            organisation_id=artifact.org,
            actor_type="user",
            actor_id=artifact.admin,
            actor_role="administrator",
            policy_version_id=builtin_id(version),
            expected_sequence=sequence,
            request_id="release-trust",
        )


def register_statement(artifact: Artifact, key, *, bound=True) -> tuple[str, str]:
    payload = json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "image",
                    "digest": {"sha256": artifact.digest.removeprefix("sha256:")},
                }
            ]
            if bound
            else [],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {"buildType": "https://ci.example.test/build"},
                "runDetails": {"builder": {"id": BUILDER}},
            },
        }
    ).encode()
    evidence = upload(artifact.client, sign(key, payload), evidence_class="attestation")
    response = artifact.client.post(
        "/api/v1/provenance",
        json={
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": evidence,
            "artifactDigest": artifact.digest,
        },
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201, response.text
    return response.json()["provenanceId"], evidence


def verify(artifact: Artifact, provenance_id: str) -> dict[str, Any]:
    response = artifact.client.post(
        f"/api/v1/provenance/{provenance_id}/verifications",
        json={"schemaVersion": "provenance-verify-v1"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_signed_release_revocation_and_historical_replay(artifact: Artifact) -> None:
    artifact.scan(scans._clean_report(scans._all_types_report()))
    key = ed25519.Ed25519PrivateKey.generate()
    added = add_root(artifact.client, key, builderIds=[BUILDER])
    assert added.status_code == 201, added.text
    provenance_id, evidence_id = register_statement(artifact, key)
    verified = verify(artifact, provenance_id)
    assert verified["result"] == "trusted"
    old = artifact.record()
    assert "trust" not in old["input"]
    activate(artifact, "release-verified-v2", 0)
    record = artifact.record()
    assert record["decision"] == "pass"
    trust = record["input"]["trust"]
    assert (
        trust["evidenceId"] == evidence_id
        and trust["verificationId"] == verified["verificationId"]
    )
    assert trust["rootState"] == "active"
    with artifact.sessions() as session:
        counts = (
            session.scalar(select(func.count()).select_from(ProvenanceVerification)),
            session.scalar(select(func.count()).select_from(AuditEvent)),
        )
    assert artifact.readiness()["changedSinceRecorded"] is False
    with artifact.sessions() as session:
        assert counts == (
            session.scalar(select(func.count()).select_from(ProvenanceVerification)),
            session.scalar(select(func.count()).select_from(AuditEvent)),
        )
    revoke = artifact.client.post(
        f"{ROOTS}/{added.json()['trustRootId']}/revoke",
        json={"schemaVersion": "provenance-trust-root-revoke-v1"},
        headers=ADMIN_HEADERS,
    )
    assert revoke.status_code == 200, revoke.text
    preview = artifact.readiness()
    assert preview["changedSinceRecorded"] is True
    assert (
        rule(preview["preview"]["result"], "signature")["violations"][0]["reason"]
        == "key_revoked"
    )
    assert artifact.record()["decision"] == "block"
    with artifact.sessions() as session:
        for retained in (old, record):
            replay = replay_release_evaluation(
                session,
                organisation_id=artifact.org,
                evaluation_id=retained["evaluationId"],
            )
            assert (
                replay["reproducible"] is True
                and replay["replayedDecision"] == retained["decision"]
            )


def test_expiry_newer_statement_and_digest_binding(artifact: Artifact) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    until = datetime.now(UTC) + timedelta(hours=1)
    added = add_root(artifact.client, key, validUntil=until.isoformat())
    assert added.status_code == 201
    provenance_id, _ = register_statement(artifact, key)
    verify(artifact, provenance_id)
    activate(artifact, "release-verified-v2", 0)
    assert (
        rule(artifact.readiness()["preview"]["result"], "signature")["outcome"]
        == "pass"
    )
    later = artifact.readiness(until + timedelta(seconds=1))
    assert (
        rule(later["preview"]["result"], "signature")["violations"][0]["reason"]
        == "key_expired"
    )
    newer, _ = register_statement(artifact, key, bound=False)
    verify(artifact, newer)
    current = artifact.readiness()["preview"]
    assert current["input"]["trust"]["provenanceId"] == newer
    assert (
        rule(current["result"], "signature")["violations"][0]["reason"]
        == "provenance_subject_unbound"
    )
    activate(artifact, "release-v1", 1)
    assert "trust" not in artifact.readiness()["preview"]["input"]


def test_new_builtin_and_current_policy_remain_visible_with_truncated_history(
    artifact: Artifact,
) -> None:
    with artifact.sessions() as session, session.begin():
        for index in range(101):
            raw = RELEASE_BUILTINS[0].as_dict()
            raw["version"] = f"history-{index}"
            parsed = ReleaseDefinitionV1.from_dict(raw)
            session.add(
                PolicyVersion(
                    id=new_id(),
                    organisation_id=artifact.org,
                    kind="release",
                    version=parsed.version,
                    title=parsed.title,
                    definition=parsed.as_dict(),
                    definition_digest=parsed.digest,
                    origin="registered",
                    created_by_user_id=artifact.admin,
                    created_at=datetime.now(UTC) - timedelta(days=2),
                )
            )
    response = artifact.client.get(
        "/api/v1/policies?kind=release", headers=ADMIN_HEADERS
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["truncated"] is True and len(payload["versions"]) == 100
    assert "release-verified-v2" not in [
        item["version"] for item in payload["versions"]
    ]
    assert "release-verified-v2" in [
        item["version"] for item in payload["builtinVersions"]
    ]
    activate(artifact, "release-verified-v2", 0)
    response = artifact.client.get(
        "/api/v1/policies?kind=release", headers=ADMIN_HEADERS
    )
    assert response.json()["active"]["version"] == "release-verified-v2"


def test_trust_for_same_digest_in_another_tenant_is_not_selected(
    artifact: Artifact, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    assert add_root(artifact.client, key).status_code == 201
    provenance_id, _ = register_statement(artifact, key)
    assert verify(artifact, provenance_id)["result"] == "trusted"
    other = Artifact(client, monkeypatch, digest=artifact.digest)
    with artifact.sessions() as session:
        inputs = build_release_input(
            session,
            organisation_id=other.org,
            digest=artifact.digest,
            now=datetime.now(UTC),
            schema_version="release-input-v2",
        )
        assert inputs.trust is None
