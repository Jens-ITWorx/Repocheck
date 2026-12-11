from __future__ import annotations

import copy
import hashlib
import json
from uuid import uuid4

import pytest
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.models import SecurityPassportSupplementEvidencePin
from repocheck_api.passports.verify_export import main as verify_export_main
from repocheck_api.passports.verify_export import (
    verify_export,
    verify_export_with_parent,
)
from sqlalchemy import select
from test_evidence_api import ADMIN_HEADERS
from test_passport_evidence_snapshots import CountingReader, provenance_passport
from test_passports import artifact as artifact
from test_passports import read
from test_sbom_components import upload


@pytest.fixture
def supplement_subject(artifact):
    passport, _reader, provenance, _statement = provenance_passport(artifact)
    store = artifact.client.app.state.evidence_store.store
    artifact.client.app.state.evidence_store = store
    evidence = upload(
        artifact.client,
        json.dumps(
            {
                "schemaVersion": "artifact-test-evidence-v1",
                "artifactDigest": artifact.digest,
                "repositoryId": artifact.base.repository_id,
                "repositoryRevisionId": artifact.base.revision_id,
                "provenanceId": provenance,
                "executionId": str(uuid4()),
                "startedAt": "2026-01-01T00:00:00Z",
                "finishedAt": "2026-01-01T00:01:00Z",
                "suiteVersionDigest": "sha256:" + "b" * 64,
                "cases": [
                    {"caseId": "functional.health", "outcome": "passed"},
                    {"caseId": "security.path", "outcome": "failed"},
                ],
            }
        ).encode(),
        evidence_class="attestation",
    )
    registration = artifact.client.post(
        "/api/v1/artifact-evidence",
        headers=ADMIN_HEADERS,
        json={
            "schemaVersion": "artifact-evidence-registration-v1",
            "requestId": str(uuid4()),
            "evidenceId": evidence,
            "provenanceId": provenance,
        },
    )
    assert registration.status_code == 201, registration.text
    reader = CountingReader(store)
    artifact.client.app.state.evidence_store = reader
    base = "/api/v1/passports/" + passport["passportId"] + "/supplements"
    body = {
        "schemaVersion": "security-passport-supplement-request-v1",
        "requestId": str(uuid4()),
        "artifactEvidenceId": registration.json()["recordId"],
    }
    return artifact, passport, reader, base, body


def test_supplement_pins_additional_bytes_preserves_parent_and_replays_without_io(
    supplement_subject,
    tmp_path,
    capsys,
):
    artifact, passport, reader, base, body = supplement_subject
    before = canonical_json(read(artifact, passport))
    response = artifact.client.post(base, json=body)
    assert response.status_code == 201, response.text
    value = response.json()
    assert value["manifest"]["authority"] == "authenticated_registration_claim"
    assert value["manifest"]["artifactEvidence"]["counts"]["failed"] == 1
    assert len(value["manifest"]["gaps"]) == 2 and len(reader.calls) == 1
    assert artifact.client.post(base, json=body).json() == value
    assert len(reader.calls) == 1
    assert canonical_json(read(artifact, passport)) == before
    path = base + "/" + value["supplementId"]
    assert artifact.client.get(path).json() == value
    exported = artifact.client.get(path + "/export")
    assert exported.content == canonical_json(value).encode()
    assert verify_export(exported.content, value["manifestDigest"])
    parent_raw = before.encode()
    assert verify_export_with_parent(
        exported.content,
        value["manifestDigest"],
        parent_raw,
        passport["manifestDigest"],
    )
    mismatched = copy.deepcopy(value)
    mismatched["manifest"]["passport"]["evaluationId"] = str(uuid4())
    mismatched["manifestDigest"] = (
        "sha256:"
        + hashlib.sha256(canonical_json(mismatched["manifest"]).encode()).hexdigest()
    )
    mismatched_raw = canonical_json(mismatched).encode()
    assert verify_export(mismatched_raw, mismatched["manifestDigest"])
    assert not verify_export_with_parent(
        mismatched_raw,
        mismatched["manifestDigest"],
        parent_raw,
        passport["manifestDigest"],
    )
    for field, wrong in (
        ("provenanceId", str(uuid4())),
        ("organisationId", str(uuid4())),
        ("artifactDigest", "sha256:" + "0" * 64),
    ):
        mismatched = copy.deepcopy(value)
        mismatched["manifest"]["artifactEvidence"][field] = wrong
        mismatched["manifestDigest"] = (
            "sha256:"
            + hashlib.sha256(
                canonical_json(mismatched["manifest"]).encode()
            ).hexdigest()
        )
        mismatched_raw = canonical_json(mismatched).encode()
        assert verify_export(mismatched_raw, mismatched["manifestDigest"])
        assert not verify_export_with_parent(
            mismatched_raw,
            mismatched["manifestDigest"],
            parent_raw,
            passport["manifestDigest"],
        )
    child_file, parent_file = tmp_path / "child.json", tmp_path / "parent.json"
    child_file.write_bytes(exported.content)
    parent_file.write_bytes(parent_raw)
    args = [
        "--file",
        str(child_file),
        "--expected-manifest-digest",
        value["manifestDigest"],
        "--parent-file",
        str(parent_file),
    ]
    assert (
        verify_export_main(
            [*args, "--expected-parent-manifest-digest", passport["manifestDigest"]]
        )
        == 0
    )
    assert verify_export_main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == "PASSPORT_EXPORT_DIGEST_MATCHED\n"
    assert captured.err == "PASSPORT_EXPORT_VERIFICATION_FAILED\n"
    wrong_parent = {**value, "passportManifestDigest": "sha256:" + "0" * 64}
    assert not verify_export(
        canonical_json(wrong_parent).encode(), value["manifestDigest"]
    )
    assert (
        artifact.client.get(base).json()["items"][0]["supplementId"]
        == value["supplementId"]
    )


def test_missing_raw_fails_before_supplement_or_pin(supplement_subject):
    artifact, _passport, reader, base, body = supplement_subject
    reader.store.objects.clear()
    response = artifact.client.post(base, json=body)
    assert response.status_code == 503
    with artifact.sessions() as session:
        assert not list(session.scalars(select(SecurityPassportSupplementEvidencePin)))


def test_changed_request_binding_and_missing_pin_fail_closed(supplement_subject):
    artifact, _passport, _reader, base, body = supplement_subject
    response = artifact.client.post(base, json=body)
    assert response.status_code == 201, response.text
    value = response.json()
    changed = copy.deepcopy(body)
    changed["artifactEvidenceId"] = str(uuid4())
    assert artifact.client.post(base, json=changed).status_code == 409
    with artifact.sessions() as session, session.begin():
        pin = session.scalars(select(SecurityPassportSupplementEvidencePin)).one()
        session.delete(pin)
    assert artifact.client.get(base + "/" + value["supplementId"]).status_code == 503
