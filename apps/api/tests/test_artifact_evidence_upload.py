"""Narrow authenticated statement upload; no independent execution/trust claim."""

from __future__ import annotations

import hashlib
import json
from uuid import uuid4

from repocheck_api.evidence import EvidenceError
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ApiToken,
    ArtifactEvidenceRecord,
    EvidenceObject,
    OrganisationMembership,
    ServiceIdentity,
    User,
)
from repocheck_api.scans import router as scans_router
from repocheck_api.supply_chain import artifact_evidence as service
from repocheck_api.supply_chain import artifact_evidence_upload as upload_service
from repocheck_api.supply_chain.artifact_evidence_router import artifact_evidence_actor
from repocheck_api.supply_chain.artifact_evidence_upload_router import MAX_BODY_BYTES
from sqlalchemy import func, select
from test_artifact_evidence import subject as subject
from test_sbom_components import upload as upload_evidence

PATH = "/api/v1/artifact-evidence/uploads"


def body(document, raw=None):
    return {
        "schemaVersion": "artifact-evidence-upload-v1",
        "requestId": str(uuid4()),
        "provenanceId": document["provenanceId"],
        "statementUTF8": json.dumps(document, indent=2) + "\n" if raw is None else raw,
    }


def counts(client):
    with client.app.state.session_factory() as session:
        return tuple(
            session.scalar(select(func.count()).select_from(model))
            for model in (EvidenceObject, ArtifactEvidenceRecord)
        )


def unavailable(_):
    raise AssertionError("The storage client must not be constructed")


def test_exact_raw_bytes_claim_registration_and_lost_ack_replay_need_no_object_io(
    subject, monkeypatch
):
    client, fixture, headers, _, document, _ = subject
    payload = body(document)
    raw = payload["statementUTF8"].encode()
    response = client.post(PATH, headers=headers, json=payload)
    assert response.status_code == 201, response.text
    claim = response.json()
    assert claim["authority"] == "authenticated_registration_claim"
    assert claim["commitSha"] == fixture.revision
    assert claim["counts"] == {
        "total": 3,
        "passed": 1,
        "failed": 1,
        "error": 0,
        "skipped": 1,
    }
    assert (
        claim["statementDigest"]
        == "sha256:" + hashlib.sha256(canonical_json(document).encode()).hexdigest()
    )
    with client.app.state.session_factory() as session:
        evidence = session.get(EvidenceObject, claim["evidenceId"])
        assert evidence.sha256 == hashlib.sha256(raw).hexdigest()
        assert evidence.size_bytes == len(raw)
        assert client.app.state.evidence_store.objects[evidence.object_key] == raw
    retained = counts(client)
    monkeypatch.setattr(scans_router, "_resolve_store", unavailable)
    replay = client.post(PATH, headers=headers, json=payload)
    assert replay.status_code == 201 and replay.json() == claim
    changed = client.post(
        PATH,
        headers=headers,
        json={**payload, "statementUTF8": payload["statementUTF8"] + " "},
    )
    assert changed.status_code == 409
    assert changed.json()["error"]["code"] == "ARTIFACT_EVIDENCE_CONFLICT"
    assert counts(client) == retained


def test_all_binding_failures_are_rejected_before_storage_or_evidence_metadata(
    subject, monkeypatch
):
    client, _, headers, _, document, _ = subject
    before = counts(client)
    monkeypatch.setattr(scans_router, "_resolve_store", unavailable)
    for change, status in [
        ({"repositoryRevisionId": str(uuid4())}, 404),
        ({"repositoryId": str(uuid4())}, 404),
        ({"provenanceId": str(uuid4())}, 404),
        ({"artifactDigest": "sha256:" + "c" * 64}, 409),
        ({"finishedAt": "2999-01-01T00:00:00Z"}, 400),
    ]:
        payload = body({**document, **change})
        response = client.post(PATH, headers=headers, json=payload)
        assert response.status_code == status, response.text
    payload = body(document)
    payload["provenanceId"] = str(uuid4())
    assert client.post(PATH, headers=headers, json=payload).status_code == 404
    assert counts(client) == before


def test_strict_envelope_duplicate_raw_keys_depth_and_byte_limits_precede_io(
    subject, monkeypatch
):
    client, _, headers, _, document, _ = subject
    monkeypatch.setattr(scans_router, "_resolve_store", unavailable)
    before = counts(client)
    payload = body(document)
    encoded = json.dumps(payload)
    duplicate = encoded[:-1] + ',"requestId":' + json.dumps(payload["requestId"]) + "}"
    assert (
        client.post(
            PATH,
            headers={**headers, "content-type": "application/json"},
            content=duplicate,
        ).status_code
        == 400
    )
    assert (
        client.post(
            PATH, headers=headers, json={**payload, "evidenceClass": "raw_scan_report"}
        ).status_code
        == 400
    )
    duplicate_statement = json.dumps(document)[:-1] + ',"cases":[]}'
    for raw, status in [
        (duplicate_statement, 400),
        ("[" * 34 + "0" + "]" * 34, 413),
        (" " * (service.MAX_BYTES + 1), 413),
        ("\ud800", 400),
    ]:
        response = client.post(
            PATH,
            headers={**headers, "content-type": "application/json"},
            content=json.dumps(body(document, raw), ensure_ascii=True).encode("ascii"),
        )
        assert response.status_code == status, response.text
    oversized = client.post(
        PATH,
        headers={**headers, "content-type": "application/json"},
        content=b" " * (MAX_BODY_BYTES + 1),
    )
    assert oversized.status_code == 413
    assert counts(client) == before


def test_human_membership_and_ci_provenance_capability_remain_the_only_upload_authority(
    subject,
):
    client, fixture, headers, identity_id, document, _ = subject
    with client.app.state.session_factory() as session, session.begin():
        token = session.scalar(
            select(ApiToken).where(ApiToken.service_identity_id == identity_id)
        )
        token.scopes = ["provenance:ingest"]
    assert client.post(PATH, headers=headers, json=body(document)).status_code == 201
    with client.app.state.session_factory() as session, session.begin():
        session.get(ServiceIdentity, identity_id).kind = "agent"
    assert client.post(PATH, headers=headers, json=body(document)).status_code == 403
    user_id = str(uuid4())
    with client.app.state.session_factory() as session, session.begin():
        session.add(
            User(id=user_id, external_subject=user_id, display_name="Human claimant")
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=fixture.organisation_id,
                user_id=user_id,
                role="security_analyst",
            )
        )
    actor = Actor("user", user_id, fixture.organisation_id, "security_analyst")
    client.app.dependency_overrides[artifact_evidence_actor] = lambda: actor
    response = client.post(PATH, json=body(document))
    assert response.status_code == 201, response.text
    assert response.json()["createdBy"] == {"actorType": "user", "actorId": user_id}
    with client.app.state.session_factory() as session, session.begin():
        session.get(
            OrganisationMembership, (fixture.organisation_id, user_id)
        ).role = "viewer"
    assert client.post(PATH, json=body(document)).status_code == 403


def test_existing_raw_hash_with_incompatible_evidence_class_is_rejected_without_io(
    subject, monkeypatch
):
    client, _, headers, _, document, _ = subject
    payload = body(document)
    upload_evidence(client, payload["statementUTF8"].encode(), headers, "provenance")
    before = counts(client)
    monkeypatch.setattr(scans_router, "_resolve_store", unavailable)
    response = client.post(PATH, headers=headers, json=payload)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "ARTIFACT_EVIDENCE_OBJECT_INVALID"
    assert counts(client) == before


def test_registration_failure_rolls_back_evidence_metadata_in_the_same_sql_transaction(
    subject, monkeypatch
):
    client, _, headers, _, document, _ = subject
    before = counts(client)

    def failed_registration(*args, **kwargs):
        raise service.ArtifactEvidenceError(503, "ARTIFACT_EVIDENCE_INTEGRITY_FAILED")

    monkeypatch.setattr(service, "register_record", failed_registration)
    response = client.post(PATH, headers=headers, json=body(document))
    assert response.status_code == 503
    assert counts(client) == before


def test_central_deterministic_validation_error_is_safe400_not_retryable503(
    subject, monkeypatch
):
    client, _, headers, _, document, _ = subject
    before = counts(client)

    def refused(*args, **kwargs):
        raise EvidenceError("EVIDENCE_JSON_UNSAFE", "PRIVATE_VALIDATION_DETAIL", 422)

    monkeypatch.setattr(upload_service, "ingest_evidence", refused)
    response = client.post(PATH, headers=headers, json=body(document))
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "ARTIFACT_EVIDENCE_INVALID"
    assert "PRIVATE_VALIDATION_DETAIL" not in response.text
    assert counts(client) == before
