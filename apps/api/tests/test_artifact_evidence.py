from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import (
    ApiToken,
    ArtifactEvidenceRecord,
    AuditEvent,
    EvidenceObject,
    ProvenanceStatement,
    RepositoryRevision,
    ServiceIdentity,
    new_id,
)
from repocheck_api.supply_chain.artifact_evidence import (
    ArtifactEvidenceError,
    parse_statement,
)
from repocheck_api.supply_chain.artifact_evidence_router import (
    ArtifactEvidenceError as RouterError,
)
from repocheck_api.supply_chain.artifact_evidence_router import (
    artifact_evidence_error_handler,
    router,
)
from sqlalchemy import func, select
from test_sbom_components import upload
from test_scan_v2_ingest import MemoryEvidenceStore, build_v2_ingest_fixture

BASE = "/api/v1/artifact-evidence"
ARTIFACT = "sha256:" + "a" * 64


@pytest.fixture
def subject(client):
    app = client.app
    if not any(getattr(route, "path", None) == BASE for route in app.routes):
        app.include_router(router)
    app.add_exception_handler(RouterError, artifact_evidence_error_handler)
    app.middleware_stack = None
    fixture = build_v2_ingest_fixture(app.state.session_factory)
    app.state.evidence_store = MemoryEvidenceStore()
    identity_id, token = new_id(), "vw_artifact_evidence_test_only"
    with app.state.session_factory() as session, session.begin():
        session.add(
            ServiceIdentity(
                id=identity_id,
                organisation_id=fixture.organisation_id,
                name="artifact-producer",
                kind="ci",
            )
        )
        session.flush()
        session.add(
            ApiToken(
                service_identity_id=identity_id,
                token_hash=hash_service_token(token),
                scopes=["evidence:write", "provenance:ingest", "provenance:read"],
            )
        )
    headers = {"Authorization": "Bearer " + token}
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact", "digest": {"sha256": ARTIFACT[7:]}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://example.invalid/build/v1",
                "resolvedDependencies": [],
            },
            "runDetails": {"builder": {"id": "https://example.invalid/builder"}},
        },
    }
    provenance_evidence = upload(
        client, json.dumps(statement).encode(), headers, "provenance"
    )
    response = client.post(
        "/api/v1/provenance",
        headers=headers,
        json={
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": provenance_evidence,
            "artifactDigest": ARTIFACT,
        },
    )
    assert response.status_code == 201, response.text
    provenance_id = response.json()["provenanceId"]
    document = {
        "schemaVersion": "artifact-test-evidence-v1",
        "artifactDigest": ARTIFACT,
        "repositoryId": fixture.repository_id,
        "repositoryRevisionId": fixture.revision_id,
        "provenanceId": provenance_id,
        "executionId": str(uuid4()),
        "startedAt": "2026-01-01T00:00:00Z",
        "finishedAt": "2026-01-01T00:01:00Z",
        "suiteVersionDigest": "sha256:" + "b" * 64,
        "cases": [
            {"caseId": "functional.health", "outcome": "passed"},
            {"caseId": "security.path", "outcome": "failed"},
            {"caseId": "functional.optional", "outcome": "skipped"},
        ],
    }

    def register(
        value=None, *, request_id=None, extra_headers=None, statement_id=provenance_id
    ):
        evidence_id = upload(
            client,
            json.dumps(document if value is None else value).encode(),
            headers,
            "attestation",
        )
        body = {
            "schemaVersion": "artifact-evidence-registration-v1",
            "requestId": request_id or str(uuid4()),
            "evidenceId": evidence_id,
            "provenanceId": statement_id,
        }
        result = client.post(BASE, headers=extra_headers or headers, json=body)
        return result, body

    return client, fixture, headers, identity_id, document, register


def test_provenance_filter_precedes_attribution_pagination(subject):
    client, _, headers, _, document, register = subject
    first, _ = register()
    assert first.status_code == 201
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact", "digest": {"sha256": ARTIFACT[7:]}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/other-build"},
            "runDetails": {"builder": {"id": "https://example.invalid/other-builder"}},
        },
    }
    evidence = upload(client, json.dumps(statement).encode(), headers, "provenance")
    provenance = client.post(
        "/api/v1/provenance",
        headers=headers,
        json={
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": evidence,
            "artifactDigest": ARTIFACT,
        },
    )
    assert provenance.status_code == 201
    other = provenance.json()["provenanceId"]
    second, _ = register(
        {**document, "provenanceId": other, "executionId": str(uuid4())},
        statement_id=other,
    )
    assert second.status_code == 201
    query = {"artifactDigest": ARTIFACT, "limit": 1}
    assert client.get(BASE, headers=headers, params=query).json()["items"] == [
        second.json()
    ]
    scoped = client.get(
        BASE,
        headers=headers,
        params={**query, "provenanceId": document["provenanceId"]},
    )
    assert scoped.status_code == 200
    assert scoped.json() == {
        "schemaVersion": "artifact-evidence-list-v1",
        "provenanceId": document["provenanceId"],
        "items": [first.json()],
        "nextOffset": None,
    }


def test_real_registration_replay_and_metadata_queries_preserve_claim_authority(
    subject,
):
    client, fixture, headers, _, document, register = subject
    response, body = register()
    assert response.status_code == 201, response.text
    record = response.json()
    assert record["counts"] == {
        "total": 3,
        "passed": 1,
        "failed": 1,
        "error": 0,
        "skipped": 1,
    }
    assert record["authority"] == "authenticated_registration_claim"
    assert record["commitSha"] == fixture.revision
    assert record["executionId"] == document["executionId"]
    assert {gap["reason"] for gap in record["gaps"]} == {
        "source_artifact_link_not_independently_verified",
        "test_execution_not_independently_verified",
    }
    assert (
        "cases" not in record
        and "statement" not in record
        and "object_key" not in json.dumps(record)
    )
    # Replay and metadata reads retain accepted facts without another raw read.
    client.app.state.evidence_store.objects.clear()
    replay = client.post(BASE, headers=headers, json=body)
    assert replay.status_code == 201 and replay.json() == record
    detail = client.get(BASE + "/" + record["recordId"], headers=headers)
    assert detail.status_code == 200 and detail.json() == record
    assert detail.headers["cache-control"] == "no-store"
    listing = client.get(
        BASE, headers=headers, params={"artifactDigest": ARTIFACT, "limit": 1}
    )
    assert listing.status_code == 200 and listing.json()["items"] == [record]
    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(ArtifactEvidenceRecord))
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "artifact_evidence.registered")
            )
            == 1
        )
    conflict = client.post(
        BASE, headers=headers, json={**body, "evidenceId": str(uuid4())}
    )
    assert conflict.status_code == 409


@pytest.mark.parametrize(
    "target", ["record", "source", "provenance", "evidence", "audit"]
)
def test_read_rejects_changed_record_reference_or_audit_metadata(subject, target):
    client, fixture, headers, _, _, register = subject
    response, _ = register()
    assert response.status_code == 201, response.text
    record = response.json()
    with client.app.state.session_factory() as session, session.begin():
        if target == "record":
            session.get(
                ArtifactEvidenceRecord, record["recordId"]
            ).created_by_actor_id = new_id()
        elif target == "source":
            session.get(RepositoryRevision, fixture.revision_id).revision = "e" * 40
        elif target == "provenance":
            session.get(
                ProvenanceStatement, record["provenanceId"]
            ).builder_id = "changed"
        elif target == "evidence":
            session.get(EvidenceObject, record["evidenceId"]).size_bytes += 1
        else:
            audit = session.scalar(
                select(AuditEvent).where(
                    AuditEvent.action == "artifact_evidence.registered"
                )
            )
            audit.payload = {}
    result = client.get(BASE + "/" + record["recordId"], headers=headers)
    assert (
        result.status_code == 503
        and result.json()["error"]["code"] == "ARTIFACT_EVIDENCE_INTEGRITY_FAILED"
    )


def test_non_ci_agent_and_revoked_identity_cannot_write_and_tenant_ids_do_not_leak(
    subject,
):
    client, _, headers, identity_id, _, register = subject
    response, body = register()
    assert response.status_code == 201, response.text
    with client.app.state.session_factory() as session, session.begin():
        session.get(ServiceIdentity, identity_id).kind = "integration"
    assert (
        client.post(
            BASE, headers=headers, json={**body, "requestId": str(uuid4())}
        ).status_code
        == 403
    )
    # Read scope remains useful for a read-only integration.
    assert (
        client.get(
            BASE + "/" + response.json()["recordId"], headers=headers
        ).status_code
        == 200
    )
    assert client.get(BASE + "/" + str(uuid4()), headers=headers).status_code == 404
    with client.app.state.session_factory() as session, session.begin():
        session.get(ServiceIdentity, identity_id).kind = "agent"
    assert client.get(BASE, headers=headers).status_code == 403
    with client.app.state.session_factory() as session, session.begin():
        session.get(ServiceIdentity, identity_id).disabled_at = datetime.now(UTC)
    assert client.get(BASE, headers=headers).status_code == 401


@pytest.mark.parametrize("mutation", ["artifact", "revision", "provenance"])
def test_registration_rejects_unrelated_bindings_without_rows(subject, mutation):
    client, _, _, _, document, register = subject
    value = copy.deepcopy(document)
    value[
        {
            "artifact": "artifactDigest",
            "revision": "repositoryRevisionId",
            "provenance": "provenanceId",
        }[mutation]
    ] = "sha256:" + "c" * 64 if mutation == "artifact" else str(uuid4())
    response, _ = register(value)
    assert response.status_code in {404, 409}, response.text
    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(ArtifactEvidenceRecord))
            == 0
        )


def test_parser_rejects_duplicate_keys_free_text_fake_totals_future_and_duplicate_cases():
    at = datetime(2026, 1, 2, tzinfo=UTC)
    value: dict[str, Any] = {
        "schemaVersion": "artifact-test-evidence-v1",
        "artifactDigest": ARTIFACT,
        "repositoryId": str(uuid4()),
        "repositoryRevisionId": str(uuid4()),
        "provenanceId": str(uuid4()),
        "executionId": str(uuid4()),
        "startedAt": "2026-01-01T00:00:00Z",
        "finishedAt": "2026-01-01T00:01:00Z",
        "suiteVersionDigest": "sha256:" + "b" * 64,
        "cases": [{"caseId": "functional.health", "outcome": "passed"}],
    }
    invalid = [
        b'{"schemaVersion":1,"schemaVersion":2}',
        json.dumps({**value, "passed": True}).encode(),
        json.dumps({**value, "finishedAt": "2027-01-01T00:00:00Z"}).encode(),
        json.dumps({**value, "cases": value["cases"] * 2}).encode(),
        json.dumps(
            {**value, "cases": [{"caseId": "functional.health", "outcome": []}]}
        ).encode(),
        json.dumps(
            {
                **value,
                "cases": [
                    {"caseId": "https://example.invalid/output", "outcome": "passed"}
                ],
            }
        ).encode(),
    ]
    for data in invalid:
        with pytest.raises(ArtifactEvidenceError):
            parse_statement(data, at=at)
    assert parse_statement(json.dumps(value).encode(), at=at) == value
