from __future__ import annotations

import copy
import json
from dataclasses import replace
from uuid import uuid4

import pytest
from repocheck_api.agent_lab import challenges, core
from repocheck_api.agent_lab.router import lab_actor
from repocheck_api.models import AuditEvent, EvidenceObject, LabChallengeVersion
from sqlalchemy import func, select
from test_agent_lab_core import registration
from test_runtime_collectors import admin as admin
from test_scan_v2_ingest import MemoryEvidenceStore

BASE = "/api/v1/lab/challenges"
CANARY = "PUBLIC_STARTER_SOURCE_NOT_BROWSE_METADATA"


@pytest.fixture
def lab(client, admin):
    client.app.dependency_overrides[lab_actor] = lambda: admin
    store = MemoryEvidenceStore()
    # Provided-candidate source is retained as exact opaque bytes.
    store.content_types = frozenset({"application/json", "application/octet-stream"})
    client.app.state.evidence_store = store
    return client, admin, store


def register(lab, value=None):
    response = lab[0].post(BASE, json=registration() if value is None else value)
    assert response.status_code == 201, response.text
    return response.json()


def test_register_read_list_withdraw_metadata_only_and_lost_ack_idempotence(lab):
    client, actor, store = lab
    value = registration()
    value["sourceBundle"]["files"][0]["contentUTF8"] += "\n# " + CANARY + "\n"
    created = register(lab, value)
    identifier = created["challengeVersionId"]
    assert created["organisationId"] == actor.organisation_id
    assert created["manifestDigest"] == core.digest(created["manifest"])
    assert created["readiness"] == {
        "status": "unqualified",
        "reason": "LAB_EXECUTOR_UNQUALIFIED",
    }
    assert CANARY not in json.dumps(created) and "contentUTF8" not in json.dumps(
        created
    )
    assert created["manifest"]["sourceFiles"][0]["path"] == "app.py"
    assert register(lab, value) == created and store.put_calls == 1
    detail = client.get(BASE + "/" + identifier)
    assert detail.status_code == 200 and detail.json() == created
    assert detail.headers["cache-control"] == "no-store"
    listed = client.get(BASE).json()
    assert listed["items"][0]["functionalCaseCount"] == 5
    assert listed["items"][0]["securityCaseCount"] == 9
    assert listed["nextOffset"] is None
    assert CANARY not in json.dumps(listed)
    response = client.post(
        BASE + "/" + identifier + "/withdraw",
        json={"schemaVersion": "lab-challenge-withdraw-v1"},
    )
    assert response.status_code == 200, response.text
    withdrawn = response.json()
    assert (
        withdrawn["withdrawnAt"] is not None
        and withdrawn["manifest"] == created["manifest"]
    )
    assert (
        client.post(
            BASE + "/" + identifier + "/withdraw",
            json={"schemaVersion": "lab-challenge-withdraw-v1"},
        ).json()
        == withdrawn
    )
    assert register(lab, value) == withdrawn  # Replaying never reactivates it.
    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(LabChallengeVersion)) == 1
        )
        assert session.scalar(select(func.count()).select_from(EvidenceObject)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "lab.challenge_registered")
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "lab.challenge_withdrawn")
            )
            == 1
        )


def test_same_version_conflicts_new_version_is_independent_and_history_pages(lab):
    first = register(lab)
    changed = registration()
    changed["definition"]["title"] = "Changed"
    response = lab[0].post(BASE, json=changed)
    assert (
        response.status_code == 409
        and response.json()["error"]["code"] == "LAB_CHALLENGE_VERSION_CONFLICT"
    )
    changed["definition"]["version"] = 2
    second = register(lab, changed)
    assert second["challengeVersionId"] != first["challengeVersionId"]
    page = lab[0].get(BASE, params={"limit": 1}).json()
    assert page["nextOffset"] == 1 and page["items"][0]["version"] == 2
    page2 = lab[0].get(BASE, params={"limit": 1, "offset": 1}).json()
    assert page2["nextOffset"] is None and page2["items"][0]["version"] == 1


def test_reordering_source_files_has_identical_registration_identity(lab):
    value = registration()
    value["sourceBundle"]["files"].append(
        {"path": "README.md", "contentUTF8": "Public README"}
    )
    first = register(lab, value)
    value["sourceBundle"]["files"].reverse()
    assert register(lab, value) == first


@pytest.mark.parametrize("role", ["project_owner", "security_analyst", "administrator"])
def test_human_browse_with_admin_only_mutations(lab, role):
    created = register(lab)
    actor = replace(lab[1], role=role)
    lab[0].app.dependency_overrides[lab_actor] = lambda: actor
    assert lab[0].get(BASE).status_code == 200
    assert lab[0].get(BASE + "/" + created["challengeVersionId"]).status_code == 200
    expected = 201 if role == "administrator" else 403
    assert lab[0].post(BASE, json=registration()).status_code == expected
    assert lab[0].post(
        BASE + "/" + created["challengeVersionId"] + "/withdraw",
        json={"schemaVersion": "lab-challenge-withdraw-v1"},
    ).status_code == (200 if role == "administrator" else 403)


def test_foreign_tenant_and_machine_actors_cannot_read_or_score(lab):
    created = register(lab)
    actor = replace(lab[1], organisation_id=str(uuid4()))
    lab[0].app.dependency_overrides[lab_actor] = lambda: actor
    assert lab[0].get(BASE).json()["items"] == []
    assert lab[0].get(BASE + "/" + created["challengeVersionId"]).status_code == 404
    actor = replace(
        lab[1], actor_type="service", scopes=("policy:read", "policy:evaluate")
    )
    assert lab[0].get(BASE).status_code == 403
    assert lab[0].post(BASE, json=registration()).status_code == 403
    lab[0].app.dependency_overrides[lab_actor] = lambda: lab[1]
    assert (
        lab[0]
        .post(
            BASE + "/" + created["challengeVersionId"] + "/scores", json={"score": 100}
        )
        .status_code
        == 404
    )


def test_missing_auth_has_fixed_error(client):
    response = client.get(BASE)
    assert (
        response.status_code == 401
        and response.json()["error"]["code"] == "LAB_AUTHENTICATION_REQUIRED"
    )


@pytest.mark.parametrize(
    "query",
    [
        "?limit=0",
        "?offset=100001",
        "?limit=1&limit=2",
        "?sourceUrl=https://example.invalid",
        "?limit=true",
    ],
)
def test_strict_list_queries(lab, query):
    response = lab[0].get(BASE + query)
    assert (
        response.status_code == 400
        and response.json()["error"]["code"] == "LAB_INVALID_REQUEST"
    )


def test_bounded_utf8_json_duplicate_keys_and_no_executable_fields(lab):
    client = lab[0]
    duplicate = b'{"schemaVersion":"lab-challenge-register-v1","schemaVersion":"other"}'
    assert (
        client.post(
            BASE, content=duplicate, headers={"Content-Type": "application/json"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            BASE,
            content=b" " * (core.MAX_BODY_BYTES + 1),
            headers={"Content-Type": "application/json"},
        ).status_code
        == 413
    )
    assert (
        client.post(
            BASE,
            content=json.dumps(registration()).encode("utf-16"),
            headers={"Content-Type": "application/json"},
        ).status_code
        == 400
    )
    value = registration()
    value["sourceBundle"]["files"][0]["mode"] = "0755"
    assert client.post(BASE, json=value).status_code == 400


@pytest.mark.parametrize(
    "target", ["manifest", "evidence", "store", "missing_store", "request", "tree"]
)
def test_tampered_or_missing_retained_source_fails_closed(lab, target):
    created = register(lab)
    identifier = created["challengeVersionId"]
    with lab[0].app.state.session_factory() as session, session.begin():
        row = session.get(LabChallengeVersion, identifier)
        evidence = session.get(EvidenceObject, row.source_evidence_id)
        if target == "manifest":
            value = copy.deepcopy(row.manifest)
            value["title"] = "Rewritten"
            row.manifest = value
        elif target == "evidence":
            evidence.size_bytes += 1
        elif target == "store":
            lab[2].objects[evidence.object_key] = b"corrupted"
        elif target == "missing_store":
            del lab[2].objects[evidence.object_key]
        elif target == "request":
            row.request_digest = "0" * 64
        else:
            row.starting_tree_digest = "0" * 64
    for response in (
        lab[0].get(BASE + "/" + identifier),
        lab[0].get(BASE),
        lab[0].post(
            BASE + "/" + identifier + "/withdraw",
            json={"schemaVersion": "lab-challenge-withdraw-v1"},
        ),
        lab[0].post(BASE, json=registration()),
    ):
        assert response.status_code == 503, response.text
        assert response.json()["error"]["code"] in {
            "LAB_CHALLENGE_INTEGRITY_ERROR",
            "LAB_EVIDENCE_UNAVAILABLE",
        }


def test_registration_rollback_never_retains_metadata_or_audit_on_store_failure(
    lab, monkeypatch
):
    def unavailable(*args, **kwargs):
        raise RuntimeError(CANARY)

    monkeypatch.setattr(lab[2], "put_if_absent", unavailable)
    response = lab[0].post(BASE, json=registration())
    assert response.status_code == 503 and CANARY not in response.text
    with lab[0].app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(LabChallengeVersion)) == 0
        )
        assert session.scalar(select(func.count()).select_from(EvidenceObject)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "lab.challenge_registered")
            )
            == 0
        )


def test_post_store_pre_ack_failure_rolls_back_and_retry_recovers_exact_source(
    lab, monkeypatch
):
    original = challenges.verified

    def fail(*args, **kwargs):
        raise core.LabError(503, "LAB_EVIDENCE_UNAVAILABLE")

    monkeypatch.setattr(challenges, "verified", fail)
    assert lab[0].post(BASE, json=registration()).status_code == 503
    with lab[0].app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(LabChallengeVersion)) == 0
        )
        assert session.scalar(select(func.count()).select_from(EvidenceObject)) == 0
    assert lab[2].put_calls == 1
    monkeypatch.setattr(challenges, "verified", original)
    created = register(lab)
    assert lab[2].put_calls == 1
    assert lab[0].get(BASE + "/" + created["challengeVersionId"]).status_code == 200


def test_empty_list_does_not_require_evidence_connection(lab):
    lab[0].app.state.evidence_store = None
    response = lab[0].get(BASE)
    assert response.status_code == 200 and response.json()["items"] == []
