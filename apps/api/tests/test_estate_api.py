from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest
import test_findings_processing as processing
from repocheck_api.governance import estate
from repocheck_api.governance.estate_core import BUILTIN
from repocheck_api.governance.policy import PolicyError
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.models import (
    AuditEvent,
    Collector,
    EstateEvaluation,
    Organisation,
    RuntimeScanAttempt,
    RuntimeScanJob,
    Scan,
)
from sqlalchemy import select
from test_runtime_collectors import admin as admin
from test_runtime_inventory import body as inventory_body
from test_runtime_inventory import submit as submit_inventory
from test_runtime_scans import CANARY, Runtime


@pytest.fixture
def runtime(client, admin):
    client.app.dependency_overrides[policy_actor] = lambda: admin
    return Runtime(client, admin)


def record(runtime):
    response = runtime.client.post(
        runtime.url + "/estate-evaluations",
        json={"schemaVersion": "estate-evaluation-request-v1"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_complete_runtime_evidence_record_replay_and_private_metadata(
    runtime, monkeypatch
):
    runtime.request()
    lease = runtime.claim()
    accepted = runtime.upload(lease)
    assert accepted.status_code == 200, accepted.text
    processing._complete_accepted_scan(
        runtime.sessions, accepted.json()["scanId"], runtime.store, monkeypatch
    )
    evaluated = record(runtime)
    assert evaluated["collectorId"] == runtime.collector
    assert (
        evaluated["input"]["configs"][0]["scan"]["scanId"] == accepted.json()["scanId"]
    )
    assert evaluated["input"]["configs"][0]["findings"]
    assert evaluated["overallClean"] is None
    assert CANARY not in json.dumps(evaluated)
    assert "leaseToken" not in json.dumps(evaluated)
    assert evaluated["actionCount"] == sum(
        not item["waived"] for item in evaluated["result"]["actions"]
    )
    replay = runtime.client.get(
        runtime.url + "/estate-evaluations/" + evaluated["evaluationId"] + "/replay"
    )
    assert replay.status_code == 200 and replay.json()["reproducible"]
    with runtime.sessions() as session:
        audits = session.scalars(
            select(AuditEvent).where(AuditEvent.action == "estate.evaluated")
        ).all()
        assert len(audits) == 1


def test_estate_evaluation_reference_is_scoped_and_matches_audit(runtime):
    decision = record(runtime)
    path = f"/api/v1/runtime/estate-evaluations/{decision['evaluationId']}/reference"
    response = runtime.client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "schemaVersion": "estate-evaluation-reference-v1",
        "organisationId": runtime.admin.organisation_id,
        "collectorId": runtime.collector,
        "evaluationId": decision["evaluationId"],
        "evaluationDigest": decision["evaluationDigest"],
    }
    assert (
        runtime.client.get(path + "?collectorId=" + runtime.collector).status_code
        == 400
    )
    with runtime.sessions() as session, session.begin():
        other = Organisation(
            id=str(uuid4()), slug="estate-reference-other", name="Other tenant"
        )
        session.add(other)
        other_id = other.id
    overrides = runtime.client.app.dependency_overrides
    overrides[policy_actor] = lambda: replace(runtime.admin, organisation_id=other_id)
    assert runtime.client.get(path).status_code == 404
    overrides[policy_actor] = lambda: replace(
        runtime.admin, actor_type="service", role=None
    )
    assert runtime.client.get(path).status_code == 403
    overrides[policy_actor] = lambda: runtime.admin
    with runtime.sessions() as session, session.begin():
        evaluation = session.get(EstateEvaluation, decision["evaluationId"])
        audit = session.get(AuditEvent, evaluation.audit_event_id)
        audit.payload = {**audit.payload, "evaluationDigest": "a" * 64}
    assert runtime.client.get(path).status_code == 404


def test_changed_facts_create_new_record_without_rewriting_old(runtime):
    original = record(runtime)
    with runtime.sessions() as session, session.begin():
        collector = session.get(Collector, runtime.collector)
        collector.revoked_at = datetime.now(UTC)
    current = runtime.client.get(runtime.url + "/estate-readiness").json()
    assert current["changedSinceRecorded"]
    assert "collector_revoked" in {
        a["code"] for a in current["preview"]["result"]["actions"]
    }
    retained = runtime.client.get(
        runtime.url + "/estate-evaluations/" + original["evaluationId"]
    )
    assert retained.json() == original
    changed = record(runtime)
    assert changed["evaluationId"] != original["evaluationId"]
    history = runtime.client.get(runtime.url + "/estate-evaluations?limit=1").json()
    assert history["collectorId"] == runtime.collector and history["nextOffset"] == 1
    assert history["items"][0]["evaluationId"] == changed["evaluationId"]
    actions = runtime.client.get(runtime.url + "/estate-actions?limit=1").json()
    assert actions["collectorId"] == runtime.collector and actions["nextOffset"] == 1
    assert not any(item["waived"] for item in actions["items"])


def test_action_queue_pins_its_own_inventory_and_policy(runtime):
    retained = record(runtime)
    assert retained["snapshotId"] == runtime.snapshot
    now = runtime.inventory_observed_at
    newer = inventory_body(runtime.inventory, now=now, sequence=2)
    submit_inventory(runtime.client, runtime.inventory, newer, now=now)

    response = runtime.client.get(runtime.url + "/estate-actions")
    assert response.status_code == 200, response.text
    queue = response.json()
    assert queue["snapshotId"] == newer.snapshotId != retained["snapshotId"]
    preview = runtime.client.get(runtime.url + "/estate-readiness").json()["preview"]
    current_snapshot = preview["input"]["inventory"]["lastComplete"]
    assert queue["manifestDigest"] == current_snapshot["manifestDigest"]
    assert (
        queue["manifestDigest"]
        != retained["input"]["inventory"]["lastComplete"]["manifestDigest"]
    )
    assert queue["recordedEvaluationId"] == retained["evaluationId"]
    assert queue["changedSinceRecorded"] is True
    assert queue["policy"] == retained["policy"]
    assert queue["items"]
    original = runtime.client.get(
        runtime.url + "/estate-evaluations/" + retained["evaluationId"]
    )
    assert original.json() == retained


@pytest.mark.parametrize(
    "field", ["input", "result", "collector_id", "definition_digest", "actor_id"]
)
def test_retained_evaluation_tamper_fails_closed(runtime, field):
    created = record(runtime)
    with runtime.sessions() as session, session.begin():
        row = session.get(EstateEvaluation, created["evaluationId"])
        if field == "input":
            row.input = {**row.input, "hostIdentity": "forged-host"}
        elif field == "result":
            row.result = {**row.result, "decision": "pass"}
        elif field == "collector_id":
            row.input = {**row.input, "collectorId": str(uuid4())}
        elif field == "actor_id":
            row.actor_id = str(uuid4())
        else:
            row.definition_digest = "f" * 64
    response = runtime.client.get(
        runtime.url + "/estate-evaluations/" + created["evaluationId"]
    )
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "ESTATE_INTEGRITY_ERROR"


def test_inventory_and_runtime_binding_tamper_are_never_clean(runtime):
    runtime.request()
    lease = runtime.claim()
    runtime.upload(lease)
    with runtime.sessions() as session, session.begin():
        attempt = session.get(RuntimeScanAttempt, lease["attemptId"])
        attempt.binding = {**attempt.binding, "collectorId": str(uuid4())}
        job = session.get(RuntimeScanJob, lease["job"]["jobId"])
        session.get(Scan, job.scan_id).status = "completed"
    response = runtime.client.get(runtime.url + "/estate-readiness")
    assert response.status_code == 503


def test_cross_host_tenant_and_machine_authority_are_rejected(runtime):
    created = record(runtime)
    foreign = Runtime(
        runtime.client, runtime.admin, profile=runtime.profile, host="foreign-host"
    )
    assert (
        runtime.client.get(
            foreign.url + "/estate-evaluations/" + created["evaluationId"]
        ).status_code
        == 404
    )
    override = runtime.client.app.dependency_overrides.pop(policy_actor)
    headers = {"Authorization": "Bearer " + runtime.inventory["credential"]}
    assert (
        runtime.client.get(
            runtime.url + "/estate-readiness", headers=headers
        ).status_code
        == 401
    )
    runtime.client.app.dependency_overrides[policy_actor] = override
    with runtime.sessions() as session, session.begin():
        other = Organisation(id=str(uuid4()), name="other", slug="other", mode="real")
        session.add(other)
        session.flush()
        actor = replace(runtime.admin, organisation_id=other.id)
        with pytest.raises(PolicyError) as failure:
            estate.safely(
                lambda: estate.detail(
                    session, actor, runtime.collector, created["evaluationId"]
                )
            )
        assert failure.value.status_code == 404


def test_estate_policy_registration_activation_and_readonly_role(runtime):
    listed = runtime.client.get("/api/v1/policies?kind=estate")
    assert listed.status_code == 200, listed.text
    assert listed.json()["active"]["version"] == "estate-v1"
    definition = BUILTIN.as_dict()
    definition["version"] = "estate-custom-v1"
    definition["rules"]["evidence"]["effect"] = "block"
    response = runtime.client.post(
        "/api/v1/policies/versions",
        json={
            "schemaVersion": "policy-version-registration-v1",
            "definition": definition,
        },
    )
    assert response.status_code == 201, response.text
    version = response.json()
    activated = runtime.client.post(
        "/api/v1/policies/activations",
        json={
            "schemaVersion": "policy-activation-v1",
            "policyVersionId": version["policyVersionId"],
            "expectedSequence": 0,
        },
    )
    assert activated.status_code == 201, activated.text
    result = record(runtime)
    assert (
        result["policy"]["version"] == "estate-custom-v1"
        and result["decision"] == "block"
    )
    runtime.client.app.dependency_overrides[policy_actor] = lambda: replace(
        runtime.admin, role="project_owner"
    )
    assert runtime.client.get(runtime.url + "/estate-readiness").status_code == 200
    assert (
        runtime.client.post(
            runtime.url + "/estate-evaluations",
            json={"schemaVersion": "estate-evaluation-request-v1"},
        ).status_code
        == 403
    )


@pytest.mark.parametrize(
    "query",
    ["?limit=0", "?offset=100001", "?limit=1&limit=2", "?artifactDigest=sha256:abc"],
)
def test_strict_estate_queries(runtime, query):
    assert (
        runtime.client.get(runtime.url + "/estate-actions" + query).status_code == 400
    )


def test_reenrollment_cannot_reuse_previous_generation_clean_scan(runtime, monkeypatch):
    from repocheck_api.runtime import service
    from test_runtime_inventory import body, grant, submit
    from test_runtime_scans import report

    runtime.request()
    lease = runtime.claim()
    raw = json.loads(report())
    for item in raw["Results"]:
        item["Vulnerabilities"] = []
    accepted = runtime.upload(lease, raw=json.dumps(raw).encode())
    assert accepted.status_code == 200, accepted.text
    processing._complete_accepted_scan(
        runtime.sessions, accepted.json()["scanId"], runtime.store, monkeypatch
    )
    with runtime.sessions() as session, session.begin():
        session.get(Collector, runtime.collector).last_seen_at = datetime.now(UTC)
    retained = record(runtime)
    assert retained["decision"] == "pass"
    with runtime.sessions() as session, session.begin():
        service.revoke(session, runtime.admin, runtime.collector, request_id="reenroll")
    replacement = grant(runtime.client, runtime.admin, host="inventory-host")
    now = datetime.now(UTC)
    snapshot = body(replacement, now=now, hostIdentity="inventory-host")
    submit(runtime.client, replacement, snapshot, now=now)
    with runtime.sessions() as session, session.begin():
        session.get(Collector, runtime.collector).last_seen_at = now
    current_response = runtime.client.get(runtime.url + "/estate-readiness")
    assert current_response.status_code == 200, current_response.text
    current = current_response.json()
    assert current["preview"]["input"]["inventory"]["freshness"] == "fresh"
    assert current["preview"]["decision"] == "warn" and current["changedSinceRecorded"]
    assert current["preview"]["input"]["configs"][0]["scan"] is None
    assert current["preview"]["input"]["configs"][0]["latestAttempt"] is None
    assert "scan_missing" in {
        item["code"] for item in current["preview"]["result"]["actions"]
    }
    assert (
        runtime.client.get(
            runtime.url + "/estate-evaluations/" + retained["evaluationId"]
        ).json()
        == retained
    )
    assert runtime.client.get(
        runtime.url + "/estate-evaluations/" + retained["evaluationId"] + "/replay"
    ).json()["reproducible"]
