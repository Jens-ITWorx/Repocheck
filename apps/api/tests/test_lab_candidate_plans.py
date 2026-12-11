"""Prospective declarations and protocol fixtures, not native/model evidence."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.agent_lab import core, execution_jobs, plan_schemas
from repocheck_api.agent_lab.execution_core import candidate_identity
from repocheck_api.agent_lab.router import lab_actor
from repocheck_api.models import (
    AuditEvent,
    LabCandidatePlan,
    LabCandidatePlanSlot,
    LabExecutionRun,
    OrganisationMembership,
    User,
)
from sqlalchemy import select
from test_lab_execution_api import BASE
from test_lab_execution_api import admin as admin
from test_lab_execution_api import execution as execution
from test_lab_execution_api import lab as lab

PATH = BASE + "/candidate-plans"
SOURCES = {"baseline": "print('baseline')\n", "variant": "print('variant')\n"}


def member(execution):
    with execution.sessions() as session, session.begin():
        session.add(
            User(
                id=execution.actor.actor_id,
                external_subject=str(uuid4()),
                display_name="Plan creator",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=execution.actor.organisation_id,
                user_id=execution.actor.actor_id,
                role="administrator",
            )
        )


def request(execution, *, replications=2):
    variants = []
    for key, source in SOURCES.items():
        raw = source.encode()
        sha, identity = candidate_identity(raw)
        variants.append(
            {
                "variantKey": key,
                "label": key.title(),
                "candidate": {
                    "path": "app.py",
                    "bytes": len(raw),
                    "sha256": sha,
                    "candidateDigest": identity,
                },
            }
        )
    return {
        "schemaVersion": "lab-candidate-plan-create-v1",
        "requestId": str(uuid4()),
        "challengeVersionId": execution.challenge["challengeVersionId"],
        "profileId": execution.profile["profileId"],
        "replications": replications,
        "variants": variants,
    }


def plan(execution, *, replications=2):
    member(execution)
    body = request(execution, replications=replications)
    response = execution.client.post(PATH, json=body)
    assert response.status_code == 201, response.text
    return response.json(), body


def run_request(value, index):
    manifest = value["manifest"]
    slot = manifest["slots"][index]
    return {
        "schemaVersion": "lab-run-request-v1",
        "requestId": slot["requestId"],
        "challengeVersionId": manifest["challengeVersionId"],
        "profileId": manifest["profileId"],
        "candidate": {"path": "app.py", "contentUTF8": SOURCES[slot["variantKey"]]},
    }


def test_unqualified_plan_records_all_declared_counterbalanced_slots_and_exact_replay(
    execution,
):
    execution.client.app.state.settings = replace(
        execution.client.app.state.settings, lab_execution_enabled=False
    )
    value, body = plan(execution)
    manifest = value["manifest"]
    assert value["manifestDigest"] == core.digest(manifest)
    for key in ("organisationId", "planId", "requestId", "createdAt", "createdBy"):
        assert manifest[key] == value[key]
    assert manifest["authority"] == "prospective_provided_candidate"
    assert [
        (s["variantKey"], s["replication"], s["ordinal"]) for s in manifest["slots"]
    ] == [("baseline", 1, 1), ("variant", 1, 2), ("variant", 2, 3), ("baseline", 2, 4)]
    assert len({s["requestId"] for s in manifest["slots"]}) == 4
    assert all(s["status"] == "not_run" and s["run"] is None for s in value["slots"])
    assert all(v is None for v in manifest["unsupported"].values())
    assert value["limitations"] == list(plan_schemas.LIMITATIONS)
    replay = execution.client.post(PATH, json=body)
    assert replay.status_code == 200 and replay.json()["manifest"] == manifest
    body["variants"][0]["label"] = "Different declaration"
    response = execution.client.post(PATH, json=body)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_REQUEST_CONFLICT"
    listed = execution.client.get(PATH).json()
    assert listed["items"][0]["slotCount"] == 4 and "slots" not in listed["items"][0]
    refused = execution.client.post(BASE + "/runs", json=run_request(value, 0))
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "LAB_EXECUTOR_UNQUALIFIED"
    assert all(
        s["run"] is None
        for s in execution.client.get(PATH + "/" + value["planId"]).json()["slots"]
    )


def test_reserved_admission_enforces_identity_order_and_preserves_failed_incomplete_slots(
    execution,
):
    value, _ = plan(execution)
    out_of_order = execution.client.post(BASE + "/runs", json=run_request(value, 1))
    assert out_of_order.status_code == 409
    assert out_of_order.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_ORDER_CONFLICT"
    wrong = run_request(value, 0)
    wrong["candidate"]["contentUTF8"] = SOURCES["variant"]
    refused = execution.client.post(BASE + "/runs", json=wrong)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_SLOT_CONFLICT"
    first = execution.client.post(BASE + "/runs", json=run_request(value, 0))
    assert first.status_code == 201, first.text
    assert (
        execution.client.post(BASE + "/runs", json=run_request(value, 1)).status_code
        == 409
    )
    lease = execution.claim()
    failed = execution.client.post(
        BASE + f"/executor/runs/{first.json()['runId']}/fail",
        headers=execution.headers,
        json={
            "schemaVersion": "lab-executor-fail-v1",
            "errorCode": "LAB_EXECUTION_TIMEOUT",
            **{k: lease[k] for k in ("attemptId", "attemptNonce", "leaseToken")},
        },
    )
    assert failed.status_code == 200, failed.text
    second = execution.client.post(BASE + "/runs", json=run_request(value, 1))
    assert second.status_code == 201, second.text
    lease = execution.claim()
    report = execution.report_body(
        lease, observations=[{"caseId": "functional.health", "outcome": "error"}]
    )
    report["execution"]["outcome"] = "incomplete"
    assert execution.report(lease, report).status_code == 200
    third = execution.client.post(BASE + "/runs", json=run_request(value, 2))
    assert third.status_code == 201, third.text
    assert (
        execution.client.post(
            BASE + f"/runs/{third.json()['runId']}/cancel",
            json={"schemaVersion": "lab-run-cancel-v1"},
        ).status_code
        == 200
    )
    detail = execution.client.get(PATH + "/" + value["planId"])
    assert detail.status_code == 200, detail.text
    slots = detail.json()["slots"]
    assert [s["status"] for s in slots] == [
        "failed",
        "completed",
        "cancelled",
        "not_run",
    ]
    assert slots[0]["run"]["result"] is None
    assert slots[1]["run"]["result"]["scores"]["security"]["score"] is None
    assert slots[1]["run"]["result"]["scores"]["functional"]["errors"] == 1
    assert slots[3]["run"] is None


def test_exact_run_replay_survives_qualification_revocation_but_new_slot_does_not(
    execution,
    monkeypatch,
):
    value, _ = plan(execution, replications=1)
    body = run_request(value, 0)
    plan_time = datetime.fromisoformat(value["createdAt"])
    evidence_writes_before = execution.store.put_calls
    with monkeypatch.context() as scoped:
        scoped.setattr(
            execution_jobs, "clock", lambda session: plan_time - timedelta(seconds=2)
        )
        refused = execution.client.post(BASE + "/runs", json=body)
    assert refused.status_code == 503, refused.text
    assert refused.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_INTEGRITY_ERROR"
    assert execution.store.put_calls == evidence_writes_before
    with execution.sessions() as session:
        assert session.scalar(select(LabExecutionRun.id)) is None
    with monkeypatch.context() as scoped:
        scoped.setattr(execution_jobs, "clock", lambda session: plan_time)
        first = execution.client.post(BASE + "/runs", json=body)
    assert first.status_code == 201
    lease = execution.claim()
    assert execution.report(lease).status_code == 200
    assert execution.revoke().status_code == 200
    replay = execution.client.post(BASE + "/runs", json=body)
    assert replay.status_code == 200, replay.text
    assert replay.json()["runId"] == first.json()["runId"]
    assert replay.json()["result"]["scores"]["functional"]["score"] == {
        "numerator": 5,
        "denominator": 5,
    }
    new = execution.client.post(BASE + "/runs", json=run_request(value, 1))
    assert new.status_code == 409
    assert new.json()["error"]["code"] == "LAB_EXECUTOR_UNQUALIFIED"


def test_missing_slot_projection_cannot_turn_reserved_uuid_into_unplanned_run(
    execution,
):
    value, _ = plan(execution, replications=1)
    with execution.sessions() as session, session.begin():
        slot = session.get(
            LabCandidatePlanSlot, value["manifest"]["slots"][0]["slotId"]
        )
        session.delete(slot)
    response = execution.client.post(BASE + "/runs", json=run_request(value, 0))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_INTEGRITY_ERROR"


def test_current_membership_read_roles_and_tenant_boundaries(execution):
    value, _ = plan(execution, replications=1)
    with execution.sessions() as session, session.begin():
        membership = session.get(
            OrganisationMembership,
            (execution.actor.organisation_id, execution.actor.actor_id),
        )
        membership.role = "viewer"
    assert execution.client.post(PATH, json=request(execution)).status_code == 403
    assert (
        execution.client.post(BASE + "/runs", json=run_request(value, 0)).status_code
        == 403
    )
    for actor in [
        replace(execution.actor, role="viewer"),
        replace(execution.actor, actor_type="service", scopes=("agent:read",)),
    ]:
        execution.client.app.dependency_overrides[lab_actor] = lambda current=actor: (
            current
        )
        assert execution.client.get(PATH).status_code == 403
        assert execution.client.get(PATH + "/" + value["planId"]).status_code == 403
    reader = replace(execution.actor, role="project_owner")
    execution.client.app.dependency_overrides[lab_actor] = lambda: reader
    assert execution.client.get(PATH + "/" + value["planId"]).status_code == 200
    foreign = replace(reader, organisation_id=str(uuid4()))
    execution.client.app.dependency_overrides[lab_actor] = lambda: foreign
    assert execution.client.get(PATH + "/" + value["planId"]).status_code == 404
    assert execution.client.get(PATH).json()["items"] == []


@pytest.mark.parametrize("target", ["manifest", "slot", "audit"])
def test_immutable_manifest_slot_and_audit_tampering_fail_closed(execution, target):
    value, _ = plan(execution, replications=1)
    with execution.sessions() as session, session.begin():
        if target == "manifest":
            row = session.get(LabCandidatePlan, value["planId"])
            row.manifest = {
                **row.manifest,
                "unsupported": {**row.manifest["unsupported"], "estimatedCost": 0},
            }
        elif target == "slot":
            slot = session.get(
                LabCandidatePlanSlot, value["manifest"]["slots"][0]["slotId"]
            )
            slot.request_id = str(uuid4())
        else:
            event = session.scalar(
                select(AuditEvent).where(AuditEvent.target_id == value["planId"])
            )
            event.payload = {"manifestDigest": value["manifestDigest"], "slotCount": 1}
    response = execution.client.get(PATH + "/" + value["planId"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "LAB_CANDIDATE_PLAN_INTEGRITY_ERROR"
