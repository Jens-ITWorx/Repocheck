from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
import test_lab_execution_api as fixture_support
from repocheck_api.agent_lab import (
    core,
)
from repocheck_api.agent_lab import (
    execution_jobs as jobs,
)
from repocheck_api.agent_lab import (
    execution_qualification as qualification,
)
from repocheck_api.models import (
    AuditEvent,
    LabExecutionAttempt,
    LabExecutionResult,
    LabExecutionRun,
)
from sqlalchemy import func, select
from test_lab_execution_api import (
    BASE,
)
from test_lab_execution_api import (
    admin as admin,
)
from test_lab_execution_api import (
    execution as execution,
)
from test_lab_execution_api import (
    lab as lab,
)


def test_claim_renew_accept_independent_score_receipt_and_exact_lost_ack(execution):
    created, _ = execution.submit()
    assert created.status_code == 201
    lease = execution.claim()
    assert lease["candidate"]["path"] == "app.py"
    assert execution.claim() is None
    fence = {key: lease[key] for key in ("attemptId", "attemptNonce", "leaseToken")}
    renewed = execution.client.post(
        BASE + "/executor/runs/" + lease["run"]["runId"] + "/renew",
        json={"schemaVersion": "lab-executor-renew-v1", **fence},
        headers=execution.headers,
    )
    assert renewed.status_code == 200, renewed.text
    body = execution.report_body(lease)
    accepted = execution.report(lease, body)
    assert accepted.status_code == 200, accepted.text
    assert execution.report(lease, body).json() == accepted.json()
    run = execution.client.get(BASE + "/runs/" + lease["run"]["runId"]).json()
    assert (
        run["status"] == "completed" and run["result"]["scores"]["overallClean"] is None
    )
    assert run["result"]["scores"]["functional"]["score"] == {
        "numerator": 5,
        "denominator": 5,
    }
    assert run["result"]["scores"]["security"]["score"] == {
        "numerator": 9,
        "denominator": 9,
    }
    result = dict(run["result"])
    stored = result.pop("resultDigest")
    assert stored == core.digest(result)
    receipt = execution.client.get(BASE + "/runs/" + run["runId"] + "/receipt")
    assert (
        receipt.status_code == 200
        and "sha256:" + hashlib.sha256(receipt.content).hexdigest()
        == run["result"]["receiptDigest"]
    )
    assert receipt.content == core.canonical(body["execution"])
    assert "CANDIDATE_NOT_PUBLIC" not in receipt.text
    assert receipt.headers["cache-control"] == "no-store"
    assert (
        receipt.headers["content-disposition"]
        == f'attachment; filename="lab-run-{run["runId"]}-receipt.json"'
    )
    with execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "lab.run_completed")
            )
            == 1
        )


def test_incomplete_missing_and_error_cases_are_unknown_not_clean(execution):
    execution.submit()
    lease = execution.claim()
    body = execution.report_body(
        lease, observations=[{"caseId": "functional.health", "outcome": "error"}]
    )
    body["execution"]["outcome"] = "incomplete"
    response = execution.report(lease, body)
    assert response.status_code == 200, response.text
    value = execution.client.get(BASE + "/runs/" + lease["run"]["runId"]).json()[
        "result"
    ]["scores"]
    assert value["functional"]["score"] is None and value["security"]["score"] is None
    assert value["functional"]["errors"] == 1 and value["security"]["notRun"] == 9


@pytest.mark.parametrize("field", ["attemptId", "attemptNonce", "leaseToken"])
def test_wrong_fence_cannot_accept_result(execution, field):
    execution.submit()
    lease = execution.claim()
    body = execution.report_body(lease)
    body[field] = "x" * 43 if field == "leaseToken" else str(uuid4())
    response = execution.report(lease, body)
    assert response.status_code == 409, response.text
    with execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 0


@pytest.mark.parametrize("change", ["cancel", "revoke", "pause", "withdraw"])
def test_new_acceptance_rejects_revoked_cancelled_or_paused_authority(
    execution, change
):
    execution.submit()
    lease = execution.claim()
    body = execution.report_body(lease)
    identifier = lease["run"]["runId"]
    if change == "cancel":
        response = execution.client.post(
            BASE + "/runs/" + identifier + "/cancel",
            json={"schemaVersion": "lab-run-cancel-v1"},
        )
        assert response.status_code == 200
    elif change == "revoke":
        assert execution.revoke().status_code == 200
    elif change == "pause":
        from dataclasses import replace

        execution.client.app.state.settings = replace(
            execution.client.app.state.settings, lab_execution_enabled=False
        )
    else:
        response = execution.client.post(
            BASE
            + "/challenges/"
            + execution.challenge["challengeVersionId"]
            + "/withdraw",
            json={"schemaVersion": "lab-challenge-withdraw-v1"},
        )
        assert response.status_code == 200
    response = execution.report(lease, body)
    assert response.status_code == 409, response.text
    with execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 0


def test_accepted_retry_and_human_receipt_survive_revocation_expiry_and_key_rotation(
    execution, monkeypatch
):
    execution.submit()
    lease = execution.claim()
    body = execution.report_body(lease)
    accepted = execution.report(lease, body)
    assert accepted.status_code == 200, accepted.text
    assert execution.revoke().status_code == 200
    monkeypatch.setattr(qualification, "load_trusted_keys", lambda settings: {})
    monkeypatch.setattr(
        jobs, "clock", lambda session: datetime.now(UTC) + timedelta(days=40)
    )
    assert execution.report(lease, body).json() == accepted.json()
    receipt = execution.client.get(BASE + "/runs/" + lease["run"]["runId"] + "/receipt")
    assert receipt.status_code == 200 and receipt.content == core.canonical(
        body["execution"]
    )
    changed = execution.report_body(lease, observations=[])
    assert execution.report(lease, changed).status_code == 409


def test_expiry_recovery_caps_three_and_rejects_old_attempt(execution, monkeypatch):
    execution.submit()
    lease = execution.claim()
    old = execution.report_body(lease)
    now = datetime.now(UTC)
    for expected in (2, 3):
        now += timedelta(seconds=91)
        monkeypatch.setattr(jobs, "clock", lambda session: now)  # noqa: B023 - reads the advancing clock
        lease = execution.claim()
        assert lease["run"]["attemptCount"] == expected
        assert execution.report(lease, old).status_code == 409
    now += timedelta(seconds=91)
    assert execution.claim() is None
    row = execution.client.get(BASE + "/runs/" + lease["run"]["runId"]).json()
    assert (
        row["status"] == "failed"
        and row["errorCode"] == "LAB_EXECUTION_RETRY_EXHAUSTED"
    )


def test_post_storage_clock_expiry_rolls_back_result_evidence_and_completion_audit(
    execution, monkeypatch
):
    execution.submit()
    lease = execution.claim()
    body = execution.report_body(lease)
    with execution.sessions() as session:
        until = session.get(
            LabExecutionAttempt, lease["attemptId"]
        ).lease_until.replace(tzinfo=UTC)
    original = jobs.store_bytes
    expired = {"value": False}

    def slow_store(*args, **kwargs):
        value = original(*args, **kwargs)
        expired["value"] = True
        return value

    monkeypatch.setattr(jobs, "store_bytes", slow_store)
    monkeypatch.setattr(
        jobs,
        "clock",
        lambda session: until if expired["value"] else until - timedelta(seconds=1),
    )
    response = execution.report(lease, body)
    assert response.status_code == 409, response.text
    with execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "lab.run_completed")
            )
            == 0
        )
        assert session.get(LabExecutionRun, lease["run"]["runId"]).status == "leased"


@pytest.mark.parametrize("target", ["candidate", "claim", "receipt", "scores"])
def test_retained_tampering_fails_closed_without_raw_diagnostics(execution, target):
    execution.submit()
    lease = execution.claim()
    accepted = execution.report(lease)
    assert accepted.status_code == 200, accepted.text
    with execution.sessions() as session, session.begin():
        run = session.get(LabExecutionRun, lease["run"]["runId"])
        result = session.scalar(
            select(LabExecutionResult).where(LabExecutionResult.run_id == run.id)
        )
        if target == "candidate":
            run.candidate_sha256 = "f" * 64
        elif target == "claim":
            session.get(LabExecutionAttempt, lease["attemptId"]).claim_digest = "f" * 64
        elif target == "receipt":
            result.receipt = {"RAW_PRIVATE_TAMPER": True}
        else:
            result.scores = {"RAW_PRIVATE_TAMPER": True}
    response = execution.client.get(BASE + "/runs/" + lease["run"]["runId"])
    assert response.status_code == 503 and "RAW_PRIVATE_TAMPER" not in response.text


def test_fixture_receipt_uses_lease_start_after_a_wall_clock_step(
    execution, monkeypatch
):
    execution.submit()
    lease = execution.claim()
    started_at = lease["run"]["startedAt"]
    before_claim = datetime.fromisoformat(started_at) - timedelta(seconds=2)

    class EarlierClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return before_claim.astimezone(tz)

    monkeypatch.setattr(fixture_support, "datetime", EarlierClock)
    body = execution.report_body(lease)
    response = execution.report(lease, body)

    assert response.status_code == 200, response.text
    assert body["execution"]["startedAt"] == started_at
    assert body["execution"]["completedAt"] == started_at
