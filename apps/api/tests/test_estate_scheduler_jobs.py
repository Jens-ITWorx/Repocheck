from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.governance import estate
from repocheck_api.governance import estate_jobs as jobs
from repocheck_api.governance.estate_core import BUILTIN
from repocheck_api.governance.policy import PolicyError
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.models import (
    AuditEvent,
    EstateEvaluation,
    EstateJob,
    EstateJobAttempt,
    EstateSchedule,
)
from sqlalchemy import event, func, select
from test_estate_api import admin as admin
from test_estate_api import record
from test_estate_api import runtime as runtime
from test_runtime_scans import Runtime

SETTINGS_TIME = datetime(2026, 11, 8, 12, tzinfo=UTC)


def settings(runtime):
    return runtime.client.app.state.settings


def configure(runtime, *, enabled=True, revision=0):
    response = runtime.client.post(
        runtime.url + "/estate-schedule",
        json={
            "schemaVersion": "estate-schedule-request-v1",
            "expectedRevision": revision,
            "enabled": enabled,
            "intervalSeconds": 3600,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def due(runtime, *, at=SETTINGS_TIME):
    configured = configure(runtime)
    with runtime.sessions() as session, session.begin():
        session.get(EstateSchedule, configured["scheduleId"]).next_due_at = at
    return configured


def enqueue(runtime, *, at=SETTINGS_TIME):
    due(runtime, at=at)
    with runtime.sessions() as session, session.begin():
        assert jobs.enqueue_due(session, settings(runtime), now=at) == 1
        identifier = session.scalar(
            select(EstateJob.id).where(EstateJob.collector_id == runtime.collector)
        )
    return identifier


def claim(runtime, *, at=SETTINGS_TIME):
    with runtime.sessions() as session, session.begin():
        lease = jobs.claim(session, settings(runtime), worker_id=str(uuid4()), now=at)
    assert lease is not None
    return lease


def inputs(runtime, *, at=SETTINGS_TIME):
    with runtime.sessions() as session, session.begin():
        return estate.build_input_for_scope(
            session, runtime.admin.organisation_id, runtime.collector, at
        )


def activate_other_policy(runtime):
    definition = BUILTIN.as_dict()
    definition["version"] = "scheduler-replacement-v1"
    response = runtime.client.post(
        "/api/v1/policies/versions",
        json={
            "schemaVersion": "policy-version-registration-v1",
            "definition": definition,
        },
    )
    assert response.status_code == 201, response.text
    response = runtime.client.post(
        "/api/v1/policies/activations",
        json={
            "schemaVersion": "policy-activation-v1",
            "policyVersionId": response.json()["policyVersionId"],
            "expectedSequence": 0,
        },
    )
    assert response.status_code == 201, response.text


def test_due_first_interval_no_catchup_and_one_pending_slot(runtime):
    configured = configure(runtime)
    with runtime.sessions() as session, session.begin():
        row = session.get(EstateSchedule, configured["scheduleId"])
        first = row.next_due_at.replace(tzinfo=UTC)
        assert (
            3595 <= (first - row.updated_at.replace(tzinfo=UTC)).total_seconds() <= 3600
        )
        assert (
            jobs.enqueue_due(
                session, settings(runtime), now=first - timedelta(microseconds=1)
            )
            == 0
        )
    much_later = first + timedelta(days=20)
    with runtime.sessions() as session, session.begin():
        assert jobs.enqueue_due(session, settings(runtime), now=much_later) == 1
        row = session.get(EstateSchedule, configured["scheduleId"])
        assert row.next_due_at.replace(tzinfo=UTC) == much_later + timedelta(hours=1)
        assert session.scalar(select(func.count()).select_from(EstateJob)) == 1
    with runtime.sessions() as session, session.begin():
        assert (
            jobs.enqueue_due(
                session, settings(runtime), now=much_later + timedelta(hours=1)
            )
            == 1
        )
        assert session.scalar(select(func.count()).select_from(EstateJob)) == 1


def test_real_pass_system_v2_replay_and_human_v1_remain_immutable(runtime):
    human = record(runtime)
    human_bytes = canonical_json(human)
    due(runtime)
    result = jobs.run_estate_jobs(
        runtime.sessions, settings(runtime), worker_id=str(uuid4()), now=SETTINGS_TIME
    )
    assert result["completed"] == 1 and result["claimed"] == 1
    response = runtime.client.get(runtime.url + "/estate-jobs")
    assert response.status_code == 200, response.text
    job = response.json()["items"][0]
    assert job["status"] == "completed" and job["attemptCount"] == 1
    selected = runtime.client.get(runtime.url + "/estate-jobs/" + job["jobId"])
    assert selected.status_code == 200, selected.text
    assert selected.headers["Cache-Control"] == "no-store"
    assert selected.json() == job
    detail = runtime.client.get(
        runtime.url + "/estate-evaluations/" + job["evaluationId"]
    ).json()
    assert detail["schemaVersion"] == "estate-evaluation-v2"
    assert detail["evaluatedBy"] == {"actorType": "system", "actorId": job["jobId"]}
    assert detail["scheduledProvenance"]["jobId"] == job["jobId"]
    assert detail["scheduledProvenance"]["workerId"] == job["workerId"]
    assert detail["overallClean"] is None
    replay = runtime.client.get(
        runtime.url + "/estate-evaluations/" + job["evaluationId"] + "/replay"
    )
    assert replay.status_code == 200, replay.text
    assert (
        replay.json()["schemaVersion"] == "estate-replay-v2"
        and replay.json()["reproducible"]
    )
    unchanged = runtime.client.get(
        runtime.url + "/estate-evaluations/" + human["evaluationId"]
    ).json()
    assert canonical_json(unchanged) == human_bytes
    assert "scheduledProvenance" not in unchanged
    with runtime.sessions() as session:
        evaluation = session.get(EstateEvaluation, job["evaluationId"])
        assert evaluation.scheduled_job_id == job["jobId"]
        attempt = session.get(EstateJobAttempt, evaluation.scheduled_attempt_id)
        assert attempt.worker_id == job["workerId"]
        audit = session.scalar(
            select(AuditEvent).where(
                AuditEvent.target_id == job["jobId"],
                AuditEvent.action == "estate.job_claimed",
            )
        )
        assert audit.actor_type == "system" and audit.actor_id == job["jobId"]


@pytest.mark.parametrize("change", ["disable", "policy"])
def test_configuration_change_cancels_old_fenced_job(runtime, change):
    identifier = enqueue(runtime)
    lease = claim(runtime)
    facts = inputs(runtime)
    if change == "disable":
        configure(runtime, enabled=False, revision=1)
        with pytest.raises(PolicyError, match="ESTATE_JOB_LEASE_EXPIRED"):
            with runtime.sessions() as session, session.begin():
                jobs.complete(
                    session, settings(runtime), lease, facts, now=SETTINGS_TIME
                )
    else:
        activate_other_policy(runtime)
        with runtime.sessions() as session, session.begin():
            assert (
                jobs.complete(
                    session, settings(runtime), lease, facts, now=SETTINGS_TIME
                )
                is None
            )
    with runtime.sessions() as session:
        row = session.get(EstateJob, identifier)
        assert row.status == "cancelled" and row.evaluation_id is None
        assert row.error_code == "ESTATE_JOB_CANCELLED"


def test_global_pause_blocks_enqueue_claim_and_completion(runtime):
    identifier = enqueue(runtime)
    lease = claim(runtime)
    paused = replace(settings(runtime), policy_evaluation_enabled=False)
    with runtime.sessions() as session, session.begin():
        assert jobs.enqueue_due(session, paused, now=SETTINGS_TIME) == 0
        assert (
            jobs.claim(session, paused, worker_id=str(uuid4()), now=SETTINGS_TIME)
            is None
        )
        assert (
            jobs.complete(session, paused, lease, inputs(runtime), now=SETTINGS_TIME)
            is None
        )
    assert jobs.run_estate_jobs(
        runtime.sessions, paused, worker_id=str(uuid4()), now=SETTINGS_TIME
    )["paused"]
    with runtime.sessions() as session:
        assert session.get(EstateJob, identifier).status == "leased"
        assert session.scalar(select(func.count()).select_from(EstateEvaluation)) == 0


def test_expiry_recovery_three_attempts_old_fence_and_no_revival(runtime):
    identifier = enqueue(runtime)
    at = SETTINGS_TIME
    old = None
    for number in range(1, 4):
        lease = claim(runtime, at=at)
        assert lease.number == number
        if old is not None:
            with pytest.raises(PolicyError, match="ESTATE_JOB_LEASE_INVALID"):
                with runtime.sessions() as session, session.begin():
                    jobs.renew(session, settings(runtime), old, now=at)
        expired = at + timedelta(seconds=jobs.LEASE_SECONDS)
        with pytest.raises(PolicyError, match="ESTATE_JOB_LEASE_EXPIRED"):
            with runtime.sessions() as session, session.begin():
                jobs.renew(session, settings(runtime), lease, now=expired)
        with runtime.sessions() as session, session.begin():
            assert jobs.recover_expired(session, settings(runtime), now=expired) == 1
        old, at = lease, expired
    with runtime.sessions() as session:
        row = session.get(EstateJob, identifier)
        assert row.status == "failed" and row.error_code == "ESTATE_JOB_RETRY_EXHAUSTED"
        assert row.active_slot is None and row.attempt_count == 3
    with runtime.sessions() as session, session.begin():
        assert (
            jobs.claim(session, settings(runtime), worker_id=str(uuid4()), now=at)
            is None
        )


def test_completion_lost_ack_exact_idempotence(runtime):
    enqueue(runtime)
    lease = claim(runtime)
    facts = inputs(runtime)
    with runtime.sessions() as session, session.begin():
        first = jobs.complete(
            session, settings(runtime), lease, facts, now=SETTINGS_TIME
        )
    with runtime.sessions() as session, session.begin():
        second = jobs.complete(
            session,
            settings(runtime),
            lease,
            facts,
            now=SETTINGS_TIME + timedelta(days=1),
        )
    assert canonical_json(first) == canonical_json(second)
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(EstateEvaluation)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "estate.evaluated")
            )
            == 1
        )


@pytest.mark.parametrize("target", ["request", "claim", "actor"])
def test_immutable_job_attempt_and_system_actor_tampering_fail_closed(runtime, target):
    identifier = enqueue(runtime)
    lease = claim(runtime)
    with runtime.sessions() as session, session.begin():
        value = jobs.complete(
            session, settings(runtime), lease, inputs(runtime), now=SETTINGS_TIME
        )
    with runtime.sessions() as session, session.begin():
        if target == "request":
            session.get(EstateJob, identifier).request = {"tampered": True}
        elif target == "claim":
            session.get(EstateJobAttempt, lease.attempt_id).claim_digest = "f" * 64
        else:
            row = session.get(EstateEvaluation, value["evaluationId"])
            row.result = {"tampered": True}
    response = runtime.client.get(
        runtime.url + "/estate-evaluations/" + value["evaluationId"]
    )
    assert response.status_code == 503, response.text
    assert "tampered" not in response.text


def test_clock_after_lock_wait_rejects_expired_renew(runtime, monkeypatch):
    enqueue(runtime)
    lease = claim(runtime)
    original = jobs._lock_organisation
    waited = {"done": False}

    def lock(session, org):
        original(session, org)
        waited["done"] = True

    def clock(session, override=None):
        assert waited["done"], "authority clock was sampled before tenant lock"
        return SETTINGS_TIME + timedelta(seconds=jobs.LEASE_SECONDS)

    monkeypatch.setattr(jobs, "_lock_organisation", lock)
    monkeypatch.setattr(jobs, "clock", clock)
    with pytest.raises(PolicyError, match="ESTATE_JOB_LEASE_EXPIRED"):
        with runtime.sessions() as session, session.begin():
            jobs.renew(session, settings(runtime), lease)


def test_final_clock_expiry_rolls_back_evaluation_and_audit(runtime, monkeypatch):
    identifier = enqueue(runtime)
    lease = claim(runtime)
    facts = inputs(runtime)
    ticks = iter([SETTINGS_TIME, SETTINGS_TIME + timedelta(seconds=jobs.LEASE_SECONDS)])
    monkeypatch.setattr(jobs, "clock", lambda session, override=None: next(ticks))
    with pytest.raises(PolicyError, match="ESTATE_JOB_LEASE_EXPIRED"):
        with runtime.sessions() as session, session.begin():
            jobs.complete(session, settings(runtime), lease, facts)
    with runtime.sessions() as session:
        assert session.get(EstateJob, identifier).status == "leased"
        assert session.scalar(select(func.count()).select_from(EstateEvaluation)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "estate.evaluated")
            )
            == 0
        )


def test_bounded_pass_32_due_records_and_single_execution(runtime):
    enqueue(runtime)
    claim(runtime)
    for index in range(32):
        other = Runtime(
            runtime.client,
            runtime.admin,
            profile=runtime.profile,
            host=f"scheduler-budget-{index}",
        )
        due(other)
    result = jobs.run_estate_jobs(
        runtime.sessions,
        settings(runtime),
        worker_id=str(uuid4()),
        now=SETTINGS_TIME + timedelta(seconds=jobs.LEASE_SECONDS),
    )
    assert result["recovered"] == 1 and result["dueProcessed"] == 31
    assert result["dueProcessed"] + result["recovered"] == 32
    assert result["claimed"] == 1 and result["completed"] == 1
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(EstateJob)) == 32
        assert (
            session.scalar(
                select(func.count())
                .select_from(EstateSchedule)
                .where(EstateSchedule.next_due_at <= SETTINGS_TIME)
            )
            == 1
        )


def test_recovery_transaction_commits_before_enqueue(runtime, monkeypatch):
    enqueue(runtime)
    lease = claim(runtime)
    expired = SETTINGS_TIME + timedelta(seconds=jobs.LEASE_SECONDS)
    original = jobs.enqueue_due

    def enqueue_check(session, configured, **kwargs):
        # A new independent session sees committed recovery before due locks.
        with runtime.sessions() as observer:
            assert observer.get(EstateJobAttempt, lease.attempt_id).status == "expired"
        return original(session, configured, **kwargs)

    monkeypatch.setattr(jobs, "enqueue_due", enqueue_check)
    result = jobs.run_estate_jobs(
        runtime.sessions, settings(runtime), worker_id=str(uuid4()), now=expired
    )
    assert result["recovered"] == 1 and result["completed"] == 1


def test_commit_failure_never_returns_completion_ack_and_rolls_back_history(runtime):
    identifier = enqueue(runtime)
    injected = {"count": 0}

    def observe_completed_flush(session, context):
        if any(
            isinstance(row, EstateJob) and row.status == "completed"
            for row in session.identity_map.values()
        ):
            session.info["scheduler_completion_pending"] = True

    def fail_completion_commit(session):
        if session.info.get("scheduler_completion_pending"):
            injected["count"] += 1
            raise RuntimeError("controlled commit failure")

    event.listen(runtime.sessions.class_, "after_flush", observe_completed_flush)
    event.listen(runtime.sessions.class_, "before_commit", fail_completion_commit)
    try:
        result = jobs.run_estate_jobs(
            runtime.sessions,
            settings(runtime),
            worker_id=str(uuid4()),
            now=SETTINGS_TIME,
        )
    finally:
        event.remove(runtime.sessions.class_, "before_commit", fail_completion_commit)
        event.remove(runtime.sessions.class_, "after_flush", observe_completed_flush)
    assert injected["count"] == 1
    assert result["completed"] == 0 and result["failed"] == 1
    with runtime.sessions() as session:
        assert session.get(EstateJob, identifier).status == "failed"
        assert session.scalar(select(func.count()).select_from(EstateEvaluation)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "estate.evaluated")
            )
            == 0
        )
