"""Bounded DB scheduler, fenced system execution and immutable worker attribution."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from repocheck_api.models import (
    EstateEvaluation,
    EstateJob,
    EstateJobAttempt,
    EstateSchedule,
    PolicyActivation,
    PolicyVersion,
    new_id,
)
from repocheck_api.runtime.service import _collector, require_human, utc

from . import estate
from .estate_core import EstateDefinitionV1, evaluate_estate
from .policy import PolicyError, _audit, _definition, _lock_organisation, active_policy
from .policy_core import digest, instant_text

LEASE_SECONDS = 300
MAX_ATTEMPTS = 3
PASS_BUDGET = 32


def clock(session, override=None):
    if override is not None:
        return utc(override)
    if session.get_bind().dialect.name == "postgresql":
        result = session.scalar(select(func.clock_timestamp()))
        if not isinstance(result, datetime):
            raise PolicyError(503, "ESTATE_JOB_INPUT_UNAVAILABLE")
        return utc(result)
    return datetime.now(UTC)


def _integrity():
    return PolicyError(503, "ESTATE_JOB_INTEGRITY_ERROR")


def _request(job, version):
    return {
        "schemaVersion": "estate-job-request-v1",
        "jobId": job.id,
        "organisationId": job.organisation_id,
        "collectorId": job.collector_id,
        "scheduleId": job.schedule_id,
        "scheduleRevision": job.schedule_revision,
        "scheduledFor": instant_text(job.scheduled_for),
        "enqueuedAt": instant_text(job.enqueued_at),
        "policy": estate._policy(version),
        "activationId": job.activation_id,
        "activationSequence": job.activation_sequence,
    }


def _verified(session, job):
    version = session.get(PolicyVersion, job.policy_version_id)
    schedule = session.scalar(
        select(EstateSchedule).where(
            EstateSchedule.organisation_id == job.organisation_id,
            EstateSchedule.id == job.schedule_id,
        )
    )
    if (
        version is None
        or version.kind != "estate"
        or version.definition_digest != job.definition_digest
        or schedule is None
        or schedule.collector_id != job.collector_id
    ):
        raise _integrity()
    definition = _definition(version, job.organisation_id)
    if (
        not isinstance(definition, EstateDefinitionV1)
        or job.request != _request(job, version)
        or digest(job.request) != job.request_digest
    ):
        raise _integrity()
    activation = None
    if job.activation_id is not None:
        activation = session.scalar(
            select(PolicyActivation).where(
                PolicyActivation.organisation_id == job.organisation_id,
                PolicyActivation.id == job.activation_id,
            )
        )
        if (
            activation is None
            or activation.kind != "estate"
            or activation.policy_version_id != version.id
            or activation.definition_digest != job.definition_digest
            or activation.sequence != job.activation_sequence
        ):
            raise _integrity()
    elif job.activation_sequence != 0:
        raise _integrity()
    return version, definition, activation


def _claim_digest(job, attempt):
    return digest(
        {
            "schemaVersion": "estate-job-claim-v1",
            "organisationId": job.organisation_id,
            "jobId": job.id,
            "requestDigest": job.request_digest,
            "attemptId": attempt.id,
            "number": attempt.number,
            "workerId": attempt.worker_id,
            "leaseHash": attempt.lease_hash,
            "startedAt": instant_text(attempt.started_at),
        }
    )


def _attempt(session, job, *, lock=False):
    query = select(EstateJobAttempt).where(
        EstateJobAttempt.organisation_id == job.organisation_id,
        EstateJobAttempt.job_id == job.id,
        EstateJobAttempt.number == job.attempt_count,
    )
    row = session.scalar(query.with_for_update() if lock else query)
    if row is None or row.claim_digest != _claim_digest(job, row):
        raise _integrity()
    return row


def provenance(session, evaluation):
    job = session.scalar(
        select(EstateJob).where(
            EstateJob.organisation_id == evaluation.organisation_id,
            EstateJob.id == evaluation.scheduled_job_id,
        )
    )
    if job is None:
        raise _integrity()
    _verified(session, job)
    attempt = _attempt(session, job)
    if (
        job.status != "completed"
        or job.evaluation_id != evaluation.id
        or job.collector_id != evaluation.collector_id
        or job.policy_version_id != evaluation.policy_version_id
        or job.definition_digest != evaluation.definition_digest
        or job.activation_id != evaluation.activation_id
        or job.worker_id != attempt.worker_id
        or attempt.id != evaluation.scheduled_attempt_id
        or attempt.status != "completed"
        or attempt.closed_at is None
        or job.finished_at is None
        or utc(attempt.closed_at) != utc(job.finished_at)
        or evaluation.actor_type != "system"
        or evaluation.actor_id != job.id
        or utc(evaluation.evaluated_at) < utc(attempt.started_at)
        or utc(evaluation.evaluated_at) > utc(job.finished_at)
    ):
        raise _integrity()
    return {
        "scheduleId": job.schedule_id,
        "scheduleRevision": job.schedule_revision,
        "jobId": job.id,
        "attemptId": attempt.id,
        "workerId": attempt.worker_id,
        "scheduledFor": instant_text(job.scheduled_for),
        "enqueuedAt": instant_text(job.enqueued_at),
    }


def dto(session, job):
    version, _, _ = _verified(session, job)
    if job.status == "completed":
        evaluation = session.get(EstateEvaluation, job.evaluation_id)
        if evaluation is None or evaluation.scheduled_job_id != job.id:
            raise _integrity()
        provenance(session, evaluation)
    return {
        "schemaVersion": "estate-job-v1",
        "jobId": job.id,
        "collectorId": job.collector_id,
        "scheduleId": job.schedule_id,
        "scheduleRevision": job.schedule_revision,
        "scheduledFor": instant_text(job.scheduled_for),
        "enqueuedAt": instant_text(job.enqueued_at),
        "policy": estate._policy(version),
        "activationSequence": job.activation_sequence,
        "status": job.status,
        "attemptCount": job.attempt_count,
        "evaluationId": job.evaluation_id,
        "startedAt": None if job.started_at is None else instant_text(job.started_at),
        "finishedAt": None
        if job.finished_at is None
        else instant_text(job.finished_at),
        "errorCode": job.error_code,
        "workerId": job.worker_id,
    }


def history(session, actor, collector_id, limit, offset):
    require_human(actor)
    _collector(session, actor.organisation_id, collector_id)
    rows = list(
        session.scalars(
            select(EstateJob)
            .where(
                EstateJob.organisation_id == actor.organisation_id,
                EstateJob.collector_id == collector_id,
            )
            .order_by(EstateJob.enqueued_at.desc(), EstateJob.id.desc())
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return estate._bounded(
        {
            "schemaVersion": "estate-job-list-v1",
            "collectorId": collector_id,
            "items": [dto(session, row) for row in rows[:limit]],
            "nextOffset": offset + limit if len(rows) > limit else None,
        }
    )


def detail(session, actor, collector_id, job_id):
    require_human(actor)
    _collector(session, actor.organisation_id, collector_id)
    job = session.scalar(
        select(EstateJob).where(
            EstateJob.organisation_id == actor.organisation_id,
            EstateJob.collector_id == collector_id,
            EstateJob.id == job_id,
        )
    )
    if job is None:
        raise PolicyError(404, "ESTATE_NOT_FOUND")
    return dto(session, job)


def _terminal(session, job, at, status, error, reason, *, actor=None):
    if job.status not in {"queued", "leased"}:
        return
    if job.status == "leased":
        attempt = _attempt(session, job, lock=True)
        attempt.status = "cancelled" if status == "cancelled" else "failed"
        attempt.closed_at = at
    job.status, job.active_slot, job.finished_at, job.error_code = (
        status,
        None,
        at,
        error,
    )
    _audit(
        session,
        organisation_id=job.organisation_id,
        actor_type="system" if actor is None else actor.actor_type,
        actor_id=job.id if actor is None else actor.actor_id,
        action="estate.job_" + status,
        target_type="estate_job",
        target_id=job.id,
        request_id=new_id(),
        payload={"reason": reason},
        now=at,
    )
    session.flush()


def cancel_job(session, job, at, reason, *, actor=None):
    _terminal(
        session, job, at, "cancelled", "ESTATE_JOB_CANCELLED", reason, actor=actor
    )


def _authorized(session, job, settings, at):
    if not settings.policy_evaluation_enabled:
        return False
    _verified(session, job)
    schedule = session.scalar(
        select(EstateSchedule).where(
            EstateSchedule.organisation_id == job.organisation_id,
            EstateSchedule.id == job.schedule_id,
        )
    )
    if not schedule.enabled or schedule.revision != job.schedule_revision:
        cancel_job(session, job, at, "schedule_changed")
        return False
    version, _, activation = active_policy(session, job.organisation_id, "estate")
    if (
        version.id != job.policy_version_id
        or version.definition_digest != job.definition_digest
        or (None if activation is None else activation.id) != job.activation_id
    ):
        cancel_job(session, job, at, "policy_changed")
        return False
    return True


def recover_expired(session, settings, *, now=None):
    """Recover job/attempt rows only; never acquire schedule locks afterward."""
    if not settings.policy_evaluation_enabled:
        return 0
    at = clock(session, now)
    expired = list(
        session.scalars(
            select(EstateJob)
            .join(
                EstateJobAttempt,
                (EstateJobAttempt.organisation_id == EstateJob.organisation_id)
                & (EstateJobAttempt.job_id == EstateJob.id)
                & (EstateJobAttempt.number == EstateJob.attempt_count),
            )
            .where(
                EstateJob.status == "leased",
                EstateJobAttempt.status == "leased",
                EstateJobAttempt.lease_until <= at,
            )
            .order_by(EstateJobAttempt.lease_until, EstateJob.id)
            .limit(PASS_BUDGET)
            .with_for_update(skip_locked=True)
        )
    )
    for job in expired:
        _verified(session, job)
        attempt = _attempt(session, job, lock=True)
        attempt.status, attempt.closed_at = "expired", at
        if job.attempt_count >= MAX_ATTEMPTS:
            job.status, job.active_slot, job.finished_at, job.error_code = (
                "failed",
                None,
                at,
                "ESTATE_JOB_RETRY_EXHAUSTED",
            )
        else:
            job.status, job.worker_id, job.started_at = "queued", None, None
        _audit(
            session,
            organisation_id=job.organisation_id,
            actor_type="system",
            actor_id=job.id,
            action="estate.job_recovered",
            target_type="estate_job",
            target_id=job.id,
            request_id=new_id(),
            payload={"attempt": attempt.number, "terminal": job.status == "failed"},
            now=at,
        )
    session.flush()
    return len(expired)


def enqueue_due(session, settings, *, budget=PASS_BUDGET, now=None):
    """A separate transaction prevents job→schedule lock-order inversion."""
    if not settings.policy_evaluation_enabled or budget == 0:
        return 0
    if type(budget) is not int or not 1 <= budget <= PASS_BUDGET:
        raise _integrity()
    at = clock(session, now)
    schedules = list(
        session.scalars(
            select(EstateSchedule)
            .where(EstateSchedule.enabled.is_(True), EstateSchedule.next_due_at <= at)
            .order_by(EstateSchedule.next_due_at, EstateSchedule.id)
            .limit(budget)
            .with_for_update(skip_locked=True)
        )
    )
    for schedule in schedules:
        due = schedule.next_due_at
        schedule.next_due_at = at + timedelta(seconds=schedule.interval_seconds)
        pending = session.scalar(
            select(EstateJob.id).where(
                EstateJob.organisation_id == schedule.organisation_id,
                EstateJob.schedule_id == schedule.id,
                EstateJob.active_slot == 1,
            )
        )
        if pending is not None:
            continue
        version, definition, activation = active_policy(
            session, schedule.organisation_id, "estate"
        )
        if not isinstance(definition, EstateDefinitionV1):
            raise _integrity()
        job = EstateJob(
            id=new_id(),
            organisation_id=schedule.organisation_id,
            collector_id=schedule.collector_id,
            schedule_id=schedule.id,
            schedule_revision=schedule.revision,
            scheduled_for=due,
            enqueued_at=at,
            policy_version_id=version.id,
            definition_digest=version.definition_digest,
            activation_id=None if activation is None else activation.id,
            activation_sequence=0 if activation is None else activation.sequence,
            status="queued",
            active_slot=1,
            attempt_count=0,
            request={},
            request_digest="0" * 64,
        )
        job.request = _request(job, version)
        job.request_digest = digest(job.request)
        session.add(job)
        session.flush()
        _audit(
            session,
            organisation_id=job.organisation_id,
            actor_type="system",
            actor_id=job.id,
            action="estate.job_enqueued",
            target_type="estate_job",
            target_id=job.id,
            request_id=new_id(),
            payload={"requestDigest": job.request_digest},
            now=at,
        )
    session.flush()
    return len(schedules)


@dataclass(frozen=True)
class Lease:
    organisation_id: str
    job_id: str
    attempt_id: str
    number: int
    worker_id: str
    token: str = field(repr=False)


def claim(session, settings, *, worker_id, now=None):
    if not settings.policy_evaluation_enabled:
        return None
    if (
        re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", worker_id
        )
        is None
    ):
        raise _integrity()
    job = session.scalar(
        select(EstateJob)
        .where(EstateJob.status == "queued")
        .order_by(EstateJob.enqueued_at, EstateJob.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    at = clock(session, now)
    if job is None or not _authorized(session, job, settings, at):
        return None
    if job.attempt_count >= MAX_ATTEMPTS:
        _terminal(
            session, job, at, "failed", "ESTATE_JOB_RETRY_EXHAUSTED", "attempt_budget"
        )
        return None
    token = secrets.token_urlsafe(32)
    job.attempt_count += 1
    job.status, job.worker_id, job.started_at = "leased", worker_id, at
    attempt = EstateJobAttempt(
        id=new_id(),
        organisation_id=job.organisation_id,
        job_id=job.id,
        number=job.attempt_count,
        worker_id=worker_id,
        lease_hash=hashlib.sha256(token.encode()).hexdigest(),
        claim_digest="0" * 64,
        started_at=at,
        lease_until=at + timedelta(seconds=LEASE_SECONDS),
        status="leased",
    )
    attempt.claim_digest = _claim_digest(job, attempt)
    session.add(attempt)
    session.flush()
    _audit(
        session,
        organisation_id=job.organisation_id,
        actor_type="system",
        actor_id=job.id,
        action="estate.job_claimed",
        target_type="estate_job",
        target_id=job.id,
        request_id=new_id(),
        payload={
            "attemptId": attempt.id,
            "attempt": attempt.number,
            "workerId": worker_id,
        },
        now=at,
    )
    return Lease(
        job.organisation_id, job.id, attempt.id, attempt.number, worker_id, token
    )


def _fence(session, lease, settings, *, now=None, accepted=False):
    _lock_organisation(session, lease.organisation_id)
    initial = session.scalar(
        select(EstateJob).where(
            EstateJob.organisation_id == lease.organisation_id,
            EstateJob.id == lease.job_id,
        )
    )
    if initial is None:
        raise _integrity()
    session.scalar(
        select(EstateSchedule)
        .where(
            EstateSchedule.organisation_id == lease.organisation_id,
            EstateSchedule.id == initial.schedule_id,
        )
        .with_for_update()
    )
    job = session.scalar(
        select(EstateJob)
        .where(
            EstateJob.organisation_id == lease.organisation_id,
            EstateJob.id == lease.job_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    attempt = _attempt(session, job, lock=True)
    # Security time is sampled after every lock wait, never before the tenant
    # mutex: an attempt cannot commit using a clock from before its expiry.
    at = clock(session, now)
    if (
        attempt.id != lease.attempt_id
        or attempt.number != lease.number
        or attempt.worker_id != lease.worker_id
        or not secrets.compare_digest(
            attempt.lease_hash, hashlib.sha256(lease.token.encode()).hexdigest()
        )
    ):
        raise PolicyError(409, "ESTATE_JOB_LEASE_INVALID")
    if accepted and job.status == "completed":
        return job, attempt, at
    if (
        job.status != "leased"
        or attempt.status != "leased"
        or attempt.closed_at is not None
        or utc(attempt.lease_until) <= at
    ):
        raise PolicyError(409, "ESTATE_JOB_LEASE_EXPIRED")
    if not _authorized(session, job, settings, at):
        return None, None, at
    return job, attempt, at


def renew(session, settings, lease, *, now=None):
    job, attempt, at = _fence(session, lease, settings, now=now)
    if job is None:
        return False
    attempt.lease_until = at + timedelta(seconds=LEASE_SECONDS)
    session.flush()
    return True


def complete(session, settings, lease, inputs, *, now=None):
    job, attempt, at = _fence(session, lease, settings, now=now, accepted=True)
    if job is None:
        return None
    if job.status == "completed":
        row = session.get(EstateEvaluation, job.evaluation_id)
        return estate._dto_record(session, row, detail=True)
    version, definition, activation = _verified(session, job)
    if (
        inputs.organisationId != job.organisation_id
        or inputs.collectorId != job.collector_id
        or utc(attempt.started_at)
        > utc(datetime.fromisoformat(inputs.assessedAt.replace("Z", "+00:00")))
        or utc(datetime.fromisoformat(inputs.assessedAt.replace("Z", "+00:00"))) > at
    ):
        raise _integrity()
    result = evaluate_estate(definition, inputs)
    scheduled = {
        "scheduleId": job.schedule_id,
        "scheduleRevision": job.schedule_revision,
        "jobId": job.id,
        "attemptId": attempt.id,
        "workerId": attempt.worker_id,
        "scheduledFor": instant_text(job.scheduled_for),
        "enqueuedAt": instant_text(job.enqueued_at),
    }
    row = estate._persist_evaluation(
        session,
        organisation_id=job.organisation_id,
        collector_id=job.collector_id,
        instant=datetime.fromisoformat(inputs.assessedAt.replace("Z", "+00:00")),
        version=version,
        activation=activation,
        inputs=inputs,
        result=result,
        actor_type="system",
        actor_id=job.id,
        request_id=new_id(),
        scheduled_job_id=job.id,
        scheduled_attempt_id=attempt.id,
        scheduled_provenance=scheduled,
    )
    job.status, job.active_slot, job.evaluation_id, job.finished_at = (
        "completed",
        None,
        row.id,
        at,
    )
    attempt.status, attempt.closed_at = "completed", at
    session.flush()
    detail = estate._dto_record(session, row, detail=True)
    # Verification and persistence may consume time after the first fence.
    # Roll back the entire new evaluation if authority expired meanwhile.
    finished = clock(session, now)
    if finished >= utc(attempt.lease_until):
        raise PolicyError(409, "ESTATE_JOB_LEASE_EXPIRED")
    job.finished_at, attempt.closed_at = finished, finished
    session.flush()
    return detail


def run_estate_jobs(sessions, settings, *, worker_id, now=None):
    """One bounded pass: <=32 recovery/due records combined, <=1 claimed job.

    No network, scanner, provider, host exclusion or new Risk authority. The
    optional clock is internal fixture injection, never a public request field.
    """
    result = {
        "dueProcessed": 0,
        "recovered": 0,
        "claimed": 0,
        "completed": 0,
        "failed": 0,
        "paused": not settings.policy_evaluation_enabled,
    }
    if not settings.policy_evaluation_enabled:
        return result
    with sessions() as session, session.begin():
        result["recovered"] = recover_expired(session, settings, now=now)
    # Release all recovery job/attempt locks before selecting due schedules.
    # The two transactions still share one total 32-record pass budget.
    with sessions() as session, session.begin():
        result["dueProcessed"] = enqueue_due(
            session, settings, budget=PASS_BUDGET - result["recovered"], now=now
        )
    with sessions() as session, session.begin():
        lease = claim(session, settings, worker_id=worker_id, now=now)
    if lease is None:
        return result
    result["claimed"] = 1
    try:
        with sessions() as session, session.begin():
            if session.get_bind().dialect.name == "postgresql":
                session.connection(
                    execution_options={"isolation_level": "REPEATABLE READ"}
                )
            job = session.scalar(
                select(EstateJob).where(
                    EstateJob.organisation_id == lease.organisation_id,
                    EstateJob.id == lease.job_id,
                )
            )
            _verified(session, job)
            instant = clock(session, now)
            inputs = estate.build_input_for_scope(
                session, lease.organisation_id, job.collector_id, instant
            )
        with sessions() as session, session.begin():
            completed = complete(session, settings, lease, inputs, now=now)
        result["completed"] = int(completed is not None)
    except Exception as exc:
        # Only fixed metadata crosses the worker boundary; no source payloads.
        with sessions() as session, session.begin():
            try:
                job, _, at = _fence(session, lease, settings, now=now)
                if job is not None:
                    code = (
                        "ESTATE_JOB_INTEGRITY_ERROR"
                        if getattr(exc, "code", "")
                        in {"ESTATE_INTEGRITY_ERROR", "ESTATE_JOB_INTEGRITY_ERROR"}
                        else "ESTATE_JOB_INPUT_UNAVAILABLE"
                    )
                    _terminal(
                        session, job, at, "failed", code, "evaluation_unavailable"
                    )
                    result["failed"] = 1
            except PolicyError as error:
                if error.code not in {
                    "ESTATE_JOB_LEASE_EXPIRED",
                    "ESTATE_JOB_LEASE_INVALID",
                }:
                    raise
    return result
