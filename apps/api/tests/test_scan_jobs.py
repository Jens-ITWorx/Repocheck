from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Barrier

import pytest
from repocheck_api.models import AuditEvent, Scan, ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, claim_job, finish_job
from repocheck_api.scans.queue import publish_due_jobs
from repocheck_api.scans.queue_status import scan_backlog
from scan_test_support import create_actor, ingest_test_scan
from sqlalchemy import event, func, select

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL scan job tests",
)


def _claim(
    sessions,
    *,
    job_id: str | None = None,
    lease_seconds: int = 60,
    max_attempts: int = 3,
) -> JobLease | None:
    with sessions() as session, session.begin():
        return claim_job(
            session,
            job_id=job_id,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
        )


def _finish(
    sessions,
    lease: JobLease,
    *,
    error_code: str | None = None,
    error_stage: str | None = None,
    retryable: bool = False,
    max_attempts: int = 3,
    retry_delay_seconds: int = 2,
) -> bool:
    with sessions() as session, session.begin():
        return finish_job(
            session,
            lease,
            error_code=error_code,
            error_stage=error_stage,
            retryable=retryable,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )


def _wait_past_database_deadline(session, deadline: datetime) -> None:
    # Include a short margin after expiry so a subsecond clock correction
    # between this observation and the call cannot turn it back into a live lease.
    target = deadline + timedelta(seconds=1)
    stop = time.monotonic() + 15
    while True:
        now = session.scalar(select(func.clock_timestamp()))
        assert isinstance(now, datetime)
        if now >= target:
            return
        assert time.monotonic() < stop, "PostgreSQL clock did not reach the deadline"
        time.sleep(0.05)


def test_immediate_job_is_due_after_database_clock_moves_back(scan_services) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        assert job is not None
        job_id = job.id
        now = session.scalar(select(func.clock_timestamp()))
        assert isinstance(now, datetime)
        # Admission uses one transaction timestamp for both fields. Move that
        # timestamp ahead of the live clock to reproduce a backward step.
        job.created_at = job.available_at = now + timedelta(minutes=5)

    published: list[str] = []

    class Publisher:
        def publish(self, job_id: str) -> None:
            published.append(job_id)

    with scan_services.sessions() as session, session.begin():
        assert scan_backlog(session, now)["due"] == {
            "count": 1,
            "capped": False,
            "oldestAgeSeconds": 0,
        }
    assert publish_due_jobs(scan_services.sessions, Publisher()) == 1
    assert published == [job_id]

    lease = _claim(scan_services.sessions, job_id=job_id)
    assert lease is not None and lease.attempt == 1
    assert _finish(
        scan_services.sessions,
        lease,
        error_code="SCAN_PROCESSING_FAILED",
        error_stage="processing",
        retryable=True,
        retry_delay_seconds=60,
    )
    with scan_services.sessions() as session, session.begin():
        assert scan_backlog(session, now)["due"]["count"] == 0
    assert publish_due_jobs(scan_services.sessions, Publisher()) == 0
    assert _claim(scan_services.sessions, job_id=job_id) is None


def test_relay_commits_before_a_worker_receives_the_wakeup(scan_services) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="relay-commit-first")
    claimed: list[JobLease | None] = []

    class ClaimingPublisher:
        # A worker that pops the wakeup at once must find the row claimable,
        # not still locked by the relay transaction.
        def publish(self, job_id: str) -> None:
            claimed.append(_claim(scan_services.sessions, job_id=job_id))

    assert publish_due_jobs(scan_services.sessions, ClaimingPublisher()) == 1
    assert len(claimed) == 1
    lease = claimed[0]
    assert lease is not None and lease.attempt == 1
    with scan_services.sessions() as session:
        job = session.get(ScanProcessingJob, lease.job_id)
        assert job is not None and job.scan_id == scan.id
    assert _finish(scan_services.sessions, lease)


def test_relay_hands_back_reservations_when_redis_refuses(scan_services) -> None:
    actor = create_actor(scan_services)
    ingest_test_scan(scan_services, actor, key="relay-redis-refuses")

    class RefusingPublisher:
        def publish(self, job_id: str) -> None:
            raise ConnectionError("redis unavailable")

    published: list[str] = []

    class Publisher:
        def publish(self, job_id: str) -> None:
            published.append(job_id)

    assert publish_due_jobs(scan_services.sessions, RefusingPublisher()) == 0
    # The failed push did not consume the republish interval.
    assert publish_due_jobs(scan_services.sessions, Publisher()) == 1
    assert len(published) == 1
    assert publish_due_jobs(scan_services.sessions, Publisher()) == 0

    # Leave no due work behind for the next test.
    lease = _claim(scan_services.sessions, job_id=published[0])
    assert lease is not None
    assert _finish(scan_services.sessions, lease)


def test_concurrent_workers_claim_one_durable_job(
    scan_services,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None
    barrier = Barrier(2)

    def claim_competing_worker() -> JobLease | None:
        barrier.wait(timeout=10)
        return _claim(scan_services.sessions)

    with ThreadPoolExecutor(max_workers=2) as executor:
        leases = list(executor.map(lambda _item: claim_competing_worker(), range(2)))

    valid_leases = [lease for lease in leases if lease is not None]
    assert len(valid_leases) == 1
    assert valid_leases[0].job_id == job.id
    assert valid_leases[0].attempt == 1
    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "processing"
        assert persisted_job.attempts == 1
        assert persisted_job.lease_token == valid_leases[0].lease_token
        assert persisted_scan.status == "processing"
        assert (
            session.scalar(
                select(AuditEvent.id).where(
                    AuditEvent.target_id == scan.id,
                    AuditEvent.action == "scan.processing_started",
                )
            )
            is not None
        )


@pytest.mark.parametrize("error_code", [None, "SCAN_PROCESSING_FAILED"])
def test_terminal_transition_survives_backwards_database_clock(
    scan_services, error_code: str | None
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        assert job is not None
        job_id = job.id
    lease = _claim(scan_services.sessions, job_id=job_id, lease_seconds=120)
    assert lease is not None

    with scan_services.sessions() as session, session.begin():
        claimed = session.get(Scan, scan.id)
        assert claimed is not None and claimed.started_at is not None
        # Reproduce a start timestamp ahead of the live database clock without
        # adjusting system time or weakening the lease fence.
        started = claimed.started_at + timedelta(seconds=60)
        claimed.started_at = started

    assert _finish(scan_services.sessions, lease, error_code=error_code)
    with scan_services.sessions() as session:
        finished = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, job_id)
        expected = "failed" if error_code else "completed"
        assert finished is not None and job is not None
        assert finished.status == job.status == expected
        assert finished.completed_at == started
        assert job.lease_token is None
    assert _finish(scan_services.sessions, lease) is False


def test_expired_lease_is_fenced_and_retry_attempts_are_bounded(
    scan_services,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None

    first = _claim(
        scan_services.sessions,
        job_id=job.id,
        lease_seconds=3,
        max_attempts=2,
    )
    assert first is not None
    # Begin this transaction before the lease expires. The fence must consult
    # live PostgreSQL wall-clock time instead of its old transaction timestamp.
    with scan_services.sessions() as stale_session:
        stale_session.begin()
        deadline = stale_session.scalar(
            select(ScanProcessingJob.lease_expires_at).where(
                ScanProcessingJob.id == job.id
            )
        )
        opened_at = stale_session.scalar(select(func.transaction_timestamp()))
        assert deadline is not None and opened_at is not None and opened_at < deadline
        _wait_past_database_deadline(stale_session, deadline)
        assert finish_job(stale_session, first) is False
        stale_session.rollback()

    second = _claim(
        scan_services.sessions,
        job_id=job.id,
        lease_seconds=30,
        max_attempts=2,
    )
    assert second is not None
    assert second.attempt == 2
    assert second.lease_token != first.lease_token
    assert _finish(scan_services.sessions, first) is False
    assert (
        _finish(
            scan_services.sessions,
            second,
            error_code="SCAN_PROCESSING_FAILED",
            error_stage="worker",
            retryable=True,
            max_attempts=2,
            retry_delay_seconds=1,
        )
        is True
    )

    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "failed"
        assert persisted_job.attempts == 2
        assert persisted_job.lease_token is None
        assert persisted_scan.status == "failed"
        assert persisted_scan.error_code == "SCAN_PROCESSING_FAILED"
        assert (
            session.scalar(
                select(AuditEvent.id).where(
                    AuditEvent.target_id == scan.id,
                    AuditEvent.action == "scan.failed",
                )
            )
            is not None
        )


def test_expired_final_lease_fails_job_atomically_with_audit(scan_services) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None

    final_lease = _claim(
        scan_services.sessions,
        job_id=job.id,
        lease_seconds=1,
        max_attempts=1,
    )
    assert final_lease is not None
    assert final_lease.attempt == 1

    # Model a worker crash: no finish call runs, so the expired final lease is
    # converted to a terminal failure by the next SQL claimant.
    with scan_services.sessions() as session:
        deadline = session.scalar(
            select(ScanProcessingJob.lease_expires_at).where(
                ScanProcessingJob.id == job.id
            )
        )
        assert deadline is not None
        _wait_past_database_deadline(session, deadline)
    assert (
        _claim(
            scan_services.sessions,
            job_id=job.id,
            lease_seconds=1,
            max_attempts=1,
        )
        is None
    )

    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        failure_events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.target_id == scan.id,
                AuditEvent.action == "scan.failed",
            )
        ).all()
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "failed"
        assert persisted_job.attempts == 1
        assert persisted_job.error_code == "SCAN_RETRY_EXHAUSTED"
        assert persisted_job.lease_token is None
        assert persisted_job.lease_expires_at is None
        assert persisted_scan.status == "failed"
        assert persisted_scan.error_stage == "worker"
        assert persisted_scan.error_code == "SCAN_RETRY_EXHAUSTED"
        assert persisted_scan.safe_error_summary == (
            "Scan processing exhausted its retry attempts."
        )
        assert len(failure_events) == 1
        assert failure_events[0].payload == {
            "stage": "worker",
            "code": "SCAN_RETRY_EXHAUSTED",
        }


def test_completed_scan_cannot_be_reclaimed_or_reset(
    scan_services,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None

    lease = _claim(scan_services.sessions, job_id=job.id)
    assert lease is not None
    assert _finish(scan_services.sessions, lease) is True
    assert (
        _finish(
            scan_services.sessions,
            lease,
            error_code="SCAN_PROCESSING_FAILED",
            retryable=True,
        )
        is False
    )
    assert _claim(scan_services.sessions, job_id=job.id) is None

    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "completed"
        assert persisted_scan.status == "completed"
        assert persisted_scan.completed_at is not None
        assert (
            len(
                session.scalars(
                    select(AuditEvent.id).where(
                        AuditEvent.target_id == scan.id,
                        AuditEvent.action == "scan.completed",
                    )
                ).all()
            )
            == 1
        )


def test_retry_delay_requires_due_time_before_reclaim(scan_services) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None

    first = _claim(scan_services.sessions, job_id=job.id, max_attempts=3)
    assert first is not None
    assert (
        _finish(
            scan_services.sessions,
            first,
            error_code="SCAN_EVIDENCE_UNAVAILABLE",
            error_stage="evidence",
            retryable=True,
            max_attempts=3,
            retry_delay_seconds=1,
        )
        is True
    )
    assert _claim(scan_services.sessions, job_id=job.id, max_attempts=3) is None
    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "pending"
        assert persisted_scan.status == "processing"

        _wait_past_database_deadline(session, persisted_job.available_at)
    second = _claim(scan_services.sessions, job_id=job.id, max_attempts=3)
    assert second is not None
    assert second.attempt == 2
    assert _finish(scan_services.sessions, second) is True


def test_job_state_and_audit_transition_roll_back_together(scan_services) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor)
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None
    lease = _claim(scan_services.sessions, job_id=job.id)
    assert lease is not None

    with scan_services.sessions() as session:

        def reject_completion_audit(
            flush_session,
            _flush_context,
            _instances,
        ) -> None:
            if any(
                isinstance(item, AuditEvent) and item.action == "scan.completed"
                for item in flush_session.new
            ):
                raise RuntimeError("audit database detail")

        event.listen(session, "before_flush", reject_completion_audit)
        try:
            with pytest.raises(RuntimeError, match="audit database detail"):
                with session.begin():
                    assert finish_job(session, lease) is True
        finally:
            event.remove(session, "before_flush", reject_completion_audit)

    with scan_services.sessions() as session:
        persisted_job = session.get(ScanProcessingJob, job.id)
        persisted_scan = session.get(Scan, scan.id)
        assert persisted_job is not None
        assert persisted_scan is not None
        assert persisted_job.status == "processing"
        assert persisted_job.lease_token == lease.lease_token
        assert persisted_scan.status == "processing"
        assert (
            session.scalar(
                select(AuditEvent.id).where(
                    AuditEvent.target_id == scan.id,
                    AuditEvent.action == "scan.completed",
                )
            )
            is None
        )

    assert _finish(scan_services.sessions, lease) is True
