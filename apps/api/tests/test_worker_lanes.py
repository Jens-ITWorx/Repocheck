"""Worker scan-lease renewal and scan/side-task lane separation (real services)."""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import IO

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.models import AuditEvent, Scan, ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, claim_job, renew_job_lease
from repocheck_api.scans.processing import process_job
from repocheck_api.settings import Settings
from repocheck_worker import health as worker_health
from repocheck_worker import main as worker_main
from scan_test_support import ScanServiceContext, create_actor, ingest_test_scan
from sqlalchemy import func, select, update

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)


class SlowTrivyAdapter(TrivyJsonAdapter):
    """Real Trivy parsing after a test-controlled pause inside the attempt."""

    def __init__(self, during_parse: Callable[[], None]) -> None:
        super().__init__()
        self._during_parse = during_parse

    def parse(self, report: IO[bytes], context: AdapterContext) -> AdapterResult:
        self._during_parse()
        return super().parse(report, context)


def _job_id(context: ScanServiceContext, scan_id: str) -> str:
    with context.sessions() as session:
        job_id = session.scalar(
            select(ScanProcessingJob.id).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert isinstance(job_id, str)
        return job_id


def _claim(
    context: ScanServiceContext, job_id: str, *, lease_seconds: int
) -> JobLease | None:
    with context.sessions() as session, session.begin():
        return claim_job(session, job_id=job_id, lease_seconds=lease_seconds)


def _job_and_scan(
    context: ScanServiceContext, scan_id: str
) -> tuple[ScanProcessingJob, Scan]:
    with context.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        scan = session.get(Scan, scan_id)
        assert job is not None and scan is not None
        session.expunge_all()
        return job, scan


def _completed_events(context: ScanServiceContext, scan_id: str) -> int:
    with context.sessions() as session:
        return int(
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(
                    AuditEvent.target_id == scan_id,
                    AuditEvent.action == "scan.completed",
                )
            )
            or 0
        )


def _use_adapter(monkeypatch: pytest.MonkeyPatch, adapter: TrivyJsonAdapter) -> None:
    monkeypatch.setattr(
        worker_main,
        "process_job",
        partial(process_job, processors={"trivy-json": adapter}),
    )


def test_slow_job_keeps_its_renewed_lease_and_commits_once(
    scan_services: ScanServiceContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="lease-renewed-slow-job")
    job_id = _job_id(scan_services, scan.id)
    settings = Settings(scan_job_lease_seconds=2, scan_job_max_processing_seconds=60)
    lease = _claim(scan_services, job_id, lease_seconds=2)
    assert lease is not None

    competing_claims: list[JobLease | None] = []
    expiries: list[datetime] = []

    def slow() -> None:
        # Five seconds is 2.5 lease periods: without renewal another worker
        # would claim this job and the attempt counter would advance.
        stop = time.monotonic() + 5
        while time.monotonic() < stop:
            competing_claims.append(_claim(scan_services, job_id, lease_seconds=2))
            job, _scan = _job_and_scan(scan_services, scan.id)
            assert job.lease_expires_at is not None
            expiries.append(job.lease_expires_at)
            time.sleep(0.25)

    _use_adapter(monkeypatch, SlowTrivyAdapter(slow))
    renewer = worker_main._process_claimed(
        settings, scan_services.sessions, scan_services.store, lease
    )

    assert competing_claims and all(claim is None for claim in competing_claims)
    assert renewer.renewals >= 5
    assert not renewer.lost and not renewer.exhausted
    assert max(expiries) - min(expiries) >= timedelta(seconds=3)
    job, persisted = _job_and_scan(scan_services, scan.id)
    assert (job.status, job.attempts, job.lease_token) == ("completed", 1, None)
    assert persisted.status == "completed"
    assert _completed_events(scan_services, scan.id) == 1


def test_lost_lease_is_not_renewed_and_its_result_is_not_committed(
    scan_services: ScanServiceContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="lease-lost-mid-attempt")
    job_id = _job_id(scan_services, scan.id)
    settings = Settings(scan_job_lease_seconds=3, scan_job_max_processing_seconds=60)
    first = _claim(scan_services, job_id, lease_seconds=3)
    assert first is not None
    takeover: list[JobLease] = []

    def lose_lease() -> None:
        # Simulate a stalled attempt whose lease ran out and another worker
        # reclaimed the job, then let the renewer observe the loss.
        with scan_services.sessions() as session, session.begin():
            session.execute(
                update(ScanProcessingJob)
                .where(ScanProcessingJob.id == job_id)
                .values(lease_expires_at=func.clock_timestamp() - timedelta(seconds=1))
            )
        second = _claim(scan_services, job_id, lease_seconds=60)
        assert second is not None and second.attempt == 2
        takeover.append(second)
        time.sleep(2.5)

    _use_adapter(monkeypatch, SlowTrivyAdapter(lose_lease))
    renewer = worker_main._process_claimed(
        settings, scan_services.sessions, scan_services.store, first
    )

    assert renewer.lost
    [second] = takeover
    job, persisted = _job_and_scan(scan_services, scan.id)
    # The first attempt's parse finished, but nothing was committed for it.
    assert (job.status, job.attempts) == ("processing", 2)
    assert job.lease_token == second.lease_token
    assert persisted.status == "processing"
    assert _completed_events(scan_services, scan.id) == 0
    with scan_services.sessions() as session, session.begin():
        assert not renew_job_lease(session, first, lease_seconds=60)

    # The current owner completes normally; this also leaves no pending work.
    process_job(scan_services.sessions, scan_services.store, second)
    job, persisted = _job_and_scan(scan_services, scan.id)
    assert (job.status, job.attempts) == ("completed", 2)
    assert persisted.status == "completed"
    assert _completed_events(scan_services, scan.id) == 1


def test_processing_maximum_stops_renewal_and_fences_the_attempt(
    scan_services: ScanServiceContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="lease-processing-maximum")
    job_id = _job_id(scan_services, scan.id)
    settings = Settings(scan_job_lease_seconds=1, scan_job_max_processing_seconds=2)
    lease = _claim(scan_services, job_id, lease_seconds=1)
    assert lease is not None

    _use_adapter(monkeypatch, SlowTrivyAdapter(lambda: time.sleep(4.5)))
    renewer = worker_main._process_claimed(
        settings, scan_services.sessions, scan_services.store, lease
    )

    assert renewer.exhausted and renewer.renewals >= 1
    job, persisted = _job_and_scan(scan_services, scan.id)
    assert (job.status, job.attempts, job.lease_token) == (
        "processing",
        1,
        lease.lease_token,
    )
    assert persisted.status == "processing"
    assert _completed_events(scan_services, scan.id) == 0

    retry = _claim(scan_services, job_id, lease_seconds=60)
    assert retry is not None and retry.attempt == 2
    process_job(scan_services.sessions, scan_services.store, retry)
    job, _persisted = _job_and_scan(scan_services, scan.id)
    assert (job.status, job.attempts) == ("completed", 2)


def _publisher(path: Path) -> worker_health.WorkerHealthPublisher:
    return worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        max_processing_seconds=600,
        marker_path=path,
        process_id=1234,
        process_start_ticks=5678,
    )


def test_blocked_side_task_does_not_delay_a_scan_claim(
    scan_services: ScanServiceContext,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="lanes-blocked-side-task")
    health = _publisher(tmp_path / "health.json")
    entered = threading.Event()
    release = threading.Event()

    def blocking_endpoint(*_args: object) -> int:
        # Stands in for a webhook or commit-status endpoint that never answers.
        entered.set()
        release.wait(60)
        return 0

    lane = worker_main.SideLane(
        Settings(),
        scan_services.sessions,
        health=health,
        tasks=[worker_main.SideTask("blocking", 15, blocking_endpoint)],
    )
    processed: list[float] = []

    def process_then_stop(*args: object, **kwargs: object) -> None:
        process_job(*args, **kwargs)  # type: ignore[arg-type]
        processed.append(time.monotonic())
        worker_main._running = False

    monkeypatch.setattr(worker_main, "process_job", process_then_stop)
    monkeypatch.setattr(worker_main, "_running", True)
    lane.start()
    try:
        assert entered.wait(10)
        started = time.monotonic()
        worker_main._run_loop(
            Settings(worker_poll_seconds=1),
            scan_services.sessions,
            scan_services.queue,
            scan_services.store,
            health=health,
        )
        assert processed and processed[0] - started < 5
        assert not release.is_set()
        _job, persisted = _job_and_scan(scan_services, scan.id)
        assert persisted.status == "completed"
        marker = json.loads((tmp_path / "health.json").read_text(encoding="utf-8"))
        assert marker["side_lane_phase"] == "running"
        assert marker["phase"] == "checking"
        assert marker["processing_attempts_finished"] == 1
    finally:
        release.set()
        assert lane.stop(timeout=10)
        health.close()


def test_slow_scan_does_not_delay_side_task_passes(
    scan_services: ScanServiceContext,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(scan_services, actor, key="lanes-slow-scan")
    job_id = _job_id(scan_services, scan.id)
    health = _publisher(tmp_path / "health.json")
    passes: list[float] = []

    def counting_task(*_args: object) -> int:
        passes.append(time.monotonic())
        return 0

    monkeypatch.setattr(worker_main, "_SIDE_LANE_TICK_SECONDS", 0.05)
    lane = worker_main.SideLane(
        Settings(),
        scan_services.sessions,
        health=health,
        tasks=[worker_main.SideTask("counting", 0.1, counting_task)],
    )
    window: list[float] = []

    def slow_scan() -> None:
        window.append(time.monotonic())
        time.sleep(2)
        window.append(time.monotonic())

    _use_adapter(monkeypatch, SlowTrivyAdapter(slow_scan))
    health.record_claim(database_available=True, redis_available=True)
    lease = _claim(scan_services, job_id, lease_seconds=60)
    assert lease is not None
    lane.start()
    try:
        worker_main._process_claimed(
            Settings(),
            scan_services.sessions,
            scan_services.store,
            lease,
            health=health,
        )
    finally:
        assert lane.stop(timeout=10)
        health.close()
    begin, end = window
    assert sum(1 for moment in passes if begin <= moment <= end) >= 5
    _job, persisted = _job_and_scan(scan_services, scan.id)
    assert persisted.status == "completed"
