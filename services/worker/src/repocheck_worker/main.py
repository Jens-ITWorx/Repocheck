from __future__ import annotations

import signal
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from redis.exceptions import RedisError
from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence.storage import EvidenceReader, S3EvidenceStore
from repocheck_api.external_assessment.watches import run_watches
from repocheck_api.governance.estate_jobs import run_estate_jobs
from repocheck_api.governance.release import record_exception_expiries
from repocheck_api.integrations.gitea import deliver_statuses, resolve_checks
from repocheck_api.intelligence.management import refresh_due
from repocheck_api.learning.candidates import generate_candidates
from repocheck_api.learning.semantic import embedder_from_settings, refresh_embeddings
from repocheck_api.models import Organisation
from repocheck_api.notifications.service import PRODUCERS as NOTIFICATION_PRODUCERS
from repocheck_api.notifications.service import deliver_notifications
from repocheck_api.risk.intelligence_refresh import refresh_intelligence_risk
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.processing import process_job
from repocheck_api.scans.queue import RedisScanQueue, publish_due_jobs
from repocheck_api.settings import Settings
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_worker.health import WorkerHealthPublisher
from repocheck_worker.lease import LeaseRenewer

_running = True
_ESTATE_WORKER_ID = str(uuid4())


class _HealthObservedPublisher:
    """Observe relay errors that the durable outbox helper intentionally swallows."""

    def __init__(
        self, queue: RedisScanQueue, on_redis_error: Callable[[], None]
    ) -> None:
        self._queue = queue
        self._on_redis_error = on_redis_error

    def publish(self, job_id: str) -> None:
        try:
            self._queue.publish(job_id)
        except RedisError:
            self._on_redis_error()
            raise


def _stop(_signum: int, _frame: Any) -> None:
    global _running
    _running = False


def main() -> None:
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        settings = Settings.from_env()
        engine = build_engine(settings.database_url)
        sessions = build_session_factory(engine)
        # The side-task lane gets its own connection pool so slow integration
        # or notification work can never exhaust the scan lane's connections.
        side_engine = build_engine(settings.database_url)
        side_sessions = build_session_factory(side_engine)
        queue = RedisScanQueue(settings.redis_url)
        reader: EvidenceReader = S3EvidenceStore.from_settings(settings)
    except Exception:
        print("vulnweave-worker: configuration or startup failed", file=sys.stderr)
        raise SystemExit(2) from None

    try:
        health = WorkerHealthPublisher(
            lease_seconds=settings.scan_job_lease_seconds,
            max_processing_seconds=_max_processing_seconds(settings),
        )
    except Exception:
        # Continue job processing, but do not claim readiness without a
        # verifiable process identity and a successful durable claim check.
        health = None
        print(
            "vulnweave-worker: health marker unavailable", file=sys.stderr, flush=True
        )

    print("vulnweave-worker: started; awaiting durable claim check", flush=True)
    side_lane = SideLane(settings, side_sessions, health=health)
    side_lane.start()
    try:
        _run_loop(settings, sessions, queue, reader, health=health)
    finally:
        # Scan processing has returned. A side step stuck on a remote call
        # gets a bounded wait; its daemon thread cannot hold the process.
        side_lane.stop(timeout=_SIDE_LANE_STOP_SECONDS)
        if health is not None:
            health.close()
        try:
            queue.close()
        finally:
            try:
                engine.dispose()
            finally:
                side_engine.dispose()


_INTEGRATION_INTERVAL_SECONDS = 15
_CANDIDATE_INTERVAL_SECONDS = 3600
_EMBEDDING_INTERVAL_SECONDS = 300
# A side task whose pass reported failures waits longer before the next pass:
# interval * 2**consecutive_failed_passes, at most this (or its own interval).
_SIDE_LANE_MAX_BACKOFF_SECONDS = 120
_SIDE_LANE_TICK_SECONDS = 1.0
_SIDE_LANE_IDLE_HEARTBEAT_SECONDS = 10.0
_SIDE_LANE_STOP_SECONDS = 5.0


def _max_processing_seconds(settings: Settings) -> int:
    # One attempt always gets at least its first lease period.
    return max(
        settings.scan_job_max_processing_seconds, settings.scan_job_lease_seconds
    )


def run_lesson_candidates(settings: Settings, sessions: sessionmaker[Session]) -> int:
    """Refresh candidate lessons per organisation; never activates anything.

    Returns the number of failed steps (0 or 1).
    """
    if not settings.lesson_candidates_enabled:
        return 0
    try:
        with sessions() as session:
            organisations = list(session.scalars(select(Organisation.id)))
        for organisation_id in organisations:
            with sessions() as session, session.begin():
                generate_candidates(
                    session, organisation_id=organisation_id, now=datetime.now(UTC)
                )
    except Exception:
        print("vulnweave-worker: lesson candidate pass unavailable", file=sys.stderr)
        return 1
    return 0


def run_lesson_embeddings(settings: Settings, sessions: sessionmaker[Session]) -> int:
    """Embed new or changed active lesson versions with the local embedder (L02).

    Returns the number of failed steps (0 or 1).
    """
    embedder = embedder_from_settings(settings)
    if embedder is None:
        return 0
    try:
        with sessions() as session:
            organisations = list(session.scalars(select(Organisation.id)))
        for organisation_id in organisations:
            with sessions() as session, session.begin():
                refresh_embeddings(
                    session,
                    organisation_id=organisation_id,
                    embedder=embedder,
                    now=datetime.now(UTC),
                )
    except Exception:
        # Search falls back to tags; the next pass retries.
        print("vulnweave-worker: lesson embedding pass unavailable", file=sys.stderr)
        return 1
    return 0


def run_integrations(
    settings: Settings,
    sessions: sessionmaker[Session],
    *,
    on_step: Callable[[], None] | None = None,
) -> int:
    """Record exception expiry notices, queue due repository-watch assessments,
    resolve waiting pull request checks, deliver due commit statuses, then
    queue and send notifications.

    Each step is its own bounded transaction; a failure is reported without
    detail (driver and HTTP errors can carry URLs or credentials) and retried on
    the next pass. Nothing here can mark a check green without an evaluation.
    ``on_step`` runs before each step so the side lane can report progress.
    Returns the number of failed steps.
    """
    failures = 0

    def step() -> None:
        if on_step is not None:
            on_step()

    step()
    try:
        with sessions() as session, session.begin():
            # Expiry is derived at read time; this only records the moment.
            record_exception_expiries(session, now=datetime.now(UTC))
    except Exception:
        print("vulnweave-worker: exception expiry sweep unavailable", file=sys.stderr)
        failures += 1
    step()
    try:
        run_estate_jobs(sessions, settings, worker_id=_ESTATE_WORKER_ID)
    except Exception:
        print("vulnweave-worker: estate evaluation pass unavailable", file=sys.stderr)
        failures += 1
    step()
    try:
        # Bounded; queues ordinary external assessments for the qualified
        # executor. Paused while external assessment dispatch is disabled.
        run_watches(sessions, settings)
    except Exception:
        print("vulnweave-worker: repository watch pass unavailable", file=sys.stderr)
        failures += 1
    step()
    try:
        refresh_due(sessions, settings)
    except Exception:
        print(
            "vulnweave-worker: intelligence refresh pass unavailable", file=sys.stderr
        )
        failures += 1
    step()
    try:
        refresh_intelligence_risk(sessions, settings)
    except Exception:
        print("vulnweave-worker: intelligence risk pass unavailable", file=sys.stderr)
        failures += 1
    if settings.gitea_integration_enabled:
        step()
        try:
            with sessions() as session, session.begin():
                resolve_checks(session, settings=settings, now=datetime.now(UTC))
        except Exception:
            print("vulnweave-worker: check resolution unavailable", file=sys.stderr)
            failures += 1
        step()
        try:
            deliver_statuses(sessions, settings=settings, now=datetime.now(UTC))
        except Exception:
            print("vulnweave-worker: status delivery unavailable", file=sys.stderr)
            failures += 1
    step()
    failures += run_notifications(settings, sessions)
    return failures


def run_notifications(settings: Settings, sessions: sessionmaker[Session]) -> int:
    """Queue recent events once each, then deliver a bounded batch (X06).

    Nothing is queued or sent while no channel is configured. Errors never
    carry the channel URL or token into the log. Returns failed steps.
    """
    if not settings.notifications_configured:
        return 0
    failures = 0
    for label, produce in NOTIFICATION_PRODUCERS:
        try:
            with sessions() as session, session.begin():
                produce(session, now=datetime.now(UTC))
        except Exception:
            print(
                f"vulnweave-worker: {label} notifications unavailable",
                file=sys.stderr,
            )
            failures += 1
    try:
        deliver_notifications(sessions, settings=settings, now=datetime.now(UTC))
    except Exception:
        print("vulnweave-worker: notification delivery unavailable", file=sys.stderr)
        failures += 1
    return failures


SideTaskRun = Callable[[Settings, sessionmaker[Session], Callable[[], None]], int]


@dataclass(slots=True)
class SideTask:
    label: str
    interval_seconds: float
    run: SideTaskRun
    next_due: float = 0.0
    failed_passes: int = 0

    def backoff_seconds(self) -> float:
        cap = max(self.interval_seconds, _SIDE_LANE_MAX_BACKOFF_SECONDS)
        return float(min(self.interval_seconds * 2**self.failed_passes, cap))


def _side_tasks() -> list[SideTask]:
    # Module functions are looked up at call time, so a pass always runs the
    # current implementation of each task.
    return [
        SideTask(
            "integration",
            _INTEGRATION_INTERVAL_SECONDS,
            lambda settings, sessions, step: run_integrations(
                settings, sessions, on_step=step
            ),
        ),
        SideTask(
            "lesson candidate",
            _CANDIDATE_INTERVAL_SECONDS,
            lambda settings, sessions, _step: run_lesson_candidates(settings, sessions),
        ),
        SideTask(
            "lesson embedding",
            _EMBEDDING_INTERVAL_SECONDS,
            lambda settings, sessions, _step: run_lesson_embeddings(settings, sessions),
        ),
    ]


def run_side_lane(
    settings: Settings,
    sessions: sessionmaker[Session],
    *,
    stop: threading.Event,
    health: WorkerHealthPublisher | None = None,
    tasks: list[SideTask] | None = None,
) -> None:
    """Run due side tasks until ``stop`` is set, each with its own backoff."""
    lane_tasks = _side_tasks() if tasks is None else tasks

    def progress() -> None:
        if health is not None:
            health.side_lane_running()

    last_heartbeat = time.monotonic()
    while not stop.is_set():
        ran = False
        failures = 0
        for task in lane_tasks:
            if stop.is_set():
                break
            if time.monotonic() < task.next_due:
                continue
            ran = True
            progress()
            try:
                failed = task.run(settings, sessions, progress)
            except Exception:
                print(
                    f"vulnweave-worker: {task.label} pass unavailable",
                    file=sys.stderr,
                )
                failed = 1
            failures += failed
            task.failed_passes = min(task.failed_passes + 1, 5) if failed else 0
            task.next_due = time.monotonic() + task.backoff_seconds()
        now = time.monotonic()
        if health is not None and (
            ran or now - last_heartbeat >= _SIDE_LANE_IDLE_HEARTBEAT_SECONDS
        ):
            health.side_lane_idle(finished_pass=ran, failures=failures)
            last_heartbeat = now
        stop.wait(_SIDE_LANE_TICK_SECONDS)


class SideLane:
    """Run integration, notification and lesson passes off the scan thread.

    Webhook and commit-status delivery, feed refreshes and notifications can
    wait on slow remote endpoints. They run here, on their own thread,
    connection pool, schedule and failure backoff, so a slow endpoint never
    delays a scan claim and a long scan never delays a notification. The lane
    reports its own heartbeat to the shared health marker; a stalled lane
    degrades the worker's health instead of hiding behind scan progress.
    """

    def __init__(
        self,
        settings: Settings,
        sessions: sessionmaker[Session],
        *,
        health: WorkerHealthPublisher | None = None,
        tasks: list[SideTask] | None = None,
    ) -> None:
        self._settings = settings
        self._sessions = sessions
        self._health = health
        self._tasks = tasks
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="repocheck-side-lane", daemon=True
        )

    def start(self) -> None:
        if self._health is not None:
            # Report before the scan lane's first marker so a starting lane
            # is not shown as missing.
            self._health.side_lane_idle()
        self._thread.start()

    def stop(self, *, timeout: float) -> bool:
        """Ask the lane to stop; return whether it stopped within ``timeout``."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=timeout)
        return not self._thread.is_alive()

    def _run(self) -> None:
        try:
            run_side_lane(
                self._settings,
                self._sessions,
                stop=self._stop,
                health=self._health,
                tasks=self._tasks,
            )
        except Exception:
            # The lane heartbeat goes stale and health reports degraded.
            print("vulnweave-worker: side task lane stopped", file=sys.stderr)


def _run_loop(
    settings: Settings,
    sessions: sessionmaker[Session],
    queue: RedisScanQueue,
    reader: EvidenceReader,
    *,
    health: WorkerHealthPublisher | None = None,
) -> None:
    """Scan lane: relay, claim and process durable scan jobs only.

    Side tasks run on ``SideLane``; nothing here waits on remote integrations.
    """
    consecutive_failures = 0
    while _running:
        failed = False
        redis_available = True

        def mark_redis_unavailable() -> None:
            nonlocal redis_available
            redis_available = False

        try:
            publish_due_jobs(
                sessions,
                _HealthObservedPublisher(queue, mark_redis_unavailable),
                limit=25,
                publish_interval_seconds=settings.scan_job_publish_interval_seconds,
            )
        except RedisError:
            # SQL remains authoritative, but a failed relay publish means the
            # worker is operating in Redis-degraded mode.
            print("vulnweave-worker: durable relay unavailable", file=sys.stderr)
            redis_available = False
            failed = True
        except Exception:
            # Database errors are intentionally not stringified; driver errors
            # can include configured connection URLs.
            print("vulnweave-worker: durable relay unavailable", file=sys.stderr)
            failed = True

        job_id: str | None = None
        try:
            job_id = queue.consume(timeout_seconds=settings.worker_poll_seconds)
        except Exception:
            # SQL polling below is the recovery path while Redis is unavailable.
            print(
                "vulnweave-worker: queue unavailable; polling durable jobs",
                file=sys.stderr,
            )
            redis_available = False
            failed = True

        lease, database_available = _claim(
            sessions,
            job_id,
            lease_seconds=settings.scan_job_lease_seconds,
            max_attempts=settings.scan_job_max_attempts,
        )
        failed = failed or not database_available
        if health is not None:
            health.record_claim(
                database_available=database_available,
                redis_available=redis_available,
            )
        if lease is None:
            # A wakeup for a row another worker already claimed, or that is
            # already terminal, is a normal duplicate; only real failures
            # back off.
            if failed:
                consecutive_failures = min(consecutive_failures + 1, 5)
                delay = min(
                    settings.worker_poll_seconds * (2**consecutive_failures), 30
                )
                time.sleep(delay)
            else:
                consecutive_failures = 0
            continue
        consecutive_failures = 0
        _process_claimed(settings, sessions, reader, lease, health=health)


def _process_claimed(
    settings: Settings,
    sessions: sessionmaker[Session],
    reader: EvidenceReader,
    lease: JobLease,
    *,
    health: WorkerHealthPublisher | None = None,
) -> LeaseRenewer:
    """Process one claimed job while a background renewer keeps its lease.

    Renewal stops in ``finally`` and once the processing maximum is reached.
    The result commit (``finish_job``) re-validates this exact lease under a
    row lock, so an attempt whose lease was lost or abandoned commits nothing.
    """
    if health is not None:
        health.begin_processing()
    renewer = LeaseRenewer(
        sessions,
        lease,
        lease_seconds=settings.scan_job_lease_seconds,
        max_processing_seconds=_max_processing_seconds(settings),
        on_renewed=health.record_lease_renewal if health is not None else None,
    )
    try:
        renewer.start()
        process_job(
            sessions,
            reader,
            lease,
            max_attempts=settings.scan_job_max_attempts,
            retry_delay_seconds=settings.scan_job_retry_delay_seconds,
        )
    except Exception:
        # A process crash or unexpected exception leaves the lease to
        # expire. Another worker can safely reclaim it from PostgreSQL.
        print(
            "vulnweave-worker: processing interrupted; lease will recover",
            file=sys.stderr,
        )
    finally:
        renewer.stop()
        if health is not None:
            health.finish_processing()
    if renewer.lost:
        print(
            "vulnweave-worker: scan lease lost during processing; "
            "PostgreSQL fences this attempt's result",
            file=sys.stderr,
        )
    return renewer


def _claim(
    sessions: sessionmaker[Session],
    job_id: str | None,
    *,
    lease_seconds: int,
    max_attempts: int,
) -> tuple[JobLease | None, bool]:
    try:
        with sessions() as session, session.begin():
            lease = claim_job(
                session,
                job_id=job_id,
                lease_seconds=lease_seconds,
                max_attempts=max_attempts,
            )
            if lease is None and job_id is not None:
                # Redis may contain a delayed duplicate or an ID whose row is
                # already terminal. Continue with an authoritative SQL scan.
                lease = claim_job(
                    session,
                    lease_seconds=lease_seconds,
                    max_attempts=max_attempts,
                )
            return lease, True
    except Exception:
        print("vulnweave-worker: durable claim unavailable", file=sys.stderr)
        return None, False


if __name__ == "__main__":
    main()
