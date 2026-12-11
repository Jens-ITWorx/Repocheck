"""Exercise the real worker with isolated validation services."""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from io import BytesIO
from itertools import count
from pathlib import Path
from typing import BinaryIO, cast
from urllib.parse import urlsplit
from uuid import uuid4

from qualification_browser_checks import native_step
from qualification_context import (
    QualificationContextError,
    native_requested,
    require_native_context,
)
from qualification_step_receipts import record_check

ROOT = Path(__file__).resolve().parents[1]
API_TESTS = ROOT / "apps" / "api" / "tests"
WORKER_QUEUE_KEY = "vulnweave:scan-jobs:v1"
HMAC_KEY_HEX = "ab" * 32
HMAC_KEY_ID = "managed-worker-runtime-test-key-v1"
CANARY = b"VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"
WORKER_START_TIMEOUT_SECONDS = 15.0
WORKER_COMPLETION_TIMEOUT_SECONDS = 240.0
WORKER_STOP_TIMEOUT_SECONDS = 15.0
PROBE_TIMEOUT_SECONDS = 5.0
POLL_INTERVAL_SECONDS = 0.5
MAX_LOG_BYTES = 64 * 1024
MAX_LEASE_SECONDS = 300

_WORKER_CHECK_SEQUENCE = count(1)


def _record_worker_check(name: str) -> None:
    record_check(f"worker.{name}:{next(_WORKER_CHECK_SEQUENCE)}")


@dataclass
class _AcceptancePhase:
    name: str = "preflight"


def _managed_context_allowed() -> bool:
    if native_requested():
        try:
            require_native_context()
        except QualificationContextError:
            return False
        return True
    if "REPOCHECK_STANDALONE_DEMO_PROJECT" in os.environ:
        if str(API_TESTS) not in sys.path:
            sys.path.insert(0, str(API_TESTS))
        from demo_test_support import guard_managed_demo

        try:
            guard_managed_demo(os.environ, platform=sys.platform)
        except RuntimeError:
            return False
        return True
    compose_project = os.environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", "")
    # Accidental-use protection, not authentication. The checked-in workflow
    # proves run-scoped network ownership before providing these service aliases.
    # In particular, never use a local Redis instance's default worker key.
    try:
        database = urlsplit(os.environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        storage = urlsplit(os.environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        redis = urlsplit(os.environ.get("REPOCHECK_TEST_REDIS_URL", ""))
        isolated_aliases = (
            database.scheme == "postgresql+psycopg"
            and database.hostname == "postgres"
            and storage.scheme == "http"
            and storage.hostname == "minio"
            and redis.scheme == "redis"
            and redis.hostname == "redis"
        )
    except ValueError:
        return False
    return (
        sys.platform == "linux"
        and os.environ.get("REPOCHECK_TEST_SERVICES") == "1"
        and os.environ.get("GITEA_ACTIONS") == "true"
        and os.environ.get("REQUESTED_PROFILE") == "full"
        and re.fullmatch(r"vwevidence-[0-9]+-[0-9]+", compose_project) is not None
        and isolated_aliases
    )


class _BoundedLog:
    """Drain child output without exposing it or storing more than a fixed cap."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._temporary_log = tempfile.TemporaryFile(
            mode="w+b", prefix="vulnweave-worker-runtime-", suffix=".log"
        )
        self._stored_bytes = 0
        self._reader = threading.Thread(target=self._drain, daemon=True)
        self._reader.start()

    def _drain(self) -> None:
        try:
            while True:
                chunk = self._stream.read(4_096)
                if not chunk:
                    return
                remaining = MAX_LOG_BYTES - self._stored_bytes
                if remaining > 0:
                    saved = chunk[:remaining]
                    self._temporary_log.write(saved)
                    self._stored_bytes += len(saved)
        except OSError, ValueError:
            return

    def close(self) -> None:
        self._reader.join(timeout=5)
        if self._reader.is_alive():
            try:
                self._stream.close()
            except OSError:
                pass
            self._reader.join(timeout=1)
        self._temporary_log.close()


def _stop_worker(process: subprocess.Popen[bytes]) -> int:
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            return process.wait(timeout=WORKER_STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError from None
    return int(process.returncode or 0)


def _remove_owned_marker(
    marker_path: Path,
    *,
    process_id: int,
    process_start_ticks: int,
    health_module: object,
) -> None:
    try:
        marker = health_module._read_marker(marker_path)  # type: ignore[attr-defined]
        marker_pid = marker.get("pid")
        marker_start_ticks = marker.get("process_start_ticks")
        if (
            type(marker_pid) is int
            and marker_pid == process_id
            and type(marker_start_ticks) is int
            and marker_start_ticks == process_start_ticks
        ):
            marker_path.unlink()
    except OSError, ValueError:
        return


@contextmanager
def _worker_process(
    env: dict[str, str],
    *,
    marker_path: Path,
    health_module: object,
) -> Iterator[tuple[subprocess.Popen[bytes], int]]:
    process: subprocess.Popen[bytes] | None = None
    log: _BoundedLog | None = None
    process_start_ticks: int | None = None
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "repocheck_worker.main"],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        if process.stdout is None:
            raise RuntimeError
        log = _BoundedLog(cast(BinaryIO, process.stdout))
        start_deadline = time.monotonic() + WORKER_START_TIMEOUT_SECONDS
        while time.monotonic() < start_deadline:
            if process.poll() is not None:
                raise RuntimeError
            process_start_ticks = health_module._read_proc_start_ticks(  # type: ignore[attr-defined]
                process.pid
            )
            if process_start_ticks is not None:
                break
            time.sleep(0.05)
        if process_start_ticks is None:
            raise RuntimeError
        _record_worker_check("spawned-worker-starttime-identity")
        yield process, process_start_ticks
    finally:
        if process is not None:
            if process.poll() is None:
                with suppress(Exception):
                    _stop_worker(process)
            if process.poll() is None:
                with suppress(Exception):
                    process.kill()
                    process.wait(timeout=5)
            try:
                if log is not None:
                    log.close()
            finally:
                if process_start_ticks is not None:
                    _remove_owned_marker(
                        marker_path,
                        process_id=process.pid,
                        process_start_ticks=process_start_ticks,
                        health_module=health_module,
                    )


def _assert_marker_absent(marker_path: Path) -> None:
    try:
        marker_path.lstat()
    except FileNotFoundError:
        _record_worker_check("health-marker-absent")
        return
    raise RuntimeError


def _read_live_marker(
    process: subprocess.Popen[bytes],
    *,
    process_start_ticks: int,
    marker_path: Path,
    health_module: object,
    redis_available: bool = True,
) -> dict[str, object]:
    if process.poll() is not None:
        raise RuntimeError
    _record_worker_check("live-process-poll")
    marker = health_module._read_marker(marker_path)  # type: ignore[attr-defined]
    current_start_ticks = health_module._read_proc_start_ticks(  # type: ignore[attr-defined]
        process.pid
    )
    if (
        type(marker.get("pid")) is not int
        or marker["pid"] != process.pid
        or type(marker.get("process_start_ticks")) is not int
        or marker["process_start_ticks"] != process_start_ticks
        or current_start_ticks != process_start_ticks
        or marker.get("database_claim_available") is not True
        or marker.get("redis_available") is not redis_available
        or type(marker.get("loop_iterations")) is not int
        or marker["loop_iterations"] < 1
    ):
        raise RuntimeError
    _record_worker_check("pid-starttime-database-redis-loop-marker")
    return marker


def _run_health_cli(
    env: dict[str, str], *, json_progress: bool = False
) -> subprocess.CompletedProcess[bytes]:
    command = [sys.executable, "-m", "repocheck_worker.health"]
    if json_progress:
        command.append("--json")
    try:
        return subprocess.run(  # noqa: S603 -- fixed command with one fixed option.
            command,
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except OSError, subprocess.TimeoutExpired:
        raise RuntimeError from None


def _assert_live_health_cli(env: dict[str, str]) -> None:
    result = _run_health_cli(env)
    if result.returncode != 0 or result.stdout != b"healthy\n":
        raise RuntimeError
    _record_worker_check("healthy-cli-exit-and-output")


def _assert_unhealthy_health_cli(env: dict[str, str]) -> None:
    result = _run_health_cli(env)
    if result.returncode != 1 or result.stdout != b"unhealthy\n":
        raise RuntimeError
    _record_worker_check("unhealthy-cli-exit-and-output")


def _seed_scan(services: object, report: bytes, hmac_key_hex: str) -> tuple[str, str]:
    if str(API_TESTS) not in sys.path:
        sys.path.insert(0, str(API_TESTS))

    from pydantic import SecretStr
    from repocheck_api.models import Scan, ScanProcessingJob
    from repocheck_api.scans.service_v2 import ingest_scan_v2
    from sqlalchemy import select
    from test_scan_v2_ingest import build_v2_ingest_fixture

    fixture = build_v2_ingest_fixture(services.sessions, report=report)  # type: ignore[attr-defined]
    with services.sessions() as session:  # type: ignore[attr-defined]
        result = ingest_scan_v2(
            session,
            fixture.uploader_actor,
            fixture.envelope,
            BytesIO(fixture.report),
            idempotency_key=f"managed-worker-runtime-{uuid4().hex}",
            store_factory=lambda: services.store,  # type: ignore[attr-defined]
            secret_hmac_key_hex=SecretStr(hmac_key_hex),
            secret_hmac_key_id=HMAC_KEY_ID,
        )
        scan_id = result.scan.id
        organisation_id = fixture.organisation_id

    with services.sessions() as session:  # type: ignore[attr-defined]
        scan = session.get(Scan, scan_id)
        job = session.scalar(
            select(ScanProcessingJob).where(
                ScanProcessingJob.organisation_id == organisation_id,
                ScanProcessingJob.scan_id == scan_id,
            )
        )
        if (
            scan is None
            or scan.status != "accepted"
            or job is None
            or job.status != "pending"
            or job.last_published_at is not None
        ):
            raise RuntimeError
    return organisation_id, scan_id


def _runtime_snapshot(
    services: object, organisation_id: str, scan_id: str
) -> dict[str, object]:
    from repocheck_api.models import (
        EvidenceObject,
        Finding,
        FindingObservation,
        Observation,
        Scan,
        ScanProcessingJob,
    )
    from sqlalchemy import func, select

    with services.sessions() as session:  # type: ignore[attr-defined]
        scan = session.get(Scan, scan_id)
        if scan is None or scan.organisation_id != organisation_id:
            raise RuntimeError
        evidence = session.get(EvidenceObject, scan.evidence_id)
        job = session.scalar(
            select(ScanProcessingJob).where(
                ScanProcessingJob.organisation_id == organisation_id,
                ScanProcessingJob.scan_id == scan_id,
            )
        )
        observation_types = set(
            session.scalars(
                select(Observation.finding_type).where(
                    Observation.organisation_id == organisation_id,
                    Observation.scan_id == scan_id,
                )
            ).all()
        )
        observation_evidence_ids = set(
            session.scalars(
                select(Observation.evidence_id).where(
                    Observation.organisation_id == organisation_id,
                    Observation.scan_id == scan_id,
                )
            ).all()
        )
        canonical_finding_count = session.scalar(
            select(func.count(func.distinct(Finding.id)))
            .select_from(Finding)
            .join(
                FindingObservation,
                (FindingObservation.finding_id == Finding.id)
                & (FindingObservation.organisation_id == Finding.organisation_id),
            )
            .where(
                FindingObservation.organisation_id == organisation_id,
                FindingObservation.scan_id == scan_id,
            )
        )
        canonical_finding_types = set(
            session.scalars(
                select(Finding.finding_type)
                .select_from(Finding)
                .join(
                    FindingObservation,
                    (FindingObservation.finding_id == Finding.id)
                    & (FindingObservation.organisation_id == Finding.organisation_id),
                )
                .where(
                    FindingObservation.organisation_id == organisation_id,
                    FindingObservation.scan_id == scan_id,
                )
            ).all()
        )
        secret_key_ids = set(
            session.scalars(
                select(Observation.secret_key_id).where(
                    Observation.organisation_id == organisation_id,
                    Observation.scan_id == scan_id,
                    Observation.finding_type == "secret",
                )
            ).all()
        )
        observations = session.scalars(
            select(Observation.normalized_payload).where(
                Observation.organisation_id == organisation_id,
                Observation.scan_id == scan_id,
            )
        ).all()
        if evidence is None or job is None:
            raise RuntimeError
        return {
            "scan_status": scan.status,
            "scan_report_digest": scan.report_digest,
            "retained_report_digest": scan.retained_report_digest,
            "retained_report_size_bytes": scan.retained_report_size_bytes,
            "evidence_id": evidence.id,
            "scan_evidence_id": scan.evidence_id,
            "evidence_org_id": evidence.organisation_id,
            "expected_organisation_id": organisation_id,
            "evidence_sha256": evidence.sha256,
            "evidence_size_bytes": evidence.size_bytes,
            "evidence_object_key": evidence.object_key,
            "evidence_immutable": evidence.immutable,
            "job_status": job.status,
            "job_attempts": job.attempts,
            "job_last_published_at": job.last_published_at,
            "observation_types": observation_types,
            "observation_evidence_ids": observation_evidence_ids,
            "canonical_finding_count": int(canonical_finding_count or 0),
            "canonical_finding_types": canonical_finding_types,
            "secret_key_ids": secret_key_ids,
            "normalized_payloads": observations,
            "provenance_snapshot": scan.provenance_snapshot,
        }


def _verify_retained_evidence(
    services: object,
    snapshot: dict[str, object],
    *,
    expected_original_report_digest: str,
) -> None:
    from repocheck_api.evidence import MAX_EVIDENCE_BYTES

    evidence_id = snapshot["evidence_id"]
    evidence_sha256 = snapshot["evidence_sha256"]
    evidence_size = snapshot["evidence_size_bytes"]
    object_key = snapshot["evidence_object_key"]
    organisation_id = snapshot["evidence_org_id"]
    if (
        snapshot["evidence_immutable"] is not True
        or not isinstance(organisation_id, str)
        or organisation_id != snapshot["expected_organisation_id"]
        or not isinstance(evidence_id, str)
        or evidence_id != snapshot["scan_evidence_id"]
        or not isinstance(evidence_sha256, str)
        or not isinstance(object_key, str)
        or type(evidence_size) is not int
        or not 0 < evidence_size <= MAX_EVIDENCE_BYTES
        or object_key != f"{organisation_id}/{evidence_sha256[:2]}/{evidence_sha256}"
        or snapshot["retained_report_digest"] != f"sha256:{evidence_sha256}"
        or snapshot["retained_report_size_bytes"] != evidence_size
        or snapshot["scan_report_digest"] != f"sha256:{expected_original_report_digest}"
    ):
        raise RuntimeError

    _record_worker_check("immutable-evidence-tenant-key-report-metadata")
    digest = hashlib.sha256()
    size = 0
    tail = b""
    found_canary = False
    with services.store.get_verified(  # type: ignore[attr-defined]
        object_key,
        sha256=evidence_sha256,
        size_bytes=evidence_size,
        max_bytes=MAX_EVIDENCE_BYTES,
    ) as retained:
        while chunk := retained.read(64 * 1024):
            size += len(chunk)
            if size > MAX_EVIDENCE_BYTES:
                raise RuntimeError
            digest.update(chunk)
            inspected = tail + chunk
            if CANARY in inspected:
                found_canary = True
            tail = inspected[-(len(CANARY) - 1) :]
    if (
        size != evidence_size
        or digest.hexdigest() != evidence_sha256
        or found_canary
        or snapshot["scan_report_digest"] == snapshot["retained_report_digest"]
    ):
        raise RuntimeError

    _record_worker_check("retained-bytes-size-digest-secret-projection")
    if CANARY.decode("ascii") in json.dumps(snapshot["normalized_payloads"]):
        raise RuntimeError
    _record_worker_check("normalized-secret-canary-absent")
    if CANARY.decode("ascii") in json.dumps(snapshot["provenance_snapshot"]):
        raise RuntimeError
    _record_worker_check("provenance-secret-canary-absent")


def _wait_for_worker_completion(
    services: object,
    process: subprocess.Popen[bytes],
    *,
    organisation_id: str,
    scan_id: str,
    redis_client: object,
    recovering_expired_lease: bool = False,
) -> dict[str, object]:
    deadline = time.monotonic() + WORKER_COMPLETION_TIMEOUT_SECONDS
    expected_types = {"vulnerability", "misconfiguration", "secret", "license"}
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError
        snapshot = _runtime_snapshot(services, organisation_id, scan_id)
        if snapshot["job_status"] == "failed" or snapshot["scan_status"] == "failed":
            raise RuntimeError
        if (
            snapshot["job_status"] == "completed"
            or snapshot["scan_status"] == "completed"
        ):
            if (
                snapshot["job_status"] != "completed"
                or snapshot["scan_status"] != "completed"
                or (snapshot["job_last_published_at"] is None)
                != recovering_expired_lease
                or type(snapshot["job_attempts"]) is not int
                or snapshot["job_attempts"] < 1
                or snapshot["observation_types"] != expected_types
                or snapshot["observation_evidence_ids"] != {snapshot["evidence_id"]}
                or type(snapshot["canonical_finding_count"]) is not int
                or snapshot["canonical_finding_count"] < 1
                or snapshot["canonical_finding_types"] != expected_types
                or snapshot["secret_key_ids"] != {HMAC_KEY_ID}
                or redis_client.llen(WORKER_QUEUE_KEY) != 0  # type: ignore[attr-defined]
            ):
                raise RuntimeError
            if recovering_expired_lease and snapshot["job_attempts"] != 2:
                raise RuntimeError
            _record_worker_check(
                "expired-lease-completed-without-redis-wakeup"
                if recovering_expired_lease
                else "scan-job-completed-types-evidence-secretkey-queue-empty"
            )
            return snapshot
        time.sleep(POLL_INTERVAL_SECONDS)
    raise RuntimeError


def _create_expired_lease(services: object, organisation_id: str, scan_id: str) -> None:
    from repocheck_api.models import ScanProcessingJob
    from repocheck_api.scans.jobs import claim_job
    from sqlalchemy import select

    with services.sessions() as session, session.begin():  # type: ignore[attr-defined]
        job_id = session.execute(
            select(ScanProcessingJob.id).where(
                ScanProcessingJob.scan_id == scan_id,
                ScanProcessingJob.organisation_id == organisation_id,
            )
        ).scalar_one()
        lease = claim_job(session, job_id=job_id, lease_seconds=1)
        if lease is None or lease.attempt != 1:
            raise RuntimeError
    # Wait outside the claim transaction. PostgreSQL fences the takeover.
    time.sleep(1.1)
    _record_worker_check("recovery-seed-claimed-once-without-wakeup")


def _assert_recovery_progress(env: dict[str, str]) -> None:
    deadline = time.monotonic() + PROBE_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        result = _run_health_cli(env, json_progress=True)
        if result.returncode == 0:
            body = json.loads(result.stdout)
            progress = body.get("progress")
            if (
                body.get("schemaVersion") == "worker-progress-v1"
                and body.get("status") == "degraded"
                and isinstance(progress, dict)
                and type(progress.get("redisFailures")) is int
                and progress["redisFailures"] > 0
                and type(progress.get("processingAttemptsFinished")) is int
                and progress["processingAttemptsFinished"] == 1
            ):
                _record_worker_check("recovery-progress-cli")
                return
        time.sleep(0.05)
    raise RuntimeError


def _verify_queue_recovery(
    services: object,
    worker_env: dict[str, str],
    report: bytes,
    *,
    marker_path: Path,
    health_module: object,
) -> None:
    redis = services.redis_client  # type: ignore[attr-defined]
    if redis.exists(WORKER_QUEUE_KEY) != 0:
        raise RuntimeError
    organisation_id, scan_id = _seed_scan(services, report, HMAC_KEY_HEX)
    _create_expired_lease(services, organisation_id, scan_id)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unavailable:
        # Keep an unlistened loopback port reserved in the qualification process.
        unavailable.bind(("127.0.0.1", 0))
        _, port = unavailable.getsockname()
        recovery_env = {
            **worker_env,
            "REPOCHECK_REDIS_URL": f"redis://127.0.0.1:{port}/0",
        }
        with _worker_process(
            recovery_env, marker_path=marker_path, health_module=health_module
        ) as (worker, process_start_ticks):
            snapshot = _wait_for_worker_completion(
                services,
                worker,
                organisation_id=organisation_id,
                scan_id=scan_id,
                redis_client=redis,
                recovering_expired_lease=True,
            )
            _verify_retained_evidence(
                services,
                snapshot,
                expected_original_report_digest=hashlib.sha256(report).hexdigest(),
            )
            _assert_recovery_progress(recovery_env)
            _read_live_marker(
                worker,
                process_start_ticks=process_start_ticks,
                marker_path=marker_path,
                health_module=health_module,
                redis_available=False,
            )
            if _stop_worker(worker) != 0:
                raise RuntimeError
            _assert_marker_absent(marker_path)
            _assert_unhealthy_health_cli(recovery_env)


def _run_acceptance(phase: _AcceptancePhase) -> None:
    if str(API_TESTS) not in sys.path:
        sys.path.insert(0, str(API_TESTS))

    import test_findings_processing as processing
    from repocheck_worker import health as worker_health
    from scan_test_support import isolated_scan_services

    marker_path = worker_health.HEALTH_MARKER_PATH
    _assert_marker_absent(marker_path)
    worker_env: dict[str, str]
    phase.name = "service setup"
    with isolated_scan_services() as services:
        if services.redis_client.exists(WORKER_QUEUE_KEY) != 0:
            raise RuntimeError
        _record_worker_check("initial-queue-empty")
        report = processing._all_types_report()
        if CANARY not in report:
            raise RuntimeError
        _record_worker_check("original-report-has-secret-canary")
        phase.name = "scan seed"
        organisation_id, scan_id = _seed_scan(services, report, HMAC_KEY_HEX)
        worker_env = os.environ.copy()
        worker_env.update(
            {
                "PYTHONUNBUFFERED": "1",
                "REPOCHECK_ENV": "production",
                "REPOCHECK_SCAN_JOB_LEASE_SECONDS": str(MAX_LEASE_SECONDS),
                "REPOCHECK_WORKER_POLL_SECONDS": "1",
                "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX": HMAC_KEY_HEX,
                "REPOCHECK_SCAN_SECRET_HMAC_KEY_ID": HMAC_KEY_ID,
            }
        )
        queue_owned = True
        try:
            phase.name = "worker startup"
            with _worker_process(
                worker_env,
                marker_path=marker_path,
                health_module=worker_health,
            ) as (worker, process_start_ticks):
                phase.name = "scan completion"
                snapshot = _wait_for_worker_completion(
                    services,
                    worker,
                    organisation_id=organisation_id,
                    scan_id=scan_id,
                    redis_client=services.redis_client,
                )
                phase.name = "evidence verification"
                _verify_retained_evidence(
                    services,
                    snapshot,
                    expected_original_report_digest=hashlib.sha256(report).hexdigest(),
                )
                phase.name = "health verification"
                _read_live_marker(
                    worker,
                    process_start_ticks=process_start_ticks,
                    marker_path=marker_path,
                    health_module=worker_health,
                )
                _assert_live_health_cli(worker_env)
                phase.name = "worker shutdown"
                if _stop_worker(worker) != 0:
                    raise RuntimeError
                _record_worker_check("worker-clean-exit-zero")
                _assert_marker_absent(marker_path)
                _assert_unhealthy_health_cli(worker_env)
            phase.name = "Redis-unavailable recovery"
            _verify_queue_recovery(
                services,
                worker_env,
                report,
                marker_path=marker_path,
                health_module=worker_health,
            )
            if _runtime_snapshot(services, organisation_id, scan_id) != snapshot:
                raise RuntimeError
            _record_worker_check("earlier-completed-scan-preserved-after-recovery")
        finally:
            if queue_owned:
                services.redis_client.delete(WORKER_QUEUE_KEY)
                _record_worker_check("owned-queue-cleanup-completed")


def main() -> int:
    if not _managed_context_allowed():
        print(
            "Worker runtime acceptance requires managed or native Linux full validation "
            "or a verified standalone Compose project.",
            file=sys.stderr,
        )
        return 2
    phase = _AcceptancePhase()
    try:
        with native_step("worker"):
            _run_acceptance(phase)
            if native_requested():
                phase.name = "context recheck"
                require_native_context()
    except KeyboardInterrupt:
        print("Worker runtime acceptance was interrupted.", file=sys.stderr)
        return 130
    except BaseException:
        print(
            "Worker runtime acceptance failed during "
            f"{phase.name}; diagnostics are intentionally redacted.",
            file=sys.stderr,
        )
        return 1
    print(
        "PASS: production-mode worker completed the isolated scan and cleaned its PID-bound health marker."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
