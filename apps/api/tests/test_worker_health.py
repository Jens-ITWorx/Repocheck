from __future__ import annotations

import io
import json
import os
import stat
import time
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest
from redis.exceptions import RedisError
from repocheck_api.evidence.storage import EvidenceReader
from repocheck_api.scans.queue import RedisScanQueue
from repocheck_api.settings import Settings
from repocheck_worker import health as worker_health
from repocheck_worker import main as worker_main
from sqlalchemy.orm import Session, sessionmaker

_NOW = 1_800_000_000.0
_PID = 1234
_START_TICKS = 5678


def _marker(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schema": 2,
        "pid": _PID,
        "process_start_ticks": _START_TICKS,
        "heartbeat_at": _NOW,
        "database_claim_available": True,
        "database_claim_checked_at": _NOW,
        "redis_available": True,
        "phase": "idle",
        "lease_seconds": 60,
        "processing_started_at": None,
        "processing_completed_at": None,
        "loop_iterations": 1,
        "claim_checks": 1,
        "claim_failures": 0,
        "redis_failures": 0,
        "processing_attempts_finished": 0,
        "max_processing_seconds": 60,
        "lease_renewed_at": None,
        "side_lane_phase": "idle",
        "side_lane_heartbeat_at": _NOW,
        "side_lane_passes": 1,
        "side_lane_failures": 0,
    }
    value.update(overrides)
    return value


def _write_marker(path: Path, value: dict[str, object]) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def linux_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker_health.sys, "platform", "linux")


def _probe(
    path: Path,
    *,
    now: float = _NOW,
    start_ticks: int | None = _START_TICKS,
) -> str:
    return worker_health.probe_status(
        marker_path=path,
        now=now,
        proc_start_time_reader=lambda _pid: start_ticks,
    )


def test_json_probe_reports_only_validated_process_progress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    linux_probe: None,
) -> None:
    path = tmp_path / "health.json"
    _write_marker(
        path,
        _marker(
            redis_available=False,
            loop_iterations=4,
            claim_checks=4,
            claim_failures=1,
            redis_failures=2,
            processing_attempts_finished=2,
        ),
    )
    probe = worker_health._probe_marker

    def set_probe(now: float, ticks: int) -> None:
        monkeypatch.setattr(
            worker_health,
            "_probe_marker",
            lambda **_options: probe(
                marker_path=path, now=now, proc_start_time_reader=lambda _pid: ticks
            ),
        )

    set_probe(_NOW, _START_TICKS)
    monkeypatch.setattr(worker_health.sys, "argv", ["health"])
    assert worker_health.main() == 0
    assert capsys.readouterr().out == "degraded\n"

    monkeypatch.setattr(worker_health.sys, "argv", ["health", "--json"])
    assert worker_health.main() == 0
    assert json.loads(capsys.readouterr().out) == {
        "schemaVersion": "worker-progress-v1",
        "status": "degraded",
        "progress": {
            "phase": "idle",
            "claimChecks": 4,
            "claimFailures": 1,
            "redisFailures": 2,
            "processingAttemptsFinished": 2,
            "sideTasks": {
                "phase": "idle",
                "passes": 1,
                "failures": 0,
                "stalled": False,
            },
        },
    }

    for now, ticks in ((_NOW + 100, _START_TICKS), (_NOW, _START_TICKS + 1)):
        set_probe(now, ticks)
        assert worker_health.main() == 1
        assert json.loads(capsys.readouterr().out) == {
            "schemaVersion": "worker-progress-v1",
            "status": "unhealthy",
            "progress": None,
        }


def test_worker_health_requires_a_real_loop_marker_not_constructor_readiness(
    tmp_path: Path, linux_probe: None
) -> None:
    path = tmp_path / "health.json"
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )

    assert not path.exists()
    assert _probe(path) == "unhealthy"

    publisher.record_claim(database_available=True, redis_available=True)
    # Without a reporting side-task lane the worker is only degraded.
    assert _probe(path, now=time.time() + 1) == "degraded"
    publisher.side_lane_idle()
    publisher.begin_processing()
    in_progress = json.loads(path.read_text(encoding="utf-8"))
    assert in_progress["phase"] == "processing"
    original_claim_at = in_progress["database_claim_checked_at"]
    original_processing_start = in_progress["processing_started_at"]
    publisher.finish_processing()
    completed = json.loads(path.read_text(encoding="utf-8"))
    assert completed["phase"] == "checking"
    assert completed["processing_attempts_finished"] == 1
    assert completed["database_claim_checked_at"] == original_claim_at
    assert completed["processing_started_at"] == original_processing_start
    assert completed["processing_completed_at"] is not None
    assert _probe(path, now=time.time() + 1) == "healthy"
    marker = json.loads(path.read_text(encoding="utf-8"))
    assert marker["loop_iterations"] == 1
    assert marker["claim_checks"] == 1
    assert "job_id" not in marker
    assert "organisation_id" not in marker
    assert "database_url" not in marker
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0

    publisher.close()
    assert not path.exists()


@pytest.mark.parametrize("identity_field", ["pid", "process_start_ticks"])
def test_worker_health_close_rejects_boolean_identity_values(
    tmp_path: Path, identity_field: str
) -> None:
    path = tmp_path / "health.json"
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        marker_path=path,
        process_id=1,
        process_start_ticks=1,
    )
    publisher.record_claim(database_available=True, redis_available=True)

    marker = json.loads(path.read_text(encoding="utf-8"))
    marker[identity_field] = True
    _write_marker(path, marker)

    publisher.close()
    assert path.exists()


def test_worker_health_rejects_stale_dead_reused_pid_and_future_markers(
    tmp_path: Path, linux_probe: None
) -> None:
    path = tmp_path / "health.json"

    _write_marker(path, _marker())
    # The bounded worst case is a 32-second queue consume, 30-second backoff,
    # bounded Redis relay time, and time to return from the SQL claim.
    assert _probe(path, now=_NOW + 70) == "healthy"
    assert _probe(path, now=_NOW + 71) == "unhealthy"

    _write_marker(
        path, _marker(heartbeat_at=_NOW - 71, database_claim_checked_at=_NOW - 71)
    )
    assert _probe(path) == "unhealthy"

    _write_marker(path, _marker())
    assert _probe(path, start_ticks=None) == "unhealthy"
    assert _probe(path, start_ticks=_START_TICKS + 1) == "unhealthy"

    _write_marker(path, _marker(heartbeat_at=_NOW + 0.01))
    assert _probe(path) == "unhealthy"


@pytest.mark.parametrize("state", ["Z", "X", "x", "?", "RUN"])
def test_proc_identity_parser_handles_parentheses_and_rejects_dead_states(
    monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    fields = ["S", *("0" for _ in range(18)), str(_START_TICKS)]
    sample = f"{_PID} (worker (scan loop)) {' '.join(fields)}\n".encode("ascii")

    class FakeProcPath:
        def __init__(self, value: str) -> None:
            assert value == f"/proc/{_PID}/stat"

        def open(self, _mode: str):
            return io.BytesIO(sample)

    monkeypatch.setattr(worker_health.sys, "platform", "linux")
    monkeypatch.setattr(worker_health, "Path", FakeProcPath)
    assert worker_health._read_proc_start_ticks(_PID) == _START_TICKS

    dead_fields = [state, *("0" for _ in range(18)), str(_START_TICKS)]
    dead_sample = f"{_PID} (worker (scan loop)) {' '.join(dead_fields)}\n".encode(
        "ascii"
    )

    class DeadProcPath(FakeProcPath):
        def open(self, _mode: str):
            return io.BytesIO(dead_sample)

    monkeypatch.setattr(worker_health, "Path", DeadProcPath)
    assert worker_health._read_proc_start_ticks(_PID) is None


def test_worker_health_rejects_unavailable_database_but_accepts_redis_fallback(
    tmp_path: Path, linux_probe: None
) -> None:
    path = tmp_path / "health.json"

    _write_marker(path, _marker(database_claim_available=False))
    assert _probe(path) == "unhealthy"

    _write_marker(path, _marker(redis_available=False, redis_failures=1))
    assert _probe(path) == "degraded"


def test_worker_health_processing_deadline_uses_bounded_lease_plus_grace(
    tmp_path: Path, linux_probe: None
) -> None:
    path = tmp_path / "health.json"
    _write_marker(
        path,
        _marker(
            heartbeat_at=_NOW - 90,
            database_claim_checked_at=_NOW - 90,
            phase="processing",
            lease_seconds=60,
            processing_started_at=_NOW - 90,
            lease_renewed_at=_NOW - 90,
        ),
    )
    assert _probe(path) == "healthy"
    assert _probe(path, now=_NOW + 1) == "unhealthy"

    _write_marker(
        path,
        _marker(
            lease_seconds=worker_health.MAX_LEASE_SECONDS + 1,
            max_processing_seconds=worker_health.MAX_LEASE_SECONDS + 1,
            phase="processing",
            processing_started_at=_NOW,
            lease_renewed_at=_NOW,
        ),
    )
    assert _probe(path) == "unhealthy"


def test_worker_health_renewed_lease_keeps_a_long_attempt_alive_but_bounded(
    tmp_path: Path, linux_probe: None
) -> None:
    path = tmp_path / "health.json"
    base = _marker(
        heartbeat_at=_NOW,
        database_claim_checked_at=_NOW - 600,
        phase="processing",
        lease_seconds=60,
        max_processing_seconds=900,
        processing_started_at=_NOW - 600,
    )
    # Renewed 20 seconds ago: ten minutes into a 15-minute budget is healthy.
    _write_marker(path, {**base, "lease_renewed_at": _NOW - 20})
    assert _probe(path) == "healthy"
    # Renewal stalled for longer than lease plus grace: the lease is lost.
    assert _probe(path, now=_NOW + 71) == "unhealthy"
    _write_marker(path, {**base, "lease_renewed_at": _NOW - 91})
    assert _probe(path) == "unhealthy"
    # Even fresh renewals cannot extend an attempt past its maximum.
    _write_marker(
        path,
        {
            **base,
            "processing_started_at": _NOW - 931,
            "database_claim_checked_at": _NOW - 931,
            "lease_renewed_at": _NOW,
        },
    )
    assert _probe(path) == "unhealthy"
    # Idle markers cannot carry renewal state; renewals must follow the start.
    _write_marker(path, _marker(lease_renewed_at=_NOW))
    assert _probe(path) == "unhealthy"
    _write_marker(path, {**base, "lease_renewed_at": _NOW - 601})
    assert _probe(path) == "unhealthy"
    # The processing bound may never be shorter than one lease.
    _write_marker(
        path, {**base, "lease_renewed_at": _NOW, "max_processing_seconds": 59}
    )
    assert _probe(path) == "unhealthy"


def test_worker_health_publisher_records_renewals_only_while_processing(
    tmp_path: Path,
    linux_probe: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "health.json"
    clock = [_NOW]
    monkeypatch.setattr(worker_health.time, "time", lambda: clock[0])
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        max_processing_seconds=600,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )
    publisher.record_claim(database_available=True, redis_available=True)
    publisher.record_lease_renewal()
    assert json.loads(path.read_text(encoding="utf-8"))["lease_renewed_at"] is None
    publisher.begin_processing()
    for offset in (20, 40, 60, 80, 100, 120):
        clock[0] = _NOW + offset
        publisher.record_lease_renewal()
        publisher.side_lane_idle(finished_pass=True)
    assert _probe(path, now=_NOW + 130) == "healthy"
    clock[0] = _NOW + 125
    publisher.finish_processing()
    marker = json.loads(path.read_text(encoding="utf-8"))
    assert marker["phase"] == "checking"
    assert marker["lease_renewed_at"] == _NOW + 120
    assert _probe(path, now=_NOW + 130) == "healthy"
    clock[0] = _NOW + 130
    publisher.record_claim(database_available=True, redis_available=True)
    assert json.loads(path.read_text(encoding="utf-8"))["lease_renewed_at"] is None
    publisher.close()

    with pytest.raises(ValueError):
        worker_health.WorkerHealthPublisher(
            lease_seconds=60,
            max_processing_seconds=59,
            marker_path=path,
            process_id=_PID,
            process_start_ticks=_START_TICKS,
        )


def test_worker_health_reports_a_stalled_side_lane_as_degraded(
    tmp_path: Path,
    linux_probe: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "health.json"
    stall = worker_health.SIDE_LANE_STALL_SECONDS
    _write_marker(path, _marker(side_lane_heartbeat_at=_NOW - stall))
    assert _probe(path) == "healthy"
    _write_marker(
        path,
        _marker(side_lane_heartbeat_at=_NOW - stall - 1, side_lane_phase="running"),
    )
    assert _probe(path) == "degraded"
    _write_marker(path, _marker(side_lane_heartbeat_at=None, side_lane_passes=0))
    assert _probe(path) == "degraded"
    # Scan-lane failures still dominate a healthy side lane.
    _write_marker(path, _marker(database_claim_available=False))
    assert _probe(path) == "unhealthy"
    for bad in (
        {"side_lane_phase": "stuck"},
        {"side_lane_passes": -1},
        {"side_lane_failures": True},
        {"side_lane_heartbeat_at": _NOW + 1},
    ):
        _write_marker(path, _marker(**bad))
        assert _probe(path) == "unhealthy"

    _write_marker(
        path,
        _marker(
            side_lane_heartbeat_at=_NOW - stall - 1,
            side_lane_phase="running",
            side_lane_failures=3,
        ),
    )
    probe = worker_health._probe_marker
    monkeypatch.setattr(
        worker_health,
        "_probe_marker",
        lambda **_options: probe(
            marker_path=path, now=_NOW, proc_start_time_reader=lambda _pid: _START_TICKS
        ),
    )
    monkeypatch.setattr(worker_health.sys, "argv", ["health", "--json"])
    assert worker_health.main() == 0
    body = json.loads(capsys.readouterr().out)
    assert body["status"] == "degraded"
    assert body["progress"]["sideTasks"] == {
        "phase": "running",
        "passes": 1,
        "failures": 3,
        "stalled": True,
    }


def test_worker_health_long_attempt_keeps_only_bounded_post_processing_window(
    tmp_path: Path,
    linux_probe: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "health.json"
    clock = [_NOW]
    monkeypatch.setattr(worker_health.time, "time", lambda: clock[0])
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=180,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )

    publisher.record_claim(database_available=True, redis_available=True)
    publisher.side_lane_idle()
    publisher.begin_processing()
    clock[0] = _NOW + 120
    publisher.finish_processing()

    marker = json.loads(path.read_text(encoding="utf-8"))
    assert marker["phase"] == "checking"
    assert marker["database_claim_checked_at"] == _NOW
    assert marker["processing_started_at"] == _NOW
    assert marker["processing_completed_at"] == _NOW + 120
    assert _probe(path, now=_NOW + 120) == "healthy"
    assert (
        _probe(path, now=_NOW + 120 + worker_health.MAX_IDLE_AGE_SECONDS) == "healthy"
    )
    assert (
        _probe(path, now=_NOW + 121 + worker_health.MAX_IDLE_AGE_SECONDS) == "unhealthy"
    )

    clock[0] = _NOW + 140
    publisher.record_claim(database_available=True, redis_available=False)
    next_iteration = json.loads(path.read_text(encoding="utf-8"))
    assert next_iteration["phase"] == "idle"
    assert next_iteration["database_claim_checked_at"] == _NOW + 140
    assert next_iteration["processing_started_at"] is None
    assert next_iteration["processing_completed_at"] is None
    assert _probe(path, now=_NOW + 140) == "degraded"
    publisher.close()


def test_worker_health_rejects_post_processing_completion_past_lease_deadline(
    tmp_path: Path,
    linux_probe: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "health.json"
    clock = [_NOW]
    monkeypatch.setattr(worker_health.time, "time", lambda: clock[0])
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )

    publisher.record_claim(database_available=True, redis_available=True)
    publisher.begin_processing()
    clock[0] = _NOW + 91
    publisher.finish_processing()

    assert _probe(path, now=clock[0]) == "unhealthy"
    publisher.close()


def test_worker_health_rejects_malformed_oversized_and_symlink_markers(
    tmp_path: Path, linux_probe: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "health.json"
    path.write_text('{"schema":1,"schema":1}', encoding="utf-8")
    assert _probe(path) == "unhealthy"

    path.write_bytes(b"x" * (worker_health.MAX_MARKER_BYTES + 1))
    assert _probe(path) == "unhealthy"

    class SymlinkLike:
        def lstat(self):
            class FileInfo:
                st_mode = stat.S_IFLNK
                st_size = 100
                st_dev = 1
                st_ino = 2

            return FileInfo()

    monkeypatch.setattr(worker_health, "HEALTH_MARKER_PATH", SymlinkLike())
    assert (
        worker_health.probe_status(
            marker_path=worker_health.HEALTH_MARKER_PATH,  # type: ignore[arg-type]
            now=_NOW,
            proc_start_time_reader=lambda _pid: _START_TICKS,
        )
        == "unhealthy"
    )


def test_worker_loop_records_sql_fallback_and_database_claim_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    linux_probe: None,
) -> None:
    path = tmp_path / "health.json"
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )

    class Queue:
        def consume(self, *, timeout_seconds: int) -> None:
            worker_main._running = False
            raise RuntimeError("redis transport contains private connection data")

    class SessionContext:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def begin(self):
            return nullcontext()

    def sessions():
        return SessionContext()

    monkeypatch.setattr(worker_main, "_running", True)
    monkeypatch.setattr(worker_main, "publish_due_jobs", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(worker_main, "_claim", lambda *_args, **_kwargs: (None, True))
    monkeypatch.setattr(worker_main.time, "sleep", lambda _seconds: None)

    try:
        worker_main._run_loop(
            Settings(worker_poll_seconds=1),
            cast(sessionmaker[Session], sessions),
            cast(RedisScanQueue, Queue()),
            cast(EvidenceReader, None),
            health=publisher,
        )
        assert _probe(path, now=time.time() + 1) == "degraded"
        marker = json.loads(path.read_text(encoding="utf-8"))
        assert marker["database_claim_available"] is True
        assert marker["redis_available"] is False
        assert marker["redis_failures"] == 1

        monkeypatch.setattr(worker_main, "_running", True)
        monkeypatch.setattr(
            worker_main, "_claim", lambda *_args, **_kwargs: (None, False)
        )
        worker_main._run_loop(
            Settings(worker_poll_seconds=1),
            cast(sessionmaker[Session], sessions),
            cast(RedisScanQueue, Queue()),
            cast(EvidenceReader, None),
            health=publisher,
        )
        assert _probe(path, now=time.time() + 1) == "unhealthy"
        marker = json.loads(path.read_text(encoding="utf-8"))
        assert marker["database_claim_available"] is False
        assert marker["claim_failures"] == 1
        assert "redis transport" not in path.read_text(encoding="utf-8")
    finally:
        publisher.close()


def test_worker_loop_marks_swallowed_redis_publish_loss_degraded_with_sql_claims(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    linux_probe: None,
) -> None:
    path = tmp_path / "health.json"
    publisher = worker_health.WorkerHealthPublisher(
        lease_seconds=60,
        marker_path=path,
        process_id=_PID,
        process_start_ticks=_START_TICKS,
    )

    class DueJob:
        id = "8cfa2fe0-102d-4e42-a928-4956c72c5f84"
        last_published_at = None

    class ScalarRows:
        def all(self):
            return [DueJob()]

    class Queue:
        def publish(self, _job_id: str) -> None:
            raise RedisError("redis exception contains a private endpoint")

        def consume(self, *, timeout_seconds: int) -> None:
            worker_main._running = False
            return None

    class SessionContext:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def begin(self):
            return nullcontext()

        def scalars(self, _query):
            return ScalarRows()

        def scalar(self, _query):
            return datetime.now(UTC)

        def execute(self, _statement):
            return None

    def sessions():
        return SessionContext()

    monkeypatch.setattr(worker_main, "_running", True)
    monkeypatch.setattr(worker_main, "_claim", lambda *_args, **_kwargs: (None, True))
    monkeypatch.setattr(worker_main.time, "sleep", lambda _seconds: None)
    try:
        worker_main._run_loop(
            Settings(worker_poll_seconds=1),
            cast(sessionmaker[Session], sessions),
            cast(RedisScanQueue, Queue()),
            cast(EvidenceReader, None),
            health=publisher,
        )
        assert _probe(path, now=time.time() + 1) == "degraded"
        marker = json.loads(path.read_text(encoding="utf-8"))
        assert marker["database_claim_available"] is True
        assert marker["redis_available"] is False
        assert "private endpoint" not in path.read_text(encoding="utf-8")
    finally:
        publisher.close()


def test_worker_loop_does_not_back_off_on_a_duplicate_wakeup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    wakeups = iter(["8cfa2fe0-102d-4e42-a928-4956c72c5f84"])

    class Queue:
        def consume(self, *, timeout_seconds: int) -> str | None:
            job_id = next(wakeups, None)
            if job_id is None:
                worker_main._running = False
            return job_id

    monkeypatch.setattr(worker_main, "_running", True)
    monkeypatch.setattr(worker_main, "publish_due_jobs", lambda *_args, **_kwargs: 0)
    # Another worker already holds the row: the wakeup claims nothing.
    monkeypatch.setattr(worker_main, "_claim", lambda *_args, **_kwargs: (None, True))
    monkeypatch.setattr(worker_main.time, "sleep", sleeps.append)

    worker_main._run_loop(
        Settings(worker_poll_seconds=1),
        cast(sessionmaker[Session], lambda: None),
        cast(RedisScanQueue, Queue()),
        cast(EvidenceReader, None),
    )
    assert sleeps == []
