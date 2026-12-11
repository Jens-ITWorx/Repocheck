"""Local, secret-free worker liveness marker and probe."""

from __future__ import annotations

import json
import math
import os
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, TypeGuard, cast

# noqa: S108 -- fixed local health marker required by the worker container.
HEALTH_MARKER_PATH = Path("/tmp/vulnweave-worker-health.json")  # noqa: S108
MAX_MARKER_BYTES = 4_096
# One idle cycle may include a 32-second Redis BRPOP, a 30-second bounded
# worker backoff, bounded Redis relay time, and time to return from SQL claim.
MAX_IDLE_AGE_SECONDS = 70.0
PROCESSING_GRACE_SECONDS = 30.0
MAX_LEASE_SECONDS = 3_600
# A renewed lease keeps one attempt alive at most this long (worker setting
# ``scan_job_max_processing_seconds``); afterwards the attempt is abandoned.
MAX_PROCESSING_SECONDS = 86_400
# The side-task lane (integrations, notifications, lessons) refreshes its own
# heartbeat between steps. A step stuck past this window degrades the worker
# without blocking or failing scan processing.
SIDE_LANE_STALL_SECONDS = 600.0
MARKER_SCHEMA = 2
MAX_COUNTER = 2**63 - 1
MAX_PID = 2**31 - 1
_LIVE_PROC_STATES = frozenset("RSDTtWKPI")

_MARKER_KEYS = frozenset(
    {
        "schema",
        "pid",
        "process_start_ticks",
        "heartbeat_at",
        "database_claim_available",
        "database_claim_checked_at",
        "redis_available",
        "phase",
        "lease_seconds",
        "processing_started_at",
        "processing_completed_at",
        "loop_iterations",
        "claim_checks",
        "claim_failures",
        "redis_failures",
        "processing_attempts_finished",
        "max_processing_seconds",
        "lease_renewed_at",
        "side_lane_phase",
        "side_lane_heartbeat_at",
        "side_lane_passes",
        "side_lane_failures",
    }
)
_SIDE_LANE_PHASES = frozenset({"idle", "running"})


class _InvalidMarker(ValueError):
    pass


class _HealthMarker(TypedDict):
    schema: int
    pid: int
    process_start_ticks: int
    heartbeat_at: int | float
    database_claim_available: bool
    database_claim_checked_at: int | float
    redis_available: bool
    phase: str
    lease_seconds: int
    processing_started_at: int | float | None
    processing_completed_at: int | float | None
    loop_iterations: int
    claim_checks: int
    claim_failures: int
    redis_failures: int
    processing_attempts_finished: int
    max_processing_seconds: int
    lease_renewed_at: int | float | None
    side_lane_phase: str
    side_lane_heartbeat_at: int | float | None
    side_lane_passes: int
    side_lane_failures: int


def _reject_json_constant(_constant: str) -> None:
    raise _InvalidMarker


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidMarker
        result[key] = value
    return result


def _read_proc_start_ticks(pid: int) -> int | None:
    """Read Linux process start-time ticks, avoiding PID-reuse ambiguity."""
    if sys.platform != "linux" or type(pid) is not int or pid < 1:
        return None
    try:
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            encoded = stream.read(4_097)
        if len(encoded) > 4_096:
            return None
        raw = encoded.decode("ascii")
    except OSError, UnicodeError:
        return None

    # comm is parenthesized and may itself contain spaces or closing parens.
    closing_paren = raw.rfind(")")
    if (
        closing_paren < 0
        or not raw.startswith(f"{pid} (")
        or raw[closing_paren + 1 : closing_paren + 2] != " "
    ):
        return None
    fields = raw[closing_paren + 2 :].split()
    # The tail starts at field 3 (state), so field 22 is offset 19.
    if (
        len(fields) <= 19
        or fields[0] not in _LIVE_PROC_STATES
        or not fields[19].isascii()
        or not fields[19].isdigit()
    ):
        return None
    try:
        start_ticks = int(fields[19])
    except ValueError:
        return None
    return start_ticks if start_ticks > 0 else None


def _is_timestamp(value: object) -> TypeGuard[int | float]:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return value >= 0 and math.isfinite(value)
    except OverflowError, TypeError, ValueError:
        return False


def _is_counter(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_COUNTER


def _read_marker(path: Path) -> _HealthMarker:
    try:
        before = path.lstat()
    except OSError as exc:
        raise _InvalidMarker from exc
    if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
        raise _InvalidMarker
    if before.st_size < 2 or before.st_size > MAX_MARKER_BYTES:
        raise _InvalidMarker

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise _InvalidMarker from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or opened.st_size > MAX_MARKER_BYTES
        ):
            raise _InvalidMarker
        chunks = bytearray()
        while len(chunks) <= MAX_MARKER_BYTES:
            chunk = os.read(descriptor, min(1_024, MAX_MARKER_BYTES + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > MAX_MARKER_BYTES:
            raise _InvalidMarker
    except OSError as exc:
        raise _InvalidMarker from exc
    finally:
        os.close(descriptor)

    try:
        value = json.loads(
            chunks.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_unique_json_object,
        )
    except (UnicodeError, json.JSONDecodeError, _InvalidMarker, RecursionError) as exc:
        raise _InvalidMarker from exc
    if not isinstance(value, dict) or frozenset(value) != _MARKER_KEYS:
        raise _InvalidMarker
    return cast(_HealthMarker, value)


def _valid_marker(marker: _HealthMarker, now: float) -> str | None:
    if type(marker["schema"]) is not int or marker["schema"] != MARKER_SCHEMA:
        return None
    if type(marker["pid"]) is not int or not 1 <= marker["pid"] <= MAX_PID:
        return None
    if (
        not _is_counter(marker["process_start_ticks"])
        or marker["process_start_ticks"] < 1
    ):
        return None
    if not _is_timestamp(marker["heartbeat_at"]):
        return None
    if not _is_timestamp(marker["database_claim_checked_at"]):
        return None
    if marker["heartbeat_at"] > now or marker["database_claim_checked_at"] > now:
        return None
    if marker["database_claim_checked_at"] > marker["heartbeat_at"]:
        return None
    if type(marker["database_claim_available"]) is not bool:
        return None
    if type(marker["redis_available"]) is not bool:
        return None
    if type(marker["phase"]) is not str or marker["phase"] not in {
        "idle",
        "processing",
        "checking",
    }:
        return None
    lease_seconds = marker["lease_seconds"]
    if type(lease_seconds) is not int or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
        return None
    if not all(
        _is_counter(marker[name])
        for name in (
            "loop_iterations",
            "claim_checks",
            "claim_failures",
            "redis_failures",
            "processing_attempts_finished",
        )
    ):
        return None
    max_processing = marker["max_processing_seconds"]
    if (
        type(max_processing) is not int
        or not lease_seconds <= max_processing <= MAX_PROCESSING_SECONDS
    ):
        return None
    if (
        marker["loop_iterations"] < 1
        or marker["claim_checks"] != marker["loop_iterations"]
        or marker["claim_failures"] > marker["claim_checks"]
        or marker["redis_failures"] > marker["claim_checks"]
        or marker["processing_attempts_finished"] > marker["claim_checks"]
    ):
        return None

    processing_started_at = marker["processing_started_at"]
    processing_completed_at = marker["processing_completed_at"]
    lease_renewed_at = marker["lease_renewed_at"]
    # The lease is renewed while an attempt runs, so liveness is bounded by
    # the latest renewal; the attempt as a whole by the processing maximum.
    renewal_deadline = lease_seconds + PROCESSING_GRACE_SECONDS
    processing_deadline = max_processing + PROCESSING_GRACE_SECONDS
    if marker["phase"] == "processing":
        if (
            not _is_timestamp(processing_started_at)
            or not _is_timestamp(lease_renewed_at)
            or processing_completed_at is not None
            or processing_started_at > now
            or processing_started_at > marker["heartbeat_at"]
            or processing_started_at < marker["database_claim_checked_at"]
            or lease_renewed_at < processing_started_at
            or lease_renewed_at > marker["heartbeat_at"]
        ):
            return None
        processing_age = now - processing_started_at
        if processing_age > processing_deadline:
            return None
        if now - lease_renewed_at > renewal_deadline:
            return None
        if not marker["database_claim_available"]:
            return None
        if now - marker["database_claim_checked_at"] > processing_deadline:
            return None
    elif marker["phase"] == "checking":
        if (
            not _is_timestamp(processing_started_at)
            or not _is_timestamp(processing_completed_at)
            or not _is_timestamp(lease_renewed_at)
            or processing_started_at > processing_completed_at
            or processing_completed_at > marker["heartbeat_at"]
            or processing_started_at < marker["database_claim_checked_at"]
            or lease_renewed_at < processing_started_at
            or lease_renewed_at > processing_completed_at
        ):
            return None
        if (
            processing_completed_at - lease_renewed_at > renewal_deadline
            or processing_completed_at - processing_started_at > processing_deadline
            or processing_completed_at - marker["database_claim_checked_at"]
            > processing_deadline
            or now - processing_completed_at > MAX_IDLE_AGE_SECONDS
        ):
            return None
        if not marker["database_claim_available"]:
            return None
    else:
        if (
            processing_started_at is not None
            or processing_completed_at is not None
            or lease_renewed_at is not None
        ):
            return None
        if now - marker["heartbeat_at"] > MAX_IDLE_AGE_SECONDS:
            return None
        if now - marker["database_claim_checked_at"] > MAX_IDLE_AGE_SECONDS:
            return None
        if not marker["database_claim_available"]:
            return None

    side_lane_fresh = _side_lane_fresh(marker, now)
    if side_lane_fresh is None:
        return None
    if not side_lane_fresh:
        return "degraded"
    return "healthy" if marker["redis_available"] else "degraded"


def _side_lane_fresh(marker: _HealthMarker, now: float) -> bool | None:
    """Return whether the side lane reported recently; None if malformed."""
    if (
        type(marker["side_lane_phase"]) is not str
        or marker["side_lane_phase"] not in _SIDE_LANE_PHASES
        or not _is_counter(marker["side_lane_passes"])
        or not _is_counter(marker["side_lane_failures"])
    ):
        return None
    side_heartbeat = marker["side_lane_heartbeat_at"]
    if side_heartbeat is None:
        # The lane never reported: scans may run, but integrations and
        # notifications are not being served.
        return False
    if not _is_timestamp(side_heartbeat) or side_heartbeat > now:
        return None
    return now - side_heartbeat <= SIDE_LANE_STALL_SECONDS


def _probe_marker(
    *,
    marker_path: Path = HEALTH_MARKER_PATH,
    now: float | None = None,
    proc_start_time_reader: Callable[[int], int | None] | None = None,
) -> tuple[str, _HealthMarker, bool] | None:
    """Return (status, marker, side lane fresh) for a valid live marker."""
    if sys.platform != "linux":
        return None
    current_time = time.time() if now is None else now
    if not _is_timestamp(current_time):
        return None
    try:
        marker = _read_marker(marker_path)
    except _InvalidMarker:
        return None

    status_value = _valid_marker(marker, float(current_time))
    if status_value is None:
        return None
    reader = proc_start_time_reader or _read_proc_start_ticks
    try:
        actual_start_ticks = reader(marker["pid"])
    except OSError, ValueError, TypeError:
        return None
    if (
        type(actual_start_ticks) is not int
        or actual_start_ticks != marker["process_start_ticks"]
    ):
        return None
    side_lane_fresh = _side_lane_fresh(marker, float(current_time)) is True
    return status_value, marker, side_lane_fresh


def probe_status(
    *,
    marker_path: Path = HEALTH_MARKER_PATH,
    now: float | None = None,
    proc_start_time_reader: Callable[[int], int | None] | None = None,
) -> str:
    """Return a fixed status token; Redis loss is non-fatal when SQL claims work."""
    result = _probe_marker(
        marker_path=marker_path, now=now, proc_start_time_reader=proc_start_time_reader
    )
    return result[0] if result is not None else "unhealthy"


class WorkerHealthPublisher:
    """Write progress only after actual SQL claim attempts in the worker loop."""

    def __init__(
        self,
        *,
        lease_seconds: int,
        max_processing_seconds: int | None = None,
        marker_path: Path = HEALTH_MARKER_PATH,
        process_id: int | None = None,
        process_start_ticks: int | None = None,
    ) -> None:
        if (
            type(lease_seconds) is not int
            or not 1 <= lease_seconds <= MAX_LEASE_SECONDS
        ):
            raise ValueError("Invalid worker lease configuration")
        if max_processing_seconds is None:
            max_processing_seconds = lease_seconds
        if (
            type(max_processing_seconds) is not int
            or not lease_seconds <= max_processing_seconds <= MAX_PROCESSING_SECONDS
        ):
            raise ValueError("Invalid worker processing bound")
        self.marker_path = marker_path
        self.pid = os.getpid() if process_id is None else process_id
        if type(self.pid) is not int or not 1 <= self.pid <= MAX_PID:
            raise ValueError("Invalid worker process identity")
        self.process_start_ticks = (
            _read_proc_start_ticks(self.pid)
            if process_start_ticks is None
            else process_start_ticks
        )
        if type(self.process_start_ticks) is not int or self.process_start_ticks < 1:
            raise OSError("Worker process identity is unavailable")
        self.lease_seconds = lease_seconds
        self.loop_iterations = 0
        self.claim_checks = 0
        self.claim_failures = 0
        self.redis_failures = 0
        self.processing_attempts_finished = 0
        self.database_claim_available = False
        self.database_claim_checked_at: float | None = None
        self.redis_available = False
        self.phase = "idle"
        self.processing_started_at: float | None = None
        self.processing_completed_at: float | None = None
        self.max_processing_seconds = max_processing_seconds
        self.lease_renewed_at: float | None = None
        self.side_lane_phase = "idle"
        self.side_lane_heartbeat_at: float | None = None
        self.side_lane_passes = 0
        self.side_lane_failures = 0
        self._warned = False
        self._closed = False
        # The scan lane, its lease renewer and the side-task lane all report
        # here; one lock keeps every written marker internally consistent.
        self._lock = threading.Lock()

    def _publish(self, *, heartbeat_at: float | None = None) -> bool:
        # Callers hold self._lock.
        checked_at = self.database_claim_checked_at
        if self._closed:
            # A lane still running after shutdown must not recreate it.
            return False
        if checked_at is None:
            return False
        marker: dict[str, object] = {
            "schema": MARKER_SCHEMA,
            "pid": self.pid,
            "process_start_ticks": self.process_start_ticks,
            "heartbeat_at": time.time() if heartbeat_at is None else heartbeat_at,
            "database_claim_available": self.database_claim_available,
            "database_claim_checked_at": checked_at,
            "redis_available": self.redis_available,
            "phase": self.phase,
            "lease_seconds": self.lease_seconds,
            "processing_started_at": self.processing_started_at,
            "processing_completed_at": self.processing_completed_at,
            "loop_iterations": self.loop_iterations,
            "claim_checks": self.claim_checks,
            "claim_failures": self.claim_failures,
            "redis_failures": self.redis_failures,
            "processing_attempts_finished": self.processing_attempts_finished,
            "max_processing_seconds": self.max_processing_seconds,
            "lease_renewed_at": self.lease_renewed_at,
            "side_lane_phase": self.side_lane_phase,
            "side_lane_heartbeat_at": self.side_lane_heartbeat_at,
            "side_lane_passes": self.side_lane_passes,
            "side_lane_failures": self.side_lane_failures,
        }
        try:
            encoded = json.dumps(marker, separators=(",", ":"), allow_nan=False).encode(
                "utf-8"
            )
            if len(encoded) > MAX_MARKER_BYTES:
                return False
            self.marker_path.parent.mkdir(parents=False, exist_ok=True)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{self.marker_path.name}.",
                suffix=".tmp",
                dir=self.marker_path.parent,
            )
            try:
                os.fchmod(descriptor, 0o600)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary_name, self.marker_path)
            finally:
                try:
                    os.unlink(temporary_name)
                except FileNotFoundError:
                    pass
        except OSError, ValueError, TypeError:
            if not self._warned:
                print(
                    "vulnweave-worker: health marker unavailable",
                    file=sys.stderr,
                    flush=True,
                )
                self._warned = True
            return False
        return True

    def record_claim(self, *, database_available: bool, redis_available: bool) -> None:
        with self._lock:
            self.loop_iterations += 1
            self.claim_checks += 1
            self.claim_failures += int(not database_available)
            self.redis_failures += int(not redis_available)
            self.database_claim_available = database_available
            self.database_claim_checked_at = time.time()
            self.redis_available = redis_available
            self.phase = "idle"
            self.processing_started_at = None
            self.processing_completed_at = None
            self.lease_renewed_at = None
            self._publish()

    def begin_processing(self) -> None:
        with self._lock:
            if (
                not self.database_claim_available
                or self.database_claim_checked_at is None
            ):
                return
            self.phase = "processing"
            started_at = time.time()
            self.processing_started_at = started_at
            # The claim itself granted the first lease period.
            self.lease_renewed_at = started_at
            self.processing_completed_at = None
            self._publish()

    def record_lease_renewal(self) -> None:
        """Record a successful PostgreSQL lease renewal for the running attempt."""
        with self._lock:
            if self.phase != "processing":
                return
            self.lease_renewed_at = time.time()
            self._publish()

    def finish_processing(self) -> None:
        with self._lock:
            if self.phase != "processing":
                return
            self.processing_attempts_finished += 1
            completed_at = time.time()
            self.phase = "checking"
            self.processing_completed_at = completed_at
            self._publish(heartbeat_at=completed_at)

    def side_lane_running(self) -> None:
        """The side-task lane is starting a step; refreshes its own heartbeat."""
        with self._lock:
            self.side_lane_phase = "running"
            self.side_lane_heartbeat_at = time.time()
            self._publish()

    def side_lane_idle(self, *, finished_pass: bool = False, failures: int = 0) -> None:
        """The side-task lane is waiting; optionally record a finished pass."""
        with self._lock:
            if finished_pass:
                self.side_lane_passes = min(self.side_lane_passes + 1, MAX_COUNTER)
            if type(failures) is int and failures > 0:
                self.side_lane_failures = min(
                    self.side_lane_failures + failures, MAX_COUNTER
                )
            self.side_lane_phase = "idle"
            self.side_lane_heartbeat_at = time.time()
            self._publish()

    def close(self) -> None:
        """Remove the marker only when it still identifies this process."""
        with self._lock:
            self._closed = True
            self._close_locked()

    def _close_locked(self) -> None:
        try:
            marker = _read_marker(self.marker_path)
            marker_pid = marker.get("pid")
            marker_start_ticks = marker.get("process_start_ticks")
            if (
                type(marker_pid) is int
                and marker_pid == self.pid
                and type(marker_start_ticks) is int
                and marker_start_ticks == self.process_start_ticks
            ):
                self.marker_path.unlink()
        except OSError, _InvalidMarker:
            return


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--json"]):
        print("usage: python -m repocheck_worker.health [--json]", file=sys.stderr)
        return 2
    if not args:
        status = probe_status()
        print(status)
        return 1 if status == "unhealthy" else 0

    result = _probe_marker()
    status = "unhealthy"
    progress = None
    if result is not None:
        status, marker, side_lane_fresh = result
        progress = {
            "phase": marker["phase"],
            "claimChecks": marker["claim_checks"],
            "claimFailures": marker["claim_failures"],
            "redisFailures": marker["redis_failures"],
            "processingAttemptsFinished": marker["processing_attempts_finished"],
            "sideTasks": {
                "phase": marker["side_lane_phase"],
                "passes": marker["side_lane_passes"],
                "failures": marker["side_lane_failures"],
                "stalled": not side_lane_fresh,
            },
        }
    print(
        json.dumps(
            {
                "schemaVersion": "worker-progress-v1",
                "status": status,
                "progress": progress,
            }
        )
    )
    return 1 if status == "unhealthy" else 0


if __name__ == "__main__":
    raise SystemExit(main())
