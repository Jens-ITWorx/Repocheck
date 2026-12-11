"""Worker receipts count executed successful checks, never source-code sites."""

from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path
from subprocess import Popen
from types import SimpleNamespace
from typing import cast

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import worker_runtime_acceptance as worker  # noqa: E402


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    events: list[str] = []
    monkeypatch.setattr(worker, "record_check", events.append)
    return events


def test_repeated_actual_marker_checks_record_distinct_events(
    tmp_path: Path, checks: list[str]
) -> None:
    marker = tmp_path / "absent"
    worker._assert_marker_absent(marker)
    worker._assert_marker_absent(marker)
    assert len(checks) == 2
    assert len(set(checks)) == 2
    assert all(name.startswith("worker.health-marker-absent:") for name in checks)
    marker.write_text("existing")
    with pytest.raises(RuntimeError):
        worker._assert_marker_absent(marker)
    assert len(checks) == 2


@pytest.mark.parametrize(
    ("status", "output"), [(1, b"healthy\n"), (0, b"not healthy\n")]
)
def test_failed_health_assertion_never_records_success(
    monkeypatch: pytest.MonkeyPatch, checks: list[str], status: int, output: bytes
) -> None:
    monkeypatch.setattr(
        worker,
        "_run_health_cli",
        lambda env: SimpleNamespace(returncode=status, stdout=output),
    )
    with pytest.raises(RuntimeError):
        worker._assert_live_health_cli({})
    assert checks == []


def test_actual_healthy_and_unhealthy_cli_outcomes_are_separately_counted(
    monkeypatch: pytest.MonkeyPatch, checks: list[str]
) -> None:
    monkeypatch.setattr(
        worker,
        "_run_health_cli",
        lambda env: SimpleNamespace(returncode=0, stdout=b"healthy\n"),
    )
    worker._assert_live_health_cli({})
    monkeypatch.setattr(
        worker,
        "_run_health_cli",
        lambda env: SimpleNamespace(returncode=1, stdout=b"unhealthy\n"),
    )
    worker._assert_unhealthy_health_cli({})
    assert len(checks) == 2
    assert checks[0].startswith("worker.healthy-cli-exit-and-output:")
    assert checks[1].startswith("worker.unhealthy-cli-exit-and-output:")


def test_marker_identity_count_requires_real_validation(
    tmp_path: Path, checks: list[str]
) -> None:
    process = cast(Popen[bytes], SimpleNamespace(pid=42, poll=lambda: None))
    marker = {
        "pid": 42,
        "process_start_ticks": 123,
        "database_claim_available": True,
        "redis_available": True,
        "loop_iterations": 1,
    }
    health = SimpleNamespace(
        _read_marker=lambda path: marker, _read_proc_start_ticks=lambda pid: 123
    )
    assert (
        worker._read_live_marker(
            process,
            process_start_ticks=123,
            marker_path=tmp_path / "marker",
            health_module=health,
        )
        == marker
    )
    assert len(checks) == 2
    marker["redis_available"] = False
    with pytest.raises(RuntimeError):
        worker._read_live_marker(
            process,
            process_start_ticks=123,
            marker_path=tmp_path / "marker",
            health_module=health,
        )
    assert len(checks) == 3  # process liveness passed, compound identity did not
    assert checks[-1].startswith("worker.live-process-poll:")


def test_step_wrapper_encompasses_acceptance_and_failure_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    @contextmanager
    def step(name: str):
        assert name == "worker"
        events.append("entered")
        try:
            yield
        finally:
            events.append("receipt-finalized")

    def acceptance(phase):
        events.append("actual-runtime")
        try:
            raise RuntimeError
        finally:
            events.append("runtime-cleanup")

    monkeypatch.setattr(worker, "native_step", step)
    monkeypatch.setattr(worker, "_managed_context_allowed", lambda: True)
    monkeypatch.setattr(worker, "_run_acceptance", acceptance)
    assert worker.main() == 1
    assert events == [
        "entered",
        "actual-runtime",
        "runtime-cleanup",
        "receipt-finalized",
    ]
