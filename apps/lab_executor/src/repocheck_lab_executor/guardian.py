"""Credential-free cleanup after direct-parent death or bounded host lifetime."""

from __future__ import annotations

import argparse
import ctypes
import os
import signal
import threading
import time
from pathlib import Path

from .executor import _erase_source, _journal, cleanup_resources
from .profile import LabExecutionError, validate_local
from .state import atomic_json, read_private_json


def guard(work: Path, parent: int, attempt: str) -> int:
    config = read_private_json(work / "guardian-config.json")
    if not isinstance(config, dict) or set(config) != {"local"}:
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    local = validate_local(config["local"])
    journal = _journal(local, work)
    if journal["attemptId"] != attempt or parent <= 1:
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    dead = threading.Event()
    usr1 = getattr(signal, "SIGUSR1", None)
    if not isinstance(usr1, int):
        raise LabExecutionError("LAB_PLATFORM_UNSUPPORTED")
    signal.signal(usr1, lambda *_args: dead.set())
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, usr1, 0, 0, 0) != 0 or libc.prctl(38, 1, 0, 0, 0) != 0:
        raise LabExecutionError("LAB_EXECUTOR_UNAVAILABLE")
    if os.getppid() != parent:
        dead.set()
    atomic_json(
        work / "guardian-ready.json", {"attemptId": attempt, "pid": os.getpid()}
    )
    deadline = time.monotonic() + 610
    while not dead.wait(0.1):
        stop = work / "guardian-stop.json"
        if stop.exists() and read_private_json(stop) == {"attemptId": attempt}:
            atomic_json(work / "guardian-stopped.json", {"attemptId": attempt})
            return 0
        if time.monotonic() >= deadline:
            # Signal only our still-own direct parent, never a persisted PID.
            if os.getppid() == parent:
                os.kill(parent, signal.SIGTERM)
            dead.wait(2)
            break
    cleanup_resources(local, work, seconds=60)
    _erase_source(work)
    atomic_json(
        work / "guardian-finished.json", {"attemptId": attempt, "cleaned": True}
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--parent", type=int, required=True)
    parser.add_argument("--attempt", required=True)
    values = parser.parse_args()
    try:
        return guard(values.work, values.parent, values.attempt)
    except LabExecutionError, OSError, ValueError, TypeError, KeyError:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
