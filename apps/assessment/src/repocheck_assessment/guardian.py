"""Independent parent-death source/resource cleanup; never holds API credentials."""

from __future__ import annotations

import argparse
import ctypes
import os
import signal
import threading
import time
from pathlib import Path

from .executor import cleanup_resources, cleanup_source
from .profile import AssessmentExecutionError
from .state import atomic_json, read_private_json, state_lock
from .workspace import verify


def guard(work: Path, parent: int, owner: str) -> int:
    config = read_private_json(work / "guardian-config.json")
    if not isinstance(config, dict) or set(config) != {"local", "subject"}:
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    local, subject = config["local"], config["subject"]
    marker = verify(local, subject, work)
    if marker["owner"] != owner:
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    dead = threading.Event()
    usr1 = getattr(signal, "SIGUSR1", None)
    if not isinstance(usr1, int):
        raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
    signal.signal(usr1, lambda *_args: dead.set())
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, usr1, 0, 0, 0) != 0 or libc.prctl(38, 1, 0, 0, 0) != 0:
        raise AssessmentExecutionError("ASSESSMENT_GUARDIAN_UNAVAILABLE")
    if os.getppid() != parent:
        dead.set()
    # state_lock appends '.lock'; the parent uses this same exact lock at recovery.
    with state_lock(work / "guardian", create_parent=False):
        atomic_json(work / "guardian-ready.json", {"owner": owner, "pid": os.getpid()})
        deadline = time.monotonic() + 900
        while not dead.wait(0.1):
            stop = work / "guardian-stop.json"
            if stop.exists() and read_private_json(stop) == {"owner": owner}:
                return 0
            if time.monotonic() >= deadline:
                # This is the still-owned direct parent. Request shutdown before
                # touching its source if its outer lifetime bound was exhausted.
                if os.getppid() == parent:
                    os.kill(parent, signal.SIGTERM)
                dead.wait(5)
                break
        verify(local, subject, work)
        try:
            if (work / "resources.json").exists():
                cleanup_resources(local, subject, work)
        finally:
            cleanup_source(work)
        atomic_json(
            work / "guardian-finished.json", {"owner": owner, "sourceRemoved": True}
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--parent", type=int, required=True)
    parser.add_argument("--owner", required=True)
    values = parser.parse_args()
    try:
        if values.parent <= 1:
            raise AssessmentExecutionError()
        return guard(values.work, values.parent, values.owner)
    except AssessmentExecutionError, OSError, ValueError, TypeError, KeyError:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
