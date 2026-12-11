"""Bounded fixed-command subprocesses. Output is never a public diagnostic."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import BinaryIO

from .profile import AssessmentExecutionError

# This supervisor stays alive as process-group leader. Parent death kills the
# complete CLI group, while the scanner container has its own independent limit.
_SUPERVISOR = r"""
import ctypes, os, resource, signal, subprocess, sys
def terminate(*_args):
    os.killpg(os.getpgrp(), signal.SIGKILL)
signal.signal(signal.SIGTERM, terminate)
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or libc.prctl(38, 1, 0, 0, 0) != 0:
    raise SystemExit(125)
if os.getppid() != int(sys.argv[1]):
    terminate()
for kind, maximum in ((resource.RLIMIT_CPU, 360), (resource.RLIMIT_AS, 4294967296), (resource.RLIMIT_NOFILE, 256), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 536870912)):
    soft, hard = resource.getrlimit(kind)
    cap = maximum if hard == resource.RLIM_INFINITY else min(maximum, hard)
    cap = cap if soft == resource.RLIM_INFINITY else min(cap, soft)
    resource.setrlimit(kind, (cap, cap))
child = subprocess.Popen(sys.argv[3:], close_fds=True)
try:
    result = child.wait(timeout=float(sys.argv[2]))
except BaseException:
    terminate()
raise SystemExit(result if result >= 0 else 125)
"""


def child_environment(private_home: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(private_home),
        "TMPDIR": str(private_home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "GOMAXPROCS": "2",
        "GOMEMLIMIT": "1GiB",
    }


def _stop(process: subprocess.Popen[bytes]) -> None:
    try:
        killpg = getattr(os, "killpg", None)
        if not callable(killpg):
            raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
        killpg(process.pid, 9)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        raise AssessmentExecutionError("ASSESSMENT_PROCESS_STUCK") from None


def run(
    argv: list[str],
    *,
    cwd: Path,
    deadline: float,
    cancel: threading.Event,
    input_path: Path | None = None,
    maximum_output: int = 65536,
    home: Path | None = None,
) -> bytes:
    """Callers construct argv locally; no shell, ambient Docker context or proxy."""
    if (
        sys.platform != "linux"
        or not argv
        or any(not isinstance(value, str) or "\x00" in value for value in argv)
    ):
        raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
    if cancel.is_set() or time.monotonic() >= deadline:
        raise AssessmentExecutionError(
            "ASSESSMENT_CANCELLED" if cancel.is_set() else "ASSESSMENT_TIMEOUT"
        )
    source: BinaryIO | None = None
    process: subprocess.Popen[bytes] | None = None
    readers: list[threading.Thread] = []
    overflow, lock = threading.Event(), threading.Lock()
    output: list[bytes] = []
    total = 0

    def drain(pipe: BinaryIO, retain: bool) -> None:
        nonlocal total
        try:
            while block := pipe.read(4096):
                with lock:
                    total += len(block)
                    if total > maximum_output:
                        overflow.set()
                        return
                    if retain:
                        output.append(block)
        except OSError, ValueError:
            overflow.set()
        finally:
            pipe.close()

    try:
        if input_path is not None:
            source = input_path.open("rb")
        supervised = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            _SUPERVISOR,
            str(os.getpid()),
            str(max(0.01, deadline - time.monotonic())),
            *argv,
        ]
        process = subprocess.Popen(  # noqa: S603 - fixed supervisor, locally constructed argv, shell=False
            supervised,
            cwd=cwd,
            env=child_environment(home or cwd),
            stdin=source or subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
        if process.stdout is None or process.stderr is None:
            raise AssessmentExecutionError("ASSESSMENT_PROCESS_FAILED")
        readers = [
            threading.Thread(target=drain, args=(process.stdout, True), daemon=True),
            threading.Thread(target=drain, args=(process.stderr, False), daemon=True),
        ]
        for reader in readers:
            reader.start()
        while process.poll() is None or any(reader.is_alive() for reader in readers):
            if cancel.is_set() or overflow.is_set() or time.monotonic() >= deadline:
                _stop(process)
                raise AssessmentExecutionError(
                    "ASSESSMENT_CANCELLED"
                    if cancel.is_set()
                    else "ASSESSMENT_OUTPUT_LIMIT"
                    if overflow.is_set()
                    else "ASSESSMENT_TIMEOUT"
                )
            time.sleep(0.02)
        if process.returncode != 0:
            raise AssessmentExecutionError("ASSESSMENT_PROCESS_FAILED")
        # A successful command must not leave descendants holding open pipes.
        _stop(process)
        return b"".join(output)
    except OSError:
        raise AssessmentExecutionError("ASSESSMENT_PROCESS_FAILED") from None
    finally:
        if process is not None:
            _stop(process)
        for reader in readers:
            reader.join(timeout=1)
        if source is not None:
            source.close()
