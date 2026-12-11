"""Owned, bounded interactive stdio for the fixed isolated evaluator command."""

from __future__ import annotations

import math
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO

from . import process
from .profile import LabExecutionError, canonical, read_json


class Interactive:
    def __init__(
        self,
        argv: list[str],
        *,
        cwd: Path,
        deadline: float,
        cancel: threading.Event,
        home: Path,
        maximum_frame: int = 65536,
        maximum_frames: int = 256,
    ) -> None:
        if type(argv) is not list:
            raise LabExecutionError("LAB_EXECUTION_INVALID")
        self.argv = list(argv)
        self.cwd, self.deadline, self.cancel, self.home = cwd, deadline, cancel, home
        self.maximum_frame, self.maximum_frames = maximum_frame, maximum_frames
        self._process: subprocess.Popen[bytes] | None = None
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=2)
        self._closed, self._invalid, self._eof = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        self._threads: list[threading.Thread] = []
        self._writer_lock = threading.Lock()
        self._entered = False

    def _check(self) -> None:
        if self.cancel.is_set():
            raise LabExecutionError("LAB_EXECUTION_CANCELLED")
        if time.monotonic() >= self.deadline:
            raise LabExecutionError("LAB_EXECUTION_TIMEOUT")
        if self._invalid.is_set() or self._closed.is_set():
            raise LabExecutionError("LAB_EXECUTION_INVALID")

    def __enter__(self) -> Interactive:
        if sys.platform != "linux":
            raise LabExecutionError("LAB_PLATFORM_UNSUPPORTED")
        if (
            self._entered
            or not self.argv
            or any(
                type(value) is not str or not value or "\x00" in value
                for value in self.argv
            )
            or type(self.maximum_frame) is not int
            or not 1 <= self.maximum_frame <= 65536
            or type(self.maximum_frames) is not int
            or not 1 <= self.maximum_frames <= 256
            or type(self.deadline) not in (int, float)
            or not math.isfinite(self.deadline)
        ):
            raise LabExecutionError("LAB_EXECUTION_INVALID")
        self._check()
        self._entered = True
        supervised = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            process._SUPERVISOR,
            str(os.getpid()),
            str(max(0.01, self.deadline - time.monotonic())),
            *self.argv,
        ]
        try:
            self._process = subprocess.Popen(  # noqa: S603 - owned supervisor with locally constructed fixed argv
                supervised,
                cwd=self.cwd,
                env=process.child_environment(self.home),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                close_fds=True,
                start_new_session=True,
            )
            if any(
                pipe is None
                for pipe in (
                    self._process.stdin,
                    self._process.stdout,
                    self._process.stderr,
                )
            ):
                raise LabExecutionError("LAB_EXECUTION_INVALID")
            self._threads = [
                threading.Thread(
                    target=self._stdout, args=(self._process.stdout,), daemon=True
                ),
                threading.Thread(
                    target=self._stderr, args=(self._process.stderr,), daemon=True
                ),
            ]
            for thread in self._threads:
                thread.start()
            return self
        except OSError, ValueError, RuntimeError, LabExecutionError:
            self.close()
            raise LabExecutionError("LAB_EXECUTION_INVALID") from None

    def _stdout(self, pipe: BinaryIO) -> None:
        count, total = 0, 0
        try:
            while not self._closed.is_set():
                raw = pipe.readline(self.maximum_frame + 1)
                if not raw:
                    break
                count += 1
                total += len(raw)
                if (
                    len(raw) > self.maximum_frame
                    or not raw.endswith(b"\n")
                    or count > self.maximum_frames
                    or total > 8 * 1048576
                ):
                    self._invalid.set()
                    break
                while not self._closed.is_set():
                    try:
                        self._queue.put(raw, timeout=0.05)
                        break
                    except queue.Full:
                        continue
        except OSError, ValueError:
            if not self._closed.is_set():
                self._invalid.set()
        finally:
            self._eof.set()

    def _stderr(self, pipe: BinaryIO) -> None:
        # Private bytes are drained and discarded immediately, never retained.
        total = 0
        try:
            while not self._closed.is_set():
                block = pipe.read(min(4096, 65537 - total))
                if not block:
                    return
                total += len(block)
                if total > 65536:
                    self._invalid.set()
                    return
        except OSError, ValueError:
            if not self._closed.is_set():
                self._invalid.set()

    def read(self) -> dict[str, Any]:
        if self._process is None:
            raise LabExecutionError("LAB_EXECUTION_INVALID")
        while True:
            self._check()
            if self._process.poll() not in (None, 0):
                raise LabExecutionError("LAB_EXECUTION_INVALID")
            try:
                raw = self._queue.get(
                    timeout=min(0.05, max(0.001, self.deadline - time.monotonic()))
                )
            except queue.Empty:
                if self._eof.is_set():
                    raise LabExecutionError("LAB_EXECUTION_INVALID") from None
                continue
            self._check()
            try:
                raw.decode("utf-8", errors="strict")
                value = read_json(raw)
                if type(value) is not dict or canonical(value) + b"\n" != raw:
                    raise ValueError
                return value
            except (
                LabExecutionError,
                ValueError,
                UnicodeError,
                TypeError,
                RecursionError,
            ):
                self._invalid.set()
                raise LabExecutionError("LAB_EXECUTION_INVALID") from None

    def send(self, frame: dict[str, Any]) -> None:
        self._check()
        if (
            self._process is None
            or self._process.stdin is None
            or type(frame) is not dict
        ):
            raise LabExecutionError("LAB_EXECUTION_INVALID")
        try:
            raw = canonical(frame) + b"\n"
            if len(raw) > self.maximum_frame or type(read_json(raw)) is not dict:
                raise ValueError
        except LabExecutionError, ValueError, TypeError, UnicodeError, RecursionError:
            raise LabExecutionError("LAB_EXECUTION_INVALID") from None
        if not self._writer_lock.acquire(blocking=False):
            raise LabExecutionError("LAB_EXECUTION_INVALID")
        done, failed = threading.Event(), threading.Event()
        pipe = self._process.stdin

        def write() -> None:
            try:
                remaining = memoryview(raw)
                while remaining and not self._closed.is_set():
                    written = pipe.write(remaining)
                    if type(written) is not int or written <= 0:
                        raise OSError
                    remaining = remaining[written:]
                if remaining:
                    raise OSError
                pipe.flush()
            except OSError, ValueError:
                failed.set()
            finally:
                self._writer_lock.release()
                done.set()

        writer = threading.Thread(target=write, daemon=True)
        self._threads = [thread for thread in self._threads if thread.is_alive()]
        self._threads.append(writer)
        try:
            writer.start()
        except RuntimeError:
            self._writer_lock.release()
            self._invalid.set()
            raise LabExecutionError("LAB_EXECUTION_INVALID") from None
        write_deadline = min(self.deadline, time.monotonic() + 2)
        try:
            while not done.wait(timeout=0.05):
                self._check()
                if time.monotonic() >= write_deadline:
                    raise LabExecutionError("LAB_EXECUTION_TIMEOUT")
            self._check()
            if failed.is_set():
                raise LabExecutionError("LAB_EXECUTION_INVALID")
        except LabExecutionError:
            try:
                self.close()
            except LabExecutionError:
                pass
            raise

    def close(self) -> None:
        if self._closed.is_set() and self._process is None:
            return
        self._closed.set()
        owned = self._process
        failure = False
        if owned is not None:
            try:
                process._stop(owned)
            except LabExecutionError, OSError:
                failure = True
            finally:
                for pipe in (owned.stdin, owned.stdout, owned.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError, ValueError:
                            failure = True
        for thread in self._threads:
            if thread is not threading.current_thread() and thread.ident is not None:
                thread.join(timeout=0.2)
                if thread.is_alive():
                    failure = True
        # Keep the owned handle recoverable if reap/pipe/thread cleanup failed.
        self._process = owned if failure else None
        if failure:
            raise LabExecutionError("LAB_EXECUTION_INVALID") from None

    def __exit__(self, exception_type, exception, traceback) -> None:
        try:
            self.close()
        except LabExecutionError:
            if exception_type is None:
                raise
