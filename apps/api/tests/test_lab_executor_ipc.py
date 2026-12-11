"""Deferred owned-process IPC tests; mocks are not native qualification."""

import importlib
import io
import threading
import time
from pathlib import Path

import pytest


class Owned:
    def __init__(self, output=b"", stdin=None):
        self.stdin = stdin if stdin is not None else io.BytesIO()
        self.stdout = io.BytesIO(output)
        self.stderr = io.BytesIO()
        self.pid = 43210
        self.returncode = None
        self.stopped = threading.Event()

    def poll(self):
        return self.returncode


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[3] / "apps/lab_executor/src")
    )
    ipc = importlib.import_module("repocheck_lab_executor.ipc")
    monkeypatch.setattr(ipc.sys, "platform", "linux")
    owned = Owned()
    calls, stopped = [], []

    def popen(argv, **kwargs):
        calls.append((argv, kwargs))
        return owned

    def stop(child):
        assert child is owned
        stopped.append(child)
        child.stopped.set()
        child.returncode = 0
        unblock = getattr(child.stdin, "unblock", None)
        if unblock is not None:
            unblock.set()

    monkeypatch.setattr(ipc.subprocess, "Popen", popen)
    monkeypatch.setattr(ipc.process, "_stop", stop)

    def session(**kwargs):
        defaults = {
            "cwd": tmp_path,
            "home": tmp_path,
            "deadline": time.monotonic() + 30,
            "cancel": threading.Event(),
        }
        defaults.update(kwargs)
        return ipc.Interactive(
            ["docker", "exec", "fixed-container", "python", "/opt/evaluator.py"],
            **defaults,
        )

    return ipc, owned, calls, stopped, session


def test_supervisor_owns_fixed_argv_environment_and_closes_every_pipe(
    runtime, monkeypatch
):
    ipc, owned, calls, stopped, session = runtime
    monkeypatch.setenv("OPENAI_API_KEY", "private-provider-value")
    monkeypatch.setenv("HTTPS_PROXY", "https://private-proxy.invalid")
    monkeypatch.setenv("DOCKER_CONTEXT", "production")
    owned.stdout = io.BytesIO(b'{"schemaVersion":"example-v1"}\n')
    with session() as channel:
        assert channel.read() == {"schemaVersion": "example-v1"}
        channel.send({"ready": True})
        assert owned.stdin.getvalue() == b'{"ready":true}\n'
    argv, options = calls[0]
    assert argv[:5] == [ipc.sys.executable, "-I", "-S", "-B", "-c"]
    assert argv[5] == ipc.process._SUPERVISOR
    assert argv[8:] == [
        "docker",
        "exec",
        "fixed-container",
        "python",
        "/opt/evaluator.py",
    ]
    assert options["start_new_session"] is True
    assert options["close_fds"] is True
    assert options["bufsize"] == 0
    assert (
        not {"OPENAI_API_KEY", "HTTPS_PROXY", "DOCKER_CONTEXT"} & options["env"].keys()
    )
    assert stopped == [owned]
    assert all(pipe.closed for pipe in (owned.stdin, owned.stdout, owned.stderr))
    assert all(not worker.is_alive() for worker in channel._threads)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\n",
        b"[]\n",
        b'{"a":1,"a":2}\n',
        b'{"a":NaN}\n',
        b'{"a":1e999}\n',
        b'{"a":"\xff"}\n',
        b'{"a":1}',
        pytest.param(b"x" * 65537, id="oversized"),
        '{"a":1}\n'.encode("utf-16"),
    ],
)
def test_invalid_or_early_eof_is_bounded_and_private(runtime, raw):
    ipc, owned, _, stopped, session = runtime
    owned.stdout = io.BytesIO(raw)
    with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        with session() as channel:
            channel.read()
    assert stopped == [owned]


def test_frame_count_limit_is_enforced_by_reader(runtime):
    ipc, owned, _, _, session = runtime
    owned.stdout = io.BytesIO(b"{}\n{}\n")
    with session(maximum_frames=1) as channel:
        assert channel._eof.wait(timeout=1)
        with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
            channel.read()


def test_queue_retains_at_most_two_frames(runtime):
    _, owned, _, _, session = runtime
    owned.stdout = io.BytesIO(b"{}\n" * 30)
    with session() as channel:
        assert channel._queue.maxsize == 2
        assert channel.read() == {}
        assert channel._queue.qsize() <= 2


def test_total_output_limit_remains_eight_mib(runtime):
    ipc, owned, _, _, session = runtime
    frame = ipc.canonical({"value": "x" * 65000}) + b"\n"
    owned.stdout = io.BytesIO(frame * 130)
    received = 0
    with session() as channel:
        with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
            while True:
                channel.read()
                received += 1
    assert received < 130


def test_stderr_overflow_is_discarded_and_invalidates_channel(runtime):
    ipc, _, _, _, session = runtime
    with session() as channel:
        channel._stderr(io.BytesIO(b"private-error-body" * 4096))
        with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
            channel.read()


@pytest.mark.parametrize(
    "kind,code",
    [("cancel", "LAB_EXECUTION_CANCELLED"), ("deadline", "LAB_EXECUTION_TIMEOUT")],
)
def test_read_checks_cancel_and_absolute_deadline(runtime, kind, code):
    ipc, owned, _, stopped, session = runtime
    with pytest.raises(ipc.LabExecutionError, match=f"^{code}$"):
        with session() as channel:
            if kind == "cancel":
                channel.cancel.set()
            else:
                channel.deadline = 0
            channel.read()
    assert stopped == [owned]


def test_early_exit_with_failure_is_not_an_observation(runtime):
    ipc, owned, _, _, session = runtime
    owned.returncode = 7
    owned.stdout = io.BytesIO(b'{"fake":"observation"}\n')
    with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        with session() as channel:
            channel.read()


def test_stalled_stdin_times_out_and_reaps_owned_process(runtime, monkeypatch):
    ipc, owned, _, stopped, session = runtime

    class Stalled(io.BytesIO):
        def __init__(self):
            super().__init__()
            self.unblock = threading.Event()

        def write(self, _raw):
            self.unblock.wait(timeout=5)
            raise BrokenPipeError("private pipe detail")

    owned.stdin = Stalled()
    with session() as channel:
        tick = [100.0]

        def clock():
            tick[0] += 0.6
            return tick[0]

        channel.deadline = 1000
        monkeypatch.setattr(ipc.time, "monotonic", clock)
        with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_TIMEOUT$"):
            channel.send({"ready": True})
    assert stopped == [owned]
    assert all(not worker.is_alive() for worker in channel._threads)


def test_broken_stdin_does_not_expose_exception_details(runtime):
    ipc, owned, _, _, session = runtime

    class Broken(io.BytesIO):
        def write(self, _raw):
            raise BrokenPipeError("private pipe detail")

    owned.stdin = Broken()
    with session() as channel:
        with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
            channel.send({"ready": True})


def test_second_inflight_writer_is_rejected(runtime):
    ipc, _, _, _, session = runtime
    with session() as channel:
        assert channel._writer_lock.acquire(blocking=False)
        try:
            with pytest.raises(ipc.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
                channel.send({"ready": True})
        finally:
            channel._writer_lock.release()


def test_windows_never_starts_native_process(runtime, monkeypatch):
    ipc, _, calls, _, session = runtime
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    with pytest.raises(ipc.LabExecutionError, match="^LAB_PLATFORM_UNSUPPORTED$"):
        with session():
            pytest.fail("Windows must not enter native execution")
    assert calls == []
