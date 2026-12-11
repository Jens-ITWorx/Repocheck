"""Controlled protocol/state fixtures only; no Linux, gVisor or native proof.

Portable private-state IO below is deliberately substituted for this suite.
Production owner/mode/atomic/guardian qualification is a separate native gate.
"""

from __future__ import annotations

import copy
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import func, select
from test_lab_execution_api import (
    BASE,
)
from test_lab_execution_api import (
    admin as admin,
)
from test_lab_execution_api import (
    execution as execution,
)
from test_lab_execution_api import (
    lab as lab,
)

SOURCE = Path(__file__).resolve().parents[3] / "apps/lab_executor/src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))
from repocheck_api.models import LabExecutionResult, LabExecutionRun  # noqa: E402
from repocheck_lab_executor import client as protocol  # noqa: E402
from repocheck_lab_executor import main as cli  # noqa: E402
from repocheck_lab_executor import profile  # noqa: E402
from repocheck_lab_executor.profile import LabExecutionError  # noqa: E402


class Bound:
    def __init__(self, execution, tmp_path, monkeypatch):
        self.execution = execution
        self.path = tmp_path / "state.json"
        self.config = tmp_path / "local.json"
        self.trace = []
        self.monkeypatch = monkeypatch
        self.local = {
            "schemaVersion": "lab-executor-local-v1",
            "profileId": execution.profile["profileId"],
            "manifestDigest": execution.profile["manifestDigest"],
            "manifest": execution.profile["manifest"],
            "dockerBinary": str(tmp_path / "docker"),
            "dockerSocket": str(tmp_path / "docker.sock"),
            "workRoot": str(tmp_path / "work"),
            "ownerId": str(uuid4()),
        }
        self.config.write_bytes(profile.canonical(self.local))
        # These explicit stubs test durable ordering/protocol, not POSIX security.
        monkeypatch.setattr(
            profile, "validate_local", lambda value: copy.deepcopy(value)
        )
        monkeypatch.setattr(protocol.private_state, "atomic_json", self.write)
        monkeypatch.setattr(
            protocol.private_state,
            "read_private_json",
            lambda path: profile.read_json(path.read_bytes()),
        )
        monkeypatch.setattr(protocol.executor, "recover", self.recover)
        monkeypatch.setattr(protocol.executor, "execute", self.execute)
        monkeypatch.setattr(protocol, "request", self.request)
        protocol.enroll(self.path, self.config, "https://lab.invalid", execution.token)

    def write(self, path, value):
        active = value.get("active")
        self.trace.append(
            (
                "write",
                "report"
                if active and active["report"]
                else "lease"
                if active
                else "empty",
            )
        )
        path.write_bytes(profile.canonical(value))

    def recover(self, local):
        assert local == self.local and "executorCredential" not in local
        self.trace.append(("recover", None))

    def execute(self, local, lease, *, cancel, qualification_id):
        saved = profile.read_json(self.path.read_bytes())
        assert saved["active"]["lease"]["attemptId"] == lease["attemptId"]
        assert "contentUTF8" not in self.path.read_text()
        assert "CANDIDATE_NOT_PUBLIC" not in self.path.read_text()
        self.trace.append(("execute", lease["attemptId"]))
        return self.execution.report_body(lease)["execution"]

    def request(self, server, suffix, payload, credential, **kwargs):
        assert server == "https://lab.invalid"
        self.trace.append(("http", suffix))
        response = self.execution.client.post(
            BASE + "/executor/" + suffix,
            json=payload,
            headers={"Authorization": "Bearer " + credential},
        )
        if response.status_code not in {200, 201}:
            raise protocol.ClientError(response.json()["error"]["code"])
        return response.json()

    def manager(self):
        return protocol.LabClient(self.path)

    def finish(self, manager):
        manager.tick()
        assert manager.thread is not None
        manager.thread.join(2)
        assert not manager.thread.is_alive()
        manager.tick()
        return manager


@pytest.fixture
def bound(execution, tmp_path, monkeypatch):
    return Bound(execution, tmp_path, monkeypatch)


def test_enroll_execute_persist_report_before_upload_and_real_api_accept(bound):
    response, _ = bound.execution.submit()
    assert response.status_code == 201
    manager = bound.finish(bound.manager())
    assert manager.last_success and manager.completed == 1
    assert protocol.load_state(bound.path)["active"] is None
    execute_index = next(i for i, v in enumerate(bound.trace) if v[0] == "execute")
    assert ("write", "lease") in bound.trace[:execute_index]
    report_index = next(
        i
        for i, v in enumerate(bound.trace)
        if v == ("http", "runs/" + response.json()["runId"] + "/report")
    )
    assert ("write", "report") in bound.trace[execute_index:report_index]
    assert not any("CANDIDATE_NOT_PUBLIC" in str(v) for v in bound.trace)
    with bound.execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 1
    manager.stop()


def test_lost_report_ack_restart_replays_identical_durable_report(bound, monkeypatch):
    bound.execution.submit()
    manager = bound.manager()
    manager.tick()
    manager.thread.join(2)
    original = bound.request
    lost = {"once": True}
    sent = []

    def request(server, suffix, payload, credential, **kwargs):
        if suffix.endswith("/report"):
            sent.append(profile.canonical(payload))
            result = original(server, suffix, payload, credential, **kwargs)
            if lost["once"]:
                lost["once"] = False
                raise protocol.ClientError("LAB_CLIENT_SERVER_UNAVAILABLE")
            return result
        return original(server, suffix, payload, credential, **kwargs)

    monkeypatch.setattr(protocol, "request", request)
    with pytest.raises(protocol.ClientError, match="LAB_CLIENT_SERVER_UNAVAILABLE"):
        manager.tick()
    durable = protocol.load_state(bound.path)
    assert durable["active"]["report"] is not None
    manager.stop()
    restart = bound.manager()
    restart.tick()
    assert restart.last_success and sent[0] == sent[1]
    assert protocol.load_state(bound.path)["active"] is None
    with bound.execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionResult)) == 1


def test_crash_after_lease_persist_before_thread_start_fails_old_attempt(
    bound, monkeypatch
):
    response, _ = bound.execution.submit()
    original = bound.write

    def crash(path, value):
        original(path, value)
        if value["active"] is not None:
            raise OSError("controlled crash after durable lease")

    monkeypatch.setattr(protocol.private_state, "atomic_json", crash)
    with pytest.raises(OSError):
        bound.manager().tick()
    assert protocol.load_state(bound.path)["active"]["report"] is None
    assert not any(v[0] == "execute" for v in bound.trace)
    monkeypatch.setattr(protocol.private_state, "atomic_json", bound.write)
    manager = bound.manager()
    manager.tick()
    assert protocol.load_state(bound.path)["active"] is None
    with bound.execution.sessions() as session:
        assert session.get(LabExecutionRun, response.json()["runId"]).status == "failed"
    second, _ = bound.execution.submit()
    assert second.status_code == 201
    bound.finish(manager)
    assert manager.last_success


def test_crash_after_ack_cleanup_before_state_clear_retries_without_execution(
    bound, monkeypatch
):
    bound.execution.submit()
    manager = bound.manager()
    manager.tick()
    manager.thread.join(2)
    original = bound.write

    def crash_clear(path, value):
        if value["active"] is None:
            raise OSError("controlled state clear crash")
        original(path, value)

    monkeypatch.setattr(protocol.private_state, "atomic_json", crash_clear)
    with pytest.raises(OSError):
        manager.tick()
    assert protocol.load_state(bound.path)["active"]["report"] is not None
    executions = sum(v[0] == "execute" for v in bound.trace)
    monkeypatch.setattr(protocol.private_state, "atomic_json", bound.write)
    restart = bound.manager()
    restart.tick()
    assert (
        restart.last_success
        and sum(v[0] == "execute" for v in bound.trace) == executions
    )


def test_revoked_renew_cancels_execution_and_restart_clears_definitive_fence(
    bound, monkeypatch
):
    bound.execution.submit()
    cancelled = threading.Event()

    def execute(local, lease, *, cancel, qualification_id):
        assert cancel.wait(2)
        cancelled.set()
        raise LabExecutionError("LAB_EXECUTION_CANCELLED")

    monkeypatch.setattr(protocol.executor, "execute", execute)
    manager = bound.manager()
    manager.tick()
    assert bound.execution.revoke().status_code == 200
    manager.next_renew = 0
    with pytest.raises(protocol.ClientError):
        manager.tick()
    manager.stop()
    assert cancelled.is_set()
    assert protocol.load_state(bound.path)["active"] is not None
    restart = bound.manager()
    restart.tick()
    assert (
        not restart.last_success and protocol.load_state(bound.path)["active"] is None
    )
    assert not any(
        v[0] == "http" and str(v[1]).endswith("/report") for v in bound.trace
    )


def test_unknown_cleanup_keeps_active_and_prevents_claim_or_success(bound, monkeypatch):
    bound.execution.submit()
    manager = bound.manager()
    manager.tick()
    manager.thread.join(2)

    def refused(local):
        raise LabExecutionError("LAB_CLEANUP_PENDING")

    monkeypatch.setattr(protocol.executor, "recover", refused)
    with pytest.raises(LabExecutionError, match="LAB_CLEANUP_PENDING"):
        manager.tick()
    assert protocol.load_state(bound.path)["active"] is not None
    assert not manager.last_success
    assert not any(
        v[0] == "http" and str(v[1]).endswith("/report") for v in bound.trace
    )
    restart = bound.manager()
    with pytest.raises(LabExecutionError):
        restart.tick()


def test_malformed_ack_never_clears_pending_or_claims_success(bound, monkeypatch):
    bound.execution.submit()
    manager = bound.manager()
    manager.tick()
    manager.thread.join(2)
    original = bound.request

    def wrong(server, suffix, payload, credential, **kwargs):
        result = original(server, suffix, payload, credential, **kwargs)
        if suffix.endswith("/report"):
            result["attemptId"] = str(uuid4())
        return result

    monkeypatch.setattr(protocol, "request", wrong)
    with pytest.raises(protocol.ClientError, match="LAB_CLIENT_RESPONSE_INVALID"):
        manager.tick()
    assert protocol.load_state(bound.path)["active"]["report"] is not None
    assert not manager.last_success


def test_server_urls_no_proxy_redirect_or_nonliteral_http_scope():
    for value in (
        "http://localhost:80",
        "http://127.0.0.2",
        "http://[::2]",
        "https://user:token@example.invalid",
        "https://example.invalid/?x=1",
        "https://example.invalid/api",
        "ftp://example.invalid",
        "https://example.invalid/#x",
    ):
        with pytest.raises(protocol.ClientError):
            protocol.server_url(value, allow_loopback_http=True)
    assert (
        protocol.server_url("http://127.0.0.1:8000", allow_loopback_http=True)
        == "http://127.0.0.1:8000"
    )
    assert (
        protocol.server_url("http://[::1]:8000", allow_loopback_http=True)
        == "http://[::1]:8000"
    )
    with pytest.raises(protocol.ClientError):
        protocol.server_url("http://127.0.0.1:8000")


def test_transport_absolute_deadline_slow_body_and_no_thread_accumulation(monkeypatch):
    # This is an owned loopback transport fixture, not Docker/native validation.
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                while not done.wait(0.02):
                    self.wfile.write(b" ")
                    self.wfile.flush()
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(protocol, "HTTP_SECONDS", 0.1)
    started = time.monotonic()
    try:
        with pytest.raises(protocol.ClientError):
            protocol.request(
                "http://127.0.0.1:" + str(server.server_port),
                "connect",
                {},
                "vwle_" + "a" * 43,
                allow_loopback_http=True,
            )
        assert time.monotonic() - started < 0.8
    finally:
        done.set()
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_main_stop_and_last_write_stay_under_owner_lock(bound, monkeypatch, capsys):
    owned = {"value": False}
    trace = []

    @contextmanager
    def lock(path):
        owned["value"] = True
        trace.append("lock")
        try:
            yield
        finally:
            trace.append("unlock")
            owned["value"] = False

    class Manager:
        def __init__(self, *args, **kwargs):
            self.thread = None
            self.state = {"active": None}
            self.last_success = False
            self.completed = 0

        def tick(self):
            assert owned["value"]
            trace.append("tick")

        def stop(self):
            assert owned["value"]
            trace.append("stop")

    monkeypatch.setattr(cli, "state_lock", lock)
    monkeypatch.setattr(cli, "private_directory", lambda path: None)
    monkeypatch.setattr(cli, "LabClient", Manager)
    monkeypatch.setattr(cli.signal, "signal", lambda *args: None)
    assert cli.main(["run", "--state", str(bound.path), "--once"]) == 0
    assert trace == ["lock", "tick", "stop", "unlock"]
    output = capsys.readouterr()
    assert bound.execution.token not in output.out + output.err


def test_unknown_run_fields_never_persist_candidate_or_execute(bound, monkeypatch):
    bound.execution.submit()
    original = bound.request

    def polluted(server, suffix, payload, credential, **kwargs):
        value = original(server, suffix, payload, credential, **kwargs)
        if suffix == "claim":
            value["lease"]["run"]["rawCandidate"] = "PRIVATE_SOURCE_CANARY"
        return value

    monkeypatch.setattr(protocol, "request", polluted)
    with pytest.raises(protocol.ClientError):
        bound.manager().tick()
    assert protocol.load_state(bound.path)["active"] is None
    assert "PRIVATE_SOURCE_CANARY" not in bound.path.read_text()
    assert not any(item[0] == "execute" for item in bound.trace)
