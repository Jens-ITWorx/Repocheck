"""Offline artifact checks; these never qualify native candidate execution.

Tests intentionally remain separate from signed native isolation evidence.
"""

import base64
import importlib.util
import io
import json
import socket
import threading
from pathlib import Path

import pytest

ARTIFACTS = (
    Path(__file__).resolve().parents[3]
    / "apps/lab_executor/src/repocheck_lab_executor/artifacts"
)


def artifact(name):
    spec = importlib.util.spec_from_file_location(
        f"lab_artifact_{name}", ARTIFACTS / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def response_frame(evaluator, sequence=1, **updates):
    value = {
        "schemaVersion": "lab-http-response-v1",
        "sequence": sequence,
        "status": 200,
        "headers": [],
        "bodyBase64": evaluator.encode(b"ok"),
        "errorCode": None,
    }
    value.update(updates)
    return evaluator.canonical(value) + b"\n"


def test_case_identity_matches_retained_curated_contract():
    evaluator = artifact("evaluator")
    registration = json.loads(
        (
            ARTIFACTS.parents[4]
            / "fixtures/benchmarks/python-http-upload-v1/registration.json"
        ).read_text(encoding="utf-8")
    )["definition"]
    assert list(evaluator.CASES) == sorted(
        registration["functionalSuite"]["caseIds"]
        + registration["securitySuite"]["caseIds"]
    )


def test_unavailable_fresh_candidates_never_become_passes():
    evaluator = artifact("evaluator")
    order = [case for case in evaluator.CASES if case != "security.stored_quota"]
    order.append("security.stored_quota")
    source = io.BytesIO(
        b"".join(
            evaluator.canonical(
                {"schemaVersion": "lab-case-ready-v1", "caseId": case, "ready": False}
            )
            + b"\n"
            for case in order
        )
    )
    sink = io.BytesIO()
    result = evaluator.evaluate(evaluator.Protocol(source, sink))
    assert result["observations"] == [
        {"caseId": case, "outcome": "error"} for case in evaluator.CASES
    ]
    frames = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert len(frames) == 15
    assert all(frame["schemaVersion"] == "lab-case-start-v1" for frame in frames[:-1])
    assert frames[-1] == result


@pytest.mark.parametrize(
    "raw",
    [
        b"{}\n",
        b'{"a":1,"a":2}\n',
        b'{ "a":1}\n',
        b"{}",
        # Short id: Windows caps the PYTEST_CURRENT_TEST variable at 32767.
        pytest.param(b"x" * 65537, id="oversized"),
    ],
)
def test_protocol_rejects_noncanonical_or_unbounded_input(raw):
    evaluator = artifact("evaluator")
    protocol = evaluator.Protocol(io.BytesIO(raw), io.BytesIO())
    with pytest.raises(evaluator.TransportError):
        if raw == b"{}\n":
            protocol.start("functional.health")
        else:
            protocol.receive()


@pytest.mark.parametrize(
    "updates",
    [
        {"sequence": True},
        {"sequence": 2},
        {"headers": [["a", 1]]},
        {"bodyBase64": "b2s="},
        {"status": True},
    ],
)
def test_http_response_contract_rejects_malformed_transport(updates):
    evaluator = artifact("evaluator")
    protocol = evaluator.Protocol(
        io.BytesIO(response_frame(evaluator, **updates)), io.BytesIO()
    )
    with pytest.raises(evaluator.TransportError):
        protocol.http(b"GET /health HTTP/1.1\r\n\r\n")


@pytest.mark.parametrize(
    "code,exception",
    [
        ("LAB_HTTP_UNAVAILABLE", "TransportError"),
        ("LAB_HTTP_INVALID", "CandidateFailure"),
        ("LAB_HTTP_BUDGET", "CandidateFailure"),
    ],
)
def test_candidate_wire_violations_are_distinct_from_unavailable_transport(
    code, exception
):
    evaluator = artifact("evaluator")
    protocol = evaluator.Protocol(
        io.BytesIO(
            response_frame(evaluator, status=None, bodyBase64="", errorCode=code)
        ),
        io.BytesIO(),
    )
    with pytest.raises(getattr(evaluator, exception)):
        protocol.http(b"GET /health HTTP/1.1\r\n\r\n")


def test_request_protocol_preserves_raw_invalid_bytes_and_monotonic_sequence():
    evaluator = artifact("evaluator")
    source = io.BytesIO(
        response_frame(evaluator) + response_frame(evaluator, sequence=2)
    )
    sink = io.BytesIO()
    protocol = evaluator.Protocol(source, sink)
    raw = b"POST /files HTTP/1.1\r\nContent-Length: -1\r\n\r\n\xff"
    protocol.http(raw)
    protocol.http(raw)
    frames = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert [frame["sequence"] for frame in frames] == [1, 2]
    assert all(evaluator.decode(frame["requestBase64"]) == raw for frame in frames)
    assert all(
        line + b"\n" == evaluator.canonical(frame) + b"\n"
        for line, frame in zip(sink.getvalue().splitlines(), frames, strict=True)
    )


def wire_exchange(monkeypatch, relay, response):
    """Real loopback HTTP bytes, with a disposable port instead of the fixed guest."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = listener.getsockname()
    actual_connect = socket.create_connection
    requests = []

    def serve():
        with listener:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                requests.append(connection.recv(49152))
                try:
                    connection.sendall(response)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def connect(target, timeout):
        assert target == ("127.0.0.1", 8080)
        assert timeout == 2
        return actual_connect(address, timeout=timeout)

    monkeypatch.setattr(relay.socket, "create_connection", connect)
    raw = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    frame = {
        "schemaVersion": "lab-http-request-v1",
        "sequence": 1,
        "requestBase64": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }
    result = relay.exchange(frame)
    thread.join(timeout=3)
    assert not thread.is_alive()
    assert requests == [raw]
    return result


def test_relay_returns_real_bounded_http_response(monkeypatch):
    relay = artifact("relay")
    result = wire_exchange(
        monkeypatch,
        relay,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok",
    )
    assert result["status"] == 200
    assert result["bodyBase64"] == "b2s"
    assert result["errorCode"] is None


@pytest.mark.parametrize(
    "response,code",
    [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 32769\r\n\r\n", "LAB_HTTP_BUDGET"),
        pytest.param(
            b"HTTP/1.1 200 OK\r\nX-Bomb: " + b"x" * 32768 + b"\r\n\r\n",
            "LAB_HTTP_BUDGET",
            id="header-bomb",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nnot-hex\r\n",
            "LAB_HTTP_INVALID",
        ),
        (b"not an HTTP response\r\n", "LAB_HTTP_INVALID"),
    ],
)
def test_relay_rejects_malicious_http_with_safe_codes(monkeypatch, response, code):
    relay = artifact("relay")
    result = wire_exchange(monkeypatch, relay, response)
    assert result["errorCode"] == code
    assert result["status"] is None
    assert result["headers"] == []
    assert result["bodyBase64"] == ""
    assert len(relay.canonical(result)) < 65536


def test_bounded_reader_enforces_deadline_on_each_socket_receive(monkeypatch):
    relay = artifact("relay")

    class Connection:
        def settimeout(self, _seconds):
            pass

        def recv_into(self, _buffer):
            pytest.fail("Expired deadline must not receive")

    monkeypatch.setattr(relay.time, "monotonic", lambda: 3)
    reader = relay.DeadlineSocketReader(Connection(), 2)
    with pytest.raises(TimeoutError):
        reader.readinto(bytearray(1))


def test_launcher_has_only_fixed_isolated_command_and_no_inherited_secrets(monkeypatch):
    launcher = artifact("launch")
    calls = []
    monkeypatch.setattr(
        launcher.subprocess,
        "Popen",
        lambda *args, **kwargs: calls.append((args, kwargs)),
    )
    launcher.main()
    args, options = calls[0]
    assert args == ([launcher.sys.executable, "-I", "-B", "-S", "/tmp/app.py"],)
    assert options["env"] == {}
    assert options["cwd"] == "/work"
    assert options["close_fds"] is True
    assert all(
        options[key] == launcher.subprocess.DEVNULL
        for key in ("stdin", "stdout", "stderr")
    )


def test_evaluator_source_has_no_candidate_or_network_imports():
    import ast

    tree = ast.parse((ARTIFACTS / "evaluator.py").read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert imported <= {"base64", "binascii", "json", "re", "sys"}
