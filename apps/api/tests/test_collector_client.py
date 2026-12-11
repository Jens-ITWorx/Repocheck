from __future__ import annotations

import io
import json
import os
import ssl
import sys
import threading
import warnings
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NotRequired, TypedDict
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "collector" / "src")
)
from repocheck_collector import __version__, client, main, state, tls  # noqa: E402
from repocheck_collector.docker_inventory import InventoryError  # noqa: E402
from repocheck_collector.inventory import InventoryReceipt  # noqa: E402

TOKEN = "vwce_" + "a" * 43
CREDENTIAL = "vwcc_" + "b" * 43
IDENTIFIER = str(uuid4())


def test_enrollment_token_terminal_input_refuses_echo_fallback(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

        def readline(self, *_args):
            pytest.fail("Terminal input must not use echoed readline")

    monkeypatch.setattr(main.sys, "stdin", Terminal())
    monkeypatch.setattr(main.getpass, "getpass", lambda *_args, **_kwargs: TOKEN)
    assert main._read_token() == TOKEN

    def fallback(*_args, **_kwargs):
        warnings.warn(
            "Terminal cannot disable echo", main.getpass.GetPassWarning, stacklevel=2
        )
        pytest.fail("Token input must stop before the fallback read")

    monkeypatch.setattr(main.getpass, "getpass", fallback)
    with pytest.raises(client.ClientError, match="COLLECTOR_TOKEN_INPUT_UNAVAILABLE"):
        main._read_token()


def test_enrollment_token_pipe_refuses_truncated_line(monkeypatch):
    monkeypatch.setattr(main.sys, "stdin", io.StringIO(TOKEN + " " * 128 + "suffix\n"))
    with pytest.raises(client.ClientError, match="COLLECTOR_TOKEN_INPUT_UNAVAILABLE"):
        main._read_token()


@pytest.mark.parametrize(
    "value,allowed",
    [
        ("https://example.test", True),
        ("https://example.test:443/", True),
        ("http://example.test", False),
        ("http://127.0.0.1", False),
        ("https://user:pass@example.test", False),
        ("https://example.test/api", False),
        ("https://example.test?q=x", False),
        ("https://example.test/#x", False),
        ("https://example.test:99999", False),
        ("https://example.test:0", False),
        ("file:///tmp/socket", False),
        ("https://example.test\n", False),
    ],
)
def test_server_transport_profile(value, allowed):
    if allowed:
        assert client.server_url(value)[0] == "https"
    else:
        with pytest.raises(client.ClientError, match="COLLECTOR_SERVER_INVALID"):
            client.server_url(value)
    assert client.server_url("http://localhost:8765", allow_loopback_http=True) == (
        "http",
        "127.0.0.1",
        8765,
    )
    with pytest.raises(client.ClientError):
        client.server_url("http://192.0.2.1", allow_loopback_http=True)


def enrollment_response(host):
    return {
        "schemaVersion": "collector-enrolled-v1",
        "collectorId": IDENTIFIER,
        "hostIdentity": host,
        "credential": CREDENTIAL,
        "protocolVersion": 1,
        "heartbeatIntervalSeconds": 60,
        "nextSequence": 1,
    }


def ready(path, monkeypatch):
    host = state.identity(path)["hostIdentity"]
    monkeypatch.setattr(
        client, "request", lambda *_args, **_kwargs: enrollment_response(host)
    )
    assert client.enroll(path, "https://example.test", TOKEN) == IDENTIFIER
    return host


def test_private_atomic_state_lock_restart_and_permission_failure(
    tmp_path, monkeypatch
):
    path = tmp_path / "state.json"
    with state.locked_state(path):
        original = state.identity(path)
        assert state.identity(path) == original
        with pytest.raises(state.StateError):
            with state.locked_state(path):
                pass
    with state.locked_state(path):
        assert state.load_state(path) == original
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    else:
        state._verify_windows_acl(path)

    def denied(_path):
        raise state.StateError()

    monkeypatch.setattr(state, "_private", denied)
    with pytest.raises(state.StateError):
        state.save_state(path, {**original, "sequence": 42})
    assert state.load_state(path) == original
    assert list(tmp_path.glob("*.tmp")) == []


def test_symlink_guard_and_oversized_state(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    state.identity(path)
    original = type(path).is_symlink
    monkeypatch.setattr(
        type(path),
        "is_symlink",
        lambda value: True if value == path else original(value),
    )
    with pytest.raises(state.StateError):
        state.load_state(path)
    monkeypatch.undo()
    path.write_bytes(b"x" * (state.MAX_STATE_BYTES + 1))
    with pytest.raises(state.StateError):
        state.load_state(path)


def test_sequence_reserved_before_network_failure_and_restart(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    host = ready(path, monkeypatch)

    def disconnected(*_args, **_kwargs):
        assert state.load_state(path)["sequence"] == 1
        raise client.ClientError("COLLECTOR_CONNECTION_UNAVAILABLE")

    monkeypatch.setattr(client, "request", disconnected)
    with pytest.raises(client.ClientError):
        client.heartbeat_once(path)
    assert state.load_state(path)["sequence"] == 1

    def accepted(_server, _endpoint, payload, **_kwargs):
        assert payload["sequence"] == 2
        assert state.load_state(path)["sequence"] == 2
        return {
            "schemaVersion": "collector-v1",
            "collectorId": IDENTIFIER,
            "hostIdentity": host,
            "lastSequence": 2,
            "status": "healthy",
        }

    monkeypatch.setattr(client, "request", accepted)
    assert client.heartbeat_once(path) == "healthy"


@pytest.mark.parametrize(
    "changes",
    [
        {"status": []},
        {"status": {}},
        {"lastSequence": True},
        {"lastSequence": 0},
        {"collectorId": str(uuid4())},
        {"hostIdentity": "another-host"},
        {"schemaVersion": "future"},
    ],
)
def test_malformed_heartbeat_ack_is_fixed_safe_error(tmp_path, monkeypatch, changes):
    path = tmp_path / "state.json"
    host = ready(path, monkeypatch)
    response = {
        "schemaVersion": "collector-v1",
        "collectorId": IDENTIFIER,
        "hostIdentity": host,
        "lastSequence": 1,
        "status": "healthy",
        **changes,
    }
    monkeypatch.setattr(client, "request", lambda *_args, **_kwargs: response)
    with pytest.raises(client.ClientError, match="COLLECTOR_RESPONSE_INVALID"):
        client.heartbeat_once(path)


@pytest.mark.parametrize("status,exit_code", [("healthy", 0), ("stale", 2)])
def test_one_shot_requires_healthy_heartbeat(
    tmp_path, monkeypatch, capsys, status, exit_code
):
    path = tmp_path / "state.json"
    host = ready(path, monkeypatch)
    monkeypatch.setattr(main.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(
        client,
        "request",
        lambda *_args, **_kwargs: {
            "schemaVersion": "collector-v1",
            "collectorId": IDENTIFIER,
            "hostIdentity": host,
            "lastSequence": 1,
            "status": status,
        },
    )

    assert (
        main.main(
            [
                "run",
                "--once",
                "--state",
                str(path),
                "--expected-server",
                "https://EXAMPLE.test:443/",
            ]
        )
        == exit_code
    )
    captured = capsys.readouterr()
    if status == "healthy":
        assert captured.out == "Collector heartbeat: healthy\n"
        assert not captured.err
    else:
        assert not captured.out
        assert captured.err == "COLLECTOR_HEARTBEAT_NOT_HEALTHY\n"


@pytest.mark.parametrize("inventory,exit_code", [("complete", 0), ("partial", 2)])
def test_one_shot_with_docker_socket_requires_complete_inventory(
    tmp_path, monkeypatch, capsys, inventory, exit_code
):
    path = tmp_path / "state.json"
    socket_path = tmp_path / "scoped.sock"
    snapshot_id = str(uuid4())
    digest = "sha256:" + "a" * 64
    ready(path, monkeypatch)
    monkeypatch.setattr(main.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(main, "heartbeat_once", lambda _path: "healthy")

    def collect(persisted_state, selected_socket):
        assert persisted_state == path
        assert selected_socket == socket_path
        return InventoryReceipt(inventory, snapshot_id, digest)

    monkeypatch.setattr(main, "inventory_once", collect)
    assert (
        main.main(
            ["run", "--once", "--state", str(path), "--docker-socket", str(socket_path)]
        )
        == exit_code
    )
    captured = capsys.readouterr()
    assert (
        captured.out
        == f"Collector heartbeat: healthy\nCollector inventory: {inventory}\n"
        f"Inventory snapshot ID: {snapshot_id}\nInventory manifest SHA-256: {digest}\n"
    )
    assert captured.err == ("COLLECTOR_INVENTORY_NOT_COMPLETE\n" if exit_code else "")


def test_run_refuses_mismatched_server_before_reserving_a_sequence(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "state.json"
    ready(path, monkeypatch)
    original = path.read_bytes()

    def unexpected_request(*_args, **_kwargs):
        pytest.fail("Mismatched server must not receive a request")

    monkeypatch.setattr(client, "request", unexpected_request)
    assert (
        main.main(
            [
                "run",
                "--state",
                str(path),
                "--expected-server",
                "https://other.example.test",
            ]
        )
        == 2
    )
    assert capsys.readouterr().err == "COLLECTOR_SERVER_MISMATCH\n"
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "changes",
    [
        {"credential": "attacker\nsecret"},
        {"collectorId": []},
        {"protocolVersion": True},
        {"nextSequence": True},
        {"heartbeatIntervalSeconds": 900},
    ],
)
def test_malformed_enrollment_does_not_persist_secret(tmp_path, monkeypatch, changes):
    path = tmp_path / "state.json"
    original = state.identity(path)
    response = {**enrollment_response(original["hostIdentity"]), **changes}
    monkeypatch.setattr(client, "request", lambda *_args, **_kwargs: response)
    with pytest.raises(client.ClientError):
        client.enroll(path, "https://example.test", TOKEN)
    assert state.load_state(path) == original


def test_cli_uses_stdin_and_never_prints_tokens(tmp_path, monkeypatch, capsys):
    path = tmp_path / "state.json"
    assert main.main(["identity", "--state", str(path)]) == 0
    host = state.load_state(path)["hostIdentity"]
    monkeypatch.setattr(
        client, "request", lambda *_args, **_kwargs: enrollment_response(host)
    )
    monkeypatch.setattr(main.sys, "stdin", io.StringIO(TOKEN + "\n"))
    assert (
        main.main(
            [
                "enroll",
                "--state",
                str(path),
                "--server",
                "https://example.test",
                "--token-stdin",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert TOKEN not in captured.out + captured.err
    assert CREDENTIAL not in captured.out + captured.err
    assert IDENTIFIER in captured.out


def test_configured_origin_applies_to_probe_enrollment_and_runtime(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "state.json"
    approved = "https://example.test"
    monkeypatch.setenv("REPOCHECK_COLLECTOR_SERVER", approved)
    calls = []

    def probe(origin, **_kwargs):
        calls.append(origin)
        return {"expectedRefusalsObserved": True}

    monkeypatch.setattr(main, "probe_enrollment", probe)
    assert main.main(["probe"]) == 0
    assert calls == [approved]
    assert main.main(["probe", "--server", "https://other.example.test"]) == 2
    assert calls == [approved]
    assert capsys.readouterr().err == "COLLECTOR_SERVER_MISMATCH\n"

    class UnreadableToken:
        def readline(self, _limit):
            pytest.fail("Conflicting origin must be refused before reading stdin")

    monkeypatch.setattr(main.sys, "stdin", UnreadableToken())
    enroll = ["enroll", "--state", str(path), "--token-stdin"]
    assert main.main([*enroll, "--server", "https://other.example.test"]) == 2
    assert not path.exists()
    assert capsys.readouterr().err == "COLLECTOR_SERVER_MISMATCH\n"

    host = state.identity(path)["hostIdentity"]

    def request(origin, route, *_args, **_kwargs):
        assert origin == approved
        if route.endswith("/enroll"):
            return enrollment_response(host)
        return {
            "schemaVersion": "collector-v1",
            "collectorId": IDENTIFIER,
            "hostIdentity": host,
            "lastSequence": 1,
            "status": "healthy",
        }

    monkeypatch.setattr(client, "request", request)
    monkeypatch.setattr(main.sys, "stdin", io.StringIO(TOKEN + "\n"))
    monkeypatch.setattr(main.signal, "signal", lambda *_args: None)
    assert main.main([*enroll, "--server", "https://EXAMPLE.test:443/"]) == 0
    assert state.load_state(path)["server"] == approved
    run = ["run", "--once", "--state", str(path)]
    assert main.main(run) == 0
    original = path.read_bytes()
    monkeypatch.setenv("REPOCHECK_COLLECTOR_SERVER", "https://other.example.test")
    assert main.main(run) == 2
    assert path.read_bytes() == original
    captured = capsys.readouterr()
    assert "Collector heartbeat: healthy" in captured.out
    assert TOKEN not in captured.out + captured.err
    assert captured.err == "COLLECTOR_SERVER_MISMATCH\n"


@pytest.mark.parametrize(
    ("command", "options", "accepted_calls"),
    [
        ("inventory", ["--docker-socket", "/fixture/socket", "--once"], ["inventory"]),
        (
            "scan-enroll",
            ["--profile-config", "/fixture/profile", "--token-stdin"],
            ["token", "scan"],
        ),
    ],
)
def test_standalone_commands_check_origin_before_local_input(
    tmp_path, monkeypatch, capsys, command, options, accepted_calls
):
    path = tmp_path / "state.json"
    ready(path, monkeypatch)
    original = path.read_bytes()
    calls = []

    def inventory(*_args):
        calls.append("inventory")
        return InventoryReceipt("complete", IDENTIFIER, "sha256:" + "a" * 64)

    def token():
        calls.append("token")
        return "fixture"

    def scan(*_args):
        calls.append("scan")
        return IDENTIFIER

    monkeypatch.setattr(main, "inventory_once", inventory)
    monkeypatch.setattr(main, "_read_token", token)
    monkeypatch.setattr(main, "enroll_scan", scan)
    args = [command, "--state", str(path), *options]
    origin = "https://example.test"
    other = "https://other.example.test"
    monkeypatch.delenv("REPOCHECK_COLLECTOR_SERVER", raising=False)
    assert main.main([*args, "--expected-server", other]) == 2
    monkeypatch.setenv("REPOCHECK_COLLECTOR_SERVER", other)
    assert main.main(args) == 2
    assert main.main([*args, "--expected-server", origin]) == 2
    output = capsys.readouterr()
    assert output.out == "" and output.err == "COLLECTOR_SERVER_MISMATCH\n" * 3
    assert calls == [] and path.read_bytes() == original
    monkeypatch.setenv("REPOCHECK_COLLECTOR_SERVER", origin)
    assert main.main([*args, "--expected-server", origin + "/"]) == 0
    assert calls == accepted_calls


def test_cli_status_reads_an_enrolled_snapshot_during_writer_lock(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "state.json"
    monkeypatch.delenv("REPOCHECK_COLLECTOR_SERVER", raising=False)
    host = state.identity(path)["hostIdentity"]
    status = ["status", "--state", str(path)]
    assert main.main(status) == 0
    assert json.loads(capsys.readouterr().out)["localEnrollmentPresent"] is False

    monkeypatch.setattr(
        client, "request", lambda *_args, **_kwargs: enrollment_response(host)
    )
    client.enroll(path, "https://example.test", TOKEN)
    original = path.read_bytes()

    def unexpected_request(*_args, **_kwargs):
        pytest.fail("Status must not make a network request")

    monkeypatch.setattr(client, "request", unexpected_request)
    with state.locked_state(path):
        assert main.main([*status, "--expected-server", "https://example.test/"]) == 0
    result = capsys.readouterr()
    assert not result.err
    assert json.loads(result.out) == {
        "hostIdentity": host,
        "collectorId": IDENTIFIER,
        "localEnrollmentPresent": True,
        "inventoryProfile": None,
        "localScanGrantPresent": False,
    }
    assert main.main([*status, "--expected-server", "https://other.test"]) == 2
    refused = capsys.readouterr()
    assert refused.out == ""
    assert refused.err == "COLLECTOR_SERVER_MISMATCH\n"
    monkeypatch.setenv("REPOCHECK_COLLECTOR_SERVER", "https://other.test")
    assert main.main([*status, "--expected-server", "https://example.test"]) == 2
    refused = capsys.readouterr()
    assert refused.out == ""
    assert refused.err == "COLLECTOR_SERVER_MISMATCH\n"
    assert path.read_bytes() == original


def test_cli_version_uses_the_reported_version_without_creating_state(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "missing" / "state.json"
    monkeypatch.setenv("REPOCHECK_COLLECTOR_STATE", str(path))
    with pytest.raises(SystemExit) as exit_code:
        main.main(["--version"])
    assert exit_code.value.code == 0
    assert capsys.readouterr().out == f"{__version__}\n"
    assert client.VERSION == __version__
    assert not path.parent.exists()


class ResponseBehavior(TypedDict):
    status: int
    raw: bytes
    contentType: str
    perPath: NotRequired[dict[str, ResponseBehavior]]


@pytest.fixture
def http_server():
    calls = []
    behavior: ResponseBehavior = {
        "status": 200,
        "raw": b'{"ok":true}',
        "contentType": "application/json",
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            calls.append((self.path, self.headers.get("Authorization"), raw))
            reply = behavior.get("perPath", {}).get(self.path, behavior)
            self.send_response(reply["status"])
            self.send_header("Content-Type", reply["contentType"])
            self.send_header("Content-Length", str(len(reply["raw"])))
            self.send_header("Location", "https://attacker.invalid/steal")
            self.end_headers()
            self.wfile.write(reply["raw"])

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", calls, behavior
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def test_actual_loopback_http_and_no_redirect_credential_forwarding(http_server):
    url, calls, behavior = http_server
    endpoint = f"/api/v1/collectors/{IDENTIFIER}/heartbeat"
    result = client.request(
        url, endpoint, {"sequence": 1}, credential=CREDENTIAL, allow_loopback_http=True
    )
    assert result == {"ok": True}
    assert calls[0][1] == "Bearer " + CREDENTIAL
    behavior["status"] = 302
    with pytest.raises(client.ClientError, match="COLLECTOR_REQUEST_FAILED"):
        client.request(
            url, endpoint, {}, credential=CREDENTIAL, allow_loopback_http=True
        )
    assert len(calls) == 2


def test_windows_tls_trusts_only_server_authentication_roots(monkeypatch):
    key = Ed25519PrivateKey.generate()
    name = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "Collector test root")]
    )
    now = datetime.now(UTC)
    root = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, algorithm=None)
        .public_bytes(serialization.Encoding.DER)
    )

    def certificates(store):
        assert store == "ROOT"
        return [
            (root, "x509_asn", {"1.3.6.1.5.5.7.3.1"}),
            (b"non-server root", "x509_asn", {"1.3.6.1.5.5.7.3.2"}),
            (b"unsupported encoding", "pkcs_7_asn", True),
        ]

    monkeypatch.setattr(tls.sys, "platform", "win32")
    monkeypatch.setattr(ssl, "enum_certificates", certificates, raising=False)
    context = tls.client_tls_context()
    assert context.get_ca_certs(binary_form=True) == [root]
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    assert context.verify_flags & ssl.VERIFY_X509_STRICT
    assert not context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN


def test_probe_distinguishes_certificate_verification_from_other_connection_errors(
    monkeypatch,
):
    def reject_certificate(*args):
        raise ssl.SSLCertVerificationError("private certificate details")

    monkeypatch.setattr(
        client.http.client.HTTPSConnection, "connect", reject_certificate
    )
    result = client.probe_enrollment("https://collector.example.test")
    assert result["expectedRefusalsObserved"] is False
    assert result["checks"] == [
        {
            "route": route,
            "httpStatus": None,
            "failure": "COLLECTOR_TLS_VERIFICATION_FAILED",
        }
        for route in ("enrollment", "heartbeat")
    ]


@pytest.mark.parametrize(
    "failure,error_code",
    [
        (None, None),
        ("docker_unavailable", "docker_unavailable"),
        ("PRIVATE", "invalid_docker_metadata"),
    ],
)
def test_socket_probe_uses_no_state_or_credentials(
    tmp_path, monkeypatch, capsys, failure, error_code
):
    def unexpected(*_args, **_kwargs):
        pytest.fail("Socket probe must not inspect state or contact the Collector API")

    for name in ("load_state", "locked_state", "probe_enrollment"):
        monkeypatch.setattr(main, name, unexpected)
    chosen = tmp_path / "explicit.sock"
    calls = []

    def local_inventory(path):
        calls.append(path)
        if failure is not None:
            raise InventoryError(failure)
        return {"complete": True, "workloads": [{"name": "PRIVATE"}]}

    monkeypatch.setattr(main, "collect_inventory", local_inventory)
    assert main.main(["probe-inventory-socket", "--docker-socket", str(chosen)]) == (
        0 if error_code is None else 2
    )
    result = capsys.readouterr()
    assert json.loads(result.out) == {
        "schemaVersion": "collector-inventory-socket-probe-v1",
        "complete": error_code is None,
        "errorCode": error_code,
    }
    assert result.err == "" and calls == [chosen]


def test_heartbeat_probe_requires_the_heartbeat_route_even_if_enrollment_works(
    http_server, capsys
):
    url, calls, behavior = http_server
    enroll = "/api/v1/collectors/enroll"
    heartbeat = "/api/v1/collectors/00000000-0000-0000-0000-000000000000/heartbeat"
    behavior["perPath"] = {
        enroll: {
            "status": 400,
            "raw": b'{"error":{"code":"COLLECTOR_INVALID_REQUEST"}}',
            "contentType": "application/json",
        },
        heartbeat: {"status": 404, "raw": b"{}", "contentType": "application/json"},
    }
    command = ["probe", "--server", url, "--allow-loopback-http"]
    assert main.main(command) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["checks"][0]["expectedRefusal"] == "COLLECTOR_INVALID_REQUEST"
    assert result["checks"][1] == {
        "route": "heartbeat",
        "httpStatus": 404,
        "failure": "COLLECTOR_PROBE_REFUSAL_UNEXPECTED",
    }
    assert calls == [
        (enroll, None, b'{"schemaVersion":"collector-enroll-v1"}'),
        (heartbeat, None, b"{}"),
    ]


def test_packaged_probe_checks_inventory_without_state_or_credentials(
    http_server, tmp_path, monkeypatch, capsys
):
    url, calls, behavior = http_server
    path = tmp_path / "collector" / "state.json"
    monkeypatch.setenv("REPOCHECK_COLLECTOR_STATE", str(path))
    enroll = "/api/v1/collectors/enroll"
    heartbeat = "/api/v1/collectors/00000000-0000-0000-0000-000000000000/heartbeat"
    inventory = "/api/v1/collectors/00000000-0000-4000-8000-000000000000/inventory"
    behavior["perPath"] = {
        enroll: {
            "status": 400,
            "raw": b'{"error":{"code":"COLLECTOR_INVALID_REQUEST","private":"ignored"}}',
            "contentType": "application/json",
        },
        heartbeat: {
            "status": 401,
            "raw": b'{"error":{"code":"COLLECTOR_AUTHENTICATION_REQUIRED"}}',
            "contentType": "application/json",
        },
        inventory: {
            "status": 401,
            "raw": b'{"error":{"code":"COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED"}}',
            "contentType": "application/json",
        },
    }
    command = ["probe", "--server", url, "--inventory", "--allow-loopback-http"]
    assert main.main(command) == 0
    result = capsys.readouterr()
    assert "ignored" not in result.out
    assert [entry["httpStatus"] for entry in json.loads(result.out)["checks"]] == [
        400,
        401,
        401,
    ]
    assert [(route, token, json.loads(body)) for route, token, body in calls] == [
        (
            enroll,
            None,
            {
                "schemaVersion": "collector-enroll-v2",
                "inventoryProfile": "docker-list-v1",
            },
        ),
        (heartbeat, None, {}),
        (inventory, None, {}),
    ]
    assert not path.parent.exists()

    behavior["perPath"][enroll]["status"] = 503
    assert main.main(command) == 2
    failed = json.loads(capsys.readouterr().out)
    assert failed["expectedRefusalsObserved"] is False
    assert failed["checks"][0] == {
        "route": "enrollment",
        "httpStatus": 503,
        "failure": "COLLECTOR_PROBE_REFUSAL_UNEXPECTED",
    }

    behavior["perPath"][enroll]["status"] = 400
    behavior["perPath"][inventory]["raw"] = b'{"error":{"code":"WRONG_ROUTE"}}'
    assert main.main(command) == 2
    assert (
        json.loads(capsys.readouterr().out)["checks"][2]["failure"]
        == "COLLECTOR_PROBE_REFUSAL_UNEXPECTED"
    )


@pytest.mark.parametrize(
    "raw",
    [b'{"x":1,"x":2}', b'{"x":NaN}', b"[]", b"x" * 65537],
    ids=["duplicate-key", "non-finite", "non-object", "oversized"],
)
def test_http_response_caps_and_strict_json(http_server, raw):
    url, _, behavior = http_server
    behavior["raw"] = raw
    with pytest.raises(client.ClientError, match="COLLECTOR_RESPONSE_INVALID"):
        client.request(url, "/api/v1/collectors/enroll", {}, allow_loopback_http=True)
