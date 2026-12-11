from __future__ import annotations

import copy
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

import pytest
from test_runtime_collectors import admin as admin
from test_runtime_inventory import projection

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "collector" / "src")
)
from repocheck_collector import client as transport  # noqa: E402
from repocheck_collector import inventory as collector_inventory  # noqa: E402
from repocheck_collector import state  # noqa: E402


def ready_api(client, admin, tmp_path, monkeypatch):
    path = tmp_path / "collector-state.json"
    host = state.identity(path)["hostIdentity"]
    issued = client.post(
        "/api/v1/collectors/enrollments",
        json={
            "schemaVersion": "collector-enrollment-request-v2",
            "displayName": "Inventory",
            "hostIdentity": host,
            "inventoryProfile": "docker-list-v1",
        },
    )
    assert issued.status_code == 201, issued.text

    def request(_server, endpoint, payload, **kwargs):
        credential = kwargs.get("credential")
        headers = (
            {} if credential is None else {"Authorization": "Bearer " + credential}
        )
        response = client.post(endpoint, json=payload, headers=headers)
        if response.status_code not in {200, 201}:
            raise transport.ClientError(
                response.json().get("error", {}).get("code", "COLLECTOR_REQUEST_FAILED")
            )
        return response.json()

    monkeypatch.setattr(transport, "request", request)
    monkeypatch.setattr(collector_inventory, "request", request)
    transport.enroll(
        path, "https://example.test", issued.json()["enrollmentToken"], inventory=True
    )
    monkeypatch.setattr(
        collector_inventory,
        "collect_inventory",
        lambda _socket: copy.deepcopy(projection()),
    )
    return path, request


def test_actual_api_canonical_ack_lost_response_exact_retry_and_independent_heartbeat(
    client, admin, tmp_path, monkeypatch
):
    path, request = ready_api(client, admin, tmp_path, monkeypatch)
    calls = []

    def lost_once(server, endpoint, payload, **kwargs):
        calls.append(collector_inventory.canonical(payload))
        ack = request(server, endpoint, payload, **kwargs)
        if len(calls) == 1:
            raise transport.ClientError("COLLECTOR_CONNECTION_UNAVAILABLE")
        return ack

    monkeypatch.setattr(collector_inventory, "request", lost_once)
    with pytest.raises(transport.ClientError):
        collector_inventory.inventory_once(path, Path("/explicit/local/socket"))
    pending = state.load_state(path)
    assert pending["inventorySequence"] == 1
    assert pending["sequence"] == 0
    assert "pendingInventory" in pending
    assert transport.heartbeat_once(path) == "healthy"

    def not_recollected(_socket):
        raise AssertionError("pending inventory must be retried exactly")

    monkeypatch.setattr(collector_inventory, "collect_inventory", not_recollected)
    receipt = collector_inventory.inventory_once(path, Path("/explicit/local/socket"))
    assert receipt.status == "complete"
    pending_inventory = pending["pendingInventory"]
    assert isinstance(pending_inventory, dict)
    assert receipt.snapshot_id == pending_inventory["snapshotId"]
    assert calls[0] == calls[1]
    current = state.load_state(path)
    assert "pendingInventory" not in current
    assert current["inventorySequence"] == 1 and current["sequence"] == 1
    observed = client.get(
        f"/api/v1/collectors/{current['collectorId']}/inventory"
    ).json()
    assert observed["lastComplete"]["sequence"] == 1
    assert observed["lastComplete"]["snapshotId"] == receipt.snapshot_id
    assert observed["lastComplete"]["manifestDigest"] == receipt.manifest_digest
    assert observed["freshness"] == "fresh"


def test_adapter_failure_posts_partial_without_clearing_actual_api_complete(
    client, admin, tmp_path, monkeypatch
):
    path, _ = ready_api(client, admin, tmp_path, monkeypatch)
    complete = collector_inventory.inventory_once(path, Path("/explicit/socket"))
    assert complete.status == "complete"

    def unavailable(_socket):
        raise collector_inventory.InventoryError("docker_unavailable")

    monkeypatch.setattr(collector_inventory, "collect_inventory", unavailable)
    partial = collector_inventory.inventory_once(path, Path("/explicit/socket"))
    assert partial.status == "partial"
    current = state.load_state(path)
    summary = client.get(
        f"/api/v1/collectors/{current['collectorId']}/inventory"
    ).json()
    assert summary["lastAttempt"]["complete"] is False
    assert summary["lastAttempt"]["gaps"] == ["docker_unavailable"]
    assert summary["lastAttempt"]["snapshotId"] == partial.snapshot_id
    assert summary["lastAttempt"]["manifestDigest"] == partial.manifest_digest
    assert summary["lastComplete"]["sequence"] == 1
    exact = client.get(
        f"/api/v1/collectors/{current['collectorId']}/inventory/snapshots/{complete.snapshot_id}"
    )
    assert exact.status_code == 200, exact.text
    assert exact.json()["snapshot"]["manifestDigest"] == complete.manifest_digest


@pytest.mark.parametrize(
    "change",
    [
        {"manifestDigest": "sha256:" + "0" * 64},
        {"sequence": True},
        {"applied": []},
        {"eventCount": {}},
        {"receivedAt": "not-a-date"},
        {"credentialGeneration": str(uuid4())},
    ],
)
def test_malformed_ack_keeps_single_private_pending(
    client, admin, tmp_path, monkeypatch, change
):
    path, request = ready_api(client, admin, tmp_path, monkeypatch)
    monkeypatch.setattr(
        collector_inventory,
        "request",
        lambda server, endpoint, payload, **kwargs: {
            **request(server, endpoint, payload, **kwargs),
            **change,
        },
    )
    with pytest.raises(transport.ClientError, match="COLLECTOR_RESPONSE_INVALID"):
        collector_inventory.inventory_once(path, Path("/explicit/socket"))
    current = state.load_state(path)
    pending = current["pendingInventory"]
    assert isinstance(pending, dict) and pending["sequence"] == 1
    assert current["inventorySequence"] == 1


def test_heartbeat_only_client_never_opens_adapter(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    original = state.identity(path)

    def must_not_collect(_socket):
        raise AssertionError("heartbeat-only profile must not access Docker")

    monkeypatch.setattr(collector_inventory, "collect_inventory", must_not_collect)
    with pytest.raises(transport.ClientError, match="COLLECTOR_INVENTORY_NOT_GRANTED"):
        collector_inventory.inventory_once(path, Path("/explicit/socket"))
    assert state.load_state(path) == original


@pytest.mark.parametrize("phase", ["headers", "body"])
def test_http_watchdog_bounds_drip_feed_headers_and_body(monkeypatch, phase):
    monkeypatch.setattr(transport, "TIMEOUT_SECONDS", 0.15)

    class DripHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            try:
                if phase == "headers":
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Drip: "
                    )
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "1000")
                    self.end_headers()
                    self.wfile.write(b"{")
                self.wfile.flush()
                for _ in range(50):
                    time.sleep(0.03)
                    self.wfile.write(b" ")
                    self.wfile.flush()
            except OSError, ConnectionError:
                pass

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), DripHandler)
    server.daemon_threads = True
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    try:
        started = time.monotonic()
        with pytest.raises(
            transport.ClientError, match="COLLECTOR_CONNECTION_UNAVAILABLE"
        ):
            transport.request(
                f"http://127.0.0.1:{server.server_port}",
                "/api/v1/collectors/enroll",
                {},
                allow_loopback_http=True,
            )
        assert time.monotonic() - started < 1.0
        assert not any(
            isinstance(thread, threading.Timer) for thread in threading.enumerate()
        )
    finally:
        server.shutdown()
        serving.join(timeout=3)
        server.server_close()


@pytest.mark.parametrize(
    ("expired", "expected"),
    [(True, "COLLECTOR_CONNECTION_UNAVAILABLE"), (False, "COLLECTOR_RESPONSE_INVALID")],
)
def test_closed_http_stream_classification_depends_on_watchdog(
    monkeypatch, expired, expected
):
    class Watchdog:
        def __init__(self, _interval, expire):
            self.expire = expire

        def start(self):
            pass

        def cancel(self):
            pass

        def join(self):
            pass

    timer = None

    def install_watchdog(interval, expire):
        nonlocal timer
        timer = Watchdog(interval, expire)
        return timer

    class Connection:
        sock = None
        status = 200

        def __init__(self, *_args, **_kwargs):
            pass

        def connect(self):
            pass

        def request(self, *_args):
            pass

        def getresponse(self):
            return self

        def getheader(self, _header, _default):
            return "application/json"

        def read(self, _length):
            assert timer is not None
            if expired:
                timer.expire()
            raise ValueError("read of closed file")

        def close(self):
            pass

    monkeypatch.setattr(transport.threading, "Timer", install_watchdog)
    monkeypatch.setattr(transport.http.client, "HTTPConnection", Connection)
    with pytest.raises(transport.ClientError, match=expected):
        transport.request(
            "http://127.0.0.1:8000",
            "/api/v1/collectors/enroll",
            {},
            allow_loopback_http=True,
        )
