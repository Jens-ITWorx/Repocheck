"""Owned loopback transport regressions; no scanner or sandbox qualification."""

from __future__ import annotations

import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps/assessment/src"))
from repocheck_assessment import client  # noqa: E402


def test_connection_close_slow_response_is_interrupted_by_the_total_deadline(
    monkeypatch,
):
    stopped = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            assert self.path == "/api/v1/external-assessment-executor/connect"
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "1048576")
            self.send_header("Connection", "close")
            self.end_headers()
            while not stopped.wait(0.005):
                try:
                    self.wfile.write(b" ")
                    self.wfile.flush()
                except OSError:
                    return

    original_timer = threading.Timer

    def short_deadline(_seconds, callback):
        return original_timer(0.08, callback)

    monkeypatch.setattr(client.threading, "Timer", short_deadline)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
    )
    worker.start()
    started = time.monotonic()
    try:
        with pytest.raises(client.ClientError):
            client.request(
                f"http://127.0.0.1:{server.server_port}",
                "connect",
                {},
                "vwae_" + "a" * 43,
                allow_loopback_http=True,
            )
        assert time.monotonic() - started < 1.5
    finally:
        stopped.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
        assert not worker.is_alive()


@pytest.mark.parametrize(
    "server",
    [
        "http://example.invalid",
        "https://name:secret@example.invalid",
        "https://example.invalid/path",
        "https://example.invalid?x=1",
        "https://example.invalid#x",
    ],
)
def test_executor_transport_rejects_ambient_or_credential_bearing_origins(server):
    with pytest.raises(client.ClientError):
        client.server_url(server, allow_loopback_http=True)
