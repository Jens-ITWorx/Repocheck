from __future__ import annotations

import hashlib
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from repocheck_api.governance.policy_core import instant_text
from test_runtime_collectors import admin as admin
from test_runtime_scans import Runtime, report

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "collector" / "src")
)
from repocheck_collector import client as transport  # noqa: E402
from repocheck_collector import runtime_jobs, runtime_scanner, state  # noqa: E402


@pytest.fixture
def scan_client(client, admin, tmp_path, monkeypatch):
    api = Runtime(client, admin)
    path = tmp_path / "state.json"
    state.save_state(
        path,
        {
            "schemaVersion": "collector-state-v1",
            "hostIdentity": "inventory-host",
            "sequence": 0,
            "collectorId": api.collector,
            "server": "https://example.test",
            "credential": api.inventory["credential"],
            "allowLoopbackHttp": False,
            "inventoryProfile": "docker-list-v1",
            "credentialGeneration": api.inventory["credentialGeneration"],
            "inventorySequence": 1,
        },
    )
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    config = tmp_path / "profile.json"
    local = {
        "manifest": api.profile["manifest"],
        "binaryPath": str(tmp_path / "trivy"),
        "cacheDir": str(tmp_path / "cache"),
        "dockerSocket": str(tmp_path / "docker.sock"),
        "workRoot": str(work),
    }
    config.write_text(json.dumps(local))
    state._private(config)

    def request(_server, endpoint, payload, **kwargs):
        headers = {"Authorization": "Bearer " + kwargs["credential"]}
        if "_raw_body" in kwargs:
            headers["Content-Type"] = kwargs["_content_type"]
            response = client.post(
                endpoint, content=kwargs["_raw_body"], headers=headers
            )
        else:
            response = client.post(endpoint, json=payload, headers=headers)
        if response.status_code not in {200, 201}:
            raise transport.ClientError(
                response.json().get("error", {}).get("code", "COLLECTOR_REQUEST_FAILED")
            )
        return response.json()

    monkeypatch.setattr(runtime_jobs, "request", request)
    runtime_jobs.enroll_scan(path, config, api.grant["scanCredential"])
    monkeypatch.setattr(runtime_scanner, "recover_execution", lambda *_args: None)
    executions = []

    def execute(local_profile, subject, cancellation):
        assert not cancellation.is_set()
        executions.append(subject)
        directory = work / f"runtime-scan-{subject['jobId']}-{subject['attemptId']}"
        directory.mkdir(mode=0o700)
        destination = directory / "report.json"
        raw = report()
        destination.write_bytes(raw)
        state._private(destination)
        now = instant_text(api.issued_at(subject["runId"]))
        return runtime_scanner.ScanExecution(
            destination,
            {
                "schemaVersion": "runtime-scan-execution-v1",
                "startedAt": now,
                "completedAt": now,
                "configDigest": subject["configDigest"],
                "profileDigest": subject["profileDigest"],
                "manifestDigest": subject["manifestDigest"],
                "scannerArtifactDigest": api.profile["manifest"]["scanner"][
                    "binarySha256"
                ],
                "reportSha256": hashlib.sha256(raw).hexdigest(),
                "reportSizeBytes": len(raw),
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": "vulnerability_library", "outcome": "complete"},
                    {"analyzer": "vulnerability_os", "outcome": "complete"},
                ],
            },
        )

    monkeypatch.setattr(runtime_jobs, "execute", execute)
    return api, path, config, request, executions


def wait_done(manager):
    assert manager.done.wait(timeout=3)


def test_report_predating_its_issued_run_is_rejected(client, admin):
    api = Runtime(client, admin)
    api.request()
    lease = api.claim()
    metadata, raw = api.upload_data(lease)
    earlier = instant_text(api.issued_at(lease["runId"]) - timedelta(seconds=2))
    metadata["execution"].update(startedAt=earlier, completedAt=earlier)
    response = api.upload(lease, metadata, raw)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "PROVENANCE_RECEIPT_MISMATCH"


def test_client_executes_one_bound_job_uploads_then_cleans_only_after_ack(scan_client):
    api, path, config, _, executions = scan_client
    api.request()
    manager = runtime_jobs.RuntimeScanClient(path, config)
    try:
        manager.tick()
        wait_done(manager)
        pending_before = state.load_state(path)["pendingScan"]
        assert isinstance(pending_before, dict)
        assert pending_before["execution"] is None
        manager.tick()
        assert manager.completed == 1 and manager.last_success
        assert "pendingScan" not in state.load_state(path)
        assert len(executions) == 1
        assert list((config.parent / "work").iterdir()) == []
        assert api.client.get(api.url + "/scans").json()["items"][0]["scanId"]
    finally:
        manager.stop()


def test_lost_ack_restart_replays_exact_report_without_second_execution(
    scan_client, monkeypatch
):
    api, path, config, request, executions = scan_client
    api.request()
    calls = []

    def lost(server, endpoint, payload, **kwargs):
        ack = request(server, endpoint, payload, **kwargs)
        if endpoint.endswith("/report"):
            calls.append(ack)
            if len(calls) == 1:
                raise transport.ClientError("COLLECTOR_CONNECTION_UNAVAILABLE")
        return ack

    monkeypatch.setattr(runtime_jobs, "request", lost)
    manager = runtime_jobs.RuntimeScanClient(path, config)
    manager.tick()
    wait_done(manager)
    with pytest.raises(transport.ClientError):
        manager.tick()
    manager.stop()
    pending = state.load_state(path)["pendingScan"]
    assert isinstance(pending, dict)
    assert Path(pending["reportPath"]).is_file()
    restarted = runtime_jobs.RuntimeScanClient(path, config)
    try:
        restarted.tick()
        assert len(executions) == 1
        assert calls[0]["scanId"] == calls[1]["scanId"]
        assert "pendingScan" not in state.load_state(path)
    finally:
        restarted.stop()


def test_malformed_ack_preserves_raw_report_and_durable_pending(
    scan_client, monkeypatch
):
    api, path, config, request, _ = scan_client
    api.request()
    monkeypatch.setattr(
        runtime_jobs,
        "request",
        lambda server, endpoint, payload, **kwargs: (
            {**request(server, endpoint, payload, **kwargs), "scanId": "wrong"}
            if endpoint.endswith("/report")
            else request(server, endpoint, payload, **kwargs)
        ),
    )
    manager = runtime_jobs.RuntimeScanClient(path, config)
    try:
        manager.tick()
        wait_done(manager)
        with pytest.raises(transport.ClientError, match="COLLECTOR_RESPONSE_INVALID"):
            manager.tick()
        pending = state.load_state(path)["pendingScan"]
        assert isinstance(pending, dict)
        assert Path(pending["reportPath"]).is_file()
        assert pending.get("disposition") is None
    finally:
        manager.stop()


def test_profile_config_cannot_replace_approved_manifest(scan_client):
    _, path, config, _, _ = scan_client
    value = json.loads(config.read_text())
    value["manifest"]["scanner"]["binarySha256"] = "sha256:" + "f" * 64
    config.write_text(json.dumps(value))
    with pytest.raises(transport.ClientError, match="RUNTIME_SCAN_INVALID_PROFILE"):
        runtime_jobs.RuntimeScanClient(path, config)


@pytest.mark.parametrize("mode", ["once", "heartbeat_auth", "scan_auth", "signal"])
def test_main_stops_and_persists_before_releasing_state_lock(
    tmp_path, monkeypatch, mode
):
    import threading
    from types import SimpleNamespace

    from repocheck_collector import main as cli

    path = tmp_path / "state.json"
    state.identity(path)
    stopped = threading.Event()
    calls = []

    class Manager:
        completed = 0
        active = False
        last_success = False

        def __init__(self, *_args):
            pass

        def tick(self):
            if mode == "scan_auth":
                raise transport.ClientError("COLLECTOR_AUTHENTICATION_FAILED")
            if mode == "signal":
                stopped.set()

        def stop(self):
            # A second process must not acquire state while executor shutdown
            # joins and persists its final report reference.
            with pytest.raises(state.StateError):
                with state.locked_state(path):
                    pytest.fail("state lock released before scanner shutdown")
            current = state.load_state(path)
            current["sequence"] = 1
            state.save_state(path, current)
            calls.append("persisted")

    def heartbeat(_path):
        if mode == "heartbeat_auth":
            raise transport.ClientError("COLLECTOR_AUTHENTICATION_FAILED")
        return "healthy"

    monkeypatch.setattr(cli, "RuntimeScanClient", Manager)
    monkeypatch.setattr(cli, "heartbeat_once", heartbeat)
    monkeypatch.setattr(cli, "threading", SimpleNamespace(Event=lambda: stopped))
    monkeypatch.setattr(cli.signal, "signal", lambda *_args: None)
    args = [
        "run",
        "--state",
        str(path),
        "--scan-profile",
        str(tmp_path / "profile.json"),
    ]
    if mode != "signal":
        args.append("--once")
    assert cli.main(args) == (2 if mode in {"heartbeat_auth", "scan_auth"} else 0)
    assert calls == ["persisted"]
    with state.locked_state(path):
        assert state.load_state(path)["sequence"] == 1
