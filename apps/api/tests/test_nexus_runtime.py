from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
import test_findings_processing as processing
from repocheck_api.models import (
    RuntimeInventorySnapshot,
    RuntimeScanJob,
    Scan,
)
from repocheck_api.nexus import schemas
from repocheck_api.runtime import read_model, service
from repocheck_api.runtime.router import human_actor
from sqlalchemy import select
from test_runtime_collectors import admin as admin
from test_runtime_inventory import body, grant, submit
from test_runtime_scans import CANARY, CONFIG, Runtime


@pytest.fixture
def runtime(client, admin):
    return Runtime(client, admin)


def get(runtime, **query):
    return runtime.client.get(
        "/api/v1/nexus/runtime", params={"collectorId": runtime.collector, **query}
    )


def complete(runtime, monkeypatch):
    runtime.request()
    lease = runtime.claim()
    response = runtime.upload(lease)
    assert response.status_code == 200, response.text
    scan = response.json()["scanId"]
    processing._complete_accepted_scan(
        runtime.sessions, scan, runtime.store, monkeypatch
    )
    return scan


def test_real_worker_current_facts_typed_config_and_no_private_metadata(
    runtime, monkeypatch
):
    scan = complete(runtime, monkeypatch)
    response = get(runtime)
    assert response.status_code == 200, response.text
    data = response.json()
    if os.environ.get("REPOCHECK_WRITE_NEXUS_API_FIXTURE") == "1":
        target = (
            Path(__file__).resolve().parents[3]
            / ".data/release-trust-checks/nexus-runtime-api-fixture.json"
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    assert response.headers["cache-control"] == "no-store"
    host = data["hosts"][0]
    assert (
        host["collectorId"] == runtime.collector
        and host["inventoryFreshness"] == "fresh"
    )
    assert host["findingState"] == "current" and not host["historical"]
    config = host["configs"][0]
    assert (
        config["configDigest"] == CONFIG
        and config["digestKind"] == "docker_image_config"
    )
    assert config["scan"]["scanId"] == scan and config["findings"]
    assert config["findingsComplete"]
    assert config["scan"]["inventorySnapshotId"] == runtime.snapshot
    assert config["scan"]["provenanceDigest"].startswith("sha256:")
    assert config["findings"][0]["riskBand"] is None
    assert data["semantics"] == {
        "assessmentScope": "vulnerability_only",
        "overallClean": None,
        "riskBand": None,
        "reachability": "not_assessed",
        "exposure": "observed_bindings_only",
        "artifactBinding": "unavailable",
    }
    assert data["bounds"] == {
        "partial": False,
        "reasons": [],
        "loadedHostCount": 1,
        "loadedWorkloadCount": 1,
        "loadedImageCount": 1,
        "loadedFindingCount": 1,
        "projectedNodeCount": 4,
        "projectedEdgeCount": 4,
    }
    assert (
        CANARY not in response.text
        and "leaseToken" not in response.text
        and "ImageConfig" not in response.text
    )
    finding = config["findings"][0]["findingId"]
    assert get(runtime, findingId=finding).status_code == 200
    assert get(runtime, findingId=str(uuid4())).status_code == 404


def test_historical_snapshot_is_inventory_only_and_pinned_across_inventory_updates(
    runtime, monkeypatch
):
    complete(runtime, monkeypatch)
    now = runtime.inventory_observed_at
    changed = body(runtime.inventory, sequence=2, now=now, workloads=[], images=[])
    submit(runtime.client, runtime.inventory, changed, now=now)
    assert get(runtime).json()["hosts"][0]["workloads"] == []
    response = get(runtime, snapshot=f"{runtime.collector}:{runtime.snapshot}")
    assert response.status_code == 200, response.text
    host = response.json()["hosts"][0]
    assert host["historical"] and host["findingState"] == "unassessed"
    assert host["inventoryFreshness"] == "stale"
    assert host["selectedSnapshot"]["snapshotId"] == runtime.snapshot
    assert host["lastComplete"]["snapshotId"] == changed.snapshotId
    config = host["configs"][0]
    assert config["scan"] is None and config["latestAttempt"] is None
    assert config["findings"] == [] and not config["findingsComplete"]
    assert len(host["workloads"]) == 1


def test_partial_attempt_preserves_complete_observations(runtime):
    now = runtime.inventory_observed_at
    attempt = body(
        runtime.inventory,
        sequence=2,
        now=now,
        complete=False,
        gaps=["docker_unavailable"],
        docker=None,
        workloads=[],
        images=[],
    )
    submit(runtime.client, runtime.inventory, attempt, now=now)
    host = get(runtime).json()["hosts"][0]
    assert not host["lastAttempt"]["complete"]
    assert host["selectedSnapshot"]["snapshotId"] == runtime.snapshot
    assert host["workloads"] and host["configs"][0]["scan"] is None
    assert not host["configs"][0]["findingsComplete"]
    assert (
        get(runtime, snapshot=f"{runtime.collector}:{attempt.snapshotId}").status_code
        == 400
    )


def test_reenrollment_does_not_promote_old_generation_findings_but_scan_history_remains(
    runtime, monkeypatch
):
    scan_id = complete(runtime, monkeypatch)
    with runtime.sessions() as session, session.begin():
        service.revoke(session, runtime.admin, runtime.collector, request_id="test")
    replacement = grant(runtime.client, runtime.admin)
    now = datetime.now(UTC)
    submit(runtime.client, replacement, body(replacement, now=now), now=now)
    host = get(runtime).json()["hosts"][0]
    assert host["inventoryFreshness"] == "fresh"
    assert host["credentialGeneration"] != runtime.inventory["credentialGeneration"]
    assert host["configs"][0]["scan"] is None and host["configs"][0]["findings"] == []
    response = runtime.client.get(runtime.url + "/runtime-findings")
    assert response.status_code == 200 and response.json()["items"] == []
    with runtime.sessions() as session:
        assert session.get(Scan, scan_id).status == "completed"


def test_same_config_two_hosts_do_not_fabricate_producer_edges(runtime, monkeypatch):
    complete(runtime, monkeypatch)
    other = Runtime(
        runtime.client, runtime.admin, profile=runtime.profile, host="other-host"
    )
    # Preserve first host's evidence store; this host has not scanned yet.
    response = runtime.client.get(
        "/api/v1/nexus/runtime",
        params=[("collectorId", other.collector), ("collectorId", runtime.collector)],
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["scope"]["collectorIds"] == sorted([other.collector, runtime.collector])
    hosts = {host["collectorId"]: host for host in data["hosts"]}
    assert hosts[runtime.collector]["configs"][0]["findings"]
    assert hosts[other.collector]["configs"][0]["findings"] == []
    assert (
        hosts[runtime.collector]["runtimeHostId"]
        != hosts[other.collector]["runtimeHostId"]
    )
    assert data["bounds"]["loadedFindingCount"] == 1
    finding = hosts[runtime.collector]["configs"][0]["findings"][0]["findingId"]
    assert (
        runtime.client.get(
            "/api/v1/nexus/runtime",
            params={"collectorId": other.collector, "findingId": finding},
        ).status_code
        == 404
    )
    assert (
        get(runtime, snapshot=f"{runtime.collector}:{other.snapshot}").status_code
        == 404
    )


def test_history_over_1024_does_not_hide_completed_positive_finding(
    runtime, monkeypatch
):
    complete(runtime, monkeypatch)
    with runtime.sessions() as session, session.begin():
        original = session.scalar(
            select(RuntimeScanJob).where(
                RuntimeScanJob.collector_id == runtime.collector
            )
        )
        now = datetime.now(UTC)
        session.add_all(
            [
                RuntimeScanJob(
                    id=str(uuid4()),
                    organisation_id=original.organisation_id,
                    collector_id=original.collector_id,
                    host_id=original.host_id,
                    snapshot_id=original.snapshot_id,
                    grant_id=original.grant_id,
                    config_digest=CONFIG,
                    selection="running",
                    status="cancelled",
                    attempts=0,
                    created_at=now + timedelta(microseconds=index),
                    expires_at=now + timedelta(minutes=1),
                )
                for index in range(1025)
            ]
        )
    data = get(runtime).json()
    config = data["hosts"][0]["configs"][0]
    assert config["latestAttempt"]["status"] == "cancelled" and config["findings"]
    response = runtime.client.get(runtime.url + "/runtime-findings")
    assert response.status_code == 200, response.text
    assert response.json()["items"]


def test_shared_finding_budget_is_explicit_before_retained_load(runtime, monkeypatch):
    complete(runtime, monkeypatch)
    monkeypatch.setattr(read_model, "MAX_FINDINGS", 0)
    response = get(runtime)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "NEXUS_BUDGET_EXCEEDED"
    response = runtime.client.get(runtime.url + "/runtime-findings")
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "RUNTIME_FINDINGS_TOO_LARGE"


@pytest.mark.parametrize("target", ["snapshot", "proof", "job"])
def test_tampered_metadata_fails_closed(runtime, monkeypatch, target):
    scan_id = complete(runtime, monkeypatch)
    replacement_snapshot = None
    if target == "job":
        now = runtime.inventory_observed_at
        payload = body(runtime.inventory, sequence=2, now=now)
        submit(runtime.client, runtime.inventory, payload, now=now)
        replacement_snapshot = payload.snapshotId
    with runtime.sessions() as session, session.begin():
        if target == "snapshot":
            row = session.get(RuntimeInventorySnapshot, runtime.snapshot)
            row.manifest_digest = "0" * 64
        elif target == "proof":
            row = session.get(Scan, scan_id)
            row.provenance_digest = "0" * 64
        else:
            row = session.scalar(
                select(RuntimeScanJob).where(RuntimeScanJob.scan_id == scan_id)
            )
            row.snapshot_id = replacement_snapshot
    response = get(runtime)
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "NEXUS_INTEGRITY_ERROR"
    assert CANARY not in response.text
    response = runtime.client.get(runtime.url + "/runtime-findings")
    assert response.status_code == 503


@pytest.mark.parametrize("key", ["MAX_BYTES", "MAX_NODES", "MAX_EDGES", "MAX_FINDINGS"])
def test_explicit_budget_failure_keeps_canonical_inventory_usable(
    runtime, monkeypatch, key
):
    complete(runtime, monkeypatch)
    monkeypatch.setattr(schemas, key, 0)
    response = get(runtime)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "NEXUS_BUDGET_EXCEEDED"
    assert runtime.client.get(runtime.url + "/inventory/workloads").status_code == 200


@pytest.mark.parametrize(
    "params",
    [
        [],
        [("collectorId", "bad")],
        [("collectorId", str(uuid4())), ("collectorId", str(uuid4()))] * 3,
        [("collectorId", str(uuid4())), ("unknown", "x")],
    ],
)
def test_invalid_scope_is_never_an_implicit_tenant_query(client, admin, params):
    response = client.get("/api/v1/nexus/runtime", params=params)
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "NEXUS_INVALID_REQUEST"


def test_duplicates_foreign_ids_and_invalid_snapshot_scope(runtime):
    assert (
        runtime.client.get(
            "/api/v1/nexus/runtime",
            params=[
                ("collectorId", runtime.collector),
                ("collectorId", runtime.collector),
            ],
        ).status_code
        == 400
    )
    assert get(runtime, snapshot=f"{uuid4()}:{runtime.snapshot}").status_code == 400
    assert get(runtime, snapshot=f"{runtime.collector}:bad").status_code == 400
    assert (
        runtime.client.get(
            "/api/v1/nexus/runtime",
            params=[
                ("collectorId", runtime.collector),
                ("findingId", str(uuid4())),
                ("findingId", str(uuid4())),
            ],
        ).status_code
        == 400
    )
    foreign = replace(runtime.admin, organisation_id=str(uuid4()))
    runtime.client.app.dependency_overrides[human_actor] = lambda: foreign
    response = get(runtime)
    assert (
        response.status_code == 404
        and response.json()["error"]["code"] == "NEXUS_NOT_FOUND"
    )


def test_collector_without_runtime_host_remains_collector_contact(client, admin):
    enrolled = grant(client, admin, profile=False)
    response = client.get(
        "/api/v1/nexus/runtime", params={"collectorId": enrolled["collectorId"]}
    )
    assert response.status_code == 200, response.text
    host = response.json()["hosts"][0]
    assert host["runtimeHostId"] is None and host["credentialGeneration"] is None
    assert (
        host["selectedSnapshot"] is None
        and host["inventoryFreshness"] == "never_received"
    )
    assert host["configs"] == [] and host["workloads"] == []


def test_revoke_and_stale_are_not_clean_and_maintain_positive_history(
    runtime, monkeypatch
):
    complete(runtime, monkeypatch)
    with runtime.sessions() as session, session.begin():
        service.revoke(session, runtime.admin, runtime.collector, request_id="test")
    data = get(runtime).json()
    assert data["hosts"][0]["collectorStatus"] == "revoked"
    assert data["hosts"][0]["inventoryFreshness"] == "stale"
    assert data["hosts"][0]["configs"][0]["findings"]
    assert data["semantics"]["overallClean"] is None


@pytest.mark.parametrize("role", ["project_owner", "security_analyst", "administrator"])
def test_human_read_roles_only(runtime, role):
    actor = replace(runtime.admin, role=role)
    runtime.client.app.dependency_overrides[human_actor] = lambda: actor
    assert get(runtime).status_code == 200
    actor = replace(actor, actor_type="service")
    runtime.client.app.dependency_overrides[human_actor] = lambda: actor
    response = get(runtime)
    assert response.status_code == 403
