from __future__ import annotations

from uuid import uuid4

from fastapi import FastAPI
from repocheck_api.identity.auth import Actor
from repocheck_api.nexus import overview_schemas
from repocheck_api.runtime import read_model
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.service import CollectorError
from test_nexus_runtime import complete
from test_nexus_runtime import runtime as runtime
from test_runtime_collectors import admin as admin
from test_runtime_scans import CANARY


def get(runtime, **params):
    return runtime.client.get(
        "/api/v1/nexus/runtime/overview",
        params={"collectorId": runtime.collector, **params},
    )


def test_overview_uses_real_verified_scan_counts_and_keeps_details_separate(
    runtime, monkeypatch
):
    scan = complete(runtime, monkeypatch)
    result = get(runtime)
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["schemaVersion"] == "nexus-runtime-overview-v1"
    assert data["aggregationLevel"] == "host_config"
    host = data["hosts"][0]
    assert (
        host["workloadCount"],
        host["runningWorkloadCount"],
        host["imageCount"],
    ) == (1, 1, 1)
    config = host["configs"][0]
    assert (
        config["assessmentState"] == "retained" and config["assessmentReason"] is None
    )
    assert config["scan"]["scanId"] == scan
    assert (
        config["positiveFindingRelationCount"]
        == 1
        == sum(config["severityCounts"].values())
    )
    assert data["bounds"]["observedPositiveFindingRelationCount"] == 1
    assert (
        data["bounds"]["projectedNodeCount"] == 2
        and data["bounds"]["projectedEdgeCount"] == 1
    )
    assert (
        data["semantics"]["overallClean"] is None
        and data["semantics"]["artifactBinding"] == "unavailable"
    )
    assert "findings" not in config and "workloads" not in host
    assert CANARY not in result.text and "leaseToken" not in result.text
    assert result.headers["cache-control"] == "no-store"
    detailed = runtime.client.get(
        "/api/v1/nexus/runtime", params={"collectorId": runtime.collector}
    )
    assert (
        detailed.status_code == 200
        and detailed.json()["schemaVersion"] == "nexus-runtime-facts-v1"
    )
    assert detailed.json()["hosts"][0]["configs"][0]["findings"]


def test_source_budget_is_unknown_and_integrity_failure_does_not_become_partial(
    runtime, monkeypatch
):
    complete(runtime, monkeypatch)
    monkeypatch.setattr(read_model, "MAX_FINDINGS", 0)
    result = get(runtime)
    assert result.status_code == 200, result.text
    data = result.json()
    config = data["hosts"][0]["configs"][0]
    assert (
        config["assessmentState"] == "limited"
        and config["assessmentReason"] == "source_budget"
    )
    assert (
        config["positiveFindingRelationCount"] is None
        and config["severityCounts"] is None
        and config["scan"] is None
    )
    assert data["bounds"]["partialAssessment"] and data["bounds"]["reasons"] == [
        "source_budget"
    ]

    def corrupt(*_args, **_kwargs):
        raise CollectorError(503, "RUNTIME_READ_INTEGRITY_ERROR")

    monkeypatch.setattr(read_model, "completed_scan", corrupt)
    failed = get(runtime)
    assert (
        failed.status_code == 503
        and failed.json()["error"]["code"] == "NEXUS_INTEGRITY_ERROR"
    )


def test_host_only_level_keeps_exact_inventory_without_running_scan_queries(
    runtime, monkeypatch
):
    complete(runtime, monkeypatch)
    monkeypatch.setattr(overview_schemas, "MAX_NODES", 1)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("Host-only overview must not load scan or Finding detail")

    monkeypatch.setattr(read_model, "ranked", forbidden)
    result = get(runtime)
    assert result.status_code == 200, result.text
    data = result.json()
    host = data["hosts"][0]
    assert data["aggregationLevel"] == "host" and host["configs"] == []
    assert (
        host["workloadCount"] == host["runningWorkloadCount"] == host["imageCount"] == 1
    )
    assert (
        host["assessmentReason"] == "detail_budget" and host["limitedConfigCount"] == 1
    )
    assert host["retainedConfigCount"] == 0
    assert (
        data["bounds"]["projectedNodeCount"] == 1
        and data["bounds"]["partialAssessment"]
    )


def test_pins_roles_and_selectors_never_widen_scope(runtime, monkeypatch):
    complete(runtime, monkeypatch)
    result = get(runtime, snapshot=f"{runtime.collector}:{runtime.snapshot}")
    assert result.status_code == 200, result.text
    host = result.json()["hosts"][0]
    assert host["historical"] and host["inventoryFreshness"] == "stale"
    config = host["configs"][0]
    assert config["scan"] is None and config["positiveFindingRelationCount"] is None
    assert config["assessmentReason"] == "historical_inventory"
    for params in (
        {"findingId": str(uuid4())},
        {"view": "overview"},
        {"snapshot": f"{uuid4()}:{runtime.snapshot}"},
    ):
        assert get(runtime, **params).status_code == 400
    assert (
        runtime.client.get(
            "/api/v1/nexus/runtime/overview",
            params=[("collectorId", runtime.collector)] * 2,
        ).status_code
        == 400
    )
    assert (
        runtime.client.get(
            "/api/v1/nexus/runtime/overview", params={"collectorId": str(uuid4())}
        ).status_code
        == 404
    )
    assert isinstance(runtime.client.app, FastAPI)
    runtime.client.app.dependency_overrides[human_actor] = lambda: Actor(
        "service",
        str(uuid4()),
        runtime.admin.organisation_id,
        scopes=("findings:read",),
    )
    try:
        assert get(runtime).status_code == 403
    finally:
        runtime.client.app.dependency_overrides.clear()
