from __future__ import annotations

import copy
from datetime import timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError
from repocheck_api.models import EvidenceObject, NexusCaptureSourcePin
from repocheck_api.nexus import (
    capture_overview,
    capture_schemas,
    capture_sources,
)
from repocheck_api.nexus.history_core import canonical, digest, instant
from sqlalchemy import select
from test_nexus_captures import BASE, completed_runtime, export_fixture
from test_runtime_collectors import admin as admin


def selector(collector, snapshots=None):
    return {
        "kind": "runtime_overview",
        "schemaVersion": "nexus-runtime-overview-selector-v1",
        "collectorIds": [collector],
        "snapshots": [] if snapshots is None else snapshots,
    }


def create(history, selected, *, request_id=None, expected=201):
    response = history.client.post(
        BASE,
        json={
            "schemaVersion": "nexus-capture-request-v1",
            "requestId": request_id or str(uuid4()),
            "sceneType": "runtime_constellation",
            "selector": selected,
        },
    )
    assert response.status_code == expected, response.text
    return response.json()


def test_real_overview_capture_is_frozen_canonical_and_pins_exact_sources(
    client, admin, monkeypatch
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    request = str(uuid4())
    created = create(history, selector(runtime.collector), request_id=request)
    export_fixture("runtime-overview", created)
    manifest = created["manifest"]
    assert manifest["projectionVersion"] == capture_schemas.OVERVIEW_PROJECTION_VERSION
    assert manifest["factsSchemaVersion"] == "nexus-runtime-overview-v1"
    facts = manifest["facts"]
    host = facts["hosts"][0]
    config = host["configs"][0]
    assert (
        config["positiveFindingRelationCount"] == 1
        and config["assessmentState"] == "retained"
    )
    assert (
        config["severityCounts"]
        and "workloads" not in host
        and "findings" not in config
    )
    refs = {(ref["kind"], ref["id"]) for ref in manifest["sourceReferences"]}
    assert refs == {
        ("inventory_snapshot", runtime.snapshot),
        ("scan", config["scan"]["scanId"]),
        ("evidence", config["scan"]["evidenceId"]),
    }
    entities = manifest["projection"]["entities"]
    assert {entity["ref"]["type"] for entity in entities} == {
        "runtime_host",
        "runtime_image",
    }
    assert len(entities) == facts["bounds"]["projectedNodeCount"] == 2
    assert all(
        entity["risk"] is None and entity["riskBand"] is None for entity in entities
    )
    assert created["manifestDigest"] == digest(manifest)
    assert created["scopeDigest"] == digest(
        {
            "organisationId": admin.organisation_id,
            "sceneType": "runtime_constellation",
            "selector": created["selector"],
        }
    )
    with history.sessions() as session:
        pins = session.scalars(select(NexusCaptureSourcePin)).all()
        assert {(pin.source_kind, pin.source_id) for pin in pins} == refs
        evidence = session.get(EvidenceObject, config["scan"]["evidenceId"])
        assert evidence is not None
        for pin in pins:
            if pin.source_kind == "inventory_snapshot":
                assert instant(pin.pin_until) == instant(
                    host["selectedSnapshot"]["receivedAt"]
                ) + timedelta(days=30)
            elif pin.source_kind == "evidence":
                assert instant(pin.pin_until) == instant(
                    evidence.created_at
                ) + timedelta(days=90)

    def no_live_merge(*args, **kwargs):
        raise AssertionError("Frozen captures must not request today's overview")

    monkeypatch.setattr(capture_overview, "overview", no_live_merge)
    assert create(history, selector(runtime.collector), request_id=request) == created
    assert history.client.get(BASE + "/" + created["captureId"]).json() == created
    exported = history.client.get(BASE + "/" + created["captureId"] + "/export")
    assert exported.status_code == 200 and exported.content == canonical(manifest)
    assert exported.headers["cache-control"] == "no-store"


def test_pinned_snapshot_is_explicit_inventory_only_and_different_scope(
    client, admin, monkeypatch
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    current = create(history, selector(runtime.collector))
    pinned = create(
        history,
        selector(
            runtime.collector,
            [{"collectorId": runtime.collector, "snapshotId": runtime.snapshot}],
        ),
    )
    host = pinned["manifest"]["facts"]["hosts"][0]
    assert host["historical"] and host["configs"][0]["scan"] is None
    assert host["configs"][0]["assessmentReason"] == "historical_inventory"
    assert current["scopeDigest"] != pinned["scopeDigest"]
    assert not pinned["manifest"]["coverage"]["complete"]
    assert {ref["kind"] for ref in pinned["manifest"]["sourceReferences"]} == {
        "inventory_snapshot"
    }


def test_selector_canonicalization_and_version_binding_without_old_shape_changes():
    first, second, snapshot = sorted([str(uuid4()), str(uuid4())]) + [str(uuid4())]
    value = {
        "kind": "runtime_overview",
        "schemaVersion": "nexus-runtime-overview-selector-v1",
        "collectorIds": [second, first],
        "snapshots": [
            {"collectorId": second, "snapshotId": snapshot},
            {"collectorId": first, "snapshotId": str(uuid4())},
        ],
    }
    parsed = capture_schemas.RuntimeOverviewSelector.model_validate(value).model_dump(
        mode="json"
    )
    assert parsed["collectorIds"] == [first, second]
    assert [pin["collectorId"] for pin in parsed["snapshots"]] == [first, second]
    for mutation in (
        {"collectorIds": [first, first]},
        {"schemaVersion": "nexus-runtime-overview-selector-v2"},
        {"snapshots": [{"collectorId": str(uuid4()), "snapshotId": snapshot}]},
        {"snapshots": [{"collectorId": first, "snapshotId": snapshot}] * 2},
        {"findingId": str(uuid4())},
    ):
        with pytest.raises(ValidationError):
            capture_schemas.RuntimeOverviewSelector.model_validate(
                {**value, **mutation}
            )
    assert capture_schemas.RuntimeSelector.model_validate(
        {"kind": "runtime", "collectorIds": [first]}
    ).model_dump(mode="json") == {"kind": "runtime", "collectorIds": [first]}


@pytest.mark.parametrize("budget", ["references", "envelope"])
def test_budget_failure_precedes_any_capture_object_write(
    client, admin, monkeypatch, budget
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    puts = history.store.put_calls
    if budget == "references":
        monkeypatch.setattr(capture_sources, "MAX_REFS", 2)
    else:
        monkeypatch.setattr(capture_schemas, "MAX_BYTES", 2048)
    response = create(history, selector(runtime.collector), expected=409)
    assert response["error"]["code"] == "NEXUS_CAPTURE_BUDGET_EXCEEDED"
    assert history.store.put_calls == puts


def test_new_manifest_rejects_wrong_projection_and_never_compares_old_projection(
    client, admin, monkeypatch
):
    from repocheck_api.nexus.history_core import CaptureError, diff

    runtime, history = completed_runtime(client, admin, monkeypatch)
    created = create(history, selector(runtime.collector))
    malformed = copy.deepcopy(created["manifest"])
    malformed["projectionVersion"] = capture_schemas.PROJECTION_VERSION
    with pytest.raises(ValidationError):
        capture_schemas.CaptureManifest.model_validate(malformed)
    other = copy.deepcopy(created["manifest"])
    other["projectionVersion"] = capture_schemas.PROJECTION_VERSION
    with pytest.raises(CaptureError) as error:
        diff(created["manifest"], other)
    assert error.value.code == "NEXUS_CAPTURE_SCOPE_MISMATCH"
    same = diff(created["manifest"], created["manifest"])
    assert not same["entitiesAdded"] and not same["semanticChanges"]
