from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
import test_findings_processing as processing
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Finding,
    NexusCapture,
    NexusCaptureSourcePin,
)
from repocheck_api.nexus import captures
from repocheck_api.nexus.capture_router import capture_actor
from repocheck_api.nexus.history_core import canonical, digest
from sqlalchemy import func, select
from test_runtime_collectors import admin as admin
from test_runtime_scans import CANARY, CONFIG, Runtime
from test_scan_v2_ingest import MemoryEvidenceStore

BASE = "/api/v1/nexus/captures"


class History:
    def __init__(self, client, actor, store=None):
        self.client, self.actor = client, actor
        self.store = MemoryEvidenceStore() if store is None else store
        self.sessions = client.app.state.session_factory
        client.app.state.evidence_store = self.store
        client.app.dependency_overrides[capture_actor] = lambda: self.actor

    def create(self, selector=None, request_id=None, expected=201):
        selector = (
            {"kind": "universe", "projectId": None} if selector is None else selector
        )
        scene = {
            "universe": "security_universe",
            "runtime": "runtime_constellation",
            "runtime_blast": "blast_radius",
            "component_blast": "blast_radius",
            "remediation": "remediation_flow",
            "remediation_baseline": "remediation_flow",
            "learning": "learning_convergence",
        }[selector["kind"]]
        request = {
            "schemaVersion": "nexus-capture-request-v1",
            "requestId": request_id or str(uuid4()),
            "sceneType": scene,
            "selector": selector,
        }
        response = self.client.post(BASE, json=request)
        assert response.status_code == expected, response.text
        return response.json()


@pytest.fixture
def history(client, admin):
    return History(client, admin)


def export_fixture(name, data):
    if os.environ.get("REPOCHECK_WRITE_NEXUS_CAPTURE_FIXTURES") == "1":
        directory = Path(__file__).resolve().parents[3] / ".data/release-trust-checks"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"nexus-capture-{name}-api-fixture.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def completed_runtime(client, admin, monkeypatch):
    runtime = Runtime(client, admin)
    runtime.request()
    lease = runtime.claim()
    response = runtime.upload(lease)
    assert response.status_code == 200, response.text
    processing._complete_accepted_scan(
        runtime.sessions, response.json()["scanId"], runtime.store, monkeypatch
    )
    return runtime, History(client, admin, runtime.store)


def test_real_universe_capture_identity_raw_export_lost_ack_and_no_live_merge(history):
    request = str(uuid4())
    created = history.create(request_id=request)
    export_fixture("universe", created)
    assert created["manifestDigest"] == digest(created["manifest"])
    for key in (
        "captureId",
        "organisationId",
        "sceneType",
        "selector",
        "scopeDigest",
        "captureStartedAt",
        "capturedAt",
        "capturedBy",
    ):
        assert created[key] == created["manifest"][key]
    assert history.create(request_id=request) == created
    response = history.client.get(BASE + "/" + created["captureId"] + "/export")
    assert response.status_code == 200 and response.content == canonical(
        created["manifest"]
    )
    assert (
        "sha256:" + hashlib.sha256(response.content).hexdigest()
        == created["manifestDigest"]
    )
    assert response.headers["cache-control"] == "no-store"
    assert (
        response.headers["content-disposition"]
        == f'attachment; filename="nexus-capture-{created["captureId"]}.json"'
    )
    with history.sessions() as session, session.begin():
        from repocheck_api.models import Organisation

        session.get(
            Organisation, history.actor.organisation_id
        ).name = "Changed after capture"
    detail = history.client.get(BASE + "/" + created["captureId"])
    assert detail.status_code == 200 and detail.json() == created
    assert (
        history.create()["manifest"]["facts"]["organisation"]["name"]
        == "Changed after capture"
    )
    with history.sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "nexus.capture_created")
            )
            == 2
        )


def test_runtime_and_runtime_blast_real_worker_metadata_only_and_collector_identity(
    client, admin, monkeypatch
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    created = history.create({"kind": "runtime", "collectorIds": [runtime.collector]})
    export_fixture("runtime", created)
    manifest = created["manifest"]
    host = manifest["facts"]["hosts"][0]
    assert host["runtimeHostId"] != runtime.collector
    entities = manifest["projection"]["entities"]
    image = next(e for e in entities if e["ref"]["type"] == "runtime_image")
    assert image["ref"]["id"] == runtime.collector + "/" + CONFIG
    assert image["state"] == "complete"
    assert next(e for e in entities if e["ref"]["type"] == "runtime_workload")["ref"][
        "id"
    ].startswith(runtime.collector + "/")
    assert any(e["ref"]["id"] == host["runtimeHostId"] for e in entities)
    assert CANARY not in json.dumps(created) and "attemptNonce" not in json.dumps(
        created
    )
    assert manifest["semantics"]["sourceRawEvidenceAvailability"] == "not_checked"
    finding = host["configs"][0]["findings"][0]["findingId"]
    blast = history.create(
        {
            "kind": "runtime_blast",
            "collectorIds": [runtime.collector],
            "findingId": finding,
        }
    )
    export_fixture("runtime-blast", blast)
    assert (
        blast["sceneType"] == "blast_radius"
        and blast["manifest"]["factsSchemaVersion"] == "nexus-runtime-facts-v1"
    )
    with history.sessions() as session, session.begin():
        session.get(Finding, finding).operational_state = "resolved"
    assert history.client.get(BASE + "/" + created["captureId"]).json() == created


def test_universe_captures_verified_risk_hashes_and_retains_old_context(
    client, admin, monkeypatch
):
    from repocheck_api.risk.core import RiskContextV1
    from repocheck_api.risk.service import evaluate_findings, set_finding_risk_context

    runtime, history = completed_runtime(client, admin, monkeypatch)
    with history.sessions() as session, session.begin():
        finding = session.scalar(
            select(Finding).where(Finding.organisation_id == admin.organisation_id)
        )
        finding_id = finding.id
        evaluate_findings(
            session, organisation_id=admin.organisation_id, finding_ids=[finding_id]
        )
    created = history.create()
    export_fixture("universe", created)
    risk = created["manifest"]["facts"]["risks"][0]
    assert risk["isCurrentAtCapture"] and risk["evaluationDigest"].startswith("sha256:")
    with history.sessions() as session, session.begin():
        updated = set_finding_risk_context(
            session,
            organisation_id=admin.organisation_id,
            finding_id=finding_id,
            context=RiskContextV1(
                known_exploited=True, data_mode="verified", source_digest="b" * 64
            ),
        )
        new_evaluation_id = updated.id
    later = history.create()
    assert later["manifest"]["facts"]["risks"][0]["evaluationId"] == new_evaluation_id
    assert new_evaluation_id != risk["evaluationId"]
    assert later["manifest"]["facts"]["risks"][0]["isCurrentAtCapture"]
    assert history.client.get(BASE + "/" + created["captureId"]).json() == created


def test_component_blast_actual_softwaregraph_and_selected_sbom(client, monkeypatch):
    from repocheck_api.supply_chain import graph
    from test_software_graph import Org, bom

    monkeypatch.setattr(graph, "IMPACT_LIMIT", 1)

    org = Org(client)
    first = org.register(bom([("a", "dependency")], []))
    second = org.register(bom([("b", "dependency")], []))
    component = org.component_id(first["sbomId"], "dependency")
    actor = Actor("user", str(uuid4()), org.org, role="administrator")
    history = History(client, actor)
    selector = {
        "kind": "component_blast",
        "componentId": component,
        "projectId": None,
        "sbomId": first["sbomId"],
        "bomRef": None,
    }
    created = history.create(selector)
    export_fixture("component", created)
    projected = created["manifest"]["projection"]["entities"]
    assert {e["ref"]["id"] for e in projected if e["ref"]["type"] == "sbom"} == {
        first["sbomId"]
    }
    assert second["sbomId"] not in {
        r["id"] for r in created["manifest"]["sourceReferences"]
    }
    assert created["manifest"]["facts"]["impact"]["reachability"] == "not_assessed"
    assert created["manifest"]["facts"]["impact"]["sbomFilter"] == first["sbomId"]
    assert created["manifest"]["facts"]["impact"]["truncated"] is False
    path = history.create({**selector, "bomRef": "a"})
    assert path["manifest"]["facts"]["paths"]["sbomId"] == first["sbomId"]
    assert history.client.get(BASE + "/" + created["captureId"]).json() == created
    history.create({**selector, "bomRef": "other"}, expected=404)


def test_remediation_capture_actual_canonical_attempt_and_decision(client, monkeypatch):
    from test_finding_remediations import Subject

    subject = Subject(client, monkeypatch)
    with subject.sessions() as session, session.begin():
        attempt = subject.create(session)
    actor = Actor("user", subject.analyst, subject.org, role="security_analyst")
    history = History(client, actor, subject.store)
    created = history.create({"kind": "remediation", "findingId": subject.finding})
    export_fixture("remediation", created)
    facts = created["manifest"]["facts"]
    assert facts["schemaVersion"] == "nexus-remediation-facts-v1"
    assert facts["items"][0]["remediationId"] == attempt["remediationId"]
    assert "baselineScanId" not in facts["items"][0]
    assert created["manifest"]["projection"]["relations"]


def test_remediation_baseline_capture_pins_scan_without_changing_legacy_scope(
    client, monkeypatch
):
    from test_finding_remediations import Subject

    subject = Subject(client, monkeypatch)
    with subject.sessions() as session, session.begin():
        attempt = subject.create(session)
    actor = Actor("user", subject.analyst, subject.org, role="security_analyst")
    history = History(client, actor, subject.store)
    legacy = history.create({"kind": "remediation", "findingId": subject.finding})
    capture = history.create(
        {"kind": "remediation_baseline", "findingId": subject.finding}
    )
    export_fixture("remediation-baseline", capture)
    manifest = capture["manifest"]
    assert capture["scopeDigest"] != legacy["scopeDigest"]
    assert manifest["projectionVersion"] == "nexus-remediation-baseline-projection-v1"
    scan_id = attempt["baselineScanId"]
    assert scan_id and manifest["facts"]["items"][0]["baselineScanId"] == scan_id
    assert any(
        ref["kind"] == "scan" and ref["id"] == scan_id
        for ref in manifest["sourceReferences"]
    )
    assert {
        "kind": "uses_baseline",
        "source": {"type": "remediation", "id": attempt["remediationId"]},
        "target": {"type": "scan", "id": scan_id},
    } in manifest["projection"]["relations"]
    retained = client.get(f"{BASE}/{legacy['captureId']}")
    assert retained.status_code == 200, retained.text
    assert retained.json()["manifestDigest"] == legacy["manifestDigest"]
    current = client.get(f"{BASE}/{capture['captureId']}")
    assert current.status_code == 200, current.text
    assert current.json()["manifestDigest"] == capture["manifestDigest"]
    mixed = client.get(
        f"{BASE}/diff",
        params={"baselineId": legacy["captureId"], "targetId": capture["captureId"]},
    )
    assert mixed.status_code == 409, mixed.text


def test_learning_capture_actual_reviewed_lesson_and_unique_version_refs(
    client, monkeypatch
):
    from test_lesson_outcomes import Learning

    subject = Learning(client, monkeypatch)
    actor = Actor("user", subject.repo.analyst, subject.org, role="security_analyst")
    history = History(client, actor, subject.repo.store)
    created = history.create({"kind": "learning", "lessonId": subject.lesson})
    export_fixture("learning", created)
    refs = [e["ref"] for e in created["manifest"]["projection"]["entities"]]
    assert any(ref["type"] == "lesson_version" for ref in refs)
    assert not any(ref["type"] in {"lesson", "agent_run"} for ref in refs)
    assert created["manifest"]["factsSchemaVersion"] == "1"


@pytest.mark.parametrize(
    "target",
    ["manifest", "actor", "time", "payload", "missing_payload", "pin", "source_proof"],
)
def test_metadata_payload_and_source_pin_tamper_fail_closed(
    client, admin, monkeypatch, target
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    created = history.create({"kind": "runtime", "collectorIds": [runtime.collector]})
    with history.sessions() as session, session.begin():
        row = session.get(NexusCapture, created["captureId"])
        if target == "manifest":
            row.manifest_digest = "0" * 64
        elif target == "actor":
            row.captured_by_user_id = str(uuid4())
        elif target == "time":
            row.selector = {"kind": "runtime", "collectorIds": [str(uuid4())]}
        elif target in {"payload", "missing_payload"}:
            evidence = session.get(EvidenceObject, row.payload_evidence_id)
            if target == "payload":
                history.store.objects[evidence.object_key] = b"bad"
            else:
                del history.store.objects[evidence.object_key]
        elif target == "source_proof":
            from repocheck_api.models import Scan

            scan_ref = next(
                r
                for r in created["manifest"]["sourceReferences"]
                if r["kind"] == "scan"
            )
            scan = session.get(Scan, scan_ref["id"])
            proof = copy.deepcopy(scan.provenance_snapshot)
            proof["runtimeBinding"]["jobId"] = str(uuid4())
            scan.provenance_snapshot = proof
        else:
            pin = session.scalar(
                select(NexusCaptureSourcePin).where(
                    NexusCaptureSourcePin.capture_id == row.id
                )
            )
            session.delete(pin)
    response = history.client.get(BASE + "/" + created["captureId"])
    assert response.status_code == 503, response.text
    assert CANARY not in response.text


def test_runtime_capture_survives_wall_clock_moving_backwards(
    client, admin, monkeypatch
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    started = datetime.now(UTC)
    clock = iter((started, started - timedelta(seconds=1)))
    monkeypatch.setattr(captures, "now", lambda: next(clock))

    created = history.create({"kind": "runtime", "collectorIds": [runtime.collector]})

    assert created["captureStartedAt"] == created["capturedAt"]
    assert created["manifest"]["capturedAt"] == created["capturedAt"]


def test_quota_idempotency_authorization_and_no_client_facts(history, monkeypatch):
    request_id = str(uuid4())
    created = history.create(request_id=request_id)
    monkeypatch.setattr(captures, "DAILY_QUOTA", 0)
    assert history.create(request_id=request_id) == created
    history.create(expected=429)
    response = history.client.post(
        BASE,
        json={
            "schemaVersion": "nexus-capture-request-v1",
            "requestId": request_id,
            "sceneType": "security_universe",
            "selector": {"kind": "universe", "projectId": str(uuid4())},
        },
    )
    assert response.status_code == 409
    for extra in ("facts", "projection", "capturedAt", "scene"):
        response = history.client.post(
            BASE,
            json={
                "schemaVersion": "nexus-capture-request-v1",
                "requestId": str(uuid4()),
                "sceneType": "security_universe",
                "selector": {"kind": "universe"},
                extra: {},
            },
        )
        assert response.status_code == 400
    history.actor = replace(history.actor, role="project_owner")
    assert history.client.get(BASE + "/" + created["captureId"]).status_code == 200
    history.create(expected=403)
    history.actor = replace(history.actor, actor_type="service")
    assert history.client.get(BASE).status_code == 403


def test_foreign_scope_cursor_binding_and_monotonic_history_pages(history):
    first = history.create()
    second = history.create()
    page = history.client.get(BASE, params={"limit": 1}).json()
    assert page["items"][0]["captureId"] == second["captureId"] and page["nextCursor"]
    history.create()  # New entries never shift an existing cursor's position.
    next_page = history.client.get(
        BASE, params={"limit": 1, "cursor": page["nextCursor"]}
    )
    assert next_page.status_code == 200, next_page.text
    assert next_page.json()["items"][0]["captureId"] == first["captureId"]
    history.actor = replace(history.actor, organisation_id=str(uuid4()))
    assert history.client.get(BASE + "/" + first["captureId"]).status_code == 404
    assert (
        history.client.get(
            BASE, params={"limit": 1, "cursor": page["nextCursor"]}
        ).status_code
        == 400
    )


def test_failed_blob_write_is_atomic_and_no_sensitive_error_text(history, monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError(CANARY)

    monkeypatch.setattr(history.store, "put_if_absent", unavailable)
    response = history.client.post(
        BASE,
        json={
            "schemaVersion": "nexus-capture-request-v1",
            "requestId": str(uuid4()),
            "sceneType": "security_universe",
            "selector": {"kind": "universe"},
        },
    )
    assert response.status_code == 503 and CANARY not in response.text
    with history.sessions() as session:
        assert session.scalar(select(func.count()).select_from(NexusCapture)) == 0


def test_utc_daily_quota_excludes_future_rows_but_active_quota_includes_them(
    history, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    current = datetime.now(UTC)
    clock = [current + timedelta(days=2)]
    monkeypatch.setattr(captures, "now", lambda: clock[0])
    history.create()
    clock[0] = current
    monkeypatch.setattr(captures, "DAILY_QUOTA", 1)
    history.create()
    monkeypatch.setattr(captures, "DAILY_QUOTA", 32)
    monkeypatch.setattr(captures, "ACTIVE_QUOTA", 2)
    history.create(expected=429)
