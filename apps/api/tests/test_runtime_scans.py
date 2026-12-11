from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import pytest
import test_findings_processing as processing
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    IssuedScanRun,
    RuntimeScanAttempt,
    RuntimeScanJob,
    Scan,
    ScanRunReceipt,
)
from repocheck_api.runtime import read_model
from repocheck_api.runtime.router import human_actor
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)
from repocheck_api.scans.router import scan_actor
from repocheck_api.scans.service_v2 import ingest_scan_v2
from sqlalchemy import CheckConstraint, func, inspect, select, text
from test_runtime_collectors import admin as admin
from test_runtime_inventory import body as inventory_body
from test_runtime_inventory import grant as inventory_grant
from test_runtime_inventory import submit as submit_inventory

CONFIG = "sha256:" + "a" * 64
CANARY = "PRIVATE_IMAGE_ENV_CANARY_NEVER_PUBLIC"


def manifest():
    now = datetime.now(UTC)
    db = {
        "databaseSha256": "sha256:" + "2" * 64,
        "metadataSha256": "sha256:" + "3" * 64,
        "updatedAt": instant_text(now - timedelta(hours=1)),
        "nextUpdate": instant_text(now + timedelta(days=1)),
    }
    return {
        "schemaVersion": "runtime-scan-profile-manifest-v1",
        "profileName": "runtime-vuln-offline-v1",
        "commandTemplateVersion": "trivy-runtime-vuln-v1",
        "scanner": {
            "kind": "trivy",
            "version": "0.75.0",
            "sourceCommit": "591e9799316a602e703f0b484f6c6d7b234ec8f3",
            "archiveSha256": "sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f",
            "binarySha256": "sha256:" + "1" * 64,
        },
        "database": {
            "vulnerability": db,
            "java": {**db, "databaseSha256": "sha256:" + "4" * 64},
        },
        "limits": {
            "timeoutSeconds": 300,
            "maximumReportBytes": 16777216,
            "maximumOutputBytes": 65536,
            "maximumImageBytes": 2147483648,
        },
    }


def report(config=CONFIG):
    raw = json.loads(processing._all_types_report())
    selected = next(
        item
        for item in raw["Results"]
        if item.get("Class") in {"os-pkgs", "lang-pkgs"} and item.get("Vulnerabilities")
    )
    selected["Vulnerabilities"] = selected["Vulnerabilities"][:1]
    raw["Results"] = [selected]
    for item in raw["Results"]:
        for key in ("Secrets", "Misconfigurations", "Licenses"):
            item.pop(key, None)
    raw["ArtifactName"], raw["ArtifactType"] = config, "container_image"
    raw["Metadata"] = {
        "ImageID": config,
        "ImageConfig": {"config": {"Env": ["PRIVATE=" + CANARY]}},
    }
    raw["Trivy"] = {"Version": "0.75.0"}
    return json.dumps(raw).encode()


class Runtime:
    def __init__(self, client, admin, *, profile=None, host="inventory-host"):
        self.client, self.admin = client, admin
        self.sessions = client.app.state.session_factory
        self.store = processing._evidence_store()
        client.app.state.evidence_store = self.store
        self.inventory = inventory_grant(client, admin, host=host)
        now = datetime.now(UTC)
        snapshot = inventory_body(self.inventory, now=now, hostIdentity=host)
        submit_inventory(client, self.inventory, snapshot, now=now)
        self.snapshot = snapshot.snapshotId
        # Follow-up fixture observations can advance sequence at this same
        # instant without depending on a second sample of the host wall clock.
        self.inventory_observed_at = snapshot.observedAt
        if profile is None:
            response = client.post(
                "/api/v1/runtime/scan-profiles",
                json={
                    "schemaVersion": "runtime-scan-profile-approval-v1",
                    "manifest": manifest(),
                },
            )
            assert response.status_code == 201, response.text
            profile = response.json()
        self.profile = profile
        self.collector = self.inventory["collectorId"]
        self.url = f"/api/v1/collectors/{self.collector}"
        response = client.post(
            self.url + "/scan-grants",
            json={
                "schemaVersion": "runtime-scan-grant-request-v1",
                "profileId": profile["profileId"],
            },
        )
        assert response.status_code == 201, response.text
        self.grant = response.json()
        self.headers = {"Authorization": "Bearer " + self.grant["scanCredential"]}

    def request(self):
        response = self.client.post(
            self.url + "/scans",
            json={
                "schemaVersion": "runtime-scan-request-v1",
                "profileId": self.profile["profileId"],
                "snapshotId": self.snapshot,
                "selection": "running",
                "configDigests": [],
            },
        )
        assert response.status_code == 201, response.text
        return response.json()

    def claim(self):
        response = self.client.post(
            self.url + "/scan-jobs/claim",
            json={
                "schemaVersion": "runtime-scan-claim-v1",
                "manifestDigest": self.profile["manifestDigest"],
            },
            headers=self.headers,
        )
        assert response.status_code == 200, response.text
        return response.json()["lease"]

    def issued_at(self, run_id):
        # A simulated zero-duration scan starts at issuance. Reading the host
        # clock again after claim can predate that run when the clock steps back.
        with self.sessions() as session:
            run = session.get(IssuedScanRun, run_id)
            assert run is not None
            return run.issued_at

    def upload_data(self, lease, raw=None):
        raw = report() if raw is None else raw
        now = self.issued_at(lease["runId"])
        execution = {
            "schemaVersion": "runtime-scan-execution-v1",
            "startedAt": instant_text(now),
            "completedAt": instant_text(now),
            "configDigest": CONFIG,
            "profileDigest": self.profile["profileDigest"],
            "manifestDigest": self.profile["manifestDigest"],
            "scannerArtifactDigest": self.profile["manifest"]["scanner"][
                "binarySha256"
            ],
            "reportSha256": hashlib.sha256(raw).hexdigest(),
            "reportSizeBytes": len(raw),
            "outcome": "succeeded",
            "analyzerOutcomes": [
                {"analyzer": "vulnerability_library", "outcome": "complete"},
                {"analyzer": "vulnerability_os", "outcome": "complete"},
            ],
        }
        return {
            "schemaVersion": "runtime-scan-upload-v1",
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "leaseToken": lease["leaseToken"],
            "execution": execution,
        }, raw

    def upload(self, lease, metadata=None, raw=None):
        if metadata is None:
            metadata, raw = self.upload_data(lease, raw)
        return self.client.post(
            self.url + f"/scan-jobs/{lease['job']['jobId']}/report",
            data={"metadata": json.dumps(metadata)},
            files={"report": ("report.json", raw, "application/json")},
            headers=self.headers,
        )


@pytest.fixture
def runtime(client, admin):
    return Runtime(client, admin)


def test_job_reference_returns_only_owned_collector_identity(runtime, monkeypatch):
    job = runtime.request()["items"][0]
    attempt = runtime.claim()
    path = f"/api/v1/runtime/scan-jobs/{job['jobId']}/reference"
    attempt_path = f"/api/v1/runtime/scan-attempts/{attempt['attemptId']}/reference"
    response = runtime.client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "schemaVersion": "runtime-scan-job-reference-v1",
        "organisationId": runtime.admin.organisation_id,
        "collectorId": job["collectorId"],
        "jobId": job["jobId"],
    }
    attempt_response = runtime.client.get(attempt_path)
    assert attempt_response.status_code == 200
    assert attempt_response.headers["cache-control"] == "no-store"
    assert attempt_response.json() == {
        **response.json(),
        "schemaVersion": "runtime-scan-attempt-reference-v1",
        "attemptId": attempt["attemptId"],
    }
    assert runtime.client.get(attempt_path + "?extra=1").status_code == 400
    assert runtime.client.get(path + "?extra=1").status_code == 400
    assert runtime.client.get(path.replace(job["jobId"], "invalid")).status_code == 400
    assert (
        runtime.client.get(path.replace(job["jobId"], str(uuid4()))).status_code == 404
    )
    overrides = runtime.client.app.dependency_overrides
    monkeypatch.setitem(
        overrides,
        human_actor,
        lambda: replace(runtime.admin, organisation_id=str(uuid4())),
    )
    assert runtime.client.get(path).status_code == 404
    assert runtime.client.get(attempt_path).status_code == 404
    monkeypatch.setitem(
        overrides, human_actor, lambda: replace(runtime.admin, actor_type="service")
    )
    assert runtime.client.get(path).status_code == 403
    assert runtime.client.get(attempt_path).status_code == 403


def test_complete_runtime_chain_normal_worker_replay_and_no_private_metadata(
    runtime, monkeypatch
):
    requested = runtime.request()
    assert requested["items"][0]["status"] == "queued"
    job_id = requested["items"][0]["jobId"]
    job_path = runtime.url + f"/scans/{job_id}"
    queued = runtime.client.get(job_path)
    assert queued.status_code == 200
    assert queued.headers["cache-control"] == "no-store"
    snapshot = runtime.client.get(
        runtime.url + f"/inventory/snapshots/{runtime.snapshot}"
    ).json()
    request_observation = {
        "collectorId": runtime.collector,
        "snapshotId": runtime.snapshot,
        "configDigest": CONFIG,
        "manifestDigest": snapshot["snapshot"]["manifestDigest"],
    }
    assert queued.json() == {
        **requested["items"][0],
        "requestObservation": request_observation,
        "attemptHistory": [],
    }
    with runtime.sessions() as session, session.begin():
        job = session.get(RuntimeScanJob, job_id)
        assert job is not None
        job.config_digest = "sha256:" + "b" * 64
    mismatch = runtime.client.get(job_path)
    assert mismatch.status_code == 200
    assert mismatch.json()["requestObservation"] is None
    with runtime.sessions() as session, session.begin():
        job = session.get(RuntimeScanJob, job_id)
        assert job is not None
        job.config_digest = CONFIG
    assert runtime.request()["deduplicatedCount"] == 1
    lease = runtime.claim()
    assert runtime.claim() is None
    metadata, raw = runtime.upload_data(lease)
    response = runtime.upload(lease, metadata, raw)
    assert response.status_code == 200, response.text
    accepted = response.json()
    scan_id = accepted["scanId"]
    with runtime.sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan.target_type == "runtime_image" and scan.target_identity == CONFIG
        assert scan.provenance_snapshot["schemaVersion"] == "runtime-scan-provenance-v1"
        assert (
            scan.provenance_snapshot["runtimeBinding"]["collectorId"]
            == runtime.collector
        )
        verify_scan_provenance(session, scan)
    processing._complete_accepted_scan(
        runtime.sessions, scan_id, runtime.store, monkeypatch
    )
    with runtime.sessions() as session, session.begin():
        attempt = session.get(RuntimeScanAttempt, lease["attemptId"])
        attempt.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    replay = runtime.upload(lease, metadata, raw)
    assert replay.status_code == 200, replay.text
    assert replay.json()["scanId"] == scan_id
    jobs = runtime.client.get(runtime.url + "/scans").json()
    retained = runtime.client.get(job_path)
    assert retained.status_code == 200
    retained_detail = retained.json()
    attempt_history = retained_detail.pop("attemptHistory")
    assert retained_detail == {
        **next(item for item in jobs["items"] if item["jobId"] == job_id),
        "requestObservation": request_observation,
    }
    (attempt_view,) = attempt_history
    assert set(attempt_view) == {
        "attemptId",
        "number",
        "leaseExpiresAt",
        "closedAt",
        "acceptedAt",
    }
    assert attempt_view["attemptId"] == lease["attemptId"]
    assert attempt_view["number"] == 1
    assert attempt_view["acceptedAt"] is not None
    assert attempt_view["closedAt"] is not None
    assert attempt_view["acceptedAt"] <= attempt_view["closedAt"]
    assert retained.json()["scanId"] == scan_id
    assert runtime.client.get(job_path, params={"offset": 1}).status_code == 400
    assert runtime.client.get(runtime.url + f"/scans/{uuid4()}").status_code == 404
    foreign_host = f"/api/v1/collectors/{uuid4()}/scans/{job_id}"
    assert runtime.client.get(foreign_host).status_code == 404
    with monkeypatch.context() as scoped:
        scoped.setitem(
            runtime.client.app.dependency_overrides,
            human_actor,
            lambda: replace(runtime.admin, organisation_id=str(uuid4())),
        )
        assert runtime.client.get(job_path).status_code == 404
    findings = runtime.client.get(runtime.url + "/runtime-findings").json()
    assert jobs["items"][0]["status"] == "completed"
    assert findings["items"]
    assert {item["scanId"] for item in findings["items"]} == {scan_id}
    assert findings["overallClean"] is None
    client = runtime.client
    endpoint = f"/api/v1/scans/{scan_id}"
    monkeypatch.setitem(
        client.app.dependency_overrides, scan_actor, lambda: runtime.admin
    )
    detail = client.get(endpoint)
    assert detail.status_code == 200
    assert detail.json()["runtimeObservation"] == request_observation
    assert detail.json()["runtimeJobId"] == job_id
    scope = detail.json()["runtimeObservation"]
    observation_endpoint = (
        runtime.url + f"/inventory/snapshots/{runtime.snapshot}/scans"
    )
    query = {"configDigest": CONFIG, "manifestDigest": scope["manifestDigest"]}
    observation_scans = client.get(observation_endpoint, params=query)
    assert observation_scans.status_code == 200, observation_scans.text
    checked = observation_scans.json()
    assert {key: checked[key] for key in scope} == scope
    assert checked["offset"] == 0 and checked["nextOffset"] is None
    assert [item["scanId"] for item in checked["items"]] == [scan_id]
    assert (
        client.get(
            observation_endpoint, params={**query, "manifestDigest": CONFIG}
        ).status_code
        == 404
    )
    assert (
        client.get(observation_endpoint, params={**query, "offset": 1}).status_code
        == 400
    )
    with runtime.sessions() as session, session.begin():
        original = session.get(RuntimeScanJob, job_id)
        assert original is not None
        substitute = RuntimeScanJob(
            **{
                column.key: getattr(original, column.key)
                for column in RuntimeScanJob.__table__.columns
                if column.key != "id"
            }
        )
        original.scan_id = None
        session.add(substitute)
    broken = client.get(observation_endpoint, params=query)
    assert broken.status_code == 503
    assert broken.json()["error"]["code"] == "RUNTIME_READ_INTEGRITY_ERROR"
    monkeypatch.setitem(
        client.app.dependency_overrides,
        scan_actor,
        lambda: replace(runtime.admin, role="viewer"),
    )
    viewer = client.get(endpoint).json()
    assert "runtimeObservation" not in viewer
    assert "runtimeJobId" not in viewer
    monkeypatch.setitem(
        client.app.dependency_overrides,
        scan_actor,
        lambda: replace(runtime.admin, organisation_id=str(uuid4())),
    )
    assert client.get(endpoint).status_code == 404
    assert CANARY not in json.dumps(jobs) + json.dumps(findings)
    assert "leaseToken" not in json.dumps(jobs)
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(ScanRunReceipt)) == 1


def test_completed_observation_focus_follows_the_scan_to_a_later_page(
    runtime, monkeypatch
):
    requested = runtime.request()
    first_job_id = requested["items"][0]["jobId"]
    first = runtime.upload(runtime.claim()).json()["scanId"]
    processing._complete_accepted_scan(
        runtime.sessions, first, runtime.store, monkeypatch
    )
    snapshot_path = runtime.url + f"/inventory/snapshots/{runtime.snapshot}"
    snapshot = runtime.client.get(snapshot_path).json()["snapshot"]
    path = snapshot_path + "/scans"
    pins = {"configDigest": CONFIG, "manifestDigest": snapshot["manifestDigest"]}
    assert (
        runtime.client.get(path, params={**pins, "focusScanId": first}).json()["offset"]
        == 0
    )

    # Allow another job in a short fixture without waiting for the dedup window.
    with runtime.sessions() as session, session.begin():
        job = session.get(RuntimeScanJob, first_job_id)
        assert job is not None
        job.created_at -= timedelta(minutes=16)
    assert runtime.request()["deduplicatedCount"] == 0
    uploaded = runtime.upload(runtime.claim())
    assert uploaded.status_code == 200, uploaded.text
    second = uploaded.json()["scanId"]
    assert second != first
    processing._complete_accepted_scan(
        runtime.sessions, second, runtime.store, monkeypatch
    )
    monkeypatch.setattr(read_model, "OBSERVATION_SCAN_PAGE_SIZE", 1)
    ordinary = runtime.client.get(path, params=pins).json()
    assert [item["scanId"] for item in ordinary["items"]] == [second]
    response = runtime.client.get(
        path, params={**pins, "offset": 0, "focusScanId": first}
    )
    assert response.status_code == 200, response.text
    focused = response.json()
    assert focused["focusScanId"] == first and focused["offset"] == 1
    assert [item["scanId"] for item in focused["items"]] == [first]
    assert (
        runtime.client.get(
            path, params={**pins, "focusScanId": str(uuid4())}
        ).status_code
        == 404
    )


def test_two_hosts_same_config_keep_producer_binding_and_one_canonical_finding_set(
    runtime, monkeypatch
):
    runtime.request()
    first = runtime.claim()
    response = runtime.upload(first)
    assert response.status_code == 200, response.text
    processing._complete_accepted_scan(
        runtime.sessions, response.json()["scanId"], runtime.store, monkeypatch
    )
    with runtime.sessions() as session:
        count = session.scalar(select(func.count()).select_from(Finding))
        assert count == 1
    other = Runtime(
        runtime.client, runtime.admin, profile=runtime.profile, host="other-host"
    )
    other.request()
    second = other.claim()
    assert second["job"]["collectorId"] == other.collector
    assert second["runId"] != first["runId"]
    response = other.upload(second)
    assert response.status_code == 200, response.text
    processing._complete_accepted_scan(
        other.sessions, response.json()["scanId"], other.store, monkeypatch
    )
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == count
    assert other.client.get(other.url + "/runtime-findings").json()["items"]


@pytest.mark.parametrize("target", ["config", "nonce", "binary", "producer", "bytes"])
def test_report_forgery_never_creates_scan(runtime, target):
    runtime.request()
    lease = runtime.claim()
    metadata, raw = runtime.upload_data(lease)
    if target == "config":
        raw = report("sha256:" + "b" * 64)
        metadata["execution"]["reportSha256"] = hashlib.sha256(raw).hexdigest()
        metadata["execution"]["reportSizeBytes"] = len(raw)
    elif target == "nonce":
        metadata["attemptNonce"] = str(uuid4())
    elif target == "binary":
        metadata["execution"]["scannerArtifactDigest"] = "sha256:" + "9" * 64
    elif target == "producer":
        metadata["execution"]["producerId"] = str(uuid4())
    else:
        raw += b" "
    response = runtime.upload(lease, metadata, raw)
    assert response.status_code in {400, 409}, response.text
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Scan)) == 0


def test_expired_lease_cannot_renew_upload_or_reuse_attempt(runtime):
    runtime.request()
    lease = runtime.claim()
    with runtime.sessions() as session, session.begin():
        session.get(RuntimeScanAttempt, lease["attemptId"]).lease_expires_at = (
            datetime.now(UTC) - timedelta(seconds=1)
        )
    renew = runtime.client.post(
        runtime.url + f"/scan-jobs/{lease['job']['jobId']}/renew",
        json={
            "schemaVersion": "runtime-scan-renew-v1",
            "attemptId": lease["attemptId"],
            "leaseToken": lease["leaseToken"],
        },
        headers=runtime.headers,
    )
    assert renew.status_code == 409
    assert runtime.upload(lease).status_code == 409
    retried = runtime.claim()
    assert retried["attemptId"] != lease["attemptId"]
    assert retried["runId"] != lease["runId"]
    assert retried["job"]["attempt"] == 2
    history = runtime.client.get(
        runtime.url + f"/scans/{lease['job']['jobId']}"
    ).json()["attemptHistory"]
    assert [(entry["attemptId"], entry["number"]) for entry in history] == [
        (lease["attemptId"], 1),
        (retried["attemptId"], 2),
    ]
    assert history[0]["closedAt"] is not None
    assert history[1]["closedAt"] is None
    assert all(entry["acceptedAt"] is None for entry in history)


def test_cancel_and_independent_grant_revoke_preserve_inventory(runtime):
    requested = runtime.request()["items"][0]
    lease = runtime.claim()
    cancelled = runtime.client.post(
        runtime.url + f"/scans/{requested['jobId']}/cancel",
        json={"schemaVersion": "runtime-scan-cancel-v1"},
    )
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled"
    history = runtime.client.get(runtime.url + f"/scans/{requested['jobId']}").json()[
        "attemptHistory"
    ]
    (attempt_view,) = history
    assert attempt_view["attemptId"] == lease["attemptId"]
    assert attempt_view["closedAt"] is not None and attempt_view["acceptedAt"] is None
    assert runtime.upload(lease).status_code == 409
    revoked = runtime.client.post(
        runtime.url + f"/scan-grants/{runtime.grant['grantId']}/revoke",
        json={"schemaVersion": "runtime-scan-grant-revoke-v1"},
    )
    assert revoked.status_code == 200 and revoked.json()["active"] is False
    assert "scanCredential" not in json.dumps(
        runtime.client.get(runtime.url + "/scan-grants").json()
    )
    assert runtime.client.get(runtime.url + "/inventory").json()["freshness"] == "fresh"


def test_old_credentials_and_foreign_host_never_gain_runtime_authority(runtime):
    path = runtime.url + "/scan-jobs/claim"
    body = {
        "schemaVersion": "runtime-scan-claim-v1",
        "manifestDigest": runtime.profile["manifestDigest"],
    }
    assert (
        runtime.client.post(
            path,
            json=body,
            headers={"Authorization": "Bearer " + runtime.inventory["credential"]},
        ).status_code
        == 401
    )
    assert (
        runtime.client.get("/api/v1/policies", headers=runtime.headers).status_code
        == 401
    )
    assert (
        runtime.client.post(
            f"/api/v1/collectors/{uuid4()}/scan-jobs/claim",
            json=body,
            headers=runtime.headers,
        ).status_code
        == 403
    )


def test_generic_ingest_has_no_runtime_authority(runtime):
    runtime.request()
    lease = runtime.claim()
    metadata, raw = runtime.upload_data(lease)
    from repocheck_api.scans import ScanError
    from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2

    execution = metadata["execution"]
    envelope = IngestEnvelopeV2.model_validate(
        {
            "schemaVersion": "2",
            "scanRunId": lease["runId"],
            "receiptId": lease["receiptId"],
            "source": {
                "kind": "trivy",
                "version": "0.75.0",
                "adapterHint": "trivy-json",
            },
            "subject": {
                "type": "runtime_image",
                "artifactDigest": CONFIG,
                "runtimeHostId": str(uuid4()),
            },
            "execution": {
                "environment": "production",
                "startedAt": execution["startedAt"],
                "completedAt": execution["completedAt"],
            },
            "report": {
                "format": "trivy-json",
                "sha256": execution["reportSha256"],
                "size": len(raw),
            },
        }
    )
    actor = Actor(
        "service",
        runtime.collector,
        runtime.admin.organisation_id,
        scopes=("scans:ingest",),
    )
    with runtime.sessions() as session, pytest.raises(ScanError) as error:
        ingest_scan_v2(
            session,
            actor,
            envelope,
            BytesIO(raw),
            idempotency_key="generic-forged",
            store_factory=lambda: runtime.store,
        )
    assert error.value.status_code == 403


def test_retained_runtime_binding_tamper_fails_worker_verification(
    runtime, monkeypatch
):
    runtime.request()
    lease = runtime.claim()
    result = runtime.upload(lease)
    assert result.status_code == 200, result.text
    with runtime.sessions() as session, session.begin():
        attempt = session.get(RuntimeScanAttempt, lease["attemptId"])
        attempt.binding = {**attempt.binding, "collectorId": str(uuid4())}
    with runtime.sessions() as session, pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(session, session.get(Scan, result.json()["scanId"]))
    monkeypatch.setitem(
        runtime.client.app.dependency_overrides, scan_actor, lambda: runtime.admin
    )
    detail = runtime.client.get(f"/api/v1/scans/{result.json()['scanId']}")
    assert detail.status_code == 200
    assert "runtimeObservation" not in detail.json()
    assert "runtimeJobId" not in detail.json()


def test_0032_upgrade_parity_and_downgrade_guard(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'runtime-scans.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0031")
    previous = build_engine(url)
    org, profile = str(uuid4()), str(uuid4())
    snapshot_bytes = '{"subjectType":"image","legacy":"canonical bytes preserved"}'
    with previous.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id,name,slug,mode) VALUES (:id,'legacy','legacy','real')"
            ),
            {"id": org},
        )
        connection.execute(
            text(
                "INSERT INTO scan_profiles (id,organisation_id,profile_key,profile_version,profile_digest,profile_snapshot,created_by_actor_type,created_by_actor_id) VALUES (:id,:org,'legacy',1,:digest,:snapshot,'service',:actor)"
            ),
            {
                "id": profile,
                "org": org,
                "digest": "a" * 64,
                "snapshot": snapshot_bytes,
                "actor": str(uuid4()),
            },
        )
    previous.dispose()
    command.upgrade(config, "head")
    engine = build_engine(url)
    inspector = inspect(engine)
    with engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT profile_snapshot FROM scan_profiles WHERE id=:id"),
                {"id": profile},
            )
            == snapshot_bytes
        )
    for name in (
        "runtime_scan_profiles",
        "runtime_scan_grants",
        "runtime_scan_jobs",
        "runtime_scan_attempts",
        "scan_profile_trust",
        "immutable_target_run_counters",
        "immutable_target_digest_run_counters",
        "issued_scan_runs",
    ):
        table = Base.metadata.tables[name]
        assert {column["name"] for column in inspector.get_columns(name)} == set(
            table.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
    engine.dispose()
    command.downgrade(config, "20261107_0031")
    command.upgrade(config, "head")
