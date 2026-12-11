"""Fixture-signed protocol checks only; not Linux/gVisor qualification."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from repocheck_api.agent_lab import core
from repocheck_api.agent_lab import execution_qualification as qualification
from repocheck_api.agent_lab.router import lab_actor
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import LabExecutionRun, Organisation
from sqlalchemy import func, select
from test_agent_lab_challenges import admin as admin
from test_agent_lab_challenges import lab as lab
from test_agent_lab_challenges import register
from test_lab_execution_core import manifest

BASE = "/api/v1/lab"


class Fixture:
    def __init__(self, lab, monkeypatch, *, dispatch=True):
        self.client, self.actor, self.store = lab
        self.sessions = self.client.app.state.session_factory
        self.challenge = register(lab)
        self.client.app.state.settings = replace(
            self.client.app.state.settings, lab_execution_enabled=dispatch
        )
        response = self.client.post(
            BASE + "/execution-profiles",
            json={
                "schemaVersion": "lab-execution-profile-register-v1",
                "manifest": manifest(),
            },
        )
        assert response.status_code == 201, response.text
        self.profile = response.json()
        self.key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("05" * 32))
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        monkeypatch.setattr(
            qualification,
            "load_trusted_keys",
            lambda settings: {"test-only": self.public},
        )
        raw = b'{"schemaVersion":"fixture-protocol-only","nativeQualification":false}'
        with self.sessions() as session, session.begin():
            evidence, _ = ingest_evidence(
                session,
                self.store,
                self.actor,
                BytesIO(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                content_type="application/json",
                evidence_class="provenance",
            )
            ref = {
                "evidenceId": evidence.id,
                "sha256": "sha256:" + evidence.sha256,
                "sizeBytes": evidence.size_bytes,
            }
        now = datetime.now(UTC)
        self.payload = {
            "schemaVersion": "lab-native-qualification-v1",
            "qualificationId": str(uuid4()),
            "organisationId": self.actor.organisation_id,
            "manifestDigest": self.profile["manifestDigest"],
            "profileDigest": self.profile["profileDigest"],
            "isolationProfile": "docker-runsc-separated-v1",
            "platform": "linux-amd64",
            "executedAt": instant_text(now - timedelta(seconds=1)),
            "expiresAt": instant_text(now + timedelta(days=1)),
            "evidenceReferences": [ref],
            "checks": {
                key: True
                for key in (
                    "realExecutor",
                    "runscBothContainers",
                    "separateEvaluator",
                    "noNetwork",
                    "noHostMounts",
                    "nonRoot",
                    "readOnlyRoot",
                    "resourceLimits",
                    "fixedLoopbackRelay",
                    "maliciousCandidate",
                    "cancellation",
                    "cleanup",
                    "hostCrashBounded",
                    "independentScoring",
                )
            },
        }
        for key in (
            "executorArtifactDigest",
            "relayArtifactDigest",
            "evaluatorArtifactDigest",
            "isolationEnvironmentDigest",
        ):
            self.payload[key] = manifest()[key]
        self.envelope = self.signed(self.payload)
        response = self.client.post(
            BASE + "/execution-qualifications",
            json={
                "schemaVersion": "lab-execution-qualification-import-v1",
                "envelope": self.envelope,
            },
        )
        assert response.status_code == 201, response.text
        self.qualification = response.json()["qualification"]
        self.token = response.json()["executorCredential"]
        self.headers = {"Authorization": "Bearer " + self.token}

    def signed(self, payload):
        signature = (
            base64.urlsafe_b64encode(
                self.key.sign(qualification.signing_bytes(payload))
            )
            .decode()
            .rstrip("=")
        )
        return {
            "schemaVersion": "lab-qualification-envelope-v1",
            "keyId": "test-only",
            "algorithm": "ed25519",
            "payload": payload,
            "signature": signature,
        }

    def submit(self, *, request_id=None, content='print("CANDIDATE_NOT_PUBLIC")\n'):
        body = {
            "schemaVersion": "lab-run-request-v1",
            "requestId": request_id or str(uuid4()),
            "challengeVersionId": self.challenge["challengeVersionId"],
            "profileId": self.profile["profileId"],
            "candidate": {"path": "app.py", "contentUTF8": content},
        }
        return self.client.post(BASE + "/runs", json=body), body

    def claim(self):
        response = self.client.post(
            BASE + "/executor/claim",
            json={
                "schemaVersion": "lab-executor-claim-v1",
                "profileId": self.profile["profileId"],
                "manifestDigest": self.profile["manifestDigest"],
            },
            headers=self.headers,
        )
        assert response.status_code == 200, response.text
        return response.json()["lease"]

    def report_body(self, lease, *, observations=None):
        run = lease["run"]
        # This synthetic execution completes at its admitted attempt start.
        started_at = run["startedAt"]
        execution = {
            "schemaVersion": "lab-execution-receipt-v1",
            "runId": run["runId"],
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "challengeVersionId": run["challengeVersionId"],
            "challengeManifestDigest": run["challengeManifestDigest"],
            "candidateDigest": run["candidate"]["candidateDigest"],
            "profileDigest": run["profileDigest"],
            "manifestDigest": run["manifestDigest"],
            "qualificationId": self.qualification["qualificationId"],
            "startedAt": started_at,
            "completedAt": started_at,
            "outcome": "completed",
            "observations": observations
            if observations is not None
            else [
                {"caseId": case, "outcome": "pass"}
                for case in sorted(core.FUNCTIONAL_CASES + core.SECURITY_CASES)
            ],
        }
        return {
            "schemaVersion": "lab-executor-report-v1",
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "leaseToken": lease["leaseToken"],
            "execution": execution,
        }

    def report(self, lease, body=None):
        return self.client.post(
            BASE + "/executor/runs/" + lease["run"]["runId"] + "/report",
            json=body or self.report_body(lease),
            headers=self.headers,
        )

    def revoke(self):
        return self.client.post(
            BASE
            + "/execution-qualifications/"
            + self.qualification["qualificationId"]
            + "/revoke",
            json={"schemaVersion": "lab-execution-qualification-revoke-v1"},
        )


@pytest.fixture
def execution(lab, monkeypatch):
    return Fixture(lab, monkeypatch)


def test_submit_read_metadata_and_lost_request_ack(execution):
    response, body = execution.submit()
    assert response.status_code == 201, response.text
    value = response.json()
    assert value["status"] == "queued" and value["mode"] == "provided_candidate"
    assert "CANDIDATE_NOT_PUBLIC" not in json.dumps(value)
    assert execution.client.post(BASE + "/runs", json=body).json() == value
    changed = {**body, "candidate": {"path": "app.py", "contentUTF8": "different"}}
    assert execution.client.post(BASE + "/runs", json=changed).status_code == 409
    listed = execution.client.get(BASE + "/runs").json()
    assert listed["items"] == [value]
    assert execution.client.get(BASE + "/runs/" + value["runId"]).json() == value


def test_authoritative_disabled_admission_before_storage(lab, monkeypatch):
    execution = Fixture(lab, monkeypatch, dispatch=False)
    assert execution.profile["executionStatus"] == "disabled"
    before = execution.store.put_calls
    response, _ = execution.submit()
    assert (
        response.status_code == 409
        and response.json()["error"]["code"] == "LAB_EXECUTOR_UNQUALIFIED"
    )
    assert execution.store.put_calls == before
    with execution.sessions() as session:
        assert session.scalar(select(func.count()).select_from(LabExecutionRun)) == 0


def test_roles_tenant_and_machine_scope(execution):
    response, _ = execution.submit()
    identifier = response.json()["runId"]
    execution.client.app.dependency_overrides[lab_actor] = lambda: replace(
        execution.actor, role="project_owner"
    )
    assert execution.submit()[0].status_code == 403
    assert execution.client.get(BASE + "/runs/" + identifier).status_code == 200
    assert (
        execution.client.post(
            BASE + "/runs/" + identifier + "/cancel",
            json={"schemaVersion": "lab-run-cancel-v1"},
        ).status_code
        == 403
    )
    foreign = str(uuid4())
    with execution.sessions() as session, session.begin():
        session.add(
            Organisation(id=foreign, slug="lab-other-" + uuid4().hex, name="Other")
        )
    execution.client.app.dependency_overrides[lab_actor] = lambda: replace(
        execution.actor, organisation_id=foreign
    )
    assert execution.client.get(BASE + "/runs/" + identifier).status_code == 404
    execution.client.app.dependency_overrides.pop(lab_actor)
    assert execution.client.get(
        BASE + "/runs", headers=execution.headers
    ).status_code in {401, 403}
    assert (
        execution.client.get("/api/v1/me", headers=execution.headers).status_code == 401
    )


def test_daily_and_active_quota_replay_before_quota(execution):
    first, body = execution.submit()
    assert first.status_code == 201
    for _ in range(31):
        assert execution.submit()[0].status_code == 201
    assert execution.submit()[0].status_code == 409
    assert execution.client.post(BASE + "/runs", json=body).json() == first.json()


def test_candidate_strict_budget_and_no_arbitrary_output_path(execution):
    for candidate in (
        {"path": "evil.py", "contentUTF8": "x"},
        {"path": "app.py", "contentUTF8": "é" * 131073},
        {"path": "app.py", "contentUTF8": "x", "score": 100},
    ):
        response, body = execution.submit()
        assert response.status_code == 201
        body["requestId"] = str(uuid4())
        body["candidate"] = candidate
        assert execution.client.post(BASE + "/runs", json=body).status_code == 400
    assert (
        execution.client.post(
            BASE + "/runs",
            content=b"x" * 2097153,
            headers={"Content-Type": "application/json"},
        ).status_code
        == 413
    )
