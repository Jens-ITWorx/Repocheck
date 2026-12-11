"""Fixture-qualified protocol tests; no native runner or production issuer is used."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from uuid import uuid4

import pytest
import test_findings_processing as processing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import SecretStr
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.external_assessment import qualification, schemas
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.models import (
    ExternalAssessmentAttempt,
    Finding,
    Scan,
)
from sqlalchemy import func, select
from test_runtime_collectors import admin as admin
from test_runtime_scans import manifest as runtime_manifest

BASE = "/api/v1/external-assessments"
MACHINE = "/api/v1/external-assessment-executor"
CANARY = "EXTERNAL_RAW_SECRET_CANARY_DO_NOT_EXPORT"


def manifest():
    value = runtime_manifest()
    value.update(
        schemaVersion="assessment-executor-manifest-v1",
        profileName="external-quick-offline-v1",
        commandTemplateVersion="trivy-assessment-quick-v1",
        imageReference="example.invalid/assessment@sha256:" + "a" * 64,
        executorArtifactDigest="sha256:" + "b" * 64,
        isolationEnvironmentDigest="sha256:" + "c" * 64,
        isolationProfile="docker-rootless-isolated-v1",
    )
    value["limits"].pop("maximumImageBytes")
    value["limits"].update(
        maximumArchiveBytes=67108864,
        maximumSourceBytes=268435456,
        maximumFileBytes=16777216,
        maximumFiles=20000,
        maximumDepth=32,
        maximumPathBytes=512,
    )
    return value


class Fixture:
    def __init__(self, client, admin, monkeypatch, *, dispatch=True):
        self.client, self.admin = client, admin
        self.sessions = client.app.state.session_factory
        client.app.dependency_overrides[policy_actor] = lambda: admin
        self.store = processing._evidence_store()
        client.app.state.evidence_store = self.store
        client.app.state.settings = replace(
            client.app.state.settings,
            external_assessment_dispatch_enabled=dispatch,
            scan_secret_hmac_key_hex=SecretStr("ab" * 32),
            scan_secret_hmac_key_id="external-fixture",
        )
        # A deterministic private test key is trusted ONLY through this fixture
        # substitution. It is neither a deployment key nor native qualification.
        self.key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("01" * 32))
        public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        monkeypatch.setattr(
            qualification, "load_trusted_keys", lambda _settings: {"test-only": public}
        )
        response = client.post(
            BASE + "/profiles",
            json={
                "schemaVersion": "assessment-profile-approval-v1",
                "manifest": manifest(),
            },
        )
        assert response.status_code == 201, response.text
        self.profile = response.json()
        raw = b'{"schemaVersion":"fixture-proof-only","nativeQualification":false}'
        with self.sessions() as session, session.begin():
            evidence, _ = ingest_evidence(
                session,
                self.store,
                admin,
                BytesIO(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                content_type="application/json",
                evidence_class="provenance",
            )
            reference = {
                "evidenceId": evidence.id,
                "sha256": "sha256:" + evidence.sha256,
                "sizeBytes": evidence.size_bytes,
            }
        now = datetime.now(UTC)
        payload = {
            "schemaVersion": "assessment-native-qualification-v1",
            "qualificationId": str(uuid4()),
            "organisationId": admin.organisation_id,
            "manifestDigest": self.profile["manifestDigest"],
            "profileDigest": self.profile["profileDigest"],
            "executorArtifactDigest": manifest()["executorArtifactDigest"],
            "isolationProfile": "docker-rootless-isolated-v1",
            "platform": "linux-amd64",
            "executedAt": instant_text(now - timedelta(seconds=1)),
            "expiresAt": instant_text(now + timedelta(days=1)),
            "evidenceReferences": [reference],
            "checks": {key: True for key in schemas.Checks.model_fields},
        }
        signature = (
            base64.urlsafe_b64encode(
                self.key.sign(qualification.signing_bytes(payload))
            )
            .decode()
            .rstrip("=")
        )
        self.envelope = {
            "schemaVersion": "assessment-qualification-envelope-v1",
            "keyId": "test-only",
            "algorithm": "ed25519",
            "payload": payload,
            "signature": signature,
        }
        response = client.post(
            BASE + "/qualifications",
            json={
                "schemaVersion": "assessment-qualification-import-v1",
                "envelope": self.envelope,
            },
        )
        assert response.status_code == 201, response.text
        self.qualification = response.json()
        self.headers = {
            "Authorization": "Bearer " + response.json()["executorCredential"]
        }

    def job(self, key=None):
        response = self.client.post(
            BASE,
            json={
                "schemaVersion": "external-assessment-request-v1",
                "repositoryUrl": "https://github.com/example/project",
                "requestedRef": None,
                "profileId": self.profile["profileId"],
            },
            headers={"Idempotency-Key": key or str(uuid4())},
        )
        assert response.status_code == 201, response.text
        return response.json()

    def post(self, path, body):
        return self.client.post(MACHINE + path, json=body, headers=self.headers)

    def claim(self):
        response = self.post(
            "/claim",
            {
                "schemaVersion": "assessment-claim-v1",
                "manifestDigest": self.profile["manifestDigest"],
            },
        )
        assert response.status_code == 200, response.text
        return response.json()["lease"]

    def source(self, lease):
        tree = {
            "schemaVersion": "assessment-tree-v1",
            "files": [
                {
                    "path": "package-lock.json",
                    "bytes": 2,
                    "sha256": "sha256:" + hashlib.sha256(b"{}").hexdigest(),
                }
            ],
            "fileCount": 1,
            "totalBytes": 2,
        }
        tree["treeDigest"] = "sha256:" + digest(tree)
        fetch = {
            "schemaVersion": "github-public-fetch-v1",
            "repository": {
                "repositoryId": 1,
                "canonicalUrl": "https://github.com/example/project",
                "owner": "example",
                "name": "project",
            },
            "requestedRef": None,
            "resolvedSha": "a" * 40,
            "archive": {"sha256": "sha256:" + "d" * 64, "bytes": 128},
            "providerBinding": "github-api-commit-and-codeload-v1",
            "sourceBinding": "provider_asserted",
        }
        return {
            "schemaVersion": "assessment-source-binding-v1",
            "attemptId": lease["attemptId"],
            "leaseToken": lease["leaseToken"],
            "fetchManifest": fetch,
            "treeManifest": tree,
        }

    def resolve(self, lease, body=None):
        response = self.post(
            "/jobs/" + lease["job"]["jobId"] + "/resolve", body or self.source(lease)
        )
        assert response.status_code == 200, response.text
        return response.json()

    def upload(self, lease, bound, *, empty=False, metadata_change=None):
        parsed = json.loads(processing._all_types_report())
        parsed["ArtifactType"] = "filesystem"
        parsed["ArtifactName"] = "."
        parsed["Trivy"] = {"Version": "0.75.0"}
        # Preserve ordinary vulnerability/misconfiguration/secret inputs so the
        # normal projection and worker paths are exercised, not fabricated DTOs.
        if empty:
            parsed["Results"] = []
        else:
            for result in parsed["Results"]:
                result.pop("Licenses", None)
                for secret in result.get("Secrets", []):
                    secret["Match"] = CANARY
                    secret["Code"] = {
                        "Lines": [{"Number": 1, "Content": CANARY, "IsCause": True}]
                    }
        raw = json.dumps(parsed).encode()
        now = datetime.now(UTC)
        execution = {
            "schemaVersion": "assessment-scan-execution-v1",
            "startedAt": instant_text(now),
            "completedAt": instant_text(now),
            "subjectDigest": bound["subjectDigest"],
            "sourceBindingDigest": bound["sourceBindingDigest"],
            "profileDigest": self.profile["profileDigest"],
            "manifestDigest": self.profile["manifestDigest"],
            "scannerArtifactDigest": self.profile["manifest"]["scanner"][
                "binarySha256"
            ],
            "reportSha256": hashlib.sha256(raw).hexdigest(),
            "reportSizeBytes": len(raw),
            "outcome": "succeeded",
            "analyzerOutcomes": [
                {"analyzer": a, "outcome": "complete"} for a in schemas.ANALYZERS
            ],
        }
        metadata = {
            "schemaVersion": "assessment-upload-v1",
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "leaseToken": lease["leaseToken"],
            "execution": execution,
        }
        if metadata_change:
            metadata_change(metadata)
        response = self.client.post(
            MACHINE + "/jobs/" + lease["job"]["jobId"] + "/report",
            headers=self.headers,
            data={"metadata": json.dumps(metadata)},
            files={"report": ("report.json", raw, "application/json")},
        )
        return response, metadata, raw


@pytest.fixture
def assessment(client, admin, monkeypatch):
    return Fixture(client, admin, monkeypatch)


def test_qualified_source_to_normal_worker_retained_binding_and_redaction(
    assessment, monkeypatch
):
    requested = assessment.job()
    lease = assessment.claim()
    assert lease["job"]["jobId"] == requested["jobId"]
    assert assessment.claim() is None
    bound = assessment.resolve(lease)
    assert bound == assessment.resolve(lease)
    response, _, _ = assessment.upload(lease, bound)
    assert response.status_code == 200, response.text
    scan_id = response.json()["scanId"]
    processing._complete_accepted_scan(
        assessment.sessions, scan_id, assessment.store, monkeypatch
    )
    detail = assessment.client.get(BASE + "/" + requested["jobId"]).json()
    assert (
        detail["status"] == "completed"
        and detail["sourceBinding"] == "provider_asserted"
    )
    findings = assessment.client.get(
        BASE + "/" + requested["jobId"] + "/findings"
    ).json()
    assert findings["items"] and findings["overallClean"] is None
    assert CANARY not in json.dumps(detail) + json.dumps(findings)
    with assessment.sessions() as session:
        scan = session.get(Scan, scan_id)
        assert (
            scan.target_type == "assessment_source"
            and scan.provenance_snapshot["schemaVersion"]
            == "assessment-scan-provenance-v1"
        )
        assert scan.provenance_snapshot["run"]["repositoryId"] is None
        assert (
            scan.provenance_snapshot["assessmentBinding"]["qualificationId"]
            == assessment.qualification["qualificationId"]
        )
        assert session.scalar(select(func.count()).select_from(Finding)) > 0


def test_default_dispatch_disabled_cannot_claim_even_fixture_signed(
    client, admin, monkeypatch
):
    f = Fixture(client, admin, monkeypatch, dispatch=False)
    assert f.qualification["active"] is False
    assert isinstance(f.qualification["executorCredential"], str)
    listed = client.get(BASE + "/qualifications").json()["items"]
    assert listed[0]["active"] is False
    profiles = client.get(BASE + "/profiles").json()["items"]
    assert profiles[0]["executionStatus"] == "unqualified"
    replay = client.post(
        BASE + "/qualifications",
        json={
            "schemaVersion": "assessment-qualification-import-v1",
            "envelope": f.envelope,
        },
    )
    assert replay.status_code == 201, replay.text
    assert replay.json()["qualificationId"] == f.qualification["qualificationId"]
    assert (
        replay.json()["active"] is False and replay.json()["executorCredential"] is None
    )
    job = f.job()
    assert (
        job["status"] == "blocked"
        and job["errorCode"] == "EXTERNAL_EXECUTOR_UNQUALIFIED"
    )
    assert (
        f.post(
            "/claim",
            {
                "schemaVersion": "assessment-claim-v1",
                "manifestDigest": f.profile["manifestDigest"],
            },
        ).status_code
        == 409
    )


def test_untrusted_issuer_and_tampered_signed_payload_cannot_qualify(
    assessment, monkeypatch
):
    envelope = json.loads(json.dumps(assessment.envelope))
    envelope["payload"]["qualificationId"] = str(uuid4())
    response = assessment.client.post(
        BASE + "/qualifications",
        json={
            "schemaVersion": "assessment-qualification-import-v1",
            "envelope": envelope,
        },
    )
    assert response.status_code == 409
    monkeypatch.setattr(qualification, "load_trusted_keys", lambda _settings: {})
    assert (
        assessment.post(
            "/claim",
            {
                "schemaVersion": "assessment-claim-v1",
                "manifestDigest": assessment.profile["manifestDigest"],
            },
        ).status_code
        == 409
    )


def test_empty_result_is_completed_but_coverage_unproven(assessment, monkeypatch):
    job = assessment.job()
    lease = assessment.claim()
    bound = assessment.resolve(lease)
    response, _, _ = assessment.upload(lease, bound, empty=True)
    assert response.status_code == 200, response.text
    processing._complete_accepted_scan(
        assessment.sessions, response.json()["scanId"], assessment.store, monkeypatch
    )
    assert (
        assessment.client.get(BASE + "/" + job["jobId"]).json()["status"] == "completed"
    )
    assert (
        assessment.client.get(BASE + "/" + job["jobId"] + "/findings").json()["items"]
        == []
    )
    with assessment.sessions() as session:
        proof = session.get(Scan, response.json()["scanId"]).provenance_snapshot[
            "coverageProof"
        ]
        assert "complete_candidate" not in json.dumps(proof)


def test_acceptance_replay_after_lease_expiry_and_changed_report_rejected(assessment):
    job = assessment.job()
    lease = assessment.claim()
    bound = assessment.resolve(lease)
    response, metadata, raw = assessment.upload(lease, bound)
    assert response.status_code == 200, response.text
    with assessment.sessions() as session, session.begin():
        session.get(ExternalAssessmentAttempt, lease["attemptId"]).lease_expires_at = (
            datetime.now(UTC) - timedelta(seconds=1)
        )
    replay = assessment.client.post(
        MACHINE + "/jobs/" + job["jobId"] + "/report",
        headers=assessment.headers,
        data={"metadata": json.dumps(metadata)},
        files={"report": ("report.json", raw, "application/json")},
    )
    assert (
        replay.status_code == 200
        and replay.json()["scanId"] == response.json()["scanId"]
    )
    changed = assessment.client.post(
        MACHINE + "/jobs/" + job["jobId"] + "/report",
        headers=assessment.headers,
        data={"metadata": json.dumps(metadata)},
        files={"report": ("report.json", raw + b" ", "application/json")},
    )
    assert changed.status_code == 409


def test_cancel_revocation_retry_and_no_generic_api_authority(assessment):
    job = assessment.job()
    lease = assessment.claim()
    cancelled = assessment.client.post(
        BASE + "/" + job["jobId"] + "/cancel",
        json={"schemaVersion": "external-assessment-cancel-v1"},
    )
    assert cancelled.status_code == 200
    assert (
        assessment.post(
            "/jobs/" + job["jobId"] + "/resolve", assessment.source(lease)
        ).status_code
        == 409
    )
    assert (
        assessment.client.post(
            BASE + "/" + job["jobId"] + "/retry",
            json={"schemaVersion": "external-assessment-retry-v1"},
        ).status_code
        == 409
    )
    assert (
        assessment.client.get("/api/v1/me", headers=assessment.headers).status_code
        == 401
    )
    assessment.client.post(
        BASE
        + "/qualifications/"
        + assessment.qualification["qualificationId"]
        + "/revoke",
        json={"schemaVersion": "assessment-revoke-v1"},
    )
    assert (
        assessment.post(
            "/claim",
            {
                "schemaVersion": "assessment-claim-v1",
                "manifestDigest": assessment.profile["manifestDigest"],
            },
        ).status_code
        == 401
    )


def test_source_identity_and_tree_hash_are_bound_before_run(assessment):
    assessment.job()
    lease = assessment.claim()
    body = assessment.source(lease)
    body["treeManifest"]["treeDigest"] = "sha256:" + "f" * 64
    assert (
        assessment.post("/jobs/" + lease["job"]["jobId"] + "/resolve", body).status_code
        == 400
    )
    body = assessment.source(lease)
    body["fetchManifest"]["repository"]["repositoryId"] = 2
    first = assessment.resolve(lease, body)
    body["fetchManifest"]["repository"]["repositoryId"] = 3
    assert (
        assessment.post("/jobs/" + lease["job"]["jobId"] + "/resolve", body).status_code
        == 409
    )
    response, _, _ = assessment.upload(
        lease,
        first,
        metadata_change=lambda m: m["execution"].update(
            subjectDigest="sha256:" + "0" * 64
        ),
    )
    assert response.status_code == 409


def test_public_request_idempotency_and_readonly_role(assessment):
    first = assessment.job("same-request-123")
    assert assessment.job("same-request-123")["jobId"] == first["jobId"]
    assessment.client.app.dependency_overrides[policy_actor] = lambda: replace(
        assessment.admin, role="project_owner"
    )
    assert assessment.client.get(BASE).status_code == 200
    assert (
        assessment.client.post(
            BASE,
            json={
                "schemaVersion": "external-assessment-request-v1",
                "repositoryUrl": "https://github.com/example/project",
                "requestedRef": None,
                "profileId": assessment.profile["profileId"],
            },
        ).status_code
        == 403
    )


def test_expired_attempt_cannot_renew_and_retry_gets_new_nonce(assessment):
    job = assessment.job()
    first = assessment.claim()
    with assessment.sessions() as session, session.begin():
        session.get(ExternalAssessmentAttempt, first["attemptId"]).lease_expires_at = (
            datetime.now(UTC) - timedelta(seconds=1)
        )
    renewal = {
        "schemaVersion": "assessment-renew-v1",
        "attemptId": first["attemptId"],
        "leaseToken": first["leaseToken"],
    }
    assert (
        assessment.post("/jobs/" + job["jobId"] + "/renew", renewal).status_code == 409
    )
    assert (
        assessment.post(
            "/jobs/" + job["jobId"] + "/resolve", assessment.source(first)
        ).status_code
        == 409
    )
    second = assessment.claim()
    assert (
        second["job"]["jobId"] == job["jobId"]
        and second["attemptId"] != first["attemptId"]
    )
    assert second["job"]["attempt"] == 2


def test_missing_secret_hmac_fails_before_work_and_report_admission(assessment):
    assessment.job()
    assessment.client.app.state.settings = replace(
        assessment.client.app.state.settings, scan_secret_hmac_key_hex=None
    )
    response = assessment.post(
        "/claim",
        {
            "schemaVersion": "assessment-claim-v1",
            "manifestDigest": assessment.profile["manifestDigest"],
        },
    )
    assert (
        response.status_code == 409
        and response.json()["error"]["code"] == "EXTERNAL_EXECUTOR_UNQUALIFIED"
    )


def test_worker_binding_tamper_and_generic_ingest_cannot_claim_assessment(assessment):
    from repocheck_api.external_assessment.jobs import binding_for_run
    from repocheck_api.identity.auth import Actor
    from repocheck_api.scans import ScanError
    from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2
    from repocheck_api.scans.service_v2 import ingest_scan_v2

    assessment.job()
    lease = assessment.claim()
    bound = assessment.resolve(lease)
    response, metadata, raw = assessment.upload(lease, bound)
    assert response.status_code == 200, response.text
    envelope = IngestEnvelopeV2.model_validate(
        {
            "schemaVersion": "2",
            "scanRunId": bound["runId"],
            "receiptId": bound["receiptId"],
            "source": {
                "kind": "trivy",
                "version": "0.75.0",
                "adapterHint": "trivy-json",
            },
            "subject": {
                "type": "assessment_source",
                "externalAssessmentId": lease["job"]["jobId"],
                "assessmentSourceDigest": bound["subjectDigest"],
            },
            "execution": {
                "environment": "production",
                "startedAt": metadata["execution"]["startedAt"],
                "completedAt": metadata["execution"]["completedAt"],
            },
            "report": {
                "format": "trivy-json",
                "sha256": metadata["execution"]["reportSha256"],
                "size": len(raw),
            },
        }
    )
    with assessment.sessions() as session, pytest.raises(ScanError) as rejected:
        ingest_scan_v2(
            session,
            Actor(
                "service",
                str(uuid4()),
                assessment.admin.organisation_id,
                scopes=("scans:ingest",),
            ),
            envelope,
            BytesIO(raw),
            idempotency_key="generic-assessment-forgery",
            store_factory=lambda: assessment.store,
        )
    assert rejected.value.status_code == 403
    with assessment.sessions() as session, session.begin():
        attempt = session.get(ExternalAssessmentAttempt, lease["attemptId"])
        attempt.binding = {**attempt.binding, "qualificationId": str(uuid4())}
    with assessment.sessions() as session, pytest.raises(ValueError):
        binding_for_run(session, assessment.admin.organisation_id, bound["runId"])


def test_import_active_matches_executable_list_and_revoked_replay_has_no_credential(
    assessment,
):
    assert assessment.qualification["active"] is True
    assert (
        assessment.client.get(BASE + "/qualifications").json()["items"][0]["active"]
        is True
    )
    assert (
        assessment.client.get(BASE + "/profiles").json()["items"][0]["executionStatus"]
        == "qualified"
    )
    revoked = assessment.client.post(
        BASE
        + "/qualifications/"
        + assessment.qualification["qualificationId"]
        + "/revoke",
        json={"schemaVersion": "assessment-revoke-v1"},
    )
    assert revoked.status_code == 200 and revoked.json()["active"] is False
    replay = assessment.client.post(
        BASE + "/qualifications",
        json={
            "schemaVersion": "assessment-qualification-import-v1",
            "envelope": assessment.envelope,
        },
    )
    assert replay.status_code == 201, replay.text
    assert (
        replay.json()["active"] is False and replay.json()["executorCredential"] is None
    )
    assert (
        assessment.client.get(BASE + "/qualifications").json()["items"][0]["active"]
        is False
    )
    assert (
        assessment.client.get(BASE + "/profiles").json()["items"][0]["executionStatus"]
        == "unqualified"
    )


def _qualification_history(assessment, count, *, expired=False, invalid=False):
    """Retained signed fixture history; not production qualification evidence."""
    from copy import deepcopy

    from repocheck_api.models import (
        AssessmentQualification,
        AssessmentQualificationEvidencePin,
    )

    with assessment.sessions() as session, session.begin():
        original = session.get(
            AssessmentQualification, assessment.qualification["qualificationId"]
        )
        for number in range(count):
            identifier = f"00000000-0000-4000-8000-{number + 1:012x}"
            envelope = deepcopy(assessment.envelope)
            payload = envelope["payload"]
            payload["qualificationId"] = identifier
            if expired:
                payload["executedAt"] = instant_text(
                    datetime.now(UTC) - timedelta(days=2)
                )
                payload["expiresAt"] = instant_text(
                    datetime.now(UTC) - timedelta(days=1)
                )
            envelope["signature"] = (
                base64.urlsafe_b64encode(
                    assessment.key.sign(qualification.signing_bytes(payload))
                )
                .decode()
                .rstrip("=")
            )
            if invalid:
                envelope["keyId"] = "retired-fixture-issuer"
            row = AssessmentQualification(
                id=identifier,
                organisation_id=original.organisation_id,
                profile_id=original.profile_id,
                producer_id=original.producer_id,
                issuer_id=original.issuer_id,
                envelope=envelope,
                envelope_digest=digest(envelope),
                token_hash=hashlib.sha256(identifier.encode()).hexdigest(),
                created_at=datetime.now(UTC),
            )
            session.add(row)
            session.flush()
            for ref in payload["evidenceReferences"]:
                session.add(
                    AssessmentQualificationEvidencePin(
                        organisation_id=original.organisation_id,
                        qualification_id=identifier,
                        evidence_id=ref["evidenceId"],
                    )
                )


def test_availability_finds_34th_valid_qualification_after_33_expired(assessment):
    from copy import deepcopy

    from repocheck_api.models import AssessmentQualification

    _qualification_history(assessment, 33, expired=True)
    with assessment.sessions() as session, session.begin():
        session.get(
            AssessmentQualification, assessment.qualification["qualificationId"]
        ).revoked_at = datetime.now(UTC)
    envelope = deepcopy(assessment.envelope)
    envelope["payload"]["qualificationId"] = "ffffffff-ffff-4fff-bfff-ffffffffffff"
    envelope["signature"] = (
        base64.urlsafe_b64encode(
            assessment.key.sign(qualification.signing_bytes(envelope["payload"]))
        )
        .decode()
        .rstrip("=")
    )
    imported = assessment.client.post(
        BASE + "/qualifications",
        json={
            "schemaVersion": "assessment-qualification-import-v1",
            "envelope": envelope,
        },
    )
    assert imported.status_code == 201 and imported.json()["active"] is True
    with assessment.sessions() as session:
        first_old_page = list(
            session.scalars(
                select(AssessmentQualification.id)
                .where(
                    AssessmentQualification.organisation_id
                    == assessment.admin.organisation_id,
                    AssessmentQualification.revoked_at.is_(None),
                )
                .limit(33)
            )
        )
        assert envelope["payload"]["qualificationId"] not in first_old_page
    profiles = assessment.client.get(BASE + "/profiles")
    assert (
        profiles.status_code == 200
        and profiles.json()["items"][0]["executionStatus"] == "qualified"
    )
    job = assessment.job()
    assert job["status"] == "queued" and job["errorCode"] is None
    claimed = assessment.client.post(
        MACHINE + "/claim",
        json={
            "schemaVersion": "assessment-claim-v1",
            "manifestDigest": assessment.profile["manifestDigest"],
        },
        headers={"Authorization": "Bearer " + imported.json()["executorCredential"]},
    )
    assert (
        claimed.status_code == 200
        and claimed.json()["lease"]["job"]["jobId"] == job["jobId"]
    )


def test_availability_does_not_stop_at_newer_invalid_qualification(assessment):
    _qualification_history(assessment, 33, invalid=True)
    profiles = assessment.client.get(BASE + "/profiles")
    assert profiles.status_code == 200, profiles.text
    assert profiles.json()["items"][0]["executionStatus"] == "qualified"
    assert assessment.job()["status"] == "queued"


def test_availability_budget_exhaustion_is_explicit_not_false_unqualified(
    assessment, monkeypatch
):
    _qualification_history(assessment, 3, invalid=True)
    monkeypatch.setattr(qualification, "MAX_AVAILABILITY_CANDIDATES", 2)
    response = assessment.client.get(BASE + "/profiles")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "EXTERNAL_QUALIFICATION_BUDGET_EXCEEDED"


def _expired_unclosed_attempt_history(assessment, count=100):
    from repocheck_api.models import ExternalAssessmentJob

    identifiers = []
    past = datetime.now(UTC) - timedelta(days=2)
    with assessment.sessions() as session, session.begin():
        for number in range(count):
            job_id, attempt_id = str(uuid4()), str(uuid4())
            created = past + timedelta(microseconds=number)
            job = ExternalAssessmentJob(
                id=job_id,
                organisation_id=assessment.admin.organisation_id,
                profile_id=assessment.profile["profileId"],
                request_key=hashlib.sha256(("old-key-" + job_id).encode()).hexdigest(),
                request_digest="a" * 64,
                repository_url="https://github.com/example/project",
                requested_ref=None,
                status="leased",
                attempts=1,
                created_at=created,
                updated_at=created,
                expires_at=created + timedelta(minutes=30),
            )
            session.add(job)
            session.flush()
            session.add(
                ExternalAssessmentAttempt(
                    id=attempt_id,
                    organisation_id=assessment.admin.organisation_id,
                    job_id=job_id,
                    qualification_id=assessment.qualification["qualificationId"],
                    number=1,
                    lease_hash=hashlib.sha256(attempt_id.encode()).hexdigest(),
                    lease_expires_at=created + timedelta(seconds=90),
                    created_at=created,
                )
            )
            identifiers.append(attempt_id)
    return identifiers


def test_full_cleanup_page_cannot_hide_live_holder_and_issue_second_lease(assessment):
    from repocheck_api.models import ExternalAssessmentJob

    current_job = assessment.job()
    active = assessment.claim()
    queued = [assessment.job(), assessment.job()]
    old_ids = _expired_unclosed_attempt_history(assessment)
    assert assessment.claim() is None
    with assessment.sessions() as session:
        assert all(
            session.get(ExternalAssessmentAttempt, identifier).closed_at is not None
            for identifier in old_ids
        )
        assert (
            session.get(ExternalAssessmentAttempt, active["attemptId"]).closed_at
            is None
        )
        assert all(
            session.get(ExternalAssessmentJob, item["jobId"]).attempts == 0
            for item in queued
        )
    # The remaining live holder is seen on the following bounded round too.
    assert assessment.claim() is None
    failed = assessment.post(
        "/jobs/" + current_job["jobId"] + "/fail",
        {
            "schemaVersion": "assessment-fail-v1",
            "attemptId": active["attemptId"],
            "leaseToken": active["leaseToken"],
            "errorCode": "EXTERNAL_SCANNER_FAILED",
        },
    )
    assert failed.status_code == 200
    next_lease = assessment.claim()
    assert next_lease["job"]["jobId"] in {item["jobId"] for item in queued}
    assert next_lease["attemptId"] != active["attemptId"]


def test_full_expired_cleanup_page_allows_new_claim_on_following_round(assessment):
    from repocheck_api.models import ExternalAssessmentJob

    queued = [assessment.job(), assessment.job()]
    old_ids = _expired_unclosed_attempt_history(assessment)
    assert assessment.claim() is None
    with assessment.sessions() as session:
        assert all(
            session.get(ExternalAssessmentAttempt, identifier).closed_at is not None
            for identifier in old_ids
        )
        assert all(
            session.get(ExternalAssessmentJob, item["jobId"]).attempts == 0
            for item in queued
        )
    lease = assessment.claim()
    assert lease["job"]["jobId"] in {item["jobId"] for item in queued}
    assert lease["job"]["attempt"] == 1
    assert assessment.claim() is None
