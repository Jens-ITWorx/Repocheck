"""Consumer admission checks, not ledger/operator or storage qualification."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

import pytest
from repocheck_api.agent_lab import execution_core as lab_core
from repocheck_api.agent_lab.core import LabError
from repocheck_api.evidence import EvidenceError, blob_retention
from repocheck_api.nexus import captures
from repocheck_api.nexus.history_core import CaptureError
from repocheck_api.passports import evidence_snapshots
from repocheck_api.passports.service import PassportError
from repocheck_api.scans import processing
from repocheck_api.scans.jobs import JobLease
from repocheck_api.supply_chain import verification
from repocheck_api.supply_chain.provenance import ProvenanceServiceError
from test_artifact_evidence import subject as subject
from test_passports import artifact as artifact
from test_passports import issue, read


def blocked(status):
    code = {
        409: "EVIDENCE_RAW_RETIRING",
        410: "EVIDENCE_RAW_RETIRED",
        503: "EVIDENCE_RAW_RETENTION_INTEGRITY",
    }[status]

    def guard(*args, **kwargs):
        raise EvidenceError(code, "Raw evidence admission unavailable.", status)

    return guard


@pytest.mark.parametrize("status", [409, 410, 503])
def test_raw_read_consumers_preserve_retention_error_before_storage(
    monkeypatch, status
):
    monkeypatch.setattr(blob_retention, "require_raw_admission", blocked(status))

    def no_store():
        raise AssertionError("No storage client may be constructed")

    with pytest.raises(PassportError) as passport:
        evidence_snapshots._verify_raw(
            None, str(uuid4()), [{"evidenceId": str(uuid4())}], no_store, None
        )
    assert passport.value.status_code == status
    with pytest.raises(LabError) as lab:
        lab_core.read_bytes(None, no_store, str(uuid4()), str(uuid4()))
    assert lab.value.status_code == status and lab.value.code == passport.value.code
    with pytest.raises(CaptureError) as capture:
        captures._require_raw(None, str(uuid4()), str(uuid4()))
    assert (
        capture.value.status_code == status
        and capture.value.code == passport.value.code
    )


def test_passport_new_pin_rejected_but_existing_manifest_and_issue_replay_stay_readable(
    artifact, monkeypatch
):
    artifact.scan()
    evaluation = artifact.record()
    original = blob_retention.require_raw_admission
    monkeypatch.setattr(blob_retention, "require_raw_admission", blocked(410))
    with pytest.raises(PassportError) as refused:
        issue(artifact, evaluation)
    assert refused.value.status_code == 410
    monkeypatch.setattr(blob_retention, "require_raw_admission", original)
    passport = issue(artifact, evaluation)
    monkeypatch.setattr(blob_retention, "require_raw_admission", blocked(410))
    assert issue(artifact, evaluation) == passport
    assert read(artifact, passport) == passport
    assert passport["manifest"]["rawEvidenceAvailability"] == "not_checked"


def test_artifact_new_raw_dependency_refused_while_metadata_read_and_exact_replay_survive(
    subject, monkeypatch
):
    client, _, headers, _, _, register = subject
    created, body = register()
    assert created.status_code == 201
    record = created.json()
    monkeypatch.setattr(blob_retention, "require_raw_admission", blocked(409))
    response = client.post(
        "/api/v1/artifact-evidence",
        headers=headers,
        json={**body, "requestId": str(uuid4())},
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "EVIDENCE_RAW_RETIRING"
    client.app.state.evidence_store.objects.clear()
    assert (
        client.post("/api/v1/artifact-evidence", headers=headers, json=body).json()
        == record
    )
    assert (
        client.get(
            "/api/v1/artifact-evidence/" + record["recordId"], headers=headers
        ).json()
        == record
    )


def test_new_provenance_verification_refuses_retired_raw_without_reader_call(
    subject, monkeypatch
):
    client, fixture, _, identity, document, _ = subject
    monkeypatch.setattr(blob_retention, "require_raw_admission", blocked(410))

    class NoReader:
        def get_verified(self, *args, **kwargs):
            raise AssertionError("Retired bytes must not be read")

    with client.app.state.session_factory() as session, session.begin():
        with pytest.raises(ProvenanceServiceError) as refused:
            verification.verify_statement(
                session,
                organisation_id=fixture.organisation_id,
                actor_type="service",
                actor_id=identity,
                provenance_id=document["provenanceId"],
                reader=NoReader(),
                now=datetime.now(UTC),
            )
        assert (
            refused.value.status_code == 410
            and refused.value.code == "EVIDENCE_RAW_RETIRED"
        )


def test_worker_admission_failure_is_terminal_specific_and_never_reads_storage(
    monkeypatch,
):
    monkeypatch.setattr(processing, "_load_verified_reference", blocked(410))
    outcomes = []

    def finish(*args, **kwargs):
        outcomes.append(kwargs)

    class NoReader:
        def get_verified(self, *args, **kwargs):
            raise AssertionError("Retired bytes must not be read")

    monkeypatch.setattr(processing, "_finish_safely", finish)
    lease = JobLease(str(uuid4()), str(uuid4()), str(uuid4()), str(uuid4()), 1)
    processing.process_job(cast(Any, None), NoReader(), lease)
    assert len(outcomes) == 1
    assert outcomes[0]["error_code"] == "EVIDENCE_RAW_RETIRED"
    assert (
        outcomes[0]["retryable"] is False and outcomes[0]["error_stage"] == "evidence"
    )
