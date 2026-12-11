from __future__ import annotations

import hashlib
import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from typing import IO
from uuid import uuid4

import pytest
from pydantic import SecretStr
from repocheck_api.evidence import MAX_EVIDENCE_BYTES
from repocheck_api.evidence.storage import EvidenceStore
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    ApiToken,
    EvidenceObject,
    IssuedScanRun,
    Observation,
    Organisation,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
    ScanProfile,
    ScanRunReceipt,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import (
    ScanProfileV1,
    TrustedRunReceiptV1,
)
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    add_inventory_verifier,
    advance_repository_branch_head,
    create_project,
    create_repository,
    create_repository_branch,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
    register_repository_revision,
)
from repocheck_api.scans import ScanError, jobs, processing
from repocheck_api.scans.jobs import claim_job
from repocheck_api.scans.processing import process_job
from repocheck_api.scans.report_v2 import scan_execution_fingerprint_v2
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2, parse_envelope_v2
from repocheck_api.scans.service_v2 import ingest_scan_v2
from scan_test_support import ScanServiceContext
from sqlalchemy import DateTime, literal, select
from sqlalchemy.orm import Session, sessionmaker

pytest_plugins = ["scan_test_support"]

DEFAULT_V2_REPORT = (
    Path(__file__).parent / "fixtures" / "trivy" / "repository-vulnerabilities.json"
).read_bytes()
_ANALYZERS = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "license_package",
    "license_file",
)


class MemoryEvidenceStore:
    # Scan ingest retains JSON only; other suites widen this explicitly.
    content_types: frozenset[str] = frozenset({"application/json"})

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.put_calls = 0

    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        data = payload.read()
        assert content_type in self.content_types
        assert len(data) == size_bytes
        assert hashlib.sha256(data).hexdigest() == sha256
        if key not in self.objects:
            self.objects[key] = data
            self.put_calls += 1

    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = MAX_EVIDENCE_BYTES,
    ) -> BytesIO:
        data = self.objects[key]
        if (
            hashlib.sha256(data).hexdigest() != sha256
            or len(data) != size_bytes
            or len(data) > max_bytes
        ):
            raise ValueError("test evidence bytes failed verification")
        return BytesIO(data)


@dataclass(frozen=True, slots=True)
class V2IngestFixture:
    organisation_id: str
    uploader_id: str
    uploader_token: str
    uploader_actor: Actor
    producer_id: str
    producer_token: str
    producer_actor: Actor
    issuer_id: str
    profile_id: str
    project_id: str
    repository_id: str
    revision_id: str
    revision: str
    branch_id: str
    run_id: str
    receipt_id: str
    envelope: IngestEnvelopeV2
    report: bytes


def _profile() -> ScanProfileV1:
    return ScanProfileV1.model_validate(
        {
            "schemaVersion": "trivy-scan-profile-v1",
            "scannerKind": "trivy",
            "scannerVersion": "0.57.1",
            "scannerArtifactDigest": f"sha256:{'a' * 64}",
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "normalizerVersion": "scan-normalization-v1",
            "reportFormat": "trivy-json",
            "reportSchema": 2,
            "subjectType": "repository",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": list(_ANALYZERS),
            "filters": {},
            "externalConfigDigest": None,
            "externalConfigMode": "default_full",
        }
    )


def _create_service(
    session: Session,
    *,
    organisation_id: str,
    name: str,
    scopes: tuple[str, ...],
) -> tuple[str, str, Actor]:
    identity_id = new_id()
    token = f"vw_{secrets.token_urlsafe(32)}"
    session.add(
        ServiceIdentity(
            id=identity_id,
            organisation_id=organisation_id,
            name=name,
            kind="integration",
        )
    )
    session.flush()
    session.add(
        ApiToken(
            service_identity_id=identity_id,
            token_hash=hash_service_token(token),
            scopes=list(scopes),
        )
    )
    return (
        identity_id,
        token,
        Actor(
            actor_type="service",
            actor_id=identity_id,
            organisation_id=organisation_id,
            scopes=scopes,
        ),
    )


def build_v2_ingest_fixture(
    session_factory: sessionmaker[Session],
    *,
    report: bytes = DEFAULT_V2_REPORT,
) -> V2IngestFixture:
    """Seed a tenant-bound verified run/receipt for API and real-service tests."""
    with session_factory() as session:
        organisation_id = new_id()
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"scan-v2-{uuid4().hex}",
                name="V2 scan integration",
                mode="real",
            )
        )
        session.flush()
        provisioner_id, _, provisioner = _create_service(
            session,
            organisation_id=organisation_id,
            name="provisioner",
            scopes=("inventory:write", "scan-profiles:write"),
        )
        verifier_id, _, verifier = _create_service(
            session,
            organisation_id=organisation_id,
            name="inventory-verifier",
            scopes=("inventory:write",),
        )
        issuer_id, _, issuer = _create_service(
            session,
            organisation_id=organisation_id,
            name="run-issuer",
            scopes=("scan-runs:write",),
        )
        uploader_id, uploader_token, uploader = _create_service(
            session,
            organisation_id=organisation_id,
            name="report-uploader",
            scopes=("scans:ingest",),
        )
        producer_id, producer_token, producer = _create_service(
            session,
            organisation_id=organisation_id,
            name="receipt-producer",
            scopes=("scan-receipts:write",),
        )

        project = create_project(
            session,
            provisioner,
            slug=f"project-{uuid4().hex[:12]}",
            name="V2 verified project",
        )
        repository = create_repository(
            session,
            provisioner,
            project_id=project.id,
            canonical_key="synthetic/v2-repository",
            display_uri="https://example.invalid/synthetic/v2-repository",
        )
        add_inventory_verifier(
            session,
            provisioner,
            repository_id=repository.id,
            service_identity_id=verifier_id,
        )
        revision_value = "c" * 40
        revision = register_repository_revision(
            session,
            verifier,
            repository_id=repository.id,
            object_format="sha1",
            revision=revision_value,
            verification_source="test-verifier",
            verification_ref="fixture-revision-v2",
            verification_digest="d" * 64,
        )
        branch = create_repository_branch(
            session,
            verifier,
            repository_id=repository.id,
            canonical_ref="refs/heads/main",
        )
        head = advance_repository_branch_head(
            session,
            verifier,
            repository_id=repository.id,
            branch_id=branch.id,
            expected_generation=0,
            revision_id=revision.id,
            verification_source="test-verifier",
            source_event_ref="fixture-head-v2",
            proof_digest="e" * 64,
        )
        profile = create_scan_profile(
            session,
            provisioner,
            profile_key="fixture-trivy",
            profile_version=1,
            profile=_profile(),
        )
        trust = create_scan_profile_trust(
            session,
            provisioner,
            scan_profile_id=profile.id,
            repository_id=repository.id,
            scope_subject_type="repository",
            scope_subject_identity=None,
            issuer_service_identity_id=issuer_id,
            report_uploader_service_identity_id=uploader_id,
            receipt_producer_service_identity_id=producer_id,
        )
        run = issue_scan_run(
            session,
            issuer,
            trust_id=trust.id,
            branch_head_event_id=head.id,
        )
        report_sha256 = hashlib.sha256(report).hexdigest()
        started_at = run.issued_at + timedelta(seconds=1)
        completed_at = started_at + timedelta(seconds=2)
        receipt_id = new_id()
        typed_receipt = TrustedRunReceiptV1.model_validate(
            {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": receipt_id,
                "organizationId": organisation_id,
                "runId": run.id,
                "producerId": producer_id,
                "profileDigest": profile.profile_digest,
                "subjectType": run.subject_type,
                "subjectIdentity": run.subject_identity,
                "reportSha256": report_sha256,
                "reportSizeBytes": len(report),
                "startedAt": started_at,
                "completedAt": completed_at,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": analyzer, "outcome": "complete"}
                    for analyzer in _ANALYZERS
                ],
            }
        )
        accepted_receipt = accept_scan_run_receipt(
            session,
            producer,
            run_id=run.id,
            receipt=typed_receipt,
        )
        session.commit()

        def timestamp(value: datetime) -> str:
            normalized = value.astimezone(UTC)
            return normalized.isoformat().replace("+00:00", "Z")

        metadata = {
            "schemaVersion": "2",
            "scanRunId": run.id,
            "receiptId": accepted_receipt.id,
            "source": {
                "kind": "trivy",
                "version": "0.57.1",
                "adapterHint": "trivy-json",
            },
            "subject": {
                "type": "repository",
                "projectId": project.id,
                "repositoryId": repository.id,
                "revision": revision_value,
                "artifactDigest": None,
                "imageReference": None,
                "externalAssessmentId": None,
                "runtimeHostId": None,
            },
            "execution": {
                "runId": "fixture-ci-run-v2",
                "pipeline": "fixture-pipeline-v2",
                "environment": "test",
                "startedAt": timestamp(started_at),
                "completedAt": timestamp(completed_at),
            },
            "report": {
                "format": "trivy-json",
                "sha256": report_sha256,
                "size": len(report),
            },
        }
        envelope = parse_envelope_v2(
            json.dumps(metadata, separators=(",", ":")).encode("utf-8")
        )
        return V2IngestFixture(
            organisation_id=organisation_id,
            uploader_id=uploader_id,
            uploader_token=uploader_token,
            uploader_actor=uploader,
            producer_id=producer_id,
            producer_token=producer_token,
            producer_actor=producer,
            issuer_id=issuer_id,
            profile_id=profile.id,
            project_id=project.id,
            repository_id=repository.id,
            revision_id=revision.id,
            revision=revision_value,
            branch_id=branch.id,
            run_id=run.id,
            receipt_id=accepted_receipt.id,
            envelope=envelope,
            report=report,
        )


def _ingest(
    session_factory: sessionmaker[Session],
    fixture: V2IngestFixture,
    store: EvidenceStore,
    *,
    key: str = "v2-test-key",
    envelope: IngestEnvelopeV2 | None = None,
    report: bytes | None = None,
    secret_hmac_key_hex: SecretStr | None = None,
    secret_hmac_key_id: str | None = None,
):
    with session_factory() as session:
        return ingest_scan_v2(
            session,
            fixture.uploader_actor,
            envelope or fixture.envelope,
            BytesIO(fixture.report if report is None else report),
            idempotency_key=key,
            store_factory=lambda: store,
            secret_hmac_key_hex=secret_hmac_key_hex,
            secret_hmac_key_id=secret_hmac_key_id,
        )


def test_v2_ingest_persists_bound_proof_and_distinct_upload_identity(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    assert fixture.uploader_id != fixture.producer_id
    store = MemoryEvidenceStore()

    first = _ingest(
        client.app.state.session_factory,
        fixture,
        store,
    )
    assert first.deduplicated is False
    assert store.put_calls == 1

    # The service owns its transaction for a fresh session; closing that
    # session must not roll back the scan/proof/job/key after returning 201.
    with client.app.state.session_factory() as session:
        scan = session.get(Scan, first.scan.id)
        assert scan is not None
        assert scan.status == "accepted"
        assert scan.adapter_id is None
        assert scan.adapter_version is None
        assert scan.issued_run_id == fixture.run_id
        assert scan.receipt_id == fixture.receipt_id
        assert scan.source_identity == f"service:{fixture.uploader_id}"
        assert scan.execution_fingerprint == scan_execution_fingerprint_v2(
            issued_run_id=fixture.run_id,
            organisation_id=fixture.organisation_id,
            producer_identity=f"service:{fixture.producer_id}",
        )
        assert scan.provenance_snapshot is not None
        assert scan.provenance_digest
        assert (
            session.scalar(
                select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
            )
            is not None
        )
        assert (
            session.scalar(
                select(ScanIngestKey).where(ScanIngestKey.scan_id == scan.id)
            )
            is not None
        )
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        assert evidence.sha256 == hashlib.sha256(fixture.report).hexdigest()


def test_v2_admission_parses_the_uploaded_report_once(client, monkeypatch) -> None:
    # Secret classification, provenance shape capture and the evidence fence
    # share one strict parse of the original bytes within the request.
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    report_text = fixture.report.decode("utf-8")
    real_loads = json.loads
    parses = []

    def counting_loads(value, *args, **kwargs):
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
        if text == report_text:
            parses.append(1)
        return real_loads(value, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counting_loads)

    accepted = _ingest(client.app.state.session_factory, fixture, MemoryEvidenceStore())

    assert accepted.deduplicated is False
    assert len(parses) == 1


def test_v2_replay_survives_run_cancellation_and_profile_retirement(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    store = MemoryEvidenceStore()
    first = _ingest(client.app.state.session_factory, fixture, store, key="first")

    with client.app.state.session_factory() as session:
        run = session.get(IssuedScanRun, fixture.run_id)
        profile = session.get(ScanProfile, fixture.profile_id)
        assert run is not None and profile is not None
        run.cancelled_at = datetime.now(UTC)
        run.cancelled_by_actor_type = "service"
        run.cancelled_by_actor_id = fixture.issuer_id
        profile.retired_at = datetime.now(UTC)
        profile.retired_by_actor_type = "service"
        profile.retired_by_actor_id = fixture.issuer_id
        session.commit()

    replay = _ingest(
        client.app.state.session_factory,
        fixture,
        store,
        key="different-alias-key",
    )
    assert replay.scan.id == first.scan.id
    assert replay.deduplicated is True
    assert store.put_calls == 1

    changed_report = fixture.report + b" "
    changed_metadata = json.loads(
        fixture.envelope.model_dump_json(by_alias=True, exclude_none=False)
    )
    changed_metadata["report"]["sha256"] = hashlib.sha256(changed_report).hexdigest()
    changed_metadata["report"]["size"] = len(changed_report)
    changed_envelope = parse_envelope_v2(
        json.dumps(changed_metadata, separators=(",", ":")).encode()
    )
    with pytest.raises(ScanError) as conflict:
        _ingest(
            client.app.state.session_factory,
            fixture,
            store,
            key="changed-alias-key",
            envelope=changed_envelope,
            report=changed_report,
        )
    assert conflict.value.code == "SCAN_EXECUTION_CONFLICT"
    assert store.put_calls == 1


def test_v2_upload_actor_must_be_the_bound_uploader_and_tenant(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    store = MemoryEvidenceStore()
    outsider_id = new_id()
    outsider = Actor(
        actor_type="service",
        actor_id=outsider_id,
        organisation_id=fixture.organisation_id,
        scopes=("scans:ingest",),
    )
    with pytest.raises(ScanError) as denied:
        with client.app.state.session_factory() as session:
            ingest_scan_v2(
                session,
                outsider,
                fixture.envelope,
                BytesIO(fixture.report),
                idempotency_key="unbound-upload",
                store_factory=lambda: store,
            )
    assert denied.value.code == "SCAN_RUN_UPLOADER_MISMATCH"
    assert store.put_calls == 0

    other = build_v2_ingest_fixture(client.app.state.session_factory)
    with pytest.raises(ScanError) as hidden:
        _ingest(
            client.app.state.session_factory,
            other,
            store,
            envelope=fixture.envelope,
            report=fixture.report,
            key="cross-tenant-run",
        )
    assert hidden.value.code == "SCAN_RUN_NOT_FOUND"
    assert store.put_calls == 0


def test_v2_invalid_report_digest_is_rejected_before_storage(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    store = MemoryEvidenceStore()
    with pytest.raises(ScanError) as mismatch:
        _ingest(
            client.app.state.session_factory,
            fixture,
            store,
            report=fixture.report + b"x",
        )
    assert mismatch.value.code == "SCAN_REPORT_SIZE_MISMATCH"
    assert store.put_calls == 0


def test_v2_worker_completes_from_unprocessed_acceptance(client, monkeypatch) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    store = MemoryEvidenceStore()
    accepted = _ingest(client.app.state.session_factory, fixture, store)

    def database_clock():
        return literal(
            datetime.now(UTC).replace(tzinfo=None),
            type_=DateTime(),
        )

    # SQLite lacks PostgreSQL's clock_timestamp(). Keep the real lease and
    # worker path while supplying the same typed database-clock expression.
    monkeypatch.setattr(
        jobs,
        "func",
        SimpleNamespace(clock_timestamp=database_clock),
    )
    monkeypatch.setattr(
        processing,
        "func",
        SimpleNamespace(clock_timestamp=database_clock),
    )

    with client.app.state.session_factory() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(
                ScanProcessingJob.scan_id == accepted.scan.id
            )
        )
        assert job is not None
        lease = claim_job(session, job_id=job.id)
        assert lease is not None
        session.commit()

    reference = processing._load_verified_reference(
        client.app.state.session_factory,
        lease,
    )
    assert reference is not None
    assert processing._metadata_matches(reference)
    process_job(client.app.state.session_factory, store, lease)

    with client.app.state.session_factory() as session:
        scan = session.get(Scan, accepted.scan.id)
        assert scan is not None
        job = session.scalar(
            select(ScanProcessingJob).where(
                ScanProcessingJob.scan_id == accepted.scan.id
            )
        )
        assert job is not None
        assert scan.status == "completed", (
            scan.error_code,
            scan.error_stage,
            job.error_code,
        )
        assert scan.adapter_id == "trivy-json"
        assert scan.adapter_version == "1"
        observations = session.scalars(
            select(Observation).where(Observation.scan_id == scan.id)
        ).all()
        assert observations


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_concurrent_v2_uploads_for_one_run_create_one_scan_and_job(
    scan_services: ScanServiceContext,
) -> None:
    fixture = build_v2_ingest_fixture(scan_services.sessions)
    barrier = Barrier(2)

    def ingest_concurrently() -> tuple[str, bool]:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            result = ingest_scan_v2(
                session,
                fixture.uploader_actor,
                fixture.envelope,
                BytesIO(fixture.report),
                idempotency_key="concurrent-v2-same-run",
                store_factory=lambda: scan_services.store,
            )
            return result.scan.id, result.deduplicated

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = tuple(
            future.result(timeout=45)
            for future in (
                pool.submit(ingest_concurrently),
                pool.submit(ingest_concurrently),
            )
        )

    assert results[0][0] == results[1][0]
    assert sorted(deduplicated for _scan_id, deduplicated in results) == [False, True]
    with scan_services.sessions() as session:
        scans = session.scalars(
            select(Scan).where(
                Scan.organisation_id == fixture.organisation_id,
                Scan.issued_run_id == fixture.run_id,
            )
        ).all()
        assert len(scans) == 1
        scan = scans[0]
        assert scan.provenance_snapshot is not None
        assert scan.provenance_digest
        assert scan.provenance_snapshot["coverageProof"]
        assert (
            session.scalar(
                select(ScanProcessingJob.id).where(
                    ScanProcessingJob.organisation_id == fixture.organisation_id,
                    ScanProcessingJob.scan_id == scan.id,
                )
            )
            is not None
        )
        assert (
            session.scalar(
                select(ScanRunReceipt.id).where(
                    ScanRunReceipt.organisation_id == fixture.organisation_id,
                    ScanRunReceipt.issued_scan_run_id == fixture.run_id,
                )
            )
            == fixture.receipt_id
        )
