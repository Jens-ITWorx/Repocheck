"""Positive secret processing through disposable PostgreSQL and MinIO services."""

from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import Barrier
from typing import cast
from uuid import uuid4

import pytest
from pydantic import SecretStr
from repocheck_api.adapters.sdk import AdapterContext, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Observation,
    Scan,
    ScanProcessingJob,
)
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.observations import (
    ObservationCompletionError,
    complete_scan_result,
)
from repocheck_api.scans.processing import process_job
from repocheck_api.scans.secret_manifest import report_secret_records
from repocheck_api.scans.service import ingest_scan
from scan_test_support import ScanServiceContext, create_actor, make_envelope
from sqlalchemy import event, select

pytest_plugins = ["scan_test_support"]
pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)

CANARY = "VW_SYNTHETIC_SECRET_CANARY_4B_001"
SOURCE_CANARY = "VW_SYNTHETIC_SOURCE_CONTEXT_4B_002"
REPORT = json.dumps(
    {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.57.1"},
        "Results": [
            {
                "Target": "config.txt",
                "Class": "secret",
                "Type": "secret",
                "Secrets": [
                    {
                        "RuleID": "synthetic-rule",
                        "Category": "Synthetic",
                        "Severity": "HIGH",
                        "StartLine": 2,
                        "EndLine": 2,
                        "Match": CANARY,
                        "Title": CANARY,
                        "Code": {"Lines": [{"Content": SOURCE_CANARY + CANARY}]},
                    }
                ],
            }
        ],
        "UnknownSourceContext": SOURCE_CANARY,
    }
).encode()


@pytest.mark.parametrize("mutation", ["omit", "change_severity"])
def test_manifest_secret_output_cannot_be_omitted_or_forged(
    scan_services: ScanServiceContext, mutation: str
) -> None:
    _, _, _, scan = _accepted(scan_services)
    lease = _claim(scan_services, scan.id)
    context, parsed = _parsed(scan_services, scan)
    if mutation == "omit":
        result = replace(
            parsed,
            observations=(),
            capabilities=replace(parsed.capabilities, observed_types=()),
        )
    else:
        result = replace(
            parsed,
            observations=(replace(parsed.observations[0], scanner_severity="LOW"),),
        )
    with pytest.raises(ObservationCompletionError) as caught:
        complete_scan_result(scan_services.sessions, lease, context, result)
    assert caught.value.error_code == "SCAN_ADAPTER_INTERNAL_ERROR"
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, lease.job_id)
        assert persisted is not None and job is not None
        assert persisted.status == "processing" and job.status == "processing"
        assert persisted.normalization_metadata is None
        assert (
            session.scalar(select(Observation.id).where(Observation.scan_id == scan.id))
            is None
        )


def _claim(context: ScanServiceContext, scan_id: str) -> JobLease:
    with context.sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        lease = claim_job(session, job_id=job.id)
        assert lease is not None
        return lease


def _accepted(context: ScanServiceContext, report: bytes = REPORT):
    actor = create_actor(context)
    key = f"secret-integration-{uuid4().hex}"
    envelope = make_envelope(report, run_id=f"secret-run-{uuid4().hex}")
    with context.sessions() as session:
        result = ingest_scan(
            session,
            context.store,
            actor,
            envelope,
            BytesIO(report),
            idempotency_key=key,
            secret_hmac_key_hex=SecretStr("42" * 32),
            secret_hmac_key_id="test-revision-1",
        )
        session.commit()
        return actor, key, envelope, result.scan


def test_positive_secret_projection_preserves_all_four_finding_types(
    scan_services: ScanServiceContext,
) -> None:
    fixture_dir = Path(__file__).parent / "fixtures" / "trivy"
    document = json.loads((fixture_dir / "mixed-findings.json").read_bytes())
    vulnerability_document = json.loads(
        (fixture_dir / "repository-vulnerabilities.json").read_bytes()
    )
    document["Results"].extend(vulnerability_document["Results"])
    document["Results"].extend(json.loads(REPORT)["Results"])
    report = json.dumps(document).encode()
    _, _, _, scan = _accepted(scan_services, report)
    assert scan.report_digest == "sha256:" + sha256(report).hexdigest()
    lease = _claim(scan_services, scan.id)
    process_job(scan_services.sessions, scan_services.store, lease)
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        assert persisted is not None and persisted.normalization_metadata is not None
        assert persisted.status == "completed"
        types = set(
            session.scalars(
                select(Observation.finding_type).where(Observation.scan_id == scan.id)
            )
        )
        assert types == {"license", "misconfiguration", "secret", "vulnerability"}
        assert CANARY not in json.dumps(persisted.secret_manifest)
        assert (
            session.scalar(
                select(ScanProcessingJob.status).where(
                    ScanProcessingJob.scan_id == scan.id
                )
            )
            == "completed"
        )


def _parsed(
    context: ScanServiceContext, scan: Scan
) -> tuple[AdapterContext, AdapterResult]:
    records = report_secret_records(
        organisation_id=scan.organisation_id,
        scan_id=scan.id,
        evidence_id=scan.evidence_id,
        original_report_digest=scan.report_digest,
        original_report_size_bytes=scan.report_size_bytes,
        retained_report_digest=scan.retained_report_digest,
        retained_report_size_bytes=scan.retained_report_size_bytes,
        transform_version=scan.evidence_transform_version,
        manifest=scan.secret_manifest,
    )
    adapter_context = AdapterContext(
        organisation_id=scan.organisation_id,
        scan_id=scan.id,
        evidence_id=scan.evidence_id,
        scanner_version=scan.scanner_version,
        subject_type=scan.target_type,
        subject_identity=scan.target_identity,
        report_digest=scan.retained_report_digest,
        original_report_digest=scan.report_digest,
        original_report_size_bytes=scan.report_size_bytes,
        evidence_transform_version=scan.evidence_transform_version,
        secret_projection=records,
    )
    with context.sessions() as session:
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        with context.store.get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            max_bytes=100 * 1024 * 1024,
        ) as payload:
            result = TrivyJsonAdapter().parse(payload, adapter_context)
    return adapter_context, result


def test_real_secret_projection_persists_only_safe_evidence_and_observations(
    scan_services: ScanServiceContext,
) -> None:
    actor, _, _, scan = _accepted(scan_services)
    assert scan.report_digest == "sha256:" + sha256(REPORT).hexdigest()
    assert scan.report_size_bytes == len(REPORT)
    assert scan.retained_report_digest != scan.report_digest
    with scan_services.sessions() as session:
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        assert scan.retained_report_digest == "sha256:" + evidence.sha256
        assert scan.retained_report_size_bytes == evidence.size_bytes
        with scan_services.store.get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            max_bytes=100 * 1024 * 1024,
        ) as payload:
            retained = payload.read()
    assert CANARY.encode() not in retained
    assert SOURCE_CANARY.encode() not in retained
    assert "Secrets" not in json.loads(retained)["Results"][0]

    # The worker has no active key argument: it uses the saved manifest only.
    process_job(
        scan_services.sessions, scan_services.store, _claim(scan_services, scan.id)
    )
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        assert persisted is not None and persisted.status == "completed"
        observations = session.scalars(
            select(Observation).where(Observation.scan_id == scan.id)
        ).all()
        assert len(observations) == 1
        observation = observations[0]
        assert observation.finding_type == "secret"
        assert observation.secret_key_id == "test-revision-1"
        assert observation.evidence_locator == "manifest:/records/0"
        assert observation.normalized_payload["sourceLocator"] == "/Results/0/Secrets/0"
        assert persisted.normalization_metadata is not None
        capabilities = cast(
            dict[str, object], persisted.normalization_metadata["capabilities"]
        )
        assert capabilities["authoritativeTypes"] == []
        audits = session.scalars(
            select(AuditEvent).where(
                AuditEvent.organisation_id == actor.organisation_id
            )
        ).all()
        durable = json.dumps(
            {
                "manifest": persisted.secret_manifest,
                "normalization": persisted.normalization_metadata,
                "observations": [item.normalized_payload for item in observations],
                "locations": [item.location for item in observations],
                "audits": [item.payload for item in audits],
            }
        )
    assert CANARY not in durable
    assert SOURCE_CANARY not in durable


def test_real_secret_replay_without_active_key_reuses_existing_binding(
    scan_services: ScanServiceContext,
) -> None:
    actor, key, envelope, accepted = _accepted(scan_services)
    with scan_services.sessions() as session:
        replay = ingest_scan(
            session,
            scan_services.store,
            actor,
            envelope,
            BytesIO(REPORT),
            idempotency_key=key,
        )
        assert replay.deduplicated
        assert replay.scan.id == accepted.id
        assert replay.scan.evidence_id == accepted.evidence_id
        assert replay.scan.secret_manifest == accepted.secret_manifest
        session.commit()


def test_real_same_safe_bytes_remain_isolated_between_organizations(
    scan_services: ScanServiceContext,
) -> None:
    _, _, _, first = _accepted(scan_services)
    _, _, _, second = _accepted(scan_services)
    assert first.organisation_id != second.organisation_id
    assert first.evidence_id != second.evidence_id
    with scan_services.sessions() as session:
        first_evidence = session.get(EvidenceObject, first.evidence_id)
        second_evidence = session.get(EvidenceObject, second.evidence_id)
        assert first_evidence is not None and second_evidence is not None
        assert first_evidence.sha256 == second_evidence.sha256
        assert first_evidence.object_key != second_evidence.object_key
    process_job(
        scan_services.sessions, scan_services.store, _claim(scan_services, first.id)
    )
    process_job(
        scan_services.sessions, scan_services.store, _claim(scan_services, second.id)
    )
    with scan_services.sessions() as session:
        first_observation = session.scalar(
            select(Observation).where(Observation.scan_id == first.id)
        )
        second_observation = session.scalar(
            select(Observation).where(Observation.scan_id == second.id)
        )
        assert first_observation is not None and second_observation is not None
        assert first_observation.organisation_id == first.organisation_id
        assert second_observation.organisation_id == second.organisation_id
        assert first_observation.fingerprint != second_observation.fingerprint
        assert (
            first_observation.normalized_payload["secretValueHmacSha256"]
            != second_observation.normalized_payload["secretValueHmacSha256"]
        )


def test_real_tampered_secret_manifest_cannot_produce_observations(
    scan_services: ScanServiceContext,
) -> None:
    _, _, _, accepted = _accepted(scan_services)
    with scan_services.sessions() as session, session.begin():
        scan = session.get(Scan, accepted.id)
        assert scan is not None and scan.secret_manifest is not None
        manifest = dict(scan.secret_manifest)
        manifest["scanId"] = str(uuid4())
        scan.secret_manifest = manifest
    process_job(
        scan_services.sessions, scan_services.store, _claim(scan_services, accepted.id)
    )
    with scan_services.sessions() as session:
        scan = session.get(Scan, accepted.id)
        assert scan is not None and scan.status == "failed"
        assert scan.normalization_metadata is None
        assert (
            session.scalar(select(Observation.id).where(Observation.scan_id == scan.id))
            is None
        )
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        assert job is not None and job.error_code == "SCAN_EVIDENCE_INTEGRITY"


def test_real_concurrent_secret_completion_commits_exactly_once(
    scan_services: ScanServiceContext,
) -> None:
    _, _, _, accepted = _accepted(scan_services)
    lease = _claim(scan_services, accepted.id)
    context, result = _parsed(scan_services, accepted)
    barrier = Barrier(2)

    def complete() -> bool:
        barrier.wait(timeout=10)
        return complete_scan_result(scan_services.sessions, lease, context, result)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(complete) for _ in range(2)]
        outcomes = [future.result(timeout=30) for future in futures]
    assert sorted(outcomes) == [False, True]
    with scan_services.sessions() as session:
        assert (
            len(
                session.scalars(
                    select(Observation).where(Observation.scan_id == accepted.id)
                ).all()
            )
            == 1
        )
        assert (
            len(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.target_id == accepted.id,
                        AuditEvent.action == "scan.completed",
                    )
                ).all()
            )
            == 1
        )


def test_real_secret_observation_failure_rolls_back_entire_completion(
    scan_services: ScanServiceContext,
) -> None:
    _, _, _, accepted = _accepted(scan_services)
    lease = _claim(scan_services, accepted.id)
    context, result = _parsed(scan_services, accepted)
    failures = 0

    def reject_observation_insert(
        _connection, _cursor, statement, _parameters, _context, _executemany
    ):
        nonlocal failures
        if "insert into" in statement.lower() and "observations" in statement.lower():
            failures += 1
            raise RuntimeError("synthetic observation write failure")

    event.listen(
        scan_services.engine, "before_cursor_execute", reject_observation_insert
    )
    try:
        with pytest.raises(RuntimeError, match="synthetic observation write failure"):
            complete_scan_result(scan_services.sessions, lease, context, result)
    finally:
        event.remove(
            scan_services.engine, "before_cursor_execute", reject_observation_insert
        )
    assert failures == 1
    with scan_services.sessions() as session:
        scan = session.get(Scan, accepted.id)
        job = session.get(ScanProcessingJob, lease.job_id)
        assert scan is not None and job is not None
        assert scan.status == "processing" and job.status == "processing"
        assert scan.secret_manifest == accepted.secret_manifest
        assert scan.adapter_id is None and scan.normalization_metadata is None
        assert (
            session.scalar(select(Observation.id).where(Observation.scan_id == scan.id))
            is None
        )
        assert (
            session.scalar(
                select(AuditEvent.id).where(
                    AuditEvent.target_id == scan.id,
                    AuditEvent.action == "scan.completed",
                )
            )
            is None
        )
