from __future__ import annotations

import os
import time
from hashlib import sha256
from typing import IO

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.models import EvidenceObject, Scan, ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.processing import process_job
from repocheck_api.scans.queue import (
    MAX_QUEUE_WAKEUPS,
    RedisScanQueue,
    publish_due_jobs,
)
from scan_test_support import (
    DEFAULT_TRIVY_REPORT,
    ScanServiceContext,
    create_actor,
    ingest_test_evidence,
    ingest_test_scan,
)
from sqlalchemy import select

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)


class RecordingTrivyAdapter:
    """Test-only typed adapter that records verified input before real parsing."""

    adapter_id = "trivy-json"
    adapter_version = "1"

    def __init__(self) -> None:
        self.reports: list[bytes] = []
        self.contexts: list[AdapterContext] = []

    def parse(self, report: IO[bytes], context: AdapterContext) -> AdapterResult:
        report.seek(0)
        self.reports.append(report.read())
        report.seek(0)
        self.contexts.append(context)
        return TrivyJsonAdapter().parse(report, context)


def _claim(context: ScanServiceContext, scan_id: str) -> JobLease:
    with context.sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        lease = claim_job(session, job_id=job.id)
        assert lease is not None
        return lease


def test_same_org_evidence_dedupe_preserves_original_provenance_and_reads_bytes(
    scan_services: ScanServiceContext,
) -> None:
    first_actor = create_actor(scan_services)
    second_actor = create_actor(
        scan_services,
        organisation_id=first_actor.organisation_id,
    )
    ingest_test_evidence(scan_services, first_actor)

    first_scan = ingest_test_scan(
        scan_services,
        first_actor,
        key="first-scan-evidence-reuse",
    )
    second_scan = ingest_test_scan(
        scan_services,
        second_actor,
        key="second-scan-evidence-reuse",
    )
    assert first_scan.id != second_scan.id
    assert first_scan.evidence_id == second_scan.evidence_id

    with scan_services.sessions() as session:
        evidence = session.get(EvidenceObject, first_scan.evidence_id)
        assert evidence is not None
        assert evidence.evidence_class == "sbom"
        assert evidence.source_identity == f"user:{first_actor.actor_id}"

    adapter = RecordingTrivyAdapter()

    for scan in (first_scan, second_scan):
        lease = _claim(scan_services, scan.id)
        process_job(
            scan_services.sessions,
            scan_services.store,
            lease,
            processors={"trivy-json": adapter},
        )

    assert adapter.reports == [DEFAULT_TRIVY_REPORT, DEFAULT_TRIVY_REPORT]
    assert [context.scan_id for context in adapter.contexts] == [
        first_scan.id,
        second_scan.id,
    ]
    assert all(
        context.evidence_id == first_scan.evidence_id for context in adapter.contexts
    )
    with scan_services.sessions() as session:
        persisted_scans = [
            session.get(Scan, scan_id) for scan_id in (first_scan.id, second_scan.id)
        ]
        assert all(
            scan is not None and scan.status == "completed" for scan in persisted_scans
        )


def test_real_s3_corruption_fails_scan_without_calling_processor(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(
        scan_services,
        actor,
        key="corrupt-scan-report",
    )
    with scan_services.sessions() as session:
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        key = evidence.object_key
        digest = evidence.sha256

    corrupted = bytearray(DEFAULT_TRIVY_REPORT)
    corrupted[0] = ord("X")
    assert len(corrupted) == len(DEFAULT_TRIVY_REPORT)
    assert sha256(corrupted).hexdigest() != digest
    scan_services.s3.put_object(
        Bucket=scan_services.bucket,
        Key=key,
        Body=bytes(corrupted),
        ContentType="application/json",
    )

    adapter = RecordingTrivyAdapter()

    process_job(
        scan_services.sessions,
        scan_services.store,
        _claim(scan_services, scan.id),
        processors={"trivy-json": adapter},
    )

    assert adapter.reports == []
    assert adapter.contexts == []
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        assert persisted is not None
        assert job is not None
        assert persisted.status == "failed"
        assert persisted.error_code == "SCAN_EVIDENCE_INTEGRITY"
        assert job.status == "failed"
        assert job.error_code == "SCAN_EVIDENCE_INTEGRITY"


def test_redis_wakeup_loss_and_outage_recover_from_postgres_then_fail_closed(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = ingest_test_scan(
        scan_services,
        actor,
        key="redis-loss-scan-job",
    )

    assert (
        publish_due_jobs(
            scan_services.sessions,
            scan_services.queue,
            limit=10,
            publish_interval_seconds=1,
        )
        >= 1
    )
    with scan_services.sessions() as session:
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
    assert job is not None
    assert scan_services.redis_client.llen(scan_services.queue_name) == 1

    # Duplicate wakeups are harmless because PostgreSQL owns the lease and
    # completion state; even a flood cannot grow the Redis list past its cap.
    for _ in range(MAX_QUEUE_WAKEUPS + 2):
        scan_services.queue.publish(job.id)
    assert (
        scan_services.redis_client.llen(scan_services.queue_name) == MAX_QUEUE_WAKEUPS
    )
    assert scan_services.queue.consume(timeout_seconds=1) == job.id

    # Simulate a worker crash immediately after BRPOP, before it can claim the
    # SQL lease, followed by loss of the remaining Redis list item. The
    # committed SQL row remains due and the bounded relay recreates a wakeup.
    assert scan_services.redis_client.delete(scan_services.queue_name) in {0, 1}
    time.sleep(1.1)
    assert (
        publish_due_jobs(
            scan_services.sessions,
            scan_services.queue,
            limit=10,
            publish_interval_seconds=1,
        )
        >= 1
    )
    assert scan_services.queue.consume(timeout_seconds=1) == job.id

    # A connection-refused Redis endpoint cannot erase or falsely acknowledge
    # the durable outbox. The worker's SQL claim path still makes progress.
    time.sleep(1.1)
    unavailable = RedisScanQueue(
        "redis://127.0.0.1:1/0",
        queue_name=f"{scan_services.queue_name}:unavailable",
    )
    try:
        assert (
            publish_due_jobs(
                scan_services.sessions,
                unavailable,
                limit=10,
                publish_interval_seconds=1,
            )
            == 0
        )
        lease = _claim(scan_services, scan.id)
    finally:
        unavailable.close()

    # Slice 3 has no real Trivy parser. Missing registry entries are explicit
    # terminal failures; this integration path cannot report an empty success.
    process_job(
        scan_services.sessions,
        scan_services.store,
        lease,
        processors={},
    )
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, lease.job_id)
        assert persisted is not None
        assert job is not None
        assert persisted.status == "failed"
        assert persisted.error_code == "SCAN_ADAPTER_UNAVAILABLE"
        assert job.status == "failed"
        assert job.error_code == "SCAN_ADAPTER_UNAVAILABLE"
