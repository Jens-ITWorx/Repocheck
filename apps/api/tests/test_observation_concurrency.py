from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from threading import Barrier, Event, Thread
from typing import IO
from uuid import uuid4

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, Observation, Scan, ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.observations import (
    ObservationCompletionError,
    complete_scan_result,
)
from repocheck_api.scans.processing import process_job
from scan_test_support import (
    ScanServiceContext,
    create_actor,
    ingest_test_scan,
    make_envelope,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)

FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
REPORT = (FIXTURES / "repository-vulnerabilities.json").read_bytes()
REVISION = "0123456789abcdef0123456789abcdef01234567"


def _ingest(
    context: ScanServiceContext,
    actor: Actor,
    *,
    key: str,
    report: bytes = REPORT,
) -> Scan:
    envelope = make_envelope(
        report,
        revision=REVISION,
        run_id=f"observation-{uuid4().hex}",
    )
    return ingest_test_scan(
        context,
        actor,
        report=report,
        key=key,
        envelope=envelope,
    )


def _claim(
    context: ScanServiceContext,
    scan_id: str,
    *,
    lease_seconds: int = 60,
) -> JobLease:
    with context.sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        lease = claim_job(
            session,
            job_id=job.id,
            lease_seconds=lease_seconds,
        )
        assert lease is not None
        return lease


def _context_and_result(
    context: ScanServiceContext,
    scan_id: str,
    *,
    report: bytes = REPORT,
) -> tuple[AdapterContext, AdapterResult]:
    with context.sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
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
        )
    result = TrivyJsonAdapter().parse(BytesIO(report), adapter_context)
    return adapter_context, result


def _observation_count(context: ScanServiceContext, scan_id: str) -> int:
    with context.sessions() as session:
        return len(
            session.scalars(
                select(Observation).where(Observation.scan_id == scan_id)
            ).all()
        )


def _completed_audit_count(context: ScanServiceContext, scan_id: str) -> int:
    with context.sessions() as session:
        return len(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.target_type == "scan",
                    AuditEvent.target_id == scan_id,
                    AuditEvent.action == "scan.completed",
                )
            ).all()
        )


def test_concurrent_completion_commits_once(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = _ingest(scan_services, actor, key="concurrent-observation-completion")
    lease = _claim(scan_services, scan.id)
    context, result = _context_and_result(scan_services, scan.id)
    barrier = Barrier(2)

    def complete() -> bool:
        barrier.wait(timeout=10)
        return complete_scan_result(scan_services.sessions, lease, context, result)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(complete) for _ in range(2)]
        outcomes = [future.result(timeout=30) for future in futures]

    assert sorted(outcomes) == [False, True]
    assert _observation_count(scan_services, scan.id) == 2
    assert _completed_audit_count(scan_services, scan.id) == 1
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        assert persisted is not None and job is not None
        assert persisted.status == "completed"
        assert job.status == "completed"


def test_expired_and_foreign_context_leases_write_no_observations(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    first = _ingest(scan_services, actor, key="expired-lease-observation")
    second = _ingest(scan_services, actor, key="foreign-lease-observation")
    expired_lease = _claim(scan_services, first.id, lease_seconds=1)
    first_context, first_result = _context_and_result(scan_services, first.id)

    time.sleep(1.1)
    assert (
        complete_scan_result(
            scan_services.sessions,
            expired_lease,
            first_context,
            first_result,
        )
        is False
    )
    current_lease = _claim(scan_services, first.id)
    second_lease = _claim(scan_services, second.id)
    second_context, second_result = _context_and_result(scan_services, second.id)

    assert (
        complete_scan_result(
            scan_services.sessions,
            expired_lease,
            first_context,
            first_result,
        )
        is False
    )
    with pytest.raises(ObservationCompletionError) as captured:
        complete_scan_result(
            scan_services.sessions,
            second_lease,
            first_context,
            first_result,
        )
    assert captured.value.error_code == "SCAN_EVIDENCE_INTEGRITY"

    assert _observation_count(scan_services, first.id) == 0
    assert _observation_count(scan_services, second.id) == 0
    assert _completed_audit_count(scan_services, first.id) == 0
    assert _completed_audit_count(scan_services, second.id) == 0
    with scan_services.sessions() as session:
        first_scan = session.get(Scan, first.id)
        second_scan = session.get(Scan, second.id)
        first_job = session.get(ScanProcessingJob, expired_lease.job_id)
        second_job = session.get(ScanProcessingJob, second_lease.job_id)
        assert first_scan is not None and first_job is not None
        assert second_scan is not None and second_job is not None
        assert first_scan.status == second_scan.status == "processing"
        assert first_scan.adapter_id is None and second_scan.adapter_id is None
        assert first_job.status == second_job.status == "processing"
        assert first_job.attempts == 2
        assert first_job.lease_token == current_lease.lease_token

    assert complete_scan_result(
        scan_services.sessions,
        current_lease,
        first_context,
        first_result,
    )
    assert complete_scan_result(
        scan_services.sessions,
        second_lease,
        second_context,
        second_result,
    )


def test_lease_reclaimed_during_slow_parse_discards_old_result(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = _ingest(scan_services, actor, key="slow-parse-reclaim")
    stale_lease = _claim(scan_services, scan.id, lease_seconds=1)
    parse_started = Event()
    release_parse = Event()

    class SlowTrivyAdapter:
        adapter_id = "trivy-json"
        adapter_version = "1"

        def parse(
            self,
            report: IO[bytes],
            context: AdapterContext,
        ) -> AdapterResult:
            parse_started.set()
            if not release_parse.wait(timeout=20):
                raise TimeoutError("test parser release timed out")
            return TrivyJsonAdapter().parse(report, context)

    processor_errors: list[BaseException] = []

    def run_stale_worker() -> None:
        try:
            process_job(
                scan_services.sessions,
                scan_services.store,
                stale_lease,
                processors={"trivy-json": SlowTrivyAdapter()},
            )
        except BaseException as error:
            processor_errors.append(error)

    worker = Thread(target=run_stale_worker, daemon=True)
    worker.start()
    assert parse_started.wait(timeout=20)

    deadline = time.monotonic() + 15
    current_lease: JobLease | None = None
    while current_lease is None and time.monotonic() < deadline:
        with scan_services.sessions() as session, session.begin():
            job = session.scalar(
                select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
            )
            assert job is not None
            current_lease = claim_job(
                session,
                job_id=job.id,
                lease_seconds=60,
            )
        if current_lease is None:
            time.sleep(0.05)

    assert current_lease is not None, "lease did not expire while parser was blocked"
    release_parse.set()
    worker.join(timeout=30)
    assert not worker.is_alive()
    assert processor_errors == []

    assert _observation_count(scan_services, scan.id) == 0
    assert _completed_audit_count(scan_services, scan.id) == 0
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, current_lease.job_id)
        assert persisted is not None and job is not None
        assert persisted.status == "processing"
        assert persisted.adapter_id is None
        assert persisted.normalization_metadata is None
        assert job.status == "processing"
        assert job.attempts == stale_lease.attempt + 1
        assert job.lease_token == current_lease.lease_token

    process_job(scan_services.sessions, scan_services.store, current_lease)
    assert _observation_count(scan_services, scan.id) == 2
    assert _completed_audit_count(scan_services, scan.id) == 1


def test_invalid_evidence_provenance_rolls_back_completion(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = _ingest(scan_services, actor, key="invalid-observation-provenance")
    lease = _claim(scan_services, scan.id)
    context, result = _context_and_result(scan_services, scan.id)
    wrong_context = AdapterContext(
        organisation_id=context.organisation_id,
        scan_id=context.scan_id,
        evidence_id=str(uuid4()),
        scanner_version=context.scanner_version,
        subject_type=context.subject_type,
        subject_identity=context.subject_identity,
        report_digest=context.report_digest,
        original_report_digest=context.original_report_digest,
        original_report_size_bytes=context.original_report_size_bytes,
    )

    with pytest.raises(ObservationCompletionError) as captured:
        complete_scan_result(scan_services.sessions, lease, wrong_context, result)

    assert captured.value.error_code == "SCAN_EVIDENCE_INTEGRITY"
    assert _observation_count(scan_services, scan.id) == 0
    assert _completed_audit_count(scan_services, scan.id) == 0
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, lease.job_id)
        assert persisted is not None and job is not None
        assert persisted.status == "processing"
        assert persisted.adapter_id is None
        assert persisted.normalization_metadata is None
        assert job.status == "processing"
        assert job.lease_token == lease.lease_token


def test_observation_insert_failure_rolls_back_full_completion_transaction(
    scan_services: ScanServiceContext,
) -> None:
    actor = create_actor(scan_services)
    scan = _ingest(scan_services, actor, key="observation-flush-rollback")
    lease = _claim(scan_services, scan.id)
    function_name = f"vw_reject_obs_{uuid4().hex}"
    trigger_name = f"vw_reject_obs_trigger_{uuid4().hex}"
    function_created = False
    trigger_created = False

    try:
        with scan_services.engine.begin() as connection:
            connection.exec_driver_sql(
                f"""
                CREATE FUNCTION \"{function_name}\"() RETURNS trigger
                LANGUAGE plpgsql AS $$
                BEGIN
                    IF NEW.scan_id = '{scan.id}' THEN
                        RAISE EXCEPTION 'forced observation insert failure'
                            USING ERRCODE = '23514';
                    END IF;
                    RETURN NEW;
                END;
                $$
                """
            )
            function_created = True
            connection.exec_driver_sql(
                f"""
                CREATE TRIGGER \"{trigger_name}\"
                BEFORE INSERT ON observations
                FOR EACH ROW EXECUTE FUNCTION \"{function_name}\"()
                """
            )
            trigger_created = True

        process_job(scan_services.sessions, scan_services.store, lease)
    finally:
        with scan_services.engine.begin() as connection:
            if trigger_created:
                connection.exec_driver_sql(
                    f'DROP TRIGGER IF EXISTS "{trigger_name}" ON observations'
                )
            if function_created:
                connection.exec_driver_sql(
                    f'DROP FUNCTION IF EXISTS "{function_name}"()'
                )

    assert _observation_count(scan_services, scan.id) == 0
    assert _completed_audit_count(scan_services, scan.id) == 0
    with scan_services.sessions() as session:
        persisted = session.get(Scan, scan.id)
        job = session.get(ScanProcessingJob, lease.job_id)
        assert persisted is not None and job is not None
        assert persisted.status == "processing"
        assert persisted.adapter_id is None
        assert persisted.normalization_metadata is None
        assert job.status == "pending"
        assert job.error_code == "SCAN_PROCESSING_FAILED"
        assert job.lease_token is None


def test_cross_tenant_observation_foreign_keys_reject_mismatched_parent(
    scan_services: ScanServiceContext,
) -> None:
    source_actor = create_actor(scan_services)
    other_actor = create_actor(scan_services)
    scan = _ingest(scan_services, source_actor, key="cross-tenant-observation-fk")
    context, result = _context_and_result(scan_services, scan.id)
    finding = result.observations[0]

    with scan_services.sessions() as session:
        from repocheck_api.models import Organisation

        other_organisation = session.get(Organisation, other_actor.organisation_id)
        assert other_organisation is not None
        row = Observation(
            organisation_id=other_actor.organisation_id,
            scan_id=scan.id,
            evidence_id=scan.evidence_id,
            finding_type=finding.finding_type,
            rule_id=finding.rule_id,
            component_identity=finding.component_identity,
            installed_version=finding.installed_version,
            subject_type=finding.subject_type,
            subject_identity=finding.subject_identity,
            scanner_severity=finding.scanner_severity,
            fingerprint_version=finding.fingerprint_version,
            fingerprint=finding.fingerprint,
            adapter_id=result.adapter_id,
            adapter_version=result.adapter_version,
            evidence_locator=finding.evidence_locator,
            location=finding.location.as_dict(),
            normalized_payload=finding.as_dict(),
        )
        session.add(row)
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()

    assert _observation_count(scan_services, scan.id) == 0
    assert context.organisation_id == scan.organisation_id
