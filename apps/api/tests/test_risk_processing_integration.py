from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from io import BytesIO
from threading import Barrier

import pytest
import test_findings_processing as findings
import test_risk_processing as acceptance
from fastapi.testclient import TestClient
from repocheck_api.adapters.sdk import NormalizedObservation
from repocheck_api.findings.service import CorrelationSummary
from repocheck_api.main import create_app
from repocheck_api.models import Observation, Scan, ScanProcessingJob
from repocheck_api.scans import observations as completion
from repocheck_api.scans import processing
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.service_v2 import ingest_scan_v2
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import select, text
from sqlalchemy.orm import Session


def _startup_backfill(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    acceptance.test_startup_backfills_existing_findings_and_reuses_immutable_history(
        client, monkeypatch, retain_history=False
    )


def _startup_restore_cursor(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    acceptance.test_startup_backfills_existing_findings_and_reuses_immutable_history(
        client, monkeypatch, retain_history=True
    )


_SCENARIOS: tuple[Callable[[TestClient, pytest.MonkeyPatch], None], ...] = (
    _startup_backfill,
    _startup_restore_cursor,
    acceptance.test_worker_risk_lifecycle_retains_old_scores_and_explains_current_and_history,
    acceptance.test_tracking_changes_risk_workflow_inputs_without_rewriting_scan_events,
    acceptance.test_late_historical_scan_cannot_replace_current_risk_severity_or_context,
    acceptance.test_newer_clean_before_old_positive_has_truthful_resolved_risk_inputs,
    acceptance.test_all_four_worker_finding_types_store_safe_unknown_context_risk,
    acceptance.test_scanner_context_hints_do_not_become_authoritative_risk_inputs,
    acceptance.test_risk_failure_rolls_back_worker_findings_and_completion_atomically,
    acceptance.test_expired_completion_lease_does_not_write_risk,
)


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)
@pytest.mark.parametrize("scenario", _SCENARIOS, ids=lambda scenario: scenario.__name__)
def test_atomic_worker_risk_with_actual_services(
    scenario: Callable[[TestClient, pytest.MonkeyPatch], None],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(findings, "_evidence_store", lambda: services.store)
        process = findings._process_fixture
        monkeypatch.setattr(
            findings, "_process_fixture", partial(process, queue=services.queue)
        )
        with TestClient(app) as client:
            scenario(client, monkeypatch)
        assert acceptance._CANARY not in caplog.text


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)
def test_concurrent_worker_risk_keeps_latest_current_input_after_audit_key_share(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        first = findings.build_v2_ingest_fixture(services.sessions)
        second = findings._repeat_run(
            services.sessions,
            first,
            acceptance._changed_report(first.report, "CRITICAL"),
        )
        scan_ids: list[str] = []
        leases: list[JobLease] = []
        for fixture in (first, second):
            with services.sessions() as session:
                accepted = ingest_scan_v2(
                    session,
                    fixture.uploader_actor,
                    fixture.envelope,
                    BytesIO(fixture.report),
                    idempotency_key=f"risk-concurrent-{fixture.run_id}",
                    store_factory=lambda: services.store,
                )
                scan_ids.append(accepted.scan.id)
            with services.sessions() as session, session.begin():
                job = session.scalar(
                    select(ScanProcessingJob).where(
                        ScanProcessingJob.scan_id == accepted.scan.id
                    )
                )
                assert job is not None
                services.queue.publish(job.id)
                assert services.queue.consume(timeout_seconds=1) == job.id
                lease = claim_job(session, job_id=job.id)
                assert lease is not None
                leases.append(lease)

        correlate = completion.correlate_scan_result
        barrier = Barrier(2)

        def after_audit_flush(
            session: Session,
            scan: Scan,
            pairs: Sequence[tuple[Observation, NormalizedObservation]],
        ) -> CorrelationSummary:
            session.flush()
            session.execute(text("SET LOCAL lock_timeout='5s'"))
            session.execute(text("SET LOCAL statement_timeout='15s'"))
            assert (
                session.scalar(
                    text(
                        "SELECT count(*) FROM audit_events WHERE action='scan.completed' AND target_id=:id"
                    ),
                    {"id": scan.id},
                )
                == 1
            )
            barrier.wait(timeout=10)
            return correlate(session, scan, pairs)

        monkeypatch.setattr(completion, "correlate_scan_result", after_audit_flush)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(
                    processing.process_job, services.sessions, services.store, lease
                )
                for lease in leases
            ]
            for future in futures:
                future.result(timeout=20)
        with services.sessions() as session:
            scans = session.scalars(select(Scan).where(Scan.id.in_(scan_ids))).all()
            assert len(scans) == 2
            assert all(scan.status == "completed" for scan in scans)
            records = acceptance._current(session, first.organisation_id)
            assert records and {row.score for row in records.values()} == {35}
            sequences: dict[str, int] = {
                finding_id: sequence
                for finding_id, sequence in session.execute(
                    text("SELECT id,last_event_sequence FROM findings")
                )
            }
            for finding_id, row in records.items():
                assert row.inputs["scannerSeverity"] == "CRITICAL"
                assert row.inputs["findingEventSequence"] == sequences[finding_id]
