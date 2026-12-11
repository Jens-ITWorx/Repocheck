from __future__ import annotations

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from io import BytesIO
from threading import Barrier

import pytest
import test_findings_processing as acceptance
from fastapi.testclient import TestClient
from repocheck_api.adapters.sdk import NormalizedObservation
from repocheck_api.main import create_app
from repocheck_api.models import AuditEvent, Observation, Scan, ScanProcessingJob
from repocheck_api.scans import observations as completion
from repocheck_api.scans import processing
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.service_v2 import ingest_scan_v2
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import select, text
from sqlalchemy.orm import Session

_SCENARIOS: tuple[Callable[[TestClient, pytest.MonkeyPatch], None], ...] = (
    acceptance.test_duplicate_scanner_rows_keep_canonical_metadata_stable_when_reordered,
    acceptance.test_verified_worker_creates_all_types_and_replay_keeps_canonical_history,
    acceptance.test_worker_preserves_identity_through_repeat_change_clean_and_regression,
    acceptance.test_newer_clean_worker_completion_prevents_late_positive_resurrection,
    acceptance.test_partial_positive_blocks_older_clean_and_partial_absence_has_no_authority,
    acceptance.test_partial_clean_before_old_positive_does_not_create_a_false_clean_watermark,
    acceptance.test_historical_head_worker_links_evidence_without_rewinding_current_metadata,
    acceptance.test_first_historical_head_positive_is_history_without_current_presence,
    acceptance.test_branch_scopes_share_identity_and_keep_independent_presence,
    acceptance.test_tracking_uses_only_explicit_branches_and_preserves_scan_history,
    acceptance.test_equal_profile_snapshots_under_different_keys_share_authoritative_scope,
    acceptance.test_profile_scopes_cannot_resolve_each_others_presence,
    acceptance.test_legacy_worker_remains_observational_and_never_guesses_repository_lineage,
    acceptance.test_missing_empty_or_unrecognized_report_results_never_resolve_existing_presence,
    acceptance.test_secret_key_revision_keeps_distinct_identity_and_retains_only_safe_history,
    acceptance.test_expired_worker_lease_cannot_persist_canonical_or_observation_effects,
    acceptance.test_correlation_failure_rolls_back_worker_observations_findings_and_completion_audit,
)


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
@pytest.mark.parametrize("scenario", _SCENARIOS, ids=lambda scenario: scenario.__name__)
def test_canonical_worker_lifecycle_with_real_services(
    scenario: Callable[[TestClient, pytest.MonkeyPatch], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A fresh migrated schema, MinIO bucket and Redis key for every scenario
    # permit independent SQL assertions without inheriting another test's rows.
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(acceptance, "_evidence_store", lambda: services.store)
        process = acceptance._process_fixture
        monkeypatch.setattr(
            acceptance, "_process_fixture", partial(process, queue=services.queue)
        )
        legacy_process = acceptance._process_legacy_fixture
        monkeypatch.setattr(
            acceptance,
            "_process_legacy_fixture",
            partial(legacy_process, queue=services.queue),
        )
        with TestClient(app) as client:
            scenario(client, monkeypatch)


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_two_worker_completions_serialize_after_preflushed_tenant_completion_audits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        first = acceptance.build_v2_ingest_fixture(services.sessions)
        second = acceptance._repeat_run(services.sessions, first, first.report)
        leases: list[JobLease] = []
        scan_ids: list[str] = []
        for fixture in (first, second):
            with services.sessions() as session:
                accepted = ingest_scan_v2(
                    session,
                    fixture.uploader_actor,
                    fixture.envelope,
                    BytesIO(fixture.report),
                    idempotency_key=f"parallel-{fixture.run_id}",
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

        def synchronize_after_audit_flush(
            session: Session,
            scan: Scan,
            pairs: list[tuple[Observation, NormalizedObservation]],
        ) -> object:
            session.flush()
            assert (
                session.scalar(
                    select(AuditEvent.id).where(
                        AuditEvent.organisation_id == first.organisation_id,
                        AuditEvent.target_id == scan.id,
                        AuditEvent.action == "scan.completed",
                    )
                )
                is not None
            )
            # Both transactions now hold the real foreign-key key-share locks
            # produced by completion audits. Ordinary FOR UPDATE can deadlock;
            # the canonical tenant writer must use FOR NO KEY UPDATE.
            session.execute(text("SET LOCAL lock_timeout = '10s'"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            barrier.wait(timeout=15)
            selected = list(reversed(pairs)) if scan.id == scan_ids[1] else pairs
            return correlate(session, scan, selected)

        monkeypatch.setattr(
            completion, "correlate_scan_result", synchronize_after_audit_flush
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(
                    processing.process_job, services.sessions, services.store, lease
                )
                for lease in leases
            ]
            for future in futures:
                future.result(timeout=60)

        with services.sessions() as session:
            scans = session.scalars(select(Scan).where(Scan.id.in_(scan_ids))).all()
            assert len(scans) == 2
            assert all(scan.status == "completed" for scan in scans), [
                (scan.status, scan.error_code, scan.safe_error_summary)
                for scan in scans
            ]
            observation_count = session.scalar(
                text("SELECT count(*) FROM observations")
            )
            assert observation_count == 4
            assert session.scalar(text("SELECT count(*) FROM findings")) == 2
            assert (
                session.scalar(text("SELECT count(*) FROM finding_observations"))
                == observation_count
            )
            assert (
                session.scalar(text("SELECT count(*) FROM finding_scan_assessments"))
                == 2
            )
            events = session.execute(
                text(
                    "SELECT finding_id, sequence FROM finding_events ORDER BY finding_id, sequence"
                )
            ).all()
            sequences: dict[str, list[int]] = {}
            for finding_id, sequence in events:
                sequences.setdefault(finding_id, []).append(sequence)
            assert len(sequences) == 2
            assert all(sequence == [1, 2] for sequence in sequences.values())
            assert set(
                session.scalars(
                    text(
                        "SELECT a.issued_run_id FROM finding_scope_type_cursors c "
                        "JOIN finding_scan_assessments a ON a.id = c.assessment_id"
                    )
                )
            ) == {second.run_id}
