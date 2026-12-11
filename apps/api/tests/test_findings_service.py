from __future__ import annotations

from collections.abc import Sequence
from typing import cast

import pytest
import test_findings_processing as acceptance
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.adapters.sdk import NormalizedObservation
from repocheck_api.findings.core import FindingCorrelationError
from repocheck_api.findings.service import (
    CorrelationSummary,
    correlate_scan_result,
    recompute_repository_operational_states,
)
from repocheck_api.models import Finding, Observation, Scan
from sqlalchemy import select, text
from sqlalchemy.orm import Session


def _completed_clean_scan(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> str:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    original = acceptance.build_v2_ingest_fixture(sessions)
    clean = acceptance._repeat_run(
        sessions, original, acceptance._clean_report(original.report)
    )
    return acceptance._process_fixture(
        sessions,
        clean,
        acceptance._evidence_store(),
        monkeypatch,
    )


def test_completed_assessment_replay_is_read_only_and_returns_original_id(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    scan_id = _completed_clean_scan(client, monkeypatch)
    sessions = client.app.state.session_factory
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        before = acceptance._domain_counts(session)
        summary = correlate_scan_result(session, scan, [])
        after = acceptance._domain_counts(session)
        assessment_id = session.scalar(
            text(
                "SELECT id FROM finding_scan_assessments WHERE organisation_id = :org "
                "AND scan_id = :scan"
            ),
            {"org": scan.organisation_id, "scan": scan.id},
        )
        assert session.in_transaction()
        assert summary.event_count == 0
        assert summary.finding_ids == ()
        assert summary.assessment_id == assessment_id
        assert after == before


def test_mismatched_observation_pair_is_rejected_without_durable_effects(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    scan_id = _completed_clean_scan(client, monkeypatch)
    sessions = client.app.state.session_factory
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        before = acceptance._domain_counts(session)
        malformed = cast(
            list[tuple[Observation, NormalizedObservation]],
            [(cast(Observation, object()), cast(NormalizedObservation, object()))],
        )
        with pytest.raises(FindingCorrelationError) as error:
            correlate_scan_result(session, scan, malformed)
        assert str(error.value) == "Finding correlation input is invalid."
        assert acceptance._domain_counts(session) == before
        assert session.in_transaction()


def test_first_correlation_rejects_omitted_persisted_observations(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repocheck_api.scans import observations as completion

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(
        sessions, report=acceptance._all_types_report()
    )

    def skip_correlation(
        session: Session,
        scan: Scan,
        pairs: Sequence[tuple[Observation, NormalizedObservation]],
    ) -> CorrelationSummary:
        del session, scan, pairs
        # Deliberately omit the assessment and all Finding effects so the later
        # first-correlation call can reject omitted persisted Observations.
        return CorrelationSummary(finding_ids=(), event_count=0, assessment_id="")

    monkeypatch.setattr(completion, "correlate_scan_result", skip_correlation)
    scan_id = acceptance._process_fixture(
        sessions,
        fixture,
        acceptance._evidence_store(),
        monkeypatch,
    )

    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None and scan.status == "completed"
        persisted_observations = session.scalar(
            text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
            {"scan_id": scan_id},
        )
        assert persisted_observations is not None and persisted_observations > 0
        before = acceptance._domain_counts(session)
        with pytest.raises(FindingCorrelationError) as error:
            correlate_scan_result(session, scan, [])
        assert str(error.value) == "Finding correlation input is invalid."
        assert acceptance._domain_counts(session) == before
        assert (
            session.scalar(
                text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
                {"scan_id": scan_id},
            )
            == persisted_observations
        )
        assert session.in_transaction()


def test_correlation_summary_is_immutable() -> None:
    summary = CorrelationSummary(
        finding_ids=("01a0f8f9-6458-72d6-b5cc-9b00dceb15a0",),
        event_count=1,
        assessment_id="01a0f8f9-6458-72d6-b5cc-9b00dceb15a1",
    )
    assert vars(CorrelationSummary)["__dataclass_params__"].frozen is True
    assert summary.finding_ids == ("01a0f8f9-6458-72d6-b5cc-9b00dceb15a0",)


def test_tracking_recompute_changes_only_operational_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(
        sessions, report=acceptance._all_types_report()
    )
    scan_id = acceptance._process_fixture(
        sessions,
        fixture,
        acceptance._evidence_store(),
        monkeypatch,
    )
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        before = [
            (
                item.id,
                item.state,
                item.metadata_snapshot,
                item.metadata_digest,
                item.first_seen_at,
                item.last_seen_at,
                item.resolved_at,
                item.last_event_sequence,
            )
            for item in session.scalars(
                select(Finding)
                .where(Finding.organisation_id == scan.organisation_id)
                .order_by(Finding.id)
            )
        ]
        assert before
        assert all(row[1] == "active" for row in before)
        assert all(
            item.operational_state == "untracked"
            for item in session.scalars(
                select(Finding).where(Finding.organisation_id == scan.organisation_id)
            )
        )

    acceptance._set_tracking(sessions, fixture, tracked=True)
    with sessions() as session:
        rows = session.scalars(
            select(Finding)
            .where(Finding.organisation_id == fixture.organisation_id)
            .order_by(Finding.id)
        ).all()
        after = [
            (
                item.id,
                item.state,
                item.metadata_snapshot,
                item.metadata_digest,
                item.first_seen_at,
                item.last_seen_at,
                item.resolved_at,
                item.last_event_sequence,
            )
            for item in rows
        ]
        assert after == before
        assert all(item.operational_state == "active" for item in rows)

    # The public recomputation helper is intentionally safe when invoked again
    # by a caller-owned transaction; it must not alter lifecycle or history.
    with sessions() as session, session.begin():
        recompute_repository_operational_states(
            session,
            organisation_id=fixture.organisation_id,
            repository_id=fixture.repository_id,
        )
    with sessions() as session:
        rows = session.scalars(
            select(Finding)
            .where(Finding.organisation_id == fixture.organisation_id)
            .order_by(Finding.id)
        ).all()
        assert [
            (
                item.id,
                item.state,
                item.metadata_snapshot,
                item.metadata_digest,
                item.first_seen_at,
                item.last_seen_at,
                item.resolved_at,
                item.last_event_sequence,
            )
            for item in rows
        ] == before
