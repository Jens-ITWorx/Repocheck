"""Batched scan completion writes exactly what the per-Finding writes did.

``legacy_finding_writes`` holds the frozen per-Finding correlation, lifecycle
work sync and risk evaluation. For every scan completion of the covered
scenarios the legacy writes run first inside a savepoint on the very same
transaction and database state; their rows are captured and rolled back, then
the current batched code runs and must leave identical rows: Findings,
presences, events, observation links, scope cursors, work items and work
events, risk evaluations and risk cursors. Generated row IDs differ between
the two runs, so rows are compared by their natural keys, and digests that
hash a generated ID are checked with the risk verifier instead of by value.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, cast

import legacy_finding_writes as legacy
import pytest
import test_findings_processing as acceptance
import test_risk_processing as risk_acceptance
from fastapi.testclient import TestClient
from repocheck_api.adapters.sdk import NormalizedObservation
from repocheck_api.findings.service import CorrelationSummary
from repocheck_api.main import create_app
from repocheck_api.models import (
    Finding,
    FindingWorkItem,
    Observation,
    RiskEvaluation,
    Scan,
)
from repocheck_api.risk import service as risk_service
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from repocheck_api.scans import observations as completion
from repocheck_api.settings import Settings
from scan_test_support import ScanServiceContext, isolated_scan_services
from sqlalchemy import event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from test_browse_findings_batching import _intelligence_feeds
from test_scan_v2_ingest import build_v2_ingest_fixture

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)

_TABLES = (
    "findings",
    "finding_scopes",
    "finding_scan_assessments",
    "finding_scope_type_cursors",
    "finding_presences",
    "finding_observations",
    "finding_events",
    "finding_work_items",
    "finding_work_events",
    "risk_evaluations",
    "finding_risk_cursors",
)
# Written from the Python clock (not the transaction clock) by the lifecycle
# work hook, so two runs a few milliseconds apart differ only here.
_PYTHON_CLOCK_COLUMNS = {
    "finding_work_items": frozenset({"updated_at"}),
    "finding_work_events": frozenset({"occurred_at"}),
}
# Digests over generated IDs; every row is verified by the risk verifier.
_ID_DIGEST_COLUMNS = {
    "risk_evaluations": frozenset({"input_digest", "evaluation_digest"}),
}


def _rows(session: Session, organisation_id: str) -> dict[str, list[dict[str, Any]]]:
    return {
        table: [
            json.loads(value)
            for value in session.scalars(
                text(
                    f"SELECT row_to_json(t)::text FROM {table} t "  # noqa: S608
                    "WHERE organisation_id = :organisation_id"
                ),
                {"organisation_id": organisation_id},
            )
        ]
        for table in _TABLES
    }


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _labelled(value: object, labels: dict[str, str]) -> object:
    if isinstance(value, str):
        return labels.get(value, value)
    if isinstance(value, list):
        return [_labelled(item, labels) for item in value]
    if isinstance(value, dict):
        return {key: _labelled(item, labels) for key, item in value.items()}
    return value


def _snapshot(
    session: Session,
    organisation_id: str,
    summary: CorrelationSummary,
    evaluation_ids: Sequence[str],
) -> dict[str, object]:
    """Every tenant correlation/risk row, keyed by natural identity."""
    session.flush()
    for evaluation in session.scalars(
        select(RiskEvaluation).where(RiskEvaluation.organisation_id == organisation_id)
    ):
        risk_service._verify_evaluation(session, evaluation)
    rows = _rows(session, organisation_id)
    labels: dict[str, str] = {}
    for row in rows["findings"]:
        labels[row["id"]] = (
            f"finding:{row['finding_type']}:{row['fingerprint_version']}:"
            f"{row['fingerprint']}"
        )
    for row in rows["finding_scopes"]:
        labels[row["id"]] = f"scope:{row['fingerprint_version']}:{row['fingerprint']}"
    for row in rows["finding_scan_assessments"]:
        labels[row["id"]] = f"assessment:{row['scan_id']}"
    for row in rows["finding_presences"]:
        labels[row["id"]] = (
            f"presence:{labels[row['finding_id']]}:{labels[row['scope_id']]}"
        )
    for row in rows["finding_events"]:
        labels[row["id"]] = f"event:{labels[row['finding_id']]}:{row['sequence']}"
    for row in rows["finding_observations"]:
        labels[row["id"]] = f"link:{row['observation_id']}"
    for row in rows["finding_scope_type_cursors"]:
        labels[row["id"]] = (
            f"scope-cursor:{labels[row['scope_id']]}:{row['finding_type']}"
        )
    for row in rows["finding_work_events"]:
        labels[row["id"]] = f"work-event:{labels[row['finding_id']]}:{row['sequence']}"
    for row in rows["finding_risk_cursors"]:
        labels[row["id"]] = f"risk-cursor:{labels[row['finding_id']]}"
    for row in rows["risk_evaluations"]:
        inputs = _canonical(_labelled(row["input_snapshot"], labels))
        labels[row["id"]] = (
            f"risk:{labels[row['finding_id']]}:"
            f"{hashlib.sha256(inputs.encode()).hexdigest()}"
        )
    tables: dict[str, list[str]] = {}
    for table, table_rows in rows.items():
        dropped = _PYTHON_CLOCK_COLUMNS.get(table, frozenset()) | (
            _ID_DIGEST_COLUMNS.get(table, frozenset())
        )
        tables[table] = sorted(
            _canonical(
                _labelled(
                    {
                        key: value
                        for key, value in row.items()
                        if key not in dropped and key != "id"
                    }
                    | {"_label": labels.get(row.get("id", ""), None)},
                    labels,
                )
            )
            for row in table_rows
        )
    return {
        "tables": tables,
        "summary": {
            "findings": sorted(labels[item] for item in summary.finding_ids),
            "events": summary.event_count,
            "assessment": labels[summary.assessment_id],
        },
        "evaluations": sorted(labels[item] for item in evaluation_ids),
    }


def _difference(current: dict[str, object], legacy: dict[str, object] | None) -> str:
    if legacy is None:
        return "legacy produced no snapshot"
    for key in ("summary", "evaluations"):
        if current[key] != legacy[key]:
            return f"{key}: current={current[key]!r} legacy={legacy[key]!r}"
    current_tables = cast(dict[str, list[str]], current["tables"])
    legacy_tables = cast(dict[str, list[str]], legacy["tables"])
    for table in _TABLES:
        extra = sorted(set(current_tables[table]) - set(legacy_tables[table]))
        missing = sorted(set(legacy_tables[table]) - set(current_tables[table]))
        if extra or missing or len(current_tables[table]) != len(legacy_tables[table]):
            return (
                f"{table}: current-only={extra[:1]!r} legacy-only={missing[:1]!r} "
                f"rows={len(current_tables[table])}/{len(legacy_tables[table])}"
            )
    return "snapshots differ"


class DualRun:
    """Run legacy and current scan completion writes on the same state."""

    def __init__(self) -> None:
        self.compared = 0
        self.matched_failures = 0
        # Scan processing turns any exception into a retryable job failure, so
        # mismatches are recorded here and asserted by the test itself.
        self.mismatches: list[str] = []
        self._legacy_error: type[BaseException] | None = None
        self._legacy_snapshot: dict[str, object] | None = None
        self._summary: CorrelationSummary | None = None
        self._current_correlate = completion.correlate_scan_result
        self._current_evaluate = completion.evaluate_findings

    def correlate(
        self,
        session: Session,
        scan: Scan,
        pairs: Sequence[tuple[Observation, NormalizedObservation]],
    ) -> CorrelationSummary:
        self._legacy_error = None
        self._legacy_snapshot = None
        nested = session.begin_nested()
        try:
            summary = legacy.correlate_scan_result(session, scan, pairs)
            evaluations = legacy.evaluate_findings(
                session,
                organisation_id=scan.organisation_id,
                finding_ids=summary.finding_ids,
            )
            self._legacy_snapshot = _snapshot(
                session, scan.organisation_id, summary, evaluations
            )
        except Exception as error:  # compared with the current outcome below
            self._legacy_error = type(error)
        finally:
            nested.rollback()
        try:
            self._summary = self._current_correlate(session, scan, pairs)
        except Exception as error:
            self._expect_failure(error)
            raise
        return self._summary

    def _expect_failure(self, error: Exception) -> None:
        if self._legacy_error is not type(error):
            self._mismatch(f"current raised {type(error).__name__}, legacy did not")
        self.matched_failures += 1

    def _mismatch(self, message: str) -> None:
        self.mismatches.append(message)
        raise AssertionError(message)

    def evaluate(
        self, session: Session, *, organisation_id: str, finding_ids: Sequence[str]
    ) -> tuple[str, ...]:
        try:
            evaluations = self._current_evaluate(
                session, organisation_id=organisation_id, finding_ids=finding_ids
            )
        except Exception as error:
            self._expect_failure(error)
            raise
        if self._legacy_error is not None:
            self._mismatch(
                f"legacy raised {self._legacy_error.__name__}, current did not"
            )
        assert self._summary is not None
        current = _snapshot(session, organisation_id, self._summary, evaluations)
        if current != self._legacy_snapshot:
            self._mismatch(_difference(current, self._legacy_snapshot))
        self.compared += 1
        return evaluations


@contextmanager
def _dual_run(monkeypatch: pytest.MonkeyPatch) -> Iterator[DualRun]:
    dual = DualRun()
    monkeypatch.setattr(completion, "correlate_scan_result", dual.correlate)
    monkeypatch.setattr(completion, "evaluate_findings", dual.evaluate)
    yield dual


@contextmanager
def _services_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[ScanServiceContext, TestClient]]:
    with isolated_scan_services() as services:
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
            yield services, client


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
    risk_acceptance.test_worker_risk_lifecycle_retains_old_scores_and_explains_current_and_history,
    risk_acceptance.test_tracking_changes_risk_workflow_inputs_without_rewriting_scan_events,
    risk_acceptance.test_late_historical_scan_cannot_replace_current_risk_severity_or_context,
    risk_acceptance.test_newer_clean_before_old_positive_has_truthful_resolved_risk_inputs,
    risk_acceptance.test_all_four_worker_finding_types_store_safe_unknown_context_risk,
    risk_acceptance.test_scanner_context_hints_do_not_become_authoritative_risk_inputs,
)


@pytest.mark.parametrize("scenario", _SCENARIOS, ids=lambda scenario: scenario.__name__)
def test_batched_completion_matches_legacy_writes_in_lifecycle_scenarios(
    scenario: Callable[[TestClient, pytest.MonkeyPatch], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _services_client(monkeypatch) as (_, client), _dual_run(monkeypatch) as dual:
        try:
            scenario(client, monkeypatch)
        finally:
            assert not dual.mismatches, dual.mismatches[0]
    assert dual.compared >= 1


def _volume_report(indexes: Sequence[int], *, severity_shift: frozenset[int]) -> bytes:
    template = json.loads(
        acceptance._FIXTURES.joinpath("repository-vulnerabilities.json").read_bytes()
    )
    result = {
        key: value
        for key, value in template["Results"][0].items()
        if key != "Vulnerabilities"
    }
    base = template["Results"][0]["Vulnerabilities"][0]
    severities = ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN")
    vulnerabilities = []
    for index in indexes:
        cve = f"CVE-2026-{index:05d}"
        package = f"pkg{index % 97}"
        version = f"1.{index % 13}.0"
        severity = severities[(index + (1 if index in severity_shift else 0)) % 5]
        vulnerabilities.append(
            base
            | {
                "VulnerabilityID": cve,
                "PkgName": package,
                "PkgIdentifier": {"PURL": f"pkg:pypi/{package}@{version}"},
                "InstalledVersion": version,
                "FixedVersion": f"1.{index % 13}.1" if index % 3 else "",
                "Severity": severity,
                "PrimaryURL": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "References": [f"https://nvd.nist.gov/vuln/detail/{cve}"],
            }
        )
    result["Vulnerabilities"] = vulnerabilities
    return json.dumps(
        {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}, "Results": [result]}
    ).encode()


def _seed_work_and_intelligence(
    sessions: sessionmaker[Session], organisation_id: str
) -> None:
    with sessions() as session, session.begin():
        findings = session.scalars(
            select(Finding)
            .where(Finding.organisation_id == organisation_id)
            .order_by(Finding.fingerprint)
        ).all()
        statuses = ("untriaged", "triaged", "fix_planned", "closed", "verifying")
        for index, row in enumerate(findings):
            if index % 4 == 0:
                session.add(
                    FindingWorkItem(
                        organisation_id=organisation_id,
                        finding_id=row.id,
                        status=statuses[index % len(statuses)],
                        assignee_user_id=None,
                        due_on=None,
                        version=1,
                        updated_at=datetime.now(UTC),
                    )
                )
        session.flush()
        intel = findings[::37]
        source = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
        _intelligence_feeds(
            session,
            organisation_id,
            [cast(str, row.identity_snapshot["ruleId"]) for row in intel],
            source,
        )
        for row in intel:
            assert (
                apply_finding_intelligence_context(
                    session,
                    organisation_id=organisation_id,
                    finding_id=row.id,
                    clock=lambda: source + timedelta(hours=1),
                )
                is not None
            )


def test_batched_completion_matches_legacy_writes_across_batches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hundreds of Findings per batch through new, changed, resolved, regressed,
    work close/reopen, verified V2 intelligence context and tracking changes."""
    with (
        _services_client(monkeypatch) as (services, _),
        _dual_run(monkeypatch) as dual,
    ):
        try:
            _run_volume_scenario(services, monkeypatch)
        finally:
            assert not dual.mismatches, dual.mismatches[0]
    assert dual.compared == 4


def _run_volume_scenario(
    services: ScanServiceContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    first_indexes = range(1100)
    sessions = services.sessions
    first = build_v2_ingest_fixture(
        sessions, report=_volume_report(first_indexes, severity_shift=frozenset())
    )
    acceptance._set_tracking(sessions, first, tracked=True)
    acceptance._process_fixture(sessions, first, services.store, monkeypatch)
    _seed_work_and_intelligence(sessions, first.organisation_id)

    # 300 resolved, 200 changed, 100 new.
    dropped = frozenset(range(100, 1100, 3)) - frozenset(range(1000, 1100))
    second_indexes = sorted((set(first_indexes) - dropped) | set(range(1100, 1200)))
    changed = frozenset(range(0, 1100, 5))
    second = acceptance._repeat_run(
        sessions,
        first,
        _volume_report(second_indexes, severity_shift=changed),
    )
    acceptance._process_fixture(sessions, second, services.store, monkeypatch)

    # Everything dropped regresses; the changed severities stay.
    third_indexes = sorted(set(second_indexes) | dropped)
    third = acceptance._repeat_run(
        sessions,
        first,
        _volume_report(third_indexes, severity_shift=changed),
    )
    acceptance._process_fixture(sessions, third, services.store, monkeypatch)

    # Untracked: operational state moves while presence history stays.
    acceptance._set_tracking(sessions, first, tracked=False)
    fourth = acceptance._repeat_run(
        sessions,
        first,
        _volume_report(second_indexes, severity_shift=frozenset()),
    )
    acceptance._process_fixture(sessions, fourth, services.store, monkeypatch)

    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM findings")) == 1200
        work_events = session.scalar(text("SELECT count(*) FROM finding_work_events"))
        assert work_events is not None and work_events > 0
        v2 = session.scalar(
            text(
                "SELECT count(*) FROM risk_evaluations "
                "WHERE input_snapshot -> 'context' ->> 'schemaVersion' "
                "= 'risk-context-v2'"
            )
        )
        assert v2 is not None and v2 > 0


def test_batched_completion_uses_bounded_statements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Statement count grows with batches, not with Findings."""
    with _services_client(monkeypatch) as (services, _):
        sessions = services.sessions
        counts: list[int] = []
        for size in (200, 1200):
            fixture = build_v2_ingest_fixture(
                sessions,
                report=_volume_report(range(size), severity_shift=frozenset()),
            )
            acceptance._set_tracking(sessions, fixture, tracked=True)
            statements = 0

            def count(*_args: object) -> None:
                nonlocal statements
                statements += 1

            engine = cast(Engine, services.engine)
            event.listen(engine, "before_cursor_execute", count)
            try:
                acceptance._process_fixture(
                    sessions, fixture, services.store, monkeypatch
                )
            finally:
                event.remove(engine, "before_cursor_execute", count)
            counts.append(statements)
    small, large = counts
    # Six times the Findings costs only a few more batches of statements.
    assert large < small + 80, counts
