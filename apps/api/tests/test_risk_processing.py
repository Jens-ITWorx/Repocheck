from __future__ import annotations

import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import NoReturn, cast

import pytest
import test_findings_processing as findings
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import (
    ApiToken,
    FindingRiskCursor,
    RiskEvaluation,
    Scan,
    ScanProcessingJob,
)
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session
from test_scan_v2_ingest import (
    DEFAULT_V2_REPORT,
    V2IngestFixture,
    build_v2_ingest_fixture,
)

_CANARY = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"
_FACTOR_KEYS = (
    "severity",
    "known_exploited",
    "exploit_probability",
    "runtime_exposure",
    "asset_criticality",
    "fix_available",
)
_SEVERITY = {"UNKNOWN": 5, "LOW": 5, "MEDIUM": 12, "HIGH": 22, "CRITICAL": 30}


def _json(value: object) -> dict[str, object]:
    payload = json.loads(value) if isinstance(value, str) else value
    assert isinstance(payload, dict)
    return cast(dict[str, object], payload)


@dataclass(frozen=True)
class RiskRecord:
    id: str
    finding_id: str
    score: int
    band: str
    inputs: dict[str, object]
    contributions: list[dict[str, object]]


def _current(session: Session, organisation_id: str) -> dict[str, RiskRecord]:
    rows = session.execute(
        text(
            "SELECT e.id,e.finding_id,e.score,e.band,e.input_snapshot,e.contributions "
            "FROM finding_risk_cursors c JOIN risk_evaluations e "
            "ON e.organisation_id=c.organisation_id AND e.finding_id=c.finding_id "
            "AND e.id=c.evaluation_id WHERE c.organisation_id=:org ORDER BY e.finding_id"
        ),
        {"org": organisation_id},
    ).mappings()
    result = {}
    for row in rows:
        contributions = row["contributions"]
        if isinstance(contributions, str):
            contributions = json.loads(contributions)
        assert isinstance(contributions, list)
        result[row["finding_id"]] = RiskRecord(
            row["id"],
            row["finding_id"],
            row["score"],
            row["band"],
            _json(row["input_snapshot"]),
            cast(list[dict[str, object]], contributions),
        )
    return result


def _history(session: Session, organisation_id: str) -> dict[str, tuple[object, ...]]:
    rows = session.execute(
        text(
            "SELECT id,finding_id,score,band,input_digest,evaluation_digest,"
            "input_snapshot,contributions FROM risk_evaluations "
            "WHERE organisation_id=:org ORDER BY id"
        ),
        {"org": organisation_id},
    ).all()
    return {
        row[0]: (
            *row[1:6],
            json.dumps(_json(row[6]), sort_keys=True),
            json.dumps(
                json.loads(row[7]) if isinstance(row[7], str) else row[7],
                sort_keys=True,
            ),
        )
        for row in rows
    }


def _read_headers(session: Session, fixture: V2IngestFixture) -> dict[str, str]:
    token = secrets.token_urlsafe(32)
    session.add(
        ApiToken(
            service_identity_id=fixture.uploader_id,
            token_hash=hash_service_token(token),
            scopes=["findings:read"],
        )
    )
    session.commit()
    return {"Authorization": f"Bearer {token}"}


def _changed_report(report: bytes, severity: str) -> bytes:
    payload = json.loads(report)
    for result in payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["Severity"] = severity
    return json.dumps(payload).encode()


@pytest.mark.parametrize("retain_history", [False, True])
def test_startup_backfills_existing_findings_and_reuses_immutable_history(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, retain_history: bool
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions)
    findings._process_fixture(
        sessions, fixture, findings._evidence_store(), monkeypatch
    )
    with sessions() as session, session.begin():
        original = _history(session, fixture.organisation_id)
        assert len(original) == 2
        session.execute(
            delete(FindingRiskCursor).where(
                FindingRiskCursor.organisation_id == fixture.organisation_id
            )
        )
        if not retain_history:
            session.execute(
                delete(RiskEvaluation).where(
                    RiskEvaluation.organisation_id == fixture.organisation_id
                )
            )
    with TestClient(client.app):
        with sessions() as session:
            current = _current(session, fixture.organisation_id)
            assert sorted(record.score for record in current.values()) == [10, 27]
            backfilled = _history(session, fixture.organisation_id)
            assert len(backfilled) == 2
            if retain_history:
                assert backfilled == original
    with TestClient(client.app):
        with sessions() as session:
            assert _history(session, fixture.organisation_id) == backfilled
            assert _current(session, fixture.organisation_id) == current


def test_worker_risk_lifecycle_retains_old_scores_and_explains_current_and_history(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    first = build_v2_ingest_fixture(sessions)
    store = findings._evidence_store()
    findings._process_fixture(sessions, first, store, monkeypatch)
    with sessions() as session:
        initial = _current(session, first.organisation_id)
        assert sorted(record.score for record in initial.values()) == [10, 27]
        assert sorted(record.band for record in initial.values()) == ["low", "moderate"]
        initial_history = _history(session, first.organisation_id)
        headers = _read_headers(session, first)

    repeated = findings._repeat_run(sessions, first, first.report)
    findings._process_fixture(sessions, repeated, store, monkeypatch)
    changed_report = _changed_report(first.report, "CRITICAL")
    changed = findings._repeat_run(sessions, first, changed_report)
    findings._process_fixture(sessions, changed, store, monkeypatch)
    with sessions() as session:
        critical = _current(session, first.organisation_id)
        assert set(critical) == set(initial)
        assert {row.score for row in critical.values()} == {35}
        assert all(row.inputs["state"] == "active" for row in critical.values())
        after = _history(session, first.organisation_id)
        assert all(after[key] == value for key, value in initial_history.items())

    clean = findings._repeat_run(sessions, first, findings._clean_report(first.report))
    findings._process_fixture(sessions, clean, store, monkeypatch)
    with sessions() as session:
        resolved = _current(session, first.organisation_id)
        assert all(row.inputs["state"] == "resolved" for row in resolved.values())
        assert {row.score for row in resolved.values()} == {35}
        assert all(resolved[key].id != critical[key].id for key in resolved)
    regressed = findings._repeat_run(sessions, first, changed_report)
    findings._process_fixture(sessions, regressed, store, monkeypatch)
    with sessions() as session:
        current = _current(session, first.organisation_id)
        assert all(row.inputs["state"] == "active" for row in current.values())
        assert all(current[key].id != resolved[key].id for key in current)
        before_get = _history(session, first.organisation_id)

    for finding_id, row in initial.items():
        live = client.get(f"/api/v1/findings/{finding_id}/risk", headers=headers)
        assert live.status_code == 200, live.text
        assert live.json()["evaluationId"] == current[finding_id].id
        assert live.json()["score"] == 35
        historic = client.get(
            f"/api/v1/findings/{finding_id}/risk",
            params={"evaluationId": row.id},
            headers=headers,
        )
        assert historic.status_code == 200, historic.text
        assert historic.json()["score"] == row.score
        assert historic.json()["isCurrent"] is False
        history = client.get(
            f"/api/v1/findings/{finding_id}/risk/history",
            params={"limit": 1},
            headers=headers,
        )
        assert history.status_code == 200
        history_page = history.json()
        assert history_page["findingId"] == finding_id
        assert history_page["organisationId"] == first.organisation_id
        assert history_page["items"][0]["evaluationId"] == current[finding_id].id
        assert "inputSnapshot" not in history_page["items"][0]
        assert history_page["nextOffset"] == 1
        next_page = client.get(
            f"/api/v1/findings/{finding_id}/risk/history",
            params={"limit": 1, "offset": 1},
            headers=headers,
        ).json()
        assert next_page["items"][0]["evaluationId"] == resolved[finding_id].id
    with sessions() as session:
        assert _history(session, first.organisation_id) == before_get


def test_tracking_changes_risk_workflow_inputs_without_rewriting_scan_events(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions)
    findings._process_fixture(
        sessions, fixture, findings._evidence_store(), monkeypatch
    )
    with sessions() as session:
        initial = _current(session, fixture.organisation_id)
        assert initial and all(
            record.inputs["operationalState"] == "untracked"
            for record in initial.values()
        )
        history = _history(session, fixture.organisation_id)
        events = tuple(session.execute(text("SELECT id,sequence FROM finding_events")))
    findings._set_tracking(sessions, fixture, tracked=True)
    with sessions() as session:
        tracked = _current(session, fixture.organisation_id)
        assert all(
            row.inputs["operationalState"] == "active" for row in tracked.values()
        )
        assert all(tracked[key].score == initial[key].score for key in initial)
        assert all(tracked[key].id != initial[key].id for key in initial)
        assert (
            tuple(session.execute(text("SELECT id,sequence FROM finding_events")))
            == events
        )
        current_history = _history(session, fixture.organisation_id)
        assert all(current_history[key] == value for key, value in history.items())
    findings._set_tracking(sessions, fixture, tracked=False)
    with sessions() as session:
        untracked = _current(session, fixture.organisation_id)
        assert all(
            row.inputs["operationalState"] == "untracked" for row in untracked.values()
        )
        assert (
            tuple(session.execute(text("SELECT id,sequence FROM finding_events")))
            == events
        )


def test_late_historical_scan_cannot_replace_current_risk_severity_or_context(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    historical = build_v2_ingest_fixture(sessions)
    head = findings._advance_head(sessions, historical)
    current_fixture = findings._repeat_run(
        sessions,
        historical,
        _changed_report(historical.report, "CRITICAL"),
        branch_head_event_id=head,
    )
    store = findings._evidence_store()
    findings._process_fixture(sessions, current_fixture, store, monkeypatch)
    with sessions() as session:
        before = _current(session, historical.organisation_id)
        history = _history(session, historical.organisation_id)
        assert before and {row.score for row in before.values()} == {35}
    findings._process_fixture(sessions, historical, store, monkeypatch)
    with sessions() as session:
        after = _current(session, historical.organisation_id)
        assert set(after) == set(before)
        assert {row.score for row in after.values()} == {35}
        assert all(
            row.inputs["scannerSeverity"] == "CRITICAL" for row in after.values()
        )
        assert all(row.inputs["state"] == "active" for row in after.values())
        retained = _history(session, historical.organisation_id)
        assert all(retained[key] == value for key, value in history.items())


def test_newer_clean_before_old_positive_has_truthful_resolved_risk_inputs(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    positive = build_v2_ingest_fixture(sessions)
    clean = findings._repeat_run(
        sessions, positive, findings._clean_report(positive.report)
    )
    store = findings._evidence_store()
    findings._process_fixture(sessions, clean, store, monkeypatch)
    findings._process_fixture(sessions, positive, store, monkeypatch)
    with sessions() as session:
        risks = _current(session, positive.organisation_id)
        assert risks and all(
            row.inputs["state"] == "resolved" for row in risks.values()
        )
        assert all(
            row.inputs["operationalState"] == "untracked" for row in risks.values()
        )


def test_all_four_worker_finding_types_store_safe_unknown_context_risk(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions, report=findings._all_types_report())
    findings._process_fixture(
        sessions, fixture, findings._evidence_store(), monkeypatch
    )
    with sessions() as session:
        records = _current(session, fixture.organisation_id)
        assert {row.inputs["findingType"] for row in records.values()} == {
            "vulnerability",
            "misconfiguration",
            "secret",
            "license",
        }
        for row in records.values():
            context = _json(row.inputs["context"])
            assert context["dataMode"] == "unknown"
            assert context["knownExploited"] is None and context["epss"] is None
            assert context["runtimeContexts"] is None
            assert context["assetCriticality"] is None
            assert [factor["key"] for factor in row.contributions] == list(_FACTOR_KEYS)
            assert row.score == _SEVERITY[str(row.inputs["scannerSeverity"])] + (
                5 if row.inputs["reportedFixAvailable"] is True else 0
            )
            assert (
                sum(int(cast(int, factor["value"])) for factor in row.contributions)
                == row.score
            )
        assert _CANARY not in repr(_history(session, fixture.organisation_id))
        headers = _read_headers(session, fixture)
    for finding_id in records:
        response = client.get(f"/api/v1/findings/{finding_id}/risk", headers=headers)
        assert response.status_code == 200, response.text
        assert _CANARY not in response.text
        assert "secretValueHmacSha256" not in response.text


def test_reported_secret_never_appears_in_risk_completion_logs(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    test_all_four_worker_finding_types_store_safe_unknown_context_risk(
        client, monkeypatch
    )
    assert _CANARY not in caplog.text


def test_scanner_context_hints_do_not_become_authoritative_risk_inputs(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    payload = json.loads(DEFAULT_V2_REPORT)
    payload["Metadata"]["Environment"] = "production"
    payload["Metadata"]["InternetExposed"] = True
    for result in payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability.update(
                {
                    "RiskScore": 100,
                    "KEV": True,
                    "EPSS": 1,
                    "AssetCriticality": "critical",
                }
            )
    fixture = build_v2_ingest_fixture(sessions, report=json.dumps(payload).encode())
    findings._process_fixture(
        sessions, fixture, findings._evidence_store(), monkeypatch
    )
    with sessions() as session:
        records = _current(session, fixture.organisation_id)
        assert sorted(row.score for row in records.values()) == [10, 27]
        assert all(
            _json(row.inputs["context"])["dataMode"] == "unknown"
            for row in records.values()
        )


def test_risk_failure_rolls_back_worker_findings_and_completion_atomically(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repocheck_api.scans import observations as completion

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions, report=findings._all_types_report())
    store = findings._evidence_store()
    evaluated = False
    evaluate = completion.evaluate_findings

    def fail_after_evaluation(
        session: Session, *, organisation_id: str, finding_ids: Sequence[str]
    ) -> NoReturn:
        nonlocal evaluated
        evaluate(session, organisation_id=organisation_id, finding_ids=finding_ids)
        session.flush()
        assert session.scalar(text("SELECT count(*) FROM risk_evaluations")) > 0
        evaluated = True
        raise completion.ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")

    monkeypatch.setattr(completion, "evaluate_findings", fail_after_evaluation)
    scan_id = findings._process_fixture(
        sessions, fixture, store, monkeypatch, expected_error="SCAN_EVIDENCE_INTEGRITY"
    )
    assert evaluated
    with sessions() as session:
        assert findings._domain_counts(session) == (0,) * 7
        for query in (
            "SELECT count(*) FROM observations",
            "SELECT count(*) FROM risk_evaluations",
            "SELECT count(*) FROM finding_risk_cursors",
        ):
            assert session.scalar(text(query)) == 0
        assert (
            session.scalar(
                text("SELECT count(*) FROM audit_events WHERE action='scan.completed'")
            )
            == 0
        )
        scan = session.get(Scan, scan_id)
        assert scan is not None and scan.adapter_id is None
        assert scan.normalization_metadata is None
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None and job.status == "failed"
        assert session.scalar(text("SELECT count(*) FROM evidence_objects")) == 1


def test_expired_completion_lease_does_not_write_risk(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings.test_expired_worker_lease_cannot_persist_canonical_or_observation_effects(
        client, monkeypatch
    )
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session:
        assert session.scalar(text("SELECT count(*) FROM risk_evaluations")) == 0
        assert session.scalar(text("SELECT count(*) FROM finding_risk_cursors")) == 0
