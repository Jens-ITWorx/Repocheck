from __future__ import annotations

import json
from collections import Counter
from typing import Any, cast

import pytest
import test_findings_processing as processing_support
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import findings as finding_reads
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.findings import (
    get_finding,
    get_project_summary,
    list_finding_events,
    list_finding_evidence,
    list_findings,
)
from repocheck_api.browse.inventory import list_projects, list_repositories, list_scans
from repocheck_api.browse.posture import get_portfolio_posture
from repocheck_api.browse.project_archive import ArchiveError, change_project_visibility
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingEvent,
    FindingObservation,
    FindingRiskCursor,
    Project,
    ProjectArchive,
    Repository,
    RiskEvaluation,
    new_id,
)
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from test_scan_v2_ingest import V2IngestFixture, build_v2_ingest_fixture


def _object(value: object) -> dict[str, Any]:
    assert isinstance(value, dict)
    return cast(dict[str, Any], value)


def _items(page: dict[str, object]) -> list[dict[str, Any]]:
    value = page["items"]
    assert isinstance(value, list)
    return [_object(item) for item in value]


def _seed_findings(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> tuple[V2IngestFixture, str]:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(
        sessions, report=processing_support._all_types_report()
    )
    processing_support._process_fixture(
        sessions,
        fixture,
        processing_support._evidence_store(),
        monkeypatch,
    )
    return fixture, fixture.organisation_id


def test_archived_projects_leave_active_inventory_and_can_be_restored(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    _, org = _seed_findings(client, monkeypatch)
    page = PageRequest(limit=250)
    with client.app.state.session_factory() as session, session.begin():
        project = session.scalars(
            select(Project).where(Project.organisation_id == org)
        ).one()
        targets = {project.id: project.name}
        before = list_findings(session, organisation_id=org, page=page)
        assert before["items"]
        assert list_scans(session, organisation_id=org, page=page)["items"]
        plan = change_project_visibility(
            session,
            organisation_id=org,
            targets=targets,
            archive=True,
            apply_plan_sha256=None,
        )
        assert plan["changeCount"] == 1
        assert session.get(ProjectArchive, (org, project.id)) is None
        with pytest.raises(ArchiveError, match="PROJECT_ARCHIVE_TARGETS_CHANGED"):
            change_project_visibility(
                session,
                organisation_id=new_id(),
                targets=targets,
                archive=True,
                apply_plan_sha256=None,
            )
        with pytest.raises(ArchiveError, match="PROJECT_ARCHIVE_PLAN_CHANGED"):
            change_project_visibility(
                session,
                organisation_id=org,
                targets=targets,
                archive=True,
                apply_plan_sha256="wrong",
            )
        change_project_visibility(
            session,
            organisation_id=org,
            targets=targets,
            archive=True,
            apply_plan_sha256=cast(str, plan["planSha256"]),
        )
        assert list_projects(session, organisation_id=org, page=page)["items"] == []
        assert list_repositories(session, organisation_id=org, page=page)["items"] == []
        assert list_scans(session, organisation_id=org, page=page)["items"] == []
        assert list_findings(session, organisation_id=org, page=page)["items"] == []
        assert (
            get_portfolio_posture(session, organisation_id=org, window_days=30)[
                "projects"
            ]
            == []
        )
        assert session.scalars(
            select(Repository).where(Repository.project_id == project.id)
        ).one()
        finding_id = _items(before)[0]["findingId"]
        assert session.get(Finding, finding_id) is not None
        assert get_finding(session, organisation_id=org, finding_id=finding_id) is None

        restore = change_project_visibility(
            session,
            organisation_id=org,
            targets=targets,
            archive=False,
            apply_plan_sha256=None,
        )
        change_project_visibility(
            session,
            organisation_id=org,
            targets=targets,
            archive=False,
            apply_plan_sha256=cast(str, restore["planSha256"]),
        )
        assert {
            item["findingId"]
            for item in _items(list_findings(session, organisation_id=org, page=page))
        } == {item["findingId"] for item in _items(before)}
        assert set(
            session.scalars(
                select(AuditEvent.action).where(AuditEvent.target_id == project.id)
            )
        ) >= {
            "project.archived",
            "project.restored",
        }


def test_finding_reads_are_whitelisted_and_filters_are_conjunctive(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    with client.app.state.session_factory() as session:
        items = cast(
            list[dict[str, object]],
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=250),
            )["items"],
        )
        assert len(items) >= 4
        secret = next(item for item in items if item["type"] == "secret")
        finding_id = cast(str, secret["findingId"])

        secret_only = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=250),
            finding_type="secret",
        )
        assert secret_only["items"]
        assert all(item["type"] == "secret" for item in _items(secret_only))

        vulnerability = next(item for item in items if item["type"] == "vulnerability")
        detail = get_finding(
            session,
            organisation_id=organisation_id,
            finding_id=cast(str, vulnerability["findingId"]),
        )
        assert detail is not None
        assert detail["description"]
        assert detail["references"]
        assert _object(detail["lineage"])["kind"] == "repository"
        assert _object(detail["links"])["events"].endswith(
            f"{vulnerability['findingId']}/events"
        )

        events_page = list_finding_events(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            page=PageRequest(limit=250),
        )
        evidence_page = list_finding_evidence(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            page=PageRequest(limit=250),
        )
        assert events_page["items"]
        assert evidence_page["items"]
        event_item = _items(events_page)[0]
        assert "payload" not in event_item
        evidence_item = _items(evidence_page)[0]
        assert evidence_item["metadataUrl"] == (
            f"/api/v1/evidence/{evidence_item['evidenceId']}/metadata"
        )
        assert evidence_item["scanUrl"] == (f"/api/v1/scans/{evidence_item['scanId']}")
        assert "objectKey" not in evidence_item

        safe_dump = json.dumps([items, detail, events_page, evidence_page])
        for forbidden in (
            "secretValueHmacSha256",
            "secretKeyId",
            "valueHmacSha256",
            "sourceLocator",
            "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001",
        ):
            assert forbidden not in safe_dump

        all_filters = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=250),
            state=cast(str, secret["state"]),
            severity=cast(str, secret["scannerSeverity"]),
            finding_type="secret",
            project_id=cast(str, fixture.project_id),
            repository_id=cast(str, fixture.repository_id),
            change="new",
            risk_band=cast(str, _object(secret["currentRisk"])["band"]),
        )
        filtered = cast(list[dict[str, object]], all_filters["items"])
        assert finding_id in {item["findingId"] for item in filtered}
        assert all(
            item["type"] == "secret"
            and item["projectId"] == fixture.project_id
            and item["repositoryId"] == fixture.repository_id
            and _object(item["latestTransition"])["kind"] == "new"
            and _object(item["currentRisk"])["band"]
            == _object(secret["currentRisk"])["band"]
            for item in filtered
        )


def test_finding_cursor_pages_are_stable_and_bound_to_filters_and_tenant(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    with client.app.state.session_factory() as session:
        first = list_findings(
            session, organisation_id=organisation_id, page=PageRequest(limit=2)
        )
        first_items = cast(list[dict[str, object]], first["items"])
        assert len(first_items) == 2
        assert first["nextCursor"]

        with pytest.raises(BrowseError) as changed_limit:
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=3, cursor=cast(str, first["nextCursor"])),
            )
        assert changed_limit.value.status_code == 400

        with pytest.raises(BrowseError) as changed_filter:
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=2, cursor=cast(str, first["nextCursor"])),
                state="resolved",
            )
        assert changed_filter.value.status_code == 400

        collected = list(first_items)
        cursor = cast(str | None, first["nextCursor"])
        while cursor is not None:
            page = list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=2, cursor=cursor),
            )
            collected.extend(cast(list[dict[str, object]], page["items"]))
            cursor = cast(str | None, page["nextCursor"])
        ids = [cast(str, item["findingId"]) for item in collected]
        assert len(ids) == len(set(ids))
        assert ids == [
            item["findingId"]
            for item in sorted(
                collected,
                key=lambda item: (item["firstSeenAt"], item["findingId"]),
                reverse=True,
            )
        ]

        assert (
            get_finding(
                session,
                organisation_id=new_id(),
                finding_id=cast(str, first_items[0]["findingId"]),
            )
            is None
        )
        assert (
            get_project_summary(
                session, organisation_id=organisation_id, project_id=new_id()
            )
            is None
        )
        with pytest.raises(BrowseError) as missing_repository:
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(),
                repository_id=new_id(),
                state="resolved",
            )
        assert missing_repository.value.status_code == 404
        assert not list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(),
            project_id=cast(str, fixture.project_id),
            repository_id=cast(str, fixture.repository_id),
            state="resolved",
        )["items"]
        with pytest.raises(BrowseError) as cross_tenant_filter:
            list_findings(
                session,
                organisation_id=new_id(),
                page=PageRequest(),
                project_id=cast(str, fixture.project_id),
            )
        assert cross_tenant_filter.value.status_code == 404


def test_project_summary_reconciles_findings_and_reports_unconfigured_controls(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    monkeypatch.setattr(finding_reads, "_PROJECT_ACTIONABLE_LIMIT", 2)
    with client.app.state.session_factory() as session:
        findings = cast(
            list[dict[str, object]],
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=250),
                project_id=cast(str, fixture.project_id),
            )["items"],
        )
        summary = get_project_summary(
            session,
            organisation_id=organisation_id,
            project_id=cast(str, fixture.project_id),
        )
        assert summary is not None
        counts = cast(dict[str, object], summary["counts"])
        assert counts["total"] == len(findings)
        for dimension, value_key in (
            ("byState", "state"),
            ("byType", "type"),
            ("bySeverity", "scannerSeverity"),
        ):
            expected = dict.fromkeys(cast(dict[str, int], counts[dimension]), 0)
            expected.update(Counter(cast(str, item[value_key]) for item in findings))
            assert counts[dimension] == dict(expected)
        expected_bands = Counter(
            cast(str, _object(item["currentRisk"])["band"] or "not_evaluated")
            for item in findings
        )
        complete_bands = dict.fromkeys(cast(dict[str, int], counts["byRiskBand"]), 0)
        complete_bands.update(expected_bands)
        assert counts["byRiskBand"] == complete_bands
        assert summary["newFindings"] == sum(
            _object(item["latestTransition"])["kind"] == "new" for item in findings
        )
        assert summary["regressedFindings"] == 0
        assert _object(summary["latestScan"])["projectId"] == fixture.project_id
        top = cast(list[dict[str, object]], summary["topActionableFindings"])
        expected_top = sorted(
            (item for item in findings if item["state"] == "active"),
            key=lambda item: (
                _object(item["currentRisk"])["score"] is None,
                -(_object(item["currentRisk"])["score"] or 0),
                cast(str, item["findingId"]),
            ),
        )
        assert len(expected_top) > 2
        assert [item["findingId"] for item in top] == [
            item["findingId"] for item in expected_top[:2]
        ]
        assert summary["overdue"] == {"status": "unavailable", "count": None}
        assert summary["releaseGate"] == {"status": "not_configured"}


def test_latest_transition_skips_unchanged_and_event_evidence_pages_are_stable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(
        sessions, report=processing_support._all_types_report()
    )
    store = processing_support._evidence_store()
    processing_support._process_fixture(sessions, fixture, store, monkeypatch)
    first_id: str
    with sessions() as session:
        first_vulnerability = session.scalar(
            select(Finding.id).where(
                Finding.organisation_id == fixture.organisation_id,
                Finding.finding_type == "vulnerability",
            )
        )
        assert first_vulnerability is not None
        first_id = first_vulnerability

    repeated = processing_support._repeat_run(sessions, fixture, fixture.report)
    processing_support._process_fixture(sessions, repeated, store, monkeypatch)
    with sessions() as session:
        repeated_item = get_finding(
            session, organisation_id=fixture.organisation_id, finding_id=first_id
        )
        assert repeated_item is not None
        assert _object(repeated_item["latestTransition"])["kind"] == "new"

    changed_payload = json.loads(fixture.report)
    for result in changed_payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["Severity"] = "CRITICAL"
            vulnerability["Title"] = "Updated safe metadata for browse history"
    changed_report = json.dumps(changed_payload).encode()
    changed = processing_support._repeat_run(sessions, fixture, changed_report)
    processing_support._process_fixture(sessions, changed, store, monkeypatch)
    clean = processing_support._repeat_run(
        sessions, fixture, processing_support._clean_report(fixture.report)
    )
    processing_support._process_fixture(sessions, clean, store, monkeypatch)
    regressed = processing_support._repeat_run(sessions, fixture, changed_report)
    processing_support._process_fixture(sessions, regressed, store, monkeypatch)

    with sessions() as session:
        links = session.scalars(
            select(FindingObservation).where(
                FindingObservation.organisation_id == fixture.organisation_id,
                FindingObservation.finding_id == first_id,
            )
        ).all()
        assert len(links) == 4
        events = session.scalars(
            select(FindingEvent).where(
                FindingEvent.organisation_id == fixture.organisation_id,
                FindingEvent.finding_id == first_id,
            )
        ).all()
        assert len(events) == 5
        tied_event_time = events[0].created_at
        for event_row in events:
            event_row.created_at = tied_event_time
        order_by_observation = sorted(links, key=lambda link: link.observation_id)
        permuted_primary_keys = (
            "00000000-0000-7000-8000-000000000003",
            "00000000-0000-7000-8000-000000000001",
            "00000000-0000-7000-8000-000000000004",
            "00000000-0000-7000-8000-000000000002",
        )
        for link, primary_key in zip(
            order_by_observation, permuted_primary_keys, strict=True
        ):
            link.id = primary_key
            link.created_at = order_by_observation[0].created_at
        session.commit()

    with sessions() as session:
        latest = get_finding(
            session, organisation_id=fixture.organisation_id, finding_id=first_id
        )
        assert latest is not None
        transition = _object(latest["latestTransition"])
        assert transition["kind"] == "regressed"
        history: list[dict[str, object]] = []
        cursor: str | None = None
        for _ in range(20):
            page = list_finding_events(
                session,
                organisation_id=fixture.organisation_id,
                finding_id=first_id,
                page=PageRequest(limit=2, cursor=cursor),
            )
            history.extend(cast(list[dict[str, object]], page["items"]))
            cursor = cast(str | None, page["nextCursor"])
            if cursor is None:
                break
        else:
            pytest.fail("lifecycle pagination did not terminate within 20 pages")
        assert [item["kind"] for item in history] == [
            "regressed",
            "resolved",
            "changed",
            "unchanged",
            "new",
        ]
        assert [item["sequence"] for item in history] == sorted(
            [cast(int, item["sequence"]) for item in history], reverse=True
        )

        evidence: list[dict[str, object]] = []
        cursor = None
        for _ in range(20):
            page = list_finding_evidence(
                session,
                organisation_id=fixture.organisation_id,
                finding_id=first_id,
                page=PageRequest(limit=2, cursor=cursor),
            )
            evidence.extend(cast(list[dict[str, object]], page["items"]))
            cursor = cast(str | None, page["nextCursor"])
            if cursor is None:
                break
        else:
            pytest.fail("evidence pagination did not terminate within 20 pages")
        assert len(evidence) == 4
        assert len({item["observationId"] for item in evidence}) == 4

        regressed_only = list_findings(
            session,
            organisation_id=fixture.organisation_id,
            page=PageRequest(limit=250),
            change="regressed",
            finding_type="vulnerability",
        )
        assert first_id in {
            item["findingId"]
            for item in cast(list[dict[str, object]], regressed_only["items"])
        }
        assert not list_findings(
            session,
            organisation_id=fixture.organisation_id,
            page=PageRequest(limit=250),
            change="new",
        )["items"]


def test_risk_projection_distinguishes_missing_from_corrupt_and_stale_proofs(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    sessions = client.app.state.session_factory
    with sessions() as session:
        findings = session.scalars(
            select(Finding)
            .where(Finding.organisation_id == organisation_id)
            .order_by(Finding.id)
        ).all()
        assert len(findings) >= 3
        missing_id, corrupt_id, stale_id = (item.id for item in findings[:3])
        cursor = session.scalar(
            select(FindingRiskCursor).where(
                FindingRiskCursor.organisation_id == organisation_id,
                FindingRiskCursor.finding_id == missing_id,
            )
        )
        assert cursor is not None
        session.delete(cursor)
        session.commit()

    with sessions() as session:
        missing = get_finding(
            session, organisation_id=organisation_id, finding_id=missing_id
        )
        assert missing is not None
        assert _object(missing["currentRisk"])["status"] == "not_evaluated"
        not_evaluated = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=250),
            risk_band="not_evaluated",
        )
        assert missing_id in {
            item["findingId"]
            for item in cast(list[dict[str, object]], not_evaluated["items"])
        }
        summary = get_project_summary(
            session, organisation_id=organisation_id, project_id=fixture.project_id
        )
        assert summary is not None
        assert _object(summary["counts"])["byRiskBand"]["not_evaluated"] == 1

    with sessions() as session:
        corrupt_cursor = session.scalar(
            select(FindingRiskCursor).where(
                FindingRiskCursor.organisation_id == organisation_id,
                FindingRiskCursor.finding_id == corrupt_id,
            )
        )
        assert corrupt_cursor is not None
        corrupt_evaluation = session.scalar(
            select(RiskEvaluation).where(
                RiskEvaluation.organisation_id == organisation_id,
                RiskEvaluation.finding_id == corrupt_id,
                RiskEvaluation.id == corrupt_cursor.evaluation_id,
            )
        )
        assert corrupt_evaluation is not None
        corrupt_type = session.get(Finding, corrupt_id)
        assert corrupt_type is not None
        corrupt_finding_type = corrupt_type.finding_type
        corrupt_evaluation.evaluation_digest = "0" * 64
        stale_finding = session.get(Finding, stale_id)
        assert stale_finding is not None
        stale_finding_type = stale_finding.finding_type
        stale_metadata = dict(stale_finding.metadata_snapshot)
        stale_metadata["title"] = f"{stale_metadata['title']} stale"
        stale_finding.metadata_snapshot = stale_metadata
        session.commit()

    writes: list[str] = []
    engine = cast(Engine, client.app.state.engine)

    def record_write(
        _connection: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        normalized = statement.lstrip().upper()
        if normalized.startswith(("INSERT", "UPDATE", "DELETE", "REPLACE")):
            writes.append(statement)

    event.listen(engine, "before_cursor_execute", record_write)
    try:
        with sessions() as session:
            for finding_id, finding_type in (
                (corrupt_id, corrupt_finding_type),
                (stale_id, stale_finding_type),
            ):
                with pytest.raises(BrowseError) as invalid:
                    get_finding(
                        session,
                        organisation_id=organisation_id,
                        finding_id=finding_id,
                    )
                assert invalid.value.status_code == 500
                assert invalid.value.code == "BROWSE_INTEGRITY_ERROR"
                for risk_band in ("not_evaluated", "high"):
                    with pytest.raises(BrowseError) as invalid_filter:
                        list_findings(
                            session,
                            organisation_id=organisation_id,
                            page=PageRequest(limit=250),
                            project_id=fixture.project_id,
                            finding_type=finding_type,
                            risk_band=risk_band,
                        )
                    assert invalid_filter.value.status_code == 500
                    assert invalid_filter.value.code == "BROWSE_INTEGRITY_ERROR"
                with pytest.raises(BrowseError) as invalid_summary:
                    get_project_summary(
                        session,
                        organisation_id=organisation_id,
                        project_id=fixture.project_id,
                    )
                assert invalid_summary.value.status_code == 500
                assert invalid_summary.value.code == "BROWSE_INTEGRITY_ERROR"
            for read in (
                lambda: list_findings(
                    session,
                    organisation_id=organisation_id,
                    page=PageRequest(limit=250),
                ),
                lambda: get_project_summary(
                    session,
                    organisation_id=organisation_id,
                    project_id=fixture.project_id,
                ),
            ):
                with pytest.raises(BrowseError) as invalid:
                    read()
                assert invalid.value.status_code == 500
    finally:
        event.remove(engine, "before_cursor_execute", record_write)
    assert writes == []
