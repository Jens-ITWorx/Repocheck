from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
import test_findings_processing as acceptance
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import posture
from repocheck_api.browse.common import BrowseError
from repocheck_api.browse.schemas import SecurityPostureResponse
from repocheck_api.db import Base, build_engine
from repocheck_api.models import Finding, FindingEvent, Organisation, Project, Scan
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session
from test_browse_comparison import build_history
from test_risk_intelligence_context import subject
from test_scan_v2_ingest import _create_service
from test_sla_core import NOW
from test_sla_service import ACTOR, configure, project_subject


@pytest.fixture
def session():
    engine = build_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    Base.metadata.create_all(engine)
    with Session(engine) as db_session:
        yield db_session
    engine.dispose()


def portfolio(session, org, *, window_days=30, now=NOW) -> dict[str, Any]:
    result = posture.get_portfolio_posture(
        session, organisation_id=org, window_days=window_days, now=now
    )
    SecurityPostureResponse.model_validate(result)
    return cast(dict[str, Any], result)


def test_empty_portfolio_is_complete_zero_and_has_one_point_per_day(session):
    org = str(uuid4())
    session.add(Organisation(id=org, slug=uuid4().hex, name="Empty portfolio"))
    session.flush()
    result = portfolio(session, org, window_days=7)

    assert result["status"] == "complete"
    assert result["projects"] == [] and result["projectsTruncated"] is False
    assert result["totals"]["projects"] == 0
    assert result["totals"]["activeFindings"] == 0
    assert set(result["totals"]["byRiskBand"].values()) == {0}
    assert set(result["totals"]["slaStatus"].values()) == {0}
    assert [point["date"] for point in result["trend"]] == [
        (NOW.date() - timedelta(days=6 - offset)).isoformat() for offset in range(7)
    ]
    assert result["windowStart"] == "2026-10-08T00:00:00.000000Z"


def test_each_active_finding_counts_once_with_its_action_queue_sla_status(session):
    org, project_id, repo_id, overdue = project_subject(
        session, first_seen=NOW - timedelta(days=5)
    )
    _, _, _, on_track = project_subject(session, organisation_id=org)
    finding = session.get(Finding, on_track)
    finding.repository_id = repo_id
    session.flush()
    _, unassigned = subject(session, organisation_id=org)
    configure(session, org, project_id)

    result = portfolio(session, org)
    totals = result["totals"]
    assert totals["activeFindings"] == 3
    assert totals["unassignedActiveFindings"] == 1
    assert totals["slaStatus"]["overdue"] == 1
    assert totals["slaStatus"]["on_track"] == 1
    assert totals["slaStatus"]["unscoped"] == 1
    assert sum(totals["byRiskBand"].values()) == 3
    assert totals["byRiskBand"]["not_evaluated"] == 1

    rows = {row["projectId"]: row for row in result["projects"]}
    assert rows[project_id]["activeFindings"] == 2
    assert rows[project_id]["slaStatus"]["overdue"] == 1
    assert rows[project_id]["freshness"] == "unknown"
    assert rows[project_id]["latestCompletedScanAt"] is None
    other_project = next(
        row for row in result["projects"] if row["projectId"] != project_id
    )
    assert other_project["activeFindings"] == 0
    assert unassigned not in json.dumps(result)


def test_project_posture_is_tenant_scoped_and_missing_projects_are_not_found(session):
    org, project_id, _, _ = project_subject(session)
    foreign_org, foreign_project, _, _ = project_subject(session)

    found = posture.get_project_posture(
        session, organisation_id=org, project_id=project_id, window_days=30, now=NOW
    )
    assert found is not None
    result = cast(dict[str, Any], found)
    SecurityPostureResponse.model_validate(result)
    assert result["projectId"] == project_id
    assert [row["projectId"] for row in result["projects"]] == [project_id]
    assert result["totals"]["unassignedActiveFindings"] == 0

    for missing in (foreign_project, str(uuid4())):
        assert (
            posture.get_project_posture(
                session,
                organisation_id=org,
                project_id=missing,
                window_days=30,
                now=NOW,
            )
            is None
        )
    assert foreign_org != org


@pytest.mark.parametrize("window_days", [0, 1, 14, 365, True, "30"])
def test_only_fixed_windows_are_accepted(session, window_days):
    org, _ = subject(session)
    with pytest.raises(BrowseError) as error:
        posture.get_portfolio_posture(
            session, organisation_id=org, window_days=window_days, now=NOW
        )
    assert error.value.code == "BROWSE_INVALID_QUERY"


def test_too_many_active_findings_reports_an_incomplete_aggregate(session, monkeypatch):
    org, project_id, _, _ = project_subject(session)
    project_subject(session, organisation_id=org)
    monkeypatch.setattr(posture, "MAX_ACTIVE_FINDINGS", 1)

    result = portfolio(session, org)
    assert result["status"] == "too_large"
    assert result["totals"]["activeFindings"] is None
    assert result["totals"]["slaStatus"] is None
    assert all(row["activeFindings"] is None for row in result["projects"])
    assert result["totals"]["projects"] == 2
    assert project_id in {row["projectId"] for row in result["projects"]}


def test_project_list_is_bounded_and_reports_truncation(session, monkeypatch):
    org, _, _, _ = project_subject(session)
    for _ in range(2):
        session.add(
            Project(
                id=str(uuid4()),
                organisation_id=org,
                slug=uuid4().hex,
                name="Extra",
                created_by_actor_type="user",
                created_by_actor_id=ACTOR,
            )
        )
    session.flush()
    monkeypatch.setattr(posture, "MAX_PROJECTS", 2)

    result = portfolio(session, org)
    assert len(result["projects"]) == 2
    assert result["projectsTruncated"] is True
    assert result["totals"]["projects"] == 3


def test_changes_count_distinct_findings_per_transition_inside_the_window(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    fixture, sessions, process, _ = build_history(client, monkeypatch)
    process()
    process()
    process(acceptance._clean_report(fixture.report))
    process()
    with sessions() as session:
        finding_count = session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.organisation_id == fixture.organisation_id)
        )
        project_id = session.scalar(
            select(Project.id).where(Project.organisation_id == fixture.organisation_id)
        )
        latest_scan = session.scalar(
            select(func.max(Scan.completed_at)).where(
                Scan.organisation_id == fixture.organisation_id
            )
        )
        events = session.scalar(
            select(func.count())
            .select_from(FindingEvent)
            .where(FindingEvent.organisation_id == fixture.organisation_id)
        )
        now = datetime.now(UTC)
        result = portfolio(session, fixture.organisation_id, window_days=7, now=now)

    assert events and events > finding_count
    assert result["totals"]["changes"] == {
        "new": finding_count,
        "resolved": finding_count,
        "regressed": finding_count,
    }
    today = next(
        point for point in result["trend"] if point["date"] == now.date().isoformat()
    )
    assert today == {
        "date": now.date().isoformat(),
        "new": finding_count,
        "resolved": finding_count,
        "regressed": finding_count,
    }
    row = next(row for row in result["projects"] if row["projectId"] == project_id)
    assert row["changes"] == result["totals"]["changes"]
    assert row["freshness"] == "current"
    assert latest_scan is not None

    later = now + timedelta(days=40)
    with sessions() as session:
        aged = portfolio(session, fixture.organisation_id, window_days=30, now=later)
    assert aged["totals"]["changes"] == {"new": 0, "resolved": 0, "regressed": 0}
    stale = next(row for row in aged["projects"] if row["projectId"] == project_id)
    assert stale["freshness"] == "stale"


def test_posture_api_requires_findings_read_and_validates_queries(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    fixture, sessions, process, _ = build_history(client, monkeypatch)
    process()
    process(acceptance._clean_report(fixture.report))
    process()
    assert isinstance(client.app, FastAPI)
    with sessions() as session, session.begin():
        _, token, _ = _create_service(
            session,
            organisation_id=fixture.organisation_id,
            name="posture-reader",
            scopes=("findings:read",),
        )
        _, scans_only, _ = _create_service(
            session,
            organisation_id=fixture.organisation_id,
            name="posture-scans-only",
            scopes=("scans:read",),
        )
        project_id = session.scalar(
            select(Project.id).where(Project.organisation_id == fixture.organisation_id)
        )
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/v1/posture").status_code == 401
    assert (
        client.get(
            "/api/v1/posture", headers={"Authorization": f"Bearer {scans_only}"}
        ).status_code
        == 403
    )
    response = client.get("/api/v1/posture?windowDays=7", headers=headers)
    assert response.status_code == 200, response.text
    body = SecurityPostureResponse.model_validate(response.json())
    assert body.window_days == 7 and len(body.trend) == 7
    assert response.headers["x-request-id"]

    project = client.get(f"/api/v1/projects/{project_id}/posture", headers=headers)
    assert project.status_code == 200, project.text
    scoped = project.json()
    assert scoped["projectId"] == project_id
    point = scoped["trend"][-1]
    assert point["resolved"] > 0
    params = {
        "projectId": project_id,
        "transition": f"{point['date']}/resolved/{scoped['assessedAt']}",
    }
    page = client.get("/api/v1/findings", params=params, headers=headers)
    assert page.status_code == 200, page.text
    items = page.json()["items"]
    assert len({item["findingId"] for item in items}) == len(items) == point["resolved"]
    assert all(item["latestTransition"]["kind"] == "regressed" for item in items)
    exported = client.get("/api/v1/findings/export", params=params, headers=headers)
    assert exported.status_code == 200, exported.text
    assert exported.json()["filters"]["transition"] == params["transition"]
    assert exported.json()["items"] == items
    malformed = client.get(
        "/api/v1/findings", params={**params, "transition": ""}, headers=headers
    )
    assert malformed.status_code == 400

    for query in ("windowDays=14", "windowDays=30&windowDays=7", "limit=5"):
        invalid = client.get(f"/api/v1/posture?{query}", headers=headers)
        assert invalid.status_code == 400
        assert invalid.json()["error"]["code"] == "BROWSE_INVALID_QUERY"
    missing = client.get(f"/api/v1/projects/{uuid4()}/posture", headers=headers)
    assert missing.status_code == 404
