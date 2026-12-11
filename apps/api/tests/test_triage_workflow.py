from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import findings as browse
from repocheck_api.browse.common import PageRequest
from repocheck_api.findings.work import (
    FindingWorkError,
    apply_bulk_work_change,
    get_finding_work,
)
from repocheck_api.findings.work_router import work_actor
from repocheck_api.governance.exceptions import (
    ExceptionRequest,
    decide_finding_exception,
    request_finding_exception,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, FindingWorkItem
from sqlalchemy import select, update
from test_evidence_api import ADMIN_HEADERS
from test_finding_remediations import FIX, Subject
from test_finding_work import _admin_finding, _change, _member
from test_risk_service import _create_finding

TODAY = datetime.now(UTC).date()


def _browsable(session, *finding_ids: str) -> None:
    """Synthetic risk-test Findings lack a rule id; the Explorer requires one."""
    from repocheck_api.models import Finding

    for finding_id in finding_ids:
        row = session.get(Finding, finding_id)
        assert row is not None
        row.identity_snapshot = {
            "schemaVersion": "finding-identity-v1",
            "ruleId": "CVE-2026-0001",
        }
    session.flush()


def _ids(result: dict[str, object]) -> set[str]:
    return {cast(str, item["findingId"]) for item in cast(list[dict], result["items"])}


def _list(session, org: str, **filters: Any) -> dict[str, object]:
    return browse.list_findings(
        session, organisation_id=org, page=PageRequest(limit=250), **filters
    )


@pytest.fixture
def queue(client: TestClient):
    """Four Findings: triaged+assigned, overdue, excepted, untouched."""
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        org, assigned = _create_finding(session)
        _, overdue = _create_finding(session, organisation_id=org)
        _, excepted = _create_finding(session, organisation_id=org)
        _, untouched = _create_finding(session, organisation_id=org)
        _browsable(session, assigned, overdue, excepted, untouched)
        analyst = _member(session, org, "security_analyst")
        approver = _member(session, org, "administrator")
        _change(
            session,
            org,
            assigned,
            analyst,
            action="set_status",
            expected_version=0,
            status="triaged",
        )
        _change(
            session,
            org,
            assigned,
            analyst,
            action="assign",
            expected_version=1,
            assignee_user_id=analyst,
        )
        _change(
            session,
            org,
            overdue,
            analyst,
            action="plan",
            expected_version=0,
            due_on=TODAY,
        )
        # Time passes: the due date is now yesterday.
        session.execute(
            update(FindingWorkItem)
            .where(FindingWorkItem.finding_id == overdue)
            .values(due_on=TODAY - timedelta(days=1))
        )
        requested = request_finding_exception(
            session,
            organisation_id=org,
            finding_id=excepted,
            actor_type="user",
            actor_id=analyst,
            actor_role="security_analyst",
            request=ExceptionRequest(
                kind="false_positive",
                justification="Fixture",
                expires_at=datetime.now(UTC) + timedelta(days=7),
            ),
            request_id="r",
        )
        decide_finding_exception(
            session,
            organisation_id=org,
            exception_id=cast(str, requested["exceptionId"]),
            actor_type="user",
            actor_id=approver,
            actor_role="administrator",
            expected_version=1,
            approve=True,
            note=None,
            request_id="r",
        )
    return (
        sessions,
        org,
        analyst,
        {
            "assigned": assigned,
            "overdue": overdue,
            "excepted": excepted,
            "untouched": untouched,
        },
    )


def test_explorer_rows_carry_work_owner_due_and_effective_exception(queue):
    sessions, org, analyst, ids = queue
    with sessions() as session:
        rows = {
            item["findingId"]: item
            for item in cast(list[dict[str, Any]], _list(session, org)["items"])
        }
        assert rows[ids["assigned"]]["work"]["status"] == "triaged"
        assert rows[ids["assigned"]]["work"]["assigneeUserId"] == analyst
        assert rows[ids["overdue"]]["work"]["overdue"] is True
        assert rows[ids["excepted"]]["exception"]["kind"] == "false_positive"
        assert rows[ids["untouched"]]["work"] == {
            "status": "untriaged",
            "assigneeUserId": None,
            "dueOn": None,
            "version": 0,
            "overdue": False,
        }
        assert rows[ids["untouched"]]["exception"] is None

        assert _ids(_list(session, org, work_status="triaged")) == {ids["assigned"]}
        assert _ids(_list(session, org, assignee=analyst)) == {ids["assigned"]}
        assert ids["assigned"] not in _ids(_list(session, org, assignee="unassigned"))
        assert _ids(_list(session, org, overdue=True)) == {ids["overdue"]}
        assert _ids(_list(session, org, exception="effective")) == {ids["excepted"]}
        assert ids["excepted"] not in _ids(_list(session, org, exception="none"))
        # Conjunctive with existing filters; an impossible combination is empty.
        assert _ids(_list(session, org, overdue=True, exception="effective")) == set()
        exported = browse.export_findings(session, organisation_id=org, overdue=True)
        assert cast(dict[str, Any], exported["filters"])["overdue"] is True
        assert _ids(exported) == {ids["overdue"]}


def test_closed_work_is_never_overdue_and_expired_exceptions_disappear(queue):
    sessions, org, _, ids = queue
    with sessions() as session, session.begin():
        session.execute(
            update(FindingWorkItem)
            .where(FindingWorkItem.finding_id == ids["overdue"])
            .values(status="closed")
        )
        from repocheck_api.models import FindingException

        # Time passes beyond the hard expiry; no worker runs.
        session.execute(
            update(FindingException)
            .where(FindingException.finding_id == ids["excepted"])
            .values(
                requested_at=datetime.now(UTC) - timedelta(days=2),
                expires_at=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
    with sessions() as session:
        assert _ids(_list(session, org, overdue=True)) == set()
        assert _ids(_list(session, org, exception="effective")) == set()


def test_bulk_assignment_reports_each_item_and_never_overwrites_newer_work(queue):
    sessions, org, analyst, ids = queue
    with sessions() as session, session.begin():
        other_org, foreign = _create_finding(session)
        owner = _member(session, org, "developer")
        result = apply_bulk_work_change(
            session,
            organisation_id=org,
            actor_type="user",
            actor_id=analyst,
            actor_role="security_analyst",
            action="assign",
            assignee_user_id=owner,
            items=[
                (ids["untouched"], 0),  # applies
                (ids["assigned"], 0),  # stale selection: version is 2 now
                (ids["overdue"], 1),  # applies
                (foreign, 0),  # another tenant: indistinguishable from missing
                (str(uuid4()), 0),  # missing
            ],
            request_id="bulk-1",
        )
    outcomes = {
        item["findingId"]: (item["outcome"], item["code"])
        for item in cast(list[dict[str, Any]], result["results"])
    }
    assert result["applied"] == 2 and result["refused"] == 3
    assert outcomes[ids["untouched"]] == ("applied", None)
    assert outcomes[ids["overdue"]] == ("applied", None)
    assert outcomes[ids["assigned"]] == ("refused", "WORK_VERSION_CONFLICT")
    assert outcomes[foreign] == ("refused", "WORK_NOT_FOUND")
    with sessions() as session:
        # The stale item kept the newer owner; refusals left no partial writes.
        assigned = get_finding_work(
            session, organisation_id=org, finding_id=ids["assigned"]
        )
        assert cast(dict[str, Any], assigned["assignee"])["userId"] == analyst
        assert (
            cast(
                dict[str, Any],
                get_finding_work(
                    session, organisation_id=org, finding_id=ids["untouched"]
                )["assignee"],
            )["userId"]
            == owner
        )
        bulk_audits = session.scalars(
            select(AuditEvent.target_id).where(AuditEvent.request_id == "bulk-1")
        ).all()
        assert sorted(bulk_audits) == sorted([ids["untouched"], ids["overdue"]])
        assert (
            get_finding_work(session, organisation_id=other_org, finding_id=foreign)[
                "version"
            ]
            == 0
        )
        # Re-running the same selection: nothing to change, nothing written.
    with sessions() as session, session.begin():
        again = apply_bulk_work_change(
            session,
            organisation_id=org,
            actor_type="user",
            actor_id=analyst,
            actor_role="security_analyst",
            action="assign",
            assignee_user_id=owner,
            items=[(ids["untouched"], 1)],
            request_id="bulk-2",
        )
        assert (
            cast(list[dict[str, Any]], again["results"])[0]["code"] == "WORK_NO_CHANGE"
        )


def test_bulk_rejects_unsafe_shapes_and_roles(queue):
    sessions, org, analyst, ids = queue
    with sessions() as session, session.begin():
        cases: list[dict[str, Any]] = [
            {"items": []},
            {"items": [(ids["untouched"], 0)] * 2},
            {"items": [(str(uuid4()), 0) for _ in range(101)]},
            {"action": "set_status"},
        ]
        for case in cases:
            arguments: dict[str, Any] = {
                "action": "assign",
                "items": [(ids["untouched"], 0)],
                "assignee_user_id": analyst,
                **case,
            }
            with pytest.raises(FindingWorkError) as invalid:
                apply_bulk_work_change(
                    session,
                    organisation_id=org,
                    actor_type="user",
                    actor_id=analyst,
                    actor_role="security_analyst",
                    request_id="r",
                    **arguments,
                )
            assert invalid.value.status_code == 400

        def plan(role: str) -> dict[str, object]:
            return apply_bulk_work_change(
                session,
                organisation_id=org,
                actor_type="user",
                actor_id=analyst,
                actor_role=role,
                action="plan",
                due_on=date.max,
                items=[(ids["untouched"], 0)],
                request_id="r",
            )

        with pytest.raises(FindingWorkError) as denied:
            plan("viewer")
        assert denied.value.status_code == 403
        # Project roles pass the role gate, but a claimed role that is not the
        # actor's current membership is refused per Finding, writing nothing.
        for role in ("developer", "project_owner"):
            refused = plan(role)
            assert (refused["applied"], refused["refused"]) == (0, 1)
            results = cast(list[dict[str, object]], refused["results"])
            assert results[0]["code"] == "WORK_ACCESS_DENIED"


def test_http_bulk_route_is_strict_and_switchable(client: TestClient) -> None:
    assert isinstance(client.app, FastAPI)
    org, finding = _admin_finding(client)
    with client.app.state.session_factory() as session, session.begin():
        _browsable(session, finding)
    me = cast(str, client.get("/api/v1/me", headers=ADMIN_HEADERS).json()["actor_id"])
    body = {
        "schemaVersion": "finding-work-bulk-v1",
        "action": "assign",
        "assigneeUserId": me,
        "items": [{"findingId": finding, "expectedVersion": 0}],
    }
    ok = client.post("/api/v1/finding-work/bulk", json=body, headers=ADMIN_HEADERS)
    assert ok.status_code == 200, ok.text
    assert ok.json()["applied"] == 1
    assert ok.headers["cache-control"] == "no-store"
    for bad in (
        {**body, "action": "set_status", "status": "triaged"},
        {**body, "dueOn": "2030-01-01"},
        {key: value for key, value in body.items() if key != "assigneeUserId"},
        {**body, "items": [{"findingId": finding, "expectedVersion": "0"}]},
        {**body, "items": [{"findingId": "x", "expectedVersion": 0}]},
        {**body, "extra": True},
    ):
        response = client.post(
            "/api/v1/finding-work/bulk", json=bad, headers=ADMIN_HEADERS
        )
        assert response.status_code == 400, bad
    client.app.dependency_overrides[work_actor] = lambda: Actor(
        "user", me, org, "viewer"
    )
    try:
        assert client.post("/api/v1/finding-work/bulk", json=body).status_code == 403
        # A project role without a matching current membership is refused per
        # Finding rather than for the whole request.
        client.app.dependency_overrides[work_actor] = lambda: Actor(
            "user", me, org, "developer"
        )
        scoped = client.post("/api/v1/finding-work/bulk", json=body)
        assert scoped.status_code == 200, scoped.text
        assert scoped.json()["applied"] == 0
        assert scoped.json()["results"][0]["code"] == "WORK_ACCESS_DENIED"
    finally:
        client.app.dependency_overrides.clear()
    settings = client.app.state.settings
    client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "triage_bulk_enabled": False,
        }
    )
    try:
        off = client.post("/api/v1/finding-work/bulk", json=body, headers=ADMIN_HEADERS)
        assert off.status_code == 503
        assert off.json()["error"]["code"] == "WORK_BULK_DISABLED"
        # Single changes keep working when bulk is off.
        single = client.post(
            f"/api/v1/findings/{finding}/work",
            json={
                "schemaVersion": "finding-work-change-v1",
                "expectedVersion": 1,
                "action": "set_status",
                "status": "triaged",
            },
            headers=ADMIN_HEADERS,
        )
        assert single.status_code == 200
    finally:
        client.app.state.settings = settings
    listed = client.get(
        f"/api/v1/findings?assignee={me}&workStatus=triaged", headers=ADMIN_HEADERS
    )
    assert listed.status_code == 200
    assert [item["findingId"] for item in listed.json()["items"]] == [finding]
    for query in (
        "assignee=me",
        "overdue=false",
        "workStatus=resolved",
        "exception=all",
    ):
        assert (
            client.get(f"/api/v1/findings?{query}", headers=ADMIN_HEADERS).status_code
            == 400
        )


def test_full_trace_triage_fix_rescan_regression(client, monkeypatch) -> None:
    """The acceptance trace across T01-T04 on real scans."""
    import test_findings_processing as processing

    subject = Subject(client, monkeypatch)
    org, finding, analyst = subject.org, subject.finding, subject.analyst
    # Operational state (and so work closing) follows tracked branches.
    processing._set_tracking(subject.sessions, subject.fixture, tracked=True)
    head = subject.head(FIX)
    with subject.sessions() as session, session.begin():
        for version, status in enumerate(("triaged", "fix_planned", "remediating")):
            _change(
                session,
                org,
                finding,
                analyst,
                action="set_status",
                expected_version=version,
                status=status,
            )
        remediation = subject.create(session)["remediationId"]
        subject.fix(session, remediation, 1)
        queue = _list(session, org, work_status="remediating")
        assert _ids(queue) == {finding}
    subject.scan(head, subject.clean())
    with subject.sessions() as session, session.begin():
        assert (
            get_finding_work(session, organisation_id=org, finding_id=finding)["status"]
            == "closed"
        )
        assert subject.verify(session, remediation, 2)["status"] == "verified"
        assert finding not in _ids(_list(session, org, work_status="remediating"))
    subject.scan(subject.head("a" * 40), subject.fixture.report)
    with subject.sessions() as session:
        work = get_finding_work(session, organisation_id=org, finding_id=finding)
        assert work["status"] == "untriaged"
        row = next(
            item
            for item in cast(
                list[dict[str, Any]], _list(session, org, change="regressed")["items"]
            )
            if item["findingId"] == finding
        )
        assert row["work"]["status"] == "untriaged"
        from repocheck_api.remediation.service import list_finding_remediations

        attempt = cast(
            list[dict[str, Any]],
            list_finding_remediations(session, organisation_id=org, finding_id=finding)[
                "items"
            ],
        )[0]
        assert attempt["status"] == "verified"
        assert attempt["regressedSinceVerification"] is True
