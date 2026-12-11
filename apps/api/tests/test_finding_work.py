from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.findings import service as lifecycle
from repocheck_api.findings import work as work_service
from repocheck_api.findings.work import (
    FindingWorkError,
    WorkChange,
    apply_finding_work_change,
    finding_work_timeline,
    get_finding_work,
    sync_work_with_lifecycle,
)
from repocheck_api.findings.work_router import work_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingWorkEvent,
    FindingWorkItem,
    OrganisationMembership,
    User,
)
from sqlalchemy import CheckConstraint, inspect, select
from sqlalchemy.orm import Session
from test_browse_findings import _seed_findings
from test_evidence_api import ADMIN_HEADERS, create_service
from test_risk_service import _create_finding

TODAY = date(2026, 10, 24)


def _member(
    session: Session, organisation_id: str, role: str, *, disabled=False
) -> str:
    user = User(
        external_subject=f"work-{uuid4().hex}",
        display_name=f"Work {role}",
        disabled_at=datetime.now(UTC) if disabled else None,
    )
    session.add(user)
    session.flush()
    session.add(
        OrganisationMembership(
            organisation_id=organisation_id, user_id=user.id, role=role
        )
    )
    session.flush()
    return user.id


def _change(session: Session, org: str, finding: str, actor: str, **kwargs: Any):
    role = kwargs.pop("role", "security_analyst")
    return apply_finding_work_change(
        session,
        organisation_id=org,
        finding_id=finding,
        actor_type="user",
        actor_id=actor,
        actor_role=role,
        change=WorkChange(**kwargs),
        request_id="req-test",
        today=TODAY,
    )


def _error(call) -> FindingWorkError:
    with pytest.raises(FindingWorkError) as caught:
        call()
    return caught.value


@pytest.fixture
def subject(client: TestClient):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        analyst = _member(session, org, "security_analyst")
        developer = _member(session, org, "developer")
    return sessions, org, finding, analyst, developer


def test_assignee_lookup_and_assignment_use_current_finding_permission(
    client: TestClient, subject, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, org, finding, analyst, developer = subject
    monkeypatch.setattr(work_service, "ASSIGNEE_PAGE_SIZE", 1)
    with sessions() as session, session.begin():
        _member(session, org, "developer", disabled=True)
        other_org, other_finding = _create_finding(session)
        _member(session, other_org, "developer")
    route = f"/api/v1/findings/{finding}/work"
    lookup = route + "/assignees"
    assert isinstance(client.app, FastAPI)
    overrides = client.app.dependency_overrides
    try:
        overrides[work_actor] = lambda: Actor("user", analyst, org, "security_analyst")
        response = client.get(lookup, params={"q": "work developer"})
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "organisationId": org,
            "findingId": finding,
            "search": "work developer",
            "after": None,
            "items": [{"userId": developer, "displayName": "Work developer"}],
            "nextAfter": None,
        }
        assert client.get(lookup, params={"q": "%"}).json()["items"] == []
        first = client.get(lookup).json()
        second = client.get(lookup, params={"after": first["nextAfter"]}).json()
        assert first["nextAfter"] == first["items"][0]["userId"]
        assert second["after"] == first["nextAfter"]
        assert {item["userId"] for item in first["items"] + second["items"]} == {
            analyst,
            developer,
        }
        changed = client.post(
            route,
            json={
                "schemaVersion": "finding-work-change-v1",
                "expectedVersion": 0,
                "action": "assign",
                "assigneeUserId": developer,
            },
        )
        assert changed.status_code == 200, changed.text
        assert changed.json()["assignee"]["userId"] == developer
        assert (
            client.get(f"/api/v1/findings/{other_finding}/work/assignees").status_code
            == 404
        )
        assert (
            client.get(lookup, params=[("q", "Ada"), ("q", "Bob")]).status_code == 400
        )
        overrides[work_actor] = lambda: Actor("user", developer, org, "developer")
        assert client.get(lookup).status_code == 403
        overrides[work_actor] = lambda: Actor(
            "service", analyst, org, scopes=("findings:read",)
        )
        assert client.get(lookup).status_code == 403
    finally:
        overrides.pop(work_actor, None)


def test_work_timeline_pages_keep_their_sequence_after_a_new_change(
    client: TestClient, subject, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, org, finding, analyst, _ = subject
    monkeypatch.setattr(work_service, "TIMELINE_LIMIT", 2)
    with sessions() as session, session.begin():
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
        other_org, _ = _create_finding(session)
    route = f"/api/v1/findings/{finding}/work/timeline"
    assert isinstance(client.app, FastAPI)
    overrides = client.app.dependency_overrides
    try:
        overrides[work_actor] = lambda: Actor("user", analyst, org, "viewer")
        newest = client.get(route)
        assert newest.status_code == 200, newest.text
        assert newest.json()["truncated"] is True
        assert [row["sequence"] for row in newest.json()["items"]] == [3, 2]
        with sessions() as session, session.begin():
            _change(
                session,
                org,
                finding,
                analyst,
                action="set_status",
                expected_version=3,
                status="verifying",
            )
        older = client.get(route, params={"before": 2})
        assert older.status_code == 200, older.text
        assert older.headers["cache-control"] == "no-store"
        assert [row["sequence"] for row in older.json()["items"]] == [1]
        assert older.json()["truncated"] is False
        assert client.get(route, params={"before": 1}).json()["items"] == []
        for value in ("0", "01", "2.0", "2147483648"):
            assert client.get(route, params={"before": value}).status_code == 400
        assert (
            client.get(route, params=[("before", "2"), ("before", "3")]).status_code
            == 400
        )
        overrides[work_actor] = lambda: Actor("user", analyst, other_org, "viewer")
        assert client.get(route, params={"before": 2}).status_code == 404
    finally:
        overrides.pop(work_actor, None)


def test_status_follows_one_transition_model_with_versioned_audited_events(subject):
    sessions, org, finding, analyst, _ = subject
    with sessions() as session, session.begin():
        initial = get_finding_work(session, organisation_id=org, finding_id=finding)
        assert initial["status"] == "untriaged" and initial["version"] == 0
        # A skipped step and the lifecycle-owned targets are refused.
        for status in ("remediating", "verifying", "fix_planned"):
            error = _error(
                lambda status=status: _change(
                    session,
                    org,
                    finding,
                    analyst,
                    action="set_status",
                    expected_version=0,
                    status=status,
                )
            )
            assert error.code == "WORK_TRANSITION_REFUSED"
        steps = ("triaged", "fix_planned", "remediating", "verifying", "remediating")
        for version, status in enumerate(steps):
            result = _change(
                session,
                org,
                finding,
                analyst,
                action="set_status",
                expected_version=version,
                status=status,
                note="Seen in prod" if version == 0 else None,
            )
            assert result["status"] == status and result["version"] == version + 1

    with sessions() as session:
        events = session.scalars(
            select(FindingWorkEvent).order_by(FindingWorkEvent.sequence)
        ).all()
        assert [event.sequence for event in events] == [1, 2, 3, 4, 5]
        assert events[0].previous["status"] == "untriaged"
        assert events[0].current["status"] == "triaged"
        assert events[0].note == "Seen in prod"
        for event in events:
            audit = session.get(AuditEvent, event.audit_event_id)
            assert audit is not None
            assert audit.action == "finding.work_status_changed"
            assert (audit.actor_id, audit.target_id) == (analyst, finding)
            assert audit.payload["version"] == event.sequence
            # Free text stays in the work timeline, never in the audit payload.
            assert "Seen in prod" not in str(audit.payload)
        timeline = finding_work_timeline(
            session, organisation_id=org, finding_id=finding
        )
        assert [
            item["sequence"] for item in cast(list[dict[str, Any]], timeline["items"])
        ] == [5, 4, 3, 2, 1]
        assert timeline["truncated"] is False


def test_stale_versions_conflict_and_nothing_is_written(subject):
    sessions, org, finding, analyst, _ = subject
    with sessions() as session, session.begin():
        _change(
            session,
            org,
            finding,
            analyst,
            action="set_status",
            expected_version=0,
            status="triaged",
        )
    with sessions() as session, session.begin():
        for expected in (0, 2):
            error = _error(
                lambda expected=expected: _change(
                    session,
                    org,
                    finding,
                    analyst,
                    action="plan",
                    expected_version=expected,
                    due_on=TODAY,
                )
            )
            assert error.status_code == 409 and error.code == "WORK_VERSION_CONFLICT"
    with sessions() as session:
        assert session.scalar(select(FindingWorkItem.version)) == 1
        assert len(session.scalars(select(FindingWorkEvent)).all()) == 1


def test_assignment_and_planning_validate_members_dates_and_roles(subject):
    sessions, org, finding, analyst, developer = subject
    with sessions() as session, session.begin():
        other_org, _ = _create_finding(session)
        outsider = _member(session, other_org, "administrator")
        disabled = _member(session, org, "developer", disabled=True)
    with sessions() as session, session.begin():
        for target in (outsider, disabled, str(uuid4())):
            error = _error(
                lambda target=target: _change(
                    session,
                    org,
                    finding,
                    analyst,
                    action="assign",
                    expected_version=0,
                    assignee_user_id=target,
                )
            )
            assert error.code == "WORK_ASSIGNEE_INVALID"
        assigned = _change(
            session,
            org,
            finding,
            analyst,
            action="assign",
            expected_version=0,
            assignee_user_id=developer,
        )
        assert assigned["assignee"] == {
            "userId": developer,
            "displayName": "Work developer",
            "member": True,
        }
        assert assigned["status"] == "untriaged"
        error = _error(
            lambda: _change(
                session,
                org,
                finding,
                analyst,
                action="assign",
                expected_version=1,
                assignee_user_id=developer,
            )
        )
        assert error.code == "WORK_NO_CHANGE"
        past = _error(
            lambda: _change(
                session,
                org,
                finding,
                analyst,
                action="plan",
                expected_version=1,
                due_on=date(2026, 10, 23),
            )
        )
        assert past.code == "WORK_DUE_DATE_INVALID"
        planned = _change(
            session,
            org,
            finding,
            analyst,
            action="plan",
            expected_version=1,
            due_on=TODAY,
        )
        assert planned["dueOn"] == "2026-10-24" and planned["version"] == 2
        cleared = _change(
            session,
            org,
            finding,
            analyst,
            action="assign",
            expected_version=2,
            assignee_user_id=None,
        )
        assert cleared["assignee"] is None

        for role in ("viewer", "developer", "project_owner", None):
            denied = _error(
                lambda role=role: _change(
                    session,
                    org,
                    finding,
                    developer,
                    role=role,
                    action="set_status",
                    expected_version=3,
                    status="triaged",
                )
            )
            assert denied.status_code == 403
        # Another tenant's Finding is indistinguishable from a missing one.
        missing = _error(
            lambda: _change(
                session,
                other_org,
                finding,
                analyst,
                action="set_status",
                expected_version=0,
                status="triaged",
            )
        )
        assert missing.status_code == 404
    with sessions() as session:
        actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.target_id == finding)
        ).all()
        assert sorted(actions) == [
            "finding.assignment_changed",
            "finding.assignment_changed",
            "finding.due_date_changed",
        ]


def test_lifecycle_closes_and_regression_reopens_keeping_the_owner(subject):
    sessions, org, finding, analyst, developer = subject
    with sessions() as session, session.begin():
        _change(
            session,
            org,
            finding,
            analyst,
            action="assign",
            expected_version=0,
            assignee_user_id=developer,
        )
        for version, status in enumerate(("triaged", "fix_planned", "remediating"), 1):
            _change(
                session,
                org,
                finding,
                analyst,
                action="set_status",
                expected_version=version,
                status=status,
            )
    with sessions() as session, session.begin():
        row = session.get(Finding, finding)
        assert row is not None
        row.operational_state = "resolved"
        sync_work_with_lifecycle(session, row)
        sync_work_with_lifecycle(session, row)  # idempotent: no second event
        closed = get_finding_work(session, organisation_id=org, finding_id=finding)
        assert closed["status"] == "closed" and closed["version"] == 5
        assert cast(dict[str, Any], closed["assignee"])["userId"] == developer
        # Nobody can move a closed item; only scan evidence reopens it.
        for status in ("triaged", "remediating"):
            error = _error(
                lambda status=status: _change(
                    session,
                    org,
                    finding,
                    analyst,
                    action="set_status",
                    expected_version=5,
                    status=status,
                )
            )
            assert error.code == "WORK_TRANSITION_REFUSED"
        row.operational_state = "active"
        sync_work_with_lifecycle(session, row)
        reopened = get_finding_work(session, organisation_id=org, finding_id=finding)
        assert reopened["status"] == "untriaged" and reopened["version"] == 6
        assert cast(dict[str, Any], reopened["assignee"])["userId"] == developer
    with sessions() as session:
        system = session.scalars(
            select(FindingWorkEvent)
            .where(FindingWorkEvent.actor_type == "system")
            .order_by(FindingWorkEvent.sequence)
        ).all()
        assert [(e.kind, e.actor_id, e.audit_event_id) for e in system] == [
            ("lifecycle_closed", None, None),
            ("lifecycle_reopened", None, None),
        ]
        assert system[0].previous["status"] == "remediating"


def test_a_resolved_finding_without_work_reads_closed_and_writes_nothing(subject):
    sessions, org, finding, analyst, _ = subject
    with sessions() as session, session.begin():
        row = session.get(Finding, finding)
        assert row is not None
        row.operational_state = "resolved"
        sync_work_with_lifecycle(session, row)
        assert (
            get_finding_work(session, organisation_id=org, finding_id=finding)["status"]
            == "closed"
        )
        assert session.scalar(select(FindingWorkItem)) is None
        error = _error(
            lambda: _change(
                session,
                org,
                finding,
                analyst,
                action="set_status",
                expected_version=0,
                status="triaged",
            )
        )
        assert error.code == "WORK_TRANSITION_REFUSED"


def test_canonical_correlation_runs_the_lifecycle_hook(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    original = lifecycle.sync_work_with_lifecycle

    def record(session: Session, finding: Finding) -> None:
        seen.append(finding.operational_state)
        original(session, finding)

    monkeypatch.setattr(lifecycle, "sync_work_with_lifecycle", record)
    _seed_findings(client, monkeypatch)
    assert seen and set(seen) <= {"active", "resolved", "untracked", "historical"}


# --- HTTP surface -----------------------------------------------------------


def _admin_finding(client: TestClient) -> tuple[str, str]:
    assert isinstance(client.app, FastAPI)
    assert client.get("/api/v1/me", headers=ADMIN_HEADERS).status_code == 200
    with client.app.state.session_factory() as session, session.begin():
        org = session.scalars(
            select(OrganisationMembership.organisation_id)
            .join(User, User.id == OrganisationMembership.user_id)
            .where(User.external_subject == "local-admin")
        ).one()
        _, finding = _create_finding(session, organisation_id=org)
    return org, finding


def _body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schemaVersion": "finding-work-change-v1",
        "expectedVersion": 0,
        "action": "set_status",
        "status": "triaged",
    }
    body.update(overrides)
    return {key: value for key, value in body.items() if value is not ...}


def test_http_flow_reads_writes_conflicts_and_timeline(client: TestClient) -> None:
    _, finding = _admin_finding(client)
    path = f"/api/v1/findings/{finding}/work"
    initial = client.get(path, headers=ADMIN_HEADERS)
    assert initial.status_code == 200, initial.text
    assert initial.json()["status"] == "untriaged"
    assert initial.headers["cache-control"] == "no-store"

    changed = client.post(path, json=_body(note="Confirmed"), headers=ADMIN_HEADERS)
    assert changed.status_code == 200, changed.text
    assert changed.json()["version"] == 1
    stale = client.post(path, json=_body(), headers=ADMIN_HEADERS)
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "WORK_VERSION_CONFLICT"
    refused = client.post(
        path, json=_body(expectedVersion=1, status="verifying"), headers=ADMIN_HEADERS
    )
    assert refused.json()["error"]["code"] == "WORK_TRANSITION_REFUSED"

    timeline = client.get(f"{path}/timeline", headers=ADMIN_HEADERS).json()
    assert [item["kind"] for item in cast(list[dict[str, Any]], timeline["items"])] == [
        "status_changed"
    ]
    assert cast(list[dict[str, Any]], timeline["items"])[0]["note"] == "Confirmed"

    missing = client.get(f"/api/v1/findings/{uuid4()}/work", headers=ADMIN_HEADERS)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "WORK_NOT_FOUND"


@pytest.mark.parametrize(
    "body",
    [
        _body(status=...),
        _body(status="closed"),
        _body(status="untriaged"),
        _body(assigneeUserId=None),
        _body(action="assign", status=...),
        _body(action="plan", status=..., dueOn="24-10-2026"),
        _body(action="plan", status=..., dueOn=None, assigneeUserId=None),
        _body(expectedVersion=-1),
        _body(expectedVersion="0"),
        _body(schemaVersion="finding-work-change-v2"),
        _body(note=""),
        _body(note="x" * 501),
        _body(extra=True),
    ],
)
def test_http_change_bodies_are_strict(client: TestClient, body) -> None:
    _, finding = _admin_finding(client)
    response = client.post(
        f"/api/v1/findings/{finding}/work", json=body, headers=ADMIN_HEADERS
    )
    assert response.status_code == 400, body
    assert response.json()["error"]["code"] == "WORK_INVALID_REQUEST"


def test_http_rejects_duplicate_keys_queries_and_non_json(client: TestClient) -> None:
    _, finding = _admin_finding(client)
    path = f"/api/v1/findings/{finding}/work"
    duplicate = (
        '{"schemaVersion":"finding-work-change-v1","expectedVersion":0,'
        '"action":"set_status","status":"triaged","status":"verifying"}'
    )
    for response in (
        client.post(
            path,
            content=duplicate,
            headers={**ADMIN_HEADERS, "Content-Type": "application/json"},
        ),
        client.post(
            path,
            content="status=triaged",
            headers={
                **ADMIN_HEADERS,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        ),
        client.post(f"{path}?force=1", json=_body(), headers=ADMIN_HEADERS),
        client.get(f"{path}?limit=5", headers=ADMIN_HEADERS),
    ):
        assert response.status_code == 400
    assert client.put(path, json=_body(), headers=ADMIN_HEADERS).status_code == 405


def test_http_roles_services_and_kill_switch(client: TestClient) -> None:
    assert isinstance(client.app, FastAPI)
    org, finding = _admin_finding(client)
    path = f"/api/v1/findings/{finding}/work"
    assert client.get(path).status_code == 401
    reader = create_service(client, "work-reader", ["findings:read"])
    service_headers = {"Authorization": f"Bearer {reader['token']}"}
    assert client.get(path, headers=service_headers).status_code == 200
    assert client.get(f"{path}/timeline", headers=service_headers).status_code == 200
    # Machine credentials never triage, whatever their scopes.
    assert client.post(path, json=_body(), headers=service_headers).status_code == 403
    no_scope = create_service(client, "work-none", ["scans:read"])
    assert (
        client.get(
            path, headers={"Authorization": f"Bearer {no_scope['token']}"}
        ).status_code
        == 403
    )

    for role in ("viewer", "developer", "project_owner"):
        client.app.dependency_overrides[work_actor] = lambda role=role: Actor(
            "user", str(uuid4()), org, role
        )
        try:
            assert client.get(path).status_code == 200
            denied = client.post(path, json=_body())
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "WORK_ACCESS_DENIED"
        finally:
            client.app.dependency_overrides.clear()

    settings = client.app.state.settings
    client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "triage_writes_enabled": False,
        }
    )
    try:
        disabled = client.post(path, json=_body(), headers=ADMIN_HEADERS)
        assert disabled.status_code == 503
        assert disabled.json()["error"]["code"] == "WORK_WRITES_DISABLED"
        assert client.get(path, headers=ADMIN_HEADERS).status_code == 200
    finally:
        client.app.state.settings = settings


def test_openapi_documents_the_work_routes(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    work = paths["/api/v1/findings/{finding_id}/work"]
    assert set(work) == {"get", "post"}
    schema = work["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert schema["additionalProperties"] is False
    assert "expectedVersion" in schema["required"]
    assert set(paths["/api/v1/findings/{finding_id}/work/timeline"]) == {"get"}


# --- Migration --------------------------------------------------------------


def test_0013_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'work.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0013")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        for name in ("finding_work_items", "finding_work_events"):
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            migrated = {c["name"] for c in inspector.get_check_constraints(name)}
            modelled = {
                cast(str, c.name)
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
            assert migrated == modelled
            assert {i["name"] for i in inspector.get_indexes(name)} == {
                cast(str, i.name) for i in table.indexes
            }
        assert {
            fk["name"] for fk in inspector.get_foreign_keys("finding_work_events")
        } >= {"fk_finding_work_events_finding"}
        command.downgrade(config, "20261014_0012")
        assert not {"finding_work_items", "finding_work_events"} & set(
            inspect(engine).get_table_names()
        )
    finally:
        engine.dispose()
