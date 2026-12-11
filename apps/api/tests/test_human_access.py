"""Deferred local membership/API cases; no IdP or live concurrency proof."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from repocheck_api.identity.auth import Actor
from repocheck_api.identity.human_access import (
    HumanAccessError,
    change_member,
    list_members,
    list_projects,
)
from repocheck_api.identity.human_access_router import parse_change
from repocheck_api.models import (
    AuditEvent,
    Organisation,
    OrganisationMembership,
    Project,
    ProjectMembership,
    User,
)
from sqlalchemy import func, select

ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}
PATH = "/api/v1/admin/human-access"


def make_member(session, organisation_id, role="developer", *, disabled=False):
    user = User(
        external_subject=f"access-{uuid4()}",
        display_name="Local human",
        email="private@example.invalid",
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


def make_project(session, organisation_id):
    project = Project(
        organisation_id=organisation_id,
        slug=f"p-{uuid4().hex}",
        name="Assigned project",
        created_by_actor_type="user",
        created_by_actor_id=str(uuid4()),
    )
    session.add(project)
    session.flush()
    return project.id


@pytest.fixture
def access_facts(client):
    me = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    sessions = client.app.state.session_factory
    actor = Actor("user", me["actor_id"], me["organisation_id"], "administrator")
    with sessions() as session, session.begin():
        target = make_member(session, actor.organisation_id)
        project = make_project(session, actor.organisation_id)
    return sessions, actor, target, project


def change(session, actor, target, *, revision=1, role="developer", projects=None):
    return change_member(
        session,
        actor=actor,
        user_id=target,
        expected_revision=revision,
        role=role,
        project_ids=[] if projects is None else projects,
        request_id="human-access-test",
        now=datetime.now(UTC),
    )


def test_atomic_selection_is_revisioned_audited_and_metadata_only(access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        result = change(session, actor, target, projects=[project])
        assert result["member"]["revision"] == 2
        assert result["member"]["projectIds"] == [project]
        assert set(result["member"]) == {
            "userId",
            "displayName",
            "role",
            "disabledAt",
            "revision",
            "projectIds",
        }
        event = session.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "human_access.membership_changed"
            )
        )
        assert event.actor_id == actor.actor_id and event.target_id == target
        assert event.payload == {
            "oldRole": "developer",
            "newRole": "developer",
            "oldProjectIds": [],
            "newProjectIds": [project],
            "revision": 2,
        }
        assert "private@example.invalid" not in json.dumps(result)
        assert "private@example.invalid" not in json.dumps(event.payload)
        with pytest.raises(HumanAccessError, match="ACCESS_REVISION_CONFLICT"):
            change(session, actor, target, projects=[])
        with pytest.raises(HumanAccessError, match="ACCESS_REVISION_CONFLICT"):
            change(session, actor, target, revision=2, projects=[project])
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "human_access.membership_changed")
            )
            == 1
        )


def test_project_selection_replaces_old_grants_and_sorts_ids(access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        second = make_project(session, actor.organisation_id)
        result = change(session, actor, target, projects=[second, project])
        assert result["member"]["projectIds"] == sorted([project, second])
        result = change(
            session, actor, target, revision=2, role="project_owner", projects=[]
        )
        assert (
            result["member"]["projectIds"] == [] and result["member"]["revision"] == 3
        )
        assert session.scalar(select(func.count()).select_from(ProjectMembership)) == 0


def test_last_enabled_local_admin_counts_disabled_users_correctly(access_facts):
    sessions, actor, _, _ = access_facts
    with sessions() as session, session.begin():
        make_member(session, actor.organisation_id, "administrator", disabled=True)
        with pytest.raises(HumanAccessError, match="ACCESS_LAST_ADMIN"):
            change(session, actor, actor.actor_id, role="viewer")
        make_member(session, actor.organisation_id, "administrator")
        result = change(session, actor, actor.actor_id, role="viewer")
        assert result["member"]["role"] == "viewer"
        with pytest.raises(HumanAccessError, match="ACCESS_DENIED"):
            list_members(session, actor=actor)


def test_disabled_or_stale_administrator_cannot_edit(access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        membership = session.get(
            OrganisationMembership, (actor.organisation_id, actor.actor_id)
        )
        membership.role = "viewer"
        session.flush()
        with pytest.raises(HumanAccessError, match="ACCESS_DENIED"):
            change(session, actor, target, projects=[project])
        membership.role = "administrator"
        session.get(User, actor.actor_id).disabled_at = datetime.now(UTC)
        session.flush()
        with pytest.raises(HumanAccessError, match="ACCESS_DENIED"):
            change(session, actor, target, projects=[project])


def test_foreign_users_and_projects_never_expand_tenant_scope(access_facts):
    sessions, actor, target, _ = access_facts
    with sessions() as session, session.begin():
        foreign = Organisation(slug=f"foreign-{uuid4().hex}", name="Foreign")
        session.add(foreign)
        session.flush()
        other_user = make_member(session, foreign.id)
        other_project = make_project(session, foreign.id)
        for user_id, project_ids in ((other_user, []), (target, [other_project])):
            with pytest.raises(HumanAccessError, match="ACCESS_NOT_FOUND"):
                change(session, actor, user_id, role="viewer", projects=project_ids)
        assert (
            session.get(
                OrganisationMembership, (actor.organisation_id, target)
            ).revision
            == 1
        )


def test_demo_is_read_only_but_admin_can_browse(access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        session.get(Organisation, actor.organisation_id).mode = "demo"
        session.flush()
        assert (
            list_members(session, actor=actor)["schemaVersion"]
            == "human-access-overview-v1"
        )
        with pytest.raises(HumanAccessError, match="ACCESS_READ_ONLY"):
            change(session, actor, target, projects=[project])


def test_pagination_and_machine_admin_rejection(access_facts):
    sessions, actor, _, _ = access_facts
    with sessions() as session:
        first = list_members(session, actor=actor, limit=1)
        assert len(first["items"]) == 1 and first["nextOffset"] == 1
        assert list_members(session, actor=actor, offset=100000)["items"] == []
        assert list_projects(session, actor=actor)["items"]
        for limit, offset in ((0, 0), (101, 0), (True, 0), (25, 100001)):
            with pytest.raises(HumanAccessError, match="ACCESS_INVALID_REQUEST"):
                list_members(session, actor=actor, limit=limit, offset=offset)
        machine = Actor(
            "service", actor.actor_id, actor.organisation_id, scopes=("findings:read",)
        )
        with pytest.raises(HumanAccessError, match="ACCESS_DENIED"):
            list_members(session, actor=machine)


def test_visible_grants_are_loaded_in_bounded_queries(access_facts):
    from sqlalchemy import event

    sessions, actor, _, project = access_facts
    with sessions() as session, session.begin():
        for _ in range(20):
            user_id = make_member(session, actor.organisation_id)
            session.add(
                ProjectMembership(
                    organisation_id=actor.organisation_id,
                    user_id=user_id,
                    project_id=project,
                )
            )
        session.flush()
        statements = []

        def observed(_connection, _cursor, statement, _parameters, _context, _many):
            statements.append(statement)

        event.listen(session.bind, "before_cursor_execute", observed)
        try:
            result = list_members(session, actor=actor, limit=100)
        finally:
            event.remove(session.bind, "before_cursor_execute", observed)
        assert len(result["items"]) >= 22
        assert len(statements) <= 4
        assert sum(bool(item["projectIds"]) for item in result["items"]) == 20


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b'{"schemaVersion":"human-access-change-v1","expectedRevision":NaN}',
        b'{"expectedRevision":1,"expectedRevision":2}',
        b'{"role":"\xff"}',
        b" " * 8193,
        '{"schemaVersion":"human-access-change-v1"}'.encode("utf-16"),
        b'{"expectedRevision":1e999}',
        b'{"extra":' + b"[" * 10 + b"0" + b"]" * 10 + b"}",
    ],
)
def test_strict_parser_rejects_invalid_utf8_duplicates_nonfinite_and_depth(raw):
    with pytest.raises(HumanAccessError, match="ACCESS_INVALID_REQUEST"):
        parse_change(raw)


@pytest.mark.parametrize(
    "updates",
    [
        {"expectedRevision": True},
        {"expectedRevision": "1"},
        {"expectedRevision": 0},
        {"expectedRevision": 9007199254740992},
        {"role": "root"},
        {"extra": "secret"},
        {"projectIds": ["../tenant"]},
        {"projectIds": [str(uuid4())] * 2},
        {"projectIds": [str(uuid4()) for _ in range(65)]},
    ],
)
def test_change_dto_is_strict_and_bounded(updates):
    body = {
        "schemaVersion": "human-access-change-v1",
        "expectedRevision": 1,
        "role": "developer",
        "projectIds": [],
    }
    body.update(updates)
    with pytest.raises(HumanAccessError, match="ACCESS_INVALID_REQUEST"):
        parse_change(json.dumps(body).encode("utf-8"))


def test_api_returns_exact_metadata_and_safe_conflict(client, access_facts):
    _, _, target, project = access_facts
    listed = client.get(PATH, headers=ADMIN_HEADERS)
    assert listed.status_code == 200
    assert listed.headers["cache-control"] == "no-store"
    assert "private@example.invalid" not in listed.text
    body = {
        "schemaVersion": "human-access-change-v1",
        "expectedRevision": 1,
        "role": "project_owner",
        "projectIds": [project],
    }
    changed = client.post(f"{PATH}/{target}", headers=ADMIN_HEADERS, json=body)
    assert changed.status_code == 200
    assert changed.json()["member"]["revision"] == 2
    stale = client.post(f"{PATH}/{target}", headers=ADMIN_HEADERS, json=body)
    assert (
        stale.status_code == 409
        and stale.json()["error"]["code"] == "ACCESS_REVISION_CONFLICT"
    )
    for query in ("?limit=101", "?offset=-1", "?limit=1&limit=2", "?unknown=private"):
        response = client.get(PATH + query, headers=ADMIN_HEADERS)
        assert response.status_code == 400 and "private" not in response.text


def test_assignment_project_search_is_literal_paginated_and_tenant_scoped(
    client, access_facts
):
    sessions, actor, _, _ = access_facts
    with sessions() as session, session.begin():
        foreign = Organisation(slug=f"foreign-{uuid4().hex}", name="Foreign")
        session.add(foreign)
        session.flush()
        visible = []
        for tenant, name in (
            (actor.organisation_id, "Platform%_One"),
            (actor.organisation_id, "Platform%_Two"),
            (actor.organisation_id, "Platform X"),
            (foreign.id, "Platform%_Foreign"),
        ):
            project_id = make_project(session, tenant)
            session.get(Project, project_id).name = name
            if name in {"Platform%_One", "Platform%_Two"}:
                visible.append({"projectId": project_id, "name": name})

    path = f"{PATH}/projects"
    unfiltered = client.get(path, headers=ADMIN_HEADERS)
    assert unfiltered.status_code == 200
    assert "search" not in unfiltered.json()
    for offset in (0, 1):
        page = client.get(
            path,
            params={"search": "platform%_", "limit": 1, "offset": offset},
            headers=ADMIN_HEADERS,
        )
        assert page.status_code == 200
        assert page.json()["search"] == "platform%_"
        assert page.json()["items"] == [visible[offset]]
        assert page.json()["nextOffset"] == (1 if offset == 0 else None)
    for query in (
        "?search=",
        "?search=x&search=y",
        "?search=hi%0Athere",
        "?search=" + "x" * 81,
    ):
        assert client.get(path + query, headers=ADMIN_HEADERS).status_code == 400


def test_member_display_name_search_is_literal_paginated_and_tenant_scoped(
    client, access_facts
):
    sessions, actor, _, _ = access_facts
    with sessions() as session, session.begin():
        foreign = Organisation(slug=f"foreign-{uuid4().hex}", name="Foreign")
        session.add(foreign)
        session.flush()
        visible = []
        for tenant, name in (
            (actor.organisation_id, "Team%_One"),
            (actor.organisation_id, "Team%_Two"),
            (actor.organisation_id, "Team X"),
            (foreign.id, "Team%_Foreign"),
        ):
            user_id = make_member(session, tenant)
            session.get(User, user_id).display_name = name
            if name in {"Team%_One", "Team%_Two"}:
                visible.append(user_id)

    assert "search" not in client.get(PATH, headers=ADMIN_HEADERS).json()
    for offset, user_id in enumerate(visible):
        response = client.get(
            PATH,
            params={"search": "team%_", "limit": 1, "offset": offset},
            headers=ADMIN_HEADERS,
        )
        assert (
            response.status_code == 200
            and response.headers["Cache-Control"] == "no-store"
        )
        page = response.json()
        assert (
            page["search"] == "team%_"
            and page["organisationId"] == actor.organisation_id
        )
        assert [row["userId"] for row in page["items"]] == [user_id]
        assert page["nextOffset"] == (1 if offset == 0 else None)
    assert (
        client.get(
            PATH, params={"search": "private@example.invalid"}, headers=ADMIN_HEADERS
        ).json()["items"]
        == []
    )
    for query in (
        "?search=",
        "?search=x&search=y",
        "?search=x%0Ay",
        "?search=" + "x" * 81,
    ):
        assert client.get(PATH + query, headers=ADMIN_HEADERS).status_code == 400


def test_member_project_filter_requires_an_exact_local_assignment(client, access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        change(session, actor, target, projects=[project])
        make_member(session, actor.organisation_id)
        empty_project = make_project(session, actor.organisation_id)
        foreign = Organisation(slug=f"foreign-{uuid4().hex}", name="Foreign")
        session.add(foreign)
        session.flush()
        foreign_project = make_project(session, foreign.id)

    page = client.get(
        PATH, params={"projectId": project, "search": "local"}, headers=ADMIN_HEADERS
    )
    assert page.status_code == 200, page.text
    response = page.json()
    assert response["projectId"] == project and response["search"] == "local"
    assert [row["userId"] for row in response["items"]] == [target]
    assert response["items"][0]["projectIds"] == [project]
    assert "projectId" not in client.get(PATH, headers=ADMIN_HEADERS).json()
    for project_id, search in ((empty_project, "local"), (project, "no-match")):
        empty = client.get(
            PATH,
            params={"projectId": project_id, "search": search},
            headers=ADMIN_HEADERS,
        )
        assert empty.status_code == 200 and empty.json()["items"] == []
    for project_id in (foreign_project, str(uuid4())):
        missing = client.get(
            PATH, params={"projectId": project_id}, headers=ADMIN_HEADERS
        )
        assert missing.status_code == 404
    assert (
        client.get(
            f"{PATH}?projectId={project}&projectId={project}", headers=ADMIN_HEADERS
        ).status_code
        == 400
    )
    assert (
        client.get(
            f"{PATH}/projects?projectId={project}", headers=ADMIN_HEADERS
        ).status_code
        == 400
    )


def test_exact_member_read_binds_local_revision_and_assignments(client, access_facts):
    sessions, actor, target, project = access_facts
    with sessions() as session, session.begin():
        foreign = Organisation(slug=f"foreign-{uuid4().hex}", name="Foreign")
        session.add(foreign)
        session.flush()
        other = make_member(session, foreign.id)
        change(session, actor, target, role="project_owner", projects=[project])

    response = client.get(f"{PATH}/{target}", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "schemaVersion": "human-access-member-v1",
        "organisationId": actor.organisation_id,
        "member": {
            "userId": target,
            "displayName": "Local human",
            "role": "project_owner",
            "disabledAt": None,
            "revision": 2,
            "projectIds": [project],
        },
    }
    for missing in (other, str(uuid4())):
        denied = client.get(f"{PATH}/{missing}", headers=ADMIN_HEADERS)
        assert denied.status_code == 404
        assert denied.json()["error"]["code"] == "ACCESS_NOT_FOUND"
    assert client.get(f"{PATH}/{target}").status_code == 401
    assert (
        client.get(f"{PATH}/{target}?limit=1", headers=ADMIN_HEADERS).status_code == 400
    )


def test_api_error_envelope_is_exact_and_never_exposes_private_validation(
    client, access_facts
):
    _, _, target, _ = access_facts
    response = client.post(
        f"{PATH}/{target}",
        headers={**ADMIN_HEADERS, "Content-Type": "application/json"},
        content=b'{"private":"do-not-reflect","private":NaN}',
    )
    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "requestId", "details"}
    assert body["error"]["code"] == "ACCESS_INVALID_REQUEST"
    assert body["error"]["details"] == {}
    assert body["error"]["requestId"] == response.headers["x-request-id"]
    assert "private" not in response.text and "do-not-reflect" not in response.text


def test_0042_migration_defaults_to_no_grants_and_refuses_lost_history(
    tmp_path, monkeypatch
):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from repocheck_api.db import build_engine
    from sqlalchemy import inspect, text

    api = Path(__file__).resolve().parents[1]
    database_url = f"sqlite+pysqlite:///{tmp_path / 'human-access-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "20261108_0041")
    engine = build_engine(database_url)
    try:
        organisation, user = str(uuid4()), str(uuid4())
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO organisations (id,slug,name,mode) VALUES (:id,'migration-org','Migration','real')"
                ),
                {"id": organisation},
            )
            connection.execute(
                text(
                    "INSERT INTO users (id,external_subject,display_name) VALUES (:id,'migration-user','Migration')"
                ),
                {"id": user},
            )
            connection.execute(
                text(
                    "INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES (:org,:usr,'developer')"
                ),
                {"org": organisation, "usr": user},
            )
        command.upgrade(config, "20261108_0042")
        with engine.connect() as connection:
            assert (
                connection.scalar(
                    text(
                        "SELECT revision FROM organisation_memberships WHERE user_id=:usr"
                    ),
                    {"usr": user},
                )
                == 1
            )
            assert (
                connection.scalar(text("SELECT COUNT(*) FROM project_memberships")) == 0
            )
        assert {
            fk["options"].get("ondelete")
            for fk in inspect(engine).get_foreign_keys("project_memberships")
        } == {"RESTRICT"}
        command.downgrade(config, "20261108_0041")
        command.upgrade(config, "20261108_0042")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE organisation_memberships SET revision=2 WHERE user_id=:usr"
                ),
                {"usr": user},
            )
        with pytest.raises(RuntimeError, match="history must be retained"):
            command.downgrade(config, "20261108_0041")
        assert "project_memberships" in inspect(engine).get_table_names()
    finally:
        engine.dispose()
