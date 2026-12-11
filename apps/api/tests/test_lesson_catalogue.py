from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.identity.auth import Actor
from repocheck_api.learning.router import lesson_actor
from repocheck_api.learning.service import build_content, create_lesson, list_lessons
from repocheck_api.models import Lesson, LessonVersion, Organisation, Project, User
from sqlalchemy import insert, select

PATH = "/api/v1/lessons/catalogue"
NOW = datetime(2026, 11, 17, 12, tzinfo=UTC)


@pytest.fixture
def catalogue(client):
    org, user, first, second = [str(uuid4()) for _ in range(4)]
    sessions = client.app.state.session_factory
    actor = Actor("user", user, org, "administrator")
    client.app.dependency_overrides[lesson_actor] = lambda: actor
    with sessions() as session, session.begin():
        session.add(
            Organisation(id=org, slug="catalogue-" + org, name="Catalogue", mode="real")
        )
        session.add(User(id=user, external_subject=user, display_name="Curator"))
        session.flush()
        for project in (first, second):
            session.add(
                Project(
                    id=project,
                    organisation_id=org,
                    slug=project,
                    name=project,
                    created_by_actor_type="user",
                    created_by_actor_id=user,
                )
            )

    def create(key, project=None):
        with sessions() as session, session.begin():
            return create_lesson(
                session,
                organisation_id=org,
                actor_type="user",
                actor_id=user,
                actor_role="administrator",
                key=key,
                project_id=project,
                content=build_content(
                    title="Scoped lesson",
                    problem="A review workflow needs complete catalogues.",
                    instruction="Review the scoped lesson.",
                    applies_to=["python"],
                    exceptions=[],
                    evidence=[],
                    contradicts=[],
                    confidence="medium",
                ),
                request_id=str(uuid4()),
                now=NOW,
            )

    return client, sessions, actor, first, second, create


def test_page_201_is_reachable_stable_and_legacy_list_unchanged(catalogue):
    client, sessions, actor, _, _, create = catalogue
    initial = create("CATALOGUE-000")
    with sessions() as session, session.begin():
        lesson = (
            session.execute(
                select(Lesson.__table__).where(Lesson.id == initial["lessonId"])
            )
            .mappings()
            .one()
        )
        version = (
            session.execute(
                select(LessonVersion.__table__).where(
                    LessonVersion.lesson_id == initial["lessonId"]
                )
            )
            .mappings()
            .one()
        )
        for index in range(1, 205):
            identifier = str(uuid4())
            session.execute(
                insert(Lesson),
                {**dict(lesson), "id": identifier, "key": f"CATALOGUE-{index:03d}"},
            )
            session.execute(
                insert(LessonVersion),
                {**dict(version), "id": str(uuid4()), "lesson_id": identifier},
            )
    with sessions() as session:
        before = list_lessons(
            session, organisation_id=actor.organisation_id, project_id=None
        )
    assert isinstance(before["items"], list)
    assert len(before["items"]) == 200 and before["truncated"] is True
    found: list[str] = []
    cursor = None
    for _ in range(3):
        params = {"limit": "100"}
        if cursor is not None:
            params["cursor"] = cursor
        response = client.get(PATH, params=params)
        assert response.status_code == 200, response.text
        page = response.json()
        assert set(page) == {
            "schemaVersion",
            "organisationId",
            "scope",
            "projectId",
            "items",
            "nextCursor",
        }
        assert (
            page["schemaVersion"] == "lesson-catalogue-page-v1"
            and page["organisationId"] == actor.organisation_id
        )
        assert page["scope"] == "all" and page["projectId"] is None
        assert response.headers["cache-control"] == "no-store"
        found.extend(item["key"] for item in page["items"])
        cursor = page["nextCursor"]
    assert cursor is None and found == [
        f"CATALOGUE-{index:03d}" for index in range(205)
    ]
    assert client.get("/api/v1/lessons").json() == before


def test_scopes_combine_exact_project_and_organisation_with_adjacent_keys(catalogue):
    client, _, _, first, second, create = catalogue
    create("SCOPED-001")
    create("SCOPED-002", first)
    create("SCOPED-003", second)
    org_only = client.get(PATH, params={"scope": "organisation"}).json()
    assert [item["key"] for item in org_only["items"]] == ["SCOPED-001"]
    first_page = client.get(
        PATH, params={"scope": "project", "projectId": first, "limit": "1"}
    ).json()
    second_page = client.get(
        PATH,
        params={
            "scope": "project",
            "projectId": first,
            "limit": "1",
            "cursor": first_page["nextCursor"],
        },
    ).json()
    assert [page["items"][0]["key"] for page in (first_page, second_page)] == [
        "SCOPED-001",
        "SCOPED-002",
    ]
    assert [page["items"][0]["projectId"] for page in (first_page, second_page)] == [
        None,
        first,
    ]
    assert [item["key"] for item in client.get(PATH).json()["items"]] == [
        "SCOPED-001",
        "SCOPED-002",
        "SCOPED-003",
    ]


def test_cursor_rejects_tamper_scope_project_limit_and_tenant_changes(catalogue):
    client, _, actor, first, second, create = catalogue
    create("CURSOR-001")
    create("CURSOR-002", first)
    params = {"scope": "project", "projectId": first, "limit": "1"}
    cursor = client.get(PATH, params=params).json()["nextCursor"]
    for changed in (
        {"cursor": cursor[:-1] + ("0" if cursor[-1] != "0" else "1")},
        {"scope": "organisation", "projectId": None, "cursor": cursor},
        {"projectId": second, "cursor": cursor},
        {"limit": "2", "cursor": cursor},
    ):
        query = {
            key: value
            for key, value in {**params, **changed}.items()
            if value is not None
        }
        assert client.get(PATH, params=query).status_code == 400
    client.app.dependency_overrides[lesson_actor] = lambda: Actor(
        "user", actor.actor_id, str(uuid4()), "administrator"
    )
    assert client.get(PATH, params={**params, "cursor": cursor}).status_code == 404
    assert client.get(PATH, params={"limit": "1", "cursor": cursor}).status_code == 400


def test_query_validation_foreign_project_and_existing_read_authority(catalogue):
    client, _, actor, first, _, _ = catalogue
    for params in (
        {"scope": "project"},
        {"scope": "all", "projectId": first},
        {"scope": "other"},
        {"limit": "0"},
        {"limit": "101"},
        {"limit": "01"},
        {"cursor": ""},
        {"extra": "true"},
    ):
        assert client.get(PATH, params=params).status_code == 400
    assert client.get(PATH + "?scope=all&scope=organisation").status_code == 400
    assert (
        client.get(
            PATH, params={"scope": "project", "projectId": str(uuid4())}
        ).status_code
        == 404
    )
    for kind, role, scopes, expected in (
        ("user", "viewer", (), 200),
        ("service", None, ("lessons:read",), 200),
        ("service", None, ("agent:read",), 403),
        ("agent", None, ("lessons:read",), 403),
    ):
        selected_actor = Actor(
            kind, actor.actor_id, actor.organisation_id, role, scopes=scopes
        )
        client.app.dependency_overrides[lesson_actor] = (
            lambda selected_actor=selected_actor: selected_actor
        )
        assert client.get(PATH).status_code == expected


@pytest.mark.parametrize("corruption", ["content", "missing_version", "anchor"])
def test_selected_integrity_and_exact_cursor_anchor_fail_closed(catalogue, corruption):
    client, sessions, _, _, _, create = catalogue
    first = create("INTEGRITY-001")
    create("INTEGRITY-002")
    cursor = client.get(PATH, params={"limit": "1"}).json()["nextCursor"]
    with sessions() as session, session.begin():
        version = session.scalar(
            select(LessonVersion).where(LessonVersion.lesson_id == first["lessonId"])
        )
        assert version is not None
        if corruption == "content":
            version.title = "Different retained content"
        elif corruption == "missing_version":
            session.delete(version)
        else:
            lesson = session.get(Lesson, first["lessonId"])
            assert lesson is not None
            lesson.created_at = NOW + timedelta(seconds=1)
    if corruption == "anchor":
        assert (
            client.get(PATH, params={"limit": "1", "cursor": cursor}).status_code == 400
        )
    else:
        response = client.get(PATH)
        assert (
            response.status_code == 500
            and response.json()["error"]["code"] == "LESSON_INTEGRITY_ERROR"
        )
