from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.learning.router import lesson_actor
from repocheck_api.learning.semantic import (
    SemanticUnavailable,
    meaning_bar,
    refresh_embeddings,
    validate_response,
)
from repocheck_api.learning.service import (
    build_content,
    create_lesson,
    review_version,
    search_lessons,
)
from repocheck_api.models import LessonEmbedding, LessonRetrieval
from sqlalchemy import CheckConstraint, inspect, select
from test_agent_tasks import World

# Topic axes: a text's vector points at the topics its words mention.
TOPICS = {
    "root": 0,
    "container": 0,
    "docker": 0,
    "key": 1,
    "credential": 1,
    "secret": 1,
    "library": 2,
    "upgrade": 2,
    "dependency": 2,
    "vulnerable": 2,
}


class FakeEmbedder:
    def __init__(self, model: str = "fake-v1", fail: bool = False) -> None:
        self.model = model
        self.fail = fail
        self.calls = 0

    def embed(self, texts: list[str]) -> tuple[str, list[list[float]]]:
        self.calls += 1
        if self.fail:
            raise SemanticUnavailable()
        vectors = []
        for text in texts:
            vector = [0.1, 0.1, 0.1, 0.1]
            for word, axis in TOPICS.items():
                if word in text.lower():
                    vector[axis] += 1.0
            norm = math.sqrt(sum(value * value for value in vector))
            vectors.append([value / norm for value in vector])
        return self.model, vectors


class Library(World):
    """The A02 world plus two more active lessons on other topics."""

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(client, monkeypatch)
        now = datetime.now(UTC)
        for key, title, instruction, tags in (
            (
                "SEC-CONTAINER-001",
                "Run containers as a non-root user",
                "Create a dedicated user in the docker image.",
                ["docker"],
            ),
            (
                "SEC-SECRETS-001",
                "Rotate leaked credentials",
                "Revoke the access key and rotate the secret.",
                ["aws"],
            ),
        ):
            with self.sessions() as session, session.begin():
                lesson = create_lesson(
                    session,
                    organisation_id=self.org,
                    actor_type="user",
                    actor_id=self.repo.analyst,
                    actor_role="security_analyst",
                    key=key,
                    project_id=None,
                    content=build_content(
                        title=title,
                        problem="Seen in several repositories.",
                        instruction=instruction,
                        applies_to=tags,
                        exceptions=[],
                        evidence=[("finding", self.finding)],
                        contradicts=[],
                        confidence="medium",
                    ),
                    request_id="req",
                    now=now,
                )
                review_version(
                    session,
                    organisation_id=self.org,
                    actor_type="user",
                    actor_id=self.repo.admin,
                    actor_role="administrator",
                    lesson_id=cast(str, lesson["lessonId"]),
                    version=1,
                    approve=True,
                    request_id="req",
                    now=now,
                )

    def refresh(self, embedder: FakeEmbedder) -> dict[str, int]:
        with self.sessions() as session, session.begin():
            return refresh_embeddings(
                session,
                organisation_id=self.org,
                embedder=embedder,
                now=datetime.now(UTC),
            )

    def search(self, **changes: Any) -> dict[str, Any]:
        values: dict[str, Any] = {
            "organisation_id": self.org,
            "actor_type": "user",
            "actor_id": self.repo.analyst,
            "project_id": None,
            "tags": (),
            "limit": 5,
            "now": datetime.now(UTC),
        }
        values.update(changes)
        with self.sessions() as session, session.begin():
            return cast(dict[str, Any], search_lessons(session, **values))


@pytest.fixture
def library(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    yield Library(client, monkeypatch)
    client.app.state.settings = original


def test_embeddings_cover_active_versions_once_per_model(library: Library) -> None:
    embedder = FakeEmbedder()
    assert library.refresh(embedder) == {"embedded": 3, "current": 0}
    assert library.refresh(embedder) == {"embedded": 0, "current": 3}
    # A new model re-embeds everything; the old vectors stay until replaced per model.
    assert library.refresh(FakeEmbedder("fake-v2")) == {"embedded": 3, "current": 0}
    with library.sessions() as session:
        models = sorted({row.model for row in session.scalars(select(LessonEmbedding))})
    assert models == ["fake-v1", "fake-v2"]


def test_query_matches_by_meaning_and_explains_why(library: Library) -> None:
    embedder = FakeEmbedder()
    library.refresh(embedder)
    found = library.search(
        query="my image runs as root in a container", embedder=embedder
    )
    assert found["semantic"] == {"status": "used", "model": "fake-v1"}
    assert [item["key"] for item in found["lessons"]] == ["SEC-CONTAINER-001"]
    assert found["lessons"][0]["matchedBy"] == ["meaning"]
    assert found["lessons"][0]["matchedTags"] == []
    assert found["lessons"][0]["similarity"] > 0.9

    both = library.search(
        tags=("python",), query="upgrade the vulnerable library", embedder=embedder
    )
    assert both["lessons"][0]["key"] == "SEC-DEPS-001"
    assert both["lessons"][0]["matchedBy"] == ["tags", "meaning"]

    # The query text is never stored, only folded into the digest.
    with library.sessions() as session:
        retrievals = session.scalars(select(LessonRetrieval)).all()
    assert all("root" not in str(row.tags) for row in retrievals)
    assert len({row.query_digest for row in retrievals}) == 2


def test_tags_only_order_is_unchanged_and_failures_fall_back(library: Library) -> None:
    embedder = FakeEmbedder()
    library.refresh(embedder)
    plain = library.search(tags=("docker", "python"))
    assert plain["semantic"] == {"status": "not_requested", "model": None}
    assert [item["matchedBy"] for item in plain["lessons"]] == [["tags"], ["tags"]]
    assert all(item["similarity"] is None for item in plain["lessons"])

    broken = library.search(
        tags=("docker",), query="root container", embedder=FakeEmbedder(fail=True)
    )
    assert broken["semantic"]["status"] == "unavailable"
    assert [item["key"] for item in broken["lessons"]] == ["SEC-CONTAINER-001"]
    switched_off = library.search(query="root container", embedder=None)
    assert switched_off["semantic"]["status"] == "unavailable"
    assert switched_off["lessons"] == []


def test_meaning_needs_floor_and_closeness_to_best() -> None:
    assert meaning_bar({"a": 0.74, "b": 0.62}) == pytest.approx(0.69)
    assert meaning_bar({"a": 0.62}) == pytest.approx(0.60)
    assert meaning_bar({}) == pytest.approx(0.95)


def test_embedder_responses_are_validated_strictly() -> None:
    good = {
        "schemaVersion": "embed-response-v1",
        "model": "m",
        "dimensions": 2,
        "vectors": [[0.6, 0.8]],
    }
    assert validate_response(good, 1) == ("m", [[0.6, 0.8]])
    for bad in (
        {**good, "schemaVersion": "x"},
        {**good, "vectors": [[0.6]]},
        {**good, "vectors": [[0.6, float("nan")]]},
        {**good, "vectors": [[0.6, "0.8"]]},
        {**good, "vectors": []},
        {**good, "dimensions": 0},
        "not json",
    ):
        with pytest.raises(SemanticUnavailable):
            validate_response(bad, 1)


def test_http_search_accepts_a_query_and_needs_tags_or_query(library: Library) -> None:
    from dataclasses import replace

    from repocheck_api.learning import semantic

    app = library.client.app
    assert isinstance(app, FastAPI)
    embedder = FakeEmbedder()
    library.refresh(embedder)
    app.state.settings = replace(
        app.state.settings, embedder_url="http://embedder.internal:8080"
    )
    original = semantic.HttpEmbedder.embed
    semantic.HttpEmbedder.embed = lambda self, texts: embedder.embed(texts)  # type: ignore[method-assign]
    headers: dict[str, str] = {}
    app.dependency_overrides[lesson_actor] = lambda: Actor(
        "user", library.repo.analyst, library.org, "security_analyst"
    )
    try:
        response = library.client.post(
            "/api/v1/lessons/search",
            headers=headers,
            json={
                "schemaVersion": "lesson-search-v1",
                "query": "rotate the leaked key",
            },
        )
        assert response.status_code == 200, response.text
        assert [item["key"] for item in response.json()["lessons"]] == [
            "SEC-SECRETS-001"
        ]
        for body in (
            {"schemaVersion": "lesson-search-v1"},
            {"schemaVersion": "lesson-search-v1", "query": "x" * 501},
            {"schemaVersion": "lesson-search-v1", "query": ""},
        ):
            assert (
                library.client.post(
                    "/api/v1/lessons/search", headers=headers, json=body
                ).status_code
                == 400
            )
        app.state.settings = replace(app.state.settings, semantic_search_enabled=False)
        paused = library.client.post(
            "/api/v1/lessons/search",
            headers=headers,
            json={
                "schemaVersion": "lesson-search-v1",
                "query": "rotate the leaked key",
            },
        ).json()
        assert paused["semantic"]["status"] == "unavailable"
    finally:
        semantic.HttpEmbedder.embed = original  # type: ignore[method-assign]
        app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0028_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'embeddings.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261029_0028")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["lesson_embeddings"]
        # SQLite has no pgvector: the portable columns only.
        assert {c["name"] for c in inspector.get_columns(table.name)} == set(
            table.columns.keys()
        )
        migrated = {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints(table.name)
        }
        modelled = {
            cast(str, c.name): _normalise(str(c.sqltext))
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert migrated == modelled
        command.downgrade(config, "20261029_0027")
        assert "lesson_embeddings" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
