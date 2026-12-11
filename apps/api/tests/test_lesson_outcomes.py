from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
import test_findings_processing as acceptance
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.agents.tasks import cancel_task, list_tasks
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.learning import outcomes as outcome_service
from repocheck_api.learning.outcomes import convergence_scene, lesson_outcomes
from repocheck_api.learning.router import lesson_actor
from repocheck_api.learning.service import (
    LessonError,
    build_content,
    create_lesson,
    get_lesson,
    propose_version,
    review_version,
    search_lessons,
)
from repocheck_api.models import (
    AgentTaskOutcome,
    Finding,
    Lesson,
    LessonTaskRetrieval,
    Scan,
)
from sqlalchemy import CheckConstraint, inspect, select
from test_agent_mcp import _token
from test_agent_outcomes import HEAD_C, HEAD_D, Verifier
from test_agent_tasks import WRITE
from test_gitea_checks import T0


class Learning(Verifier):
    """The A03 world plus a handle on its active lesson SEC-DEPS-001."""

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(client, monkeypatch)
        with self.sessions() as session:
            self.lesson = cast(
                str,
                session.scalar(
                    select(Lesson.id).where(
                        Lesson.organisation_id == self.org,
                        Lesson.key == "SEC-DEPS-001",
                    )
                ),
            )
            finding = session.get(Finding, self.finding)
            assert finding is not None
            self.rule = cast(str, finding.identity_snapshot["ruleId"])
            self.first_seen = finding.first_seen_at

    def outcomes(self, now: datetime | None = None) -> dict[str, Any]:
        with self.sessions() as session:
            return cast(
                dict[str, Any],
                lesson_outcomes(
                    session,
                    organisation_id=self.org,
                    lesson_id=self.lesson,
                    now=now or datetime.now(UTC),
                ),
            )

    def scene(self) -> dict[str, Any]:
        with self.sessions() as session:
            return cast(
                dict[str, Any],
                convergence_scene(
                    session,
                    organisation_id=self.org,
                    lesson_id=self.lesson,
                    now=datetime.now(UTC),
                ),
            )

    def reintroducing_report(self) -> bytes:
        """The task Finding fixed, but the same rule back at another version."""
        payload = json.loads(self.repo.fixture.report)
        result = next(
            r
            for r in payload["Results"]
            if any(
                v["VulnerabilityID"] == self.rule for v in r.get("Vulnerabilities", [])
            )
        )
        vulnerability = next(
            v for v in result["Vulnerabilities"] if v["VulnerabilityID"] == self.rule
        )
        clean = json.loads(acceptance._clean_report(self.repo.fixture.report))
        copy = json.loads(json.dumps(result))
        copy.pop("Misconfigurations", None)
        copy.pop("Secrets", None)
        copy.pop("Licenses", None)
        copy["Target"] = "services/billing/requirements.lock"
        moved = json.loads(
            json.dumps(vulnerability).replace(
                vulnerability["InstalledVersion"], "0.0.1"
            )
        )
        copy["Vulnerabilities"] = [moved]
        clean["Results"].append(copy)
        return json.dumps(clean).encode()


@pytest.fixture
def learning(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    yield Learning(client, monkeypatch)
    client.app.state.settings = original


def test_uses_are_attributed_to_task_model_harness_and_version(
    learning: Learning,
) -> None:
    task = learning.started()
    asked = learning.agent.data(
        "security.task.lessons", {"taskId": task, "tags": ["python"]}
    )
    assert asked["taskId"] == task and asked["requestsRemaining"] == 4
    assert [item["key"] for item in asked["lessons"]] == ["SEC-DEPS-001"]
    assert asked["category"] == "recommended_lesson"
    # A human search is a use too, but it served no task.
    with learning.sessions() as session, session.begin():
        search_lessons(
            session,
            organisation_id=learning.org,
            actor_type="user",
            actor_id=learning.repo.analyst,
            project_id=None,
            tags=("python",),
            limit=5,
            now=datetime.now(UTC),
        )
    learning.repo.hook(HEAD_C, number=7, updated=T0 + timedelta(minutes=1))
    learning.link(task)
    learning.scan_report(HEAD_C, acceptance._clean_report(learning.repo.fixture.report))
    assert learning.verify(task)["result"] == "fixed"

    result = learning.outcomes()
    assert result["schemaVersion"] == "lesson-outcomes-v1"
    assert result["interpretation"] == "descriptive" and result["prevented"] is None
    assert result["patterns"] == [
        {"patternKey": f"vulnerability:{learning.rule}", "source": "evidence"}
    ]
    [version] = result["versions"]
    assert version["uses"] == {
        "total": 3,
        "taskPreparation": 1,
        "agentRequest": 1,
        "unattributedUser": 1,
        "unattributedService": 0,
    }
    assert version["tasks"] == {
        "total": 1,
        "notStarted": 0,
        "fixed": 1,
        "notFixed": 0,
        "inconclusive": 0,
        "noOutcome": 0,
        "patternReintroduced": 0,
        "smallSample": True,
    }
    assert version["byAttribution"] == [
        {
            "provider": "OpenAI",
            "model": "gpt-5-codex",
            "harness": "codex-cli",
            "tasks": 1,
            "fixed": 1,
            "notFixed": 0,
            "inconclusive": 0,
            "noOutcome": 0,
            "smallSample": True,
        }
    ]
    [listed] = result["tasks"]
    assert (listed["taskId"], listed["purpose"], listed["result"]) == (
        task,
        "task_preparation",
        "fixed",
    )
    assert listed["patternReintroduced"] is False
    assert listed["attribution"]["harness"] == "codex-cli"
    # Small numbers, unattributed uses and non-randomised tasks are always said.
    assert {
        "not_causal",
        "selection_not_randomised",
        "small_sample",
        "attribution_incomplete",
    } <= set(result["caveats"])
    # No agent text anywhere: only identifiers, labels and counts.
    assert "reason" not in json.dumps(result["recurrence"])


def test_reintroduced_pattern_and_recurrence_windows(learning: Learning) -> None:
    task = learning.started()
    learning.repo.hook(HEAD_D, number=7, updated=T0 + timedelta(minutes=1))
    learning.link(task)
    learning.scan_report(HEAD_D, learning.reintroducing_report())
    outcome = learning.verify(task)
    assert outcome["result"] == "fixed" and outcome["delta"]["introducedCount"] == 1

    later = datetime.now(UTC) + timedelta(days=10)
    result = learning.outcomes(later)
    assert result["versions"][0]["tasks"]["patternReintroduced"] == 1
    assert result["tasks"][0]["patternReintroduced"] is True
    recurrence = result["recurrence"]
    assert recurrence["status"] == "measured" and recurrence["windowDays"] == 10
    # Every Finding of the rule falls in one of the two equal windows.
    with learning.sessions() as session:
        of_rule = [
            row
            for row in session.scalars(
                select(Finding).where(Finding.organisation_id == learning.org)
            )
            if row.identity_snapshot.get("ruleId") == learning.rule
        ]
    assert len(of_rule) == 2
    assert recurrence["before"]["newFindings"] + recurrence["after"]["newFindings"] == 2
    assert recurrence["after"]["newFindings"] >= 1
    assert recurrence["smallSample"] is True
    assert {"short_window", "small_sample"} <= set(result["caveats"])

    # An inconclusive latest outcome proves nothing either way.
    learning.repo.hook(HEAD_C, number=7, updated=T0 + timedelta(minutes=2))
    assert learning.verify(task)["result"] == "inconclusive"
    again = learning.outcomes(later)
    assert again["tasks"][0]["patternReintroduced"] is None
    assert again["versions"][0]["tasks"]["inconclusive"] == 1


def test_a_lesson_without_pattern_or_activation_is_not_measured(
    learning: Learning,
) -> None:
    now = datetime.now(UTC)
    with learning.sessions() as session, session.begin():
        scan = cast(
            str,
            session.scalar(
                select(Scan.id).where(Scan.organisation_id == learning.org).limit(1)
            ),
        )
        ids = {}
        for key, evidence in (
            ("SEC-PROPOSED-001", ("finding", learning.finding)),
            ("SEC-SCANONLY-001", ("scan", scan)),
        ):
            ids[key] = cast(
                str,
                create_lesson(
                    session,
                    organisation_id=learning.org,
                    actor_type="user",
                    actor_id=learning.repo.analyst,
                    actor_role="security_analyst",
                    key=key,
                    project_id=None,
                    content=build_content(
                        title="T",
                        problem="P",
                        instruction="I",
                        applies_to=["docker"],
                        exceptions=[],
                        evidence=[evidence],
                        contradicts=[],
                        confidence="low",
                    ),
                    request_id="req",
                    now=now,
                )["lessonId"],
            )
        review_version(
            session,
            organisation_id=learning.org,
            actor_type="user",
            actor_id=learning.repo.admin,
            actor_role="administrator",
            lesson_id=ids["SEC-SCANONLY-001"],
            version=1,
            approve=True,
            request_id="req",
            now=now,
        )
    with learning.sessions() as session:
        proposed, scan_only = (
            lesson_outcomes(
                session, organisation_id=learning.org, lesson_id=ids[key], now=now
            )
            for key in ("SEC-PROPOSED-001", "SEC-SCANONLY-001")
        )
    assert proposed["recurrence"] == {
        "status": "not_measurable",
        "reason": "never_active",
    }
    assert cast(list[dict[str, Any]], proposed["versions"])[0]["activatedAt"] is None
    assert scan_only["patterns"] == []
    assert scan_only["recurrence"] == {
        "status": "not_measurable",
        "reason": "no_pattern",
    }
    assert "recurrence_not_measurable" in cast(list[str], scan_only["caveats"])
    # Nothing served it, so nothing is unattributed.
    assert "attribution_incomplete" not in cast(list[str], scan_only["caveats"])


def test_task_lesson_requests_are_bounded_scoped_and_switchable(
    learning: Learning,
) -> None:
    task = learning.started()
    for remaining in (4, 3, 2, 1, 0):
        assert (
            learning.agent.data(
                "security.task.lessons",
                {"taskId": task, "tags": ["python"], "limit": 1},
            )["requestsRemaining"]
            == remaining
        )
    refused = learning.agent.call(
        "security.task.lessons", {"taskId": task, "tags": ["python"]}
    )
    assert refused["isError"] and refused["content"][0]["text"].startswith(
        "TASK_CONTEXT_LIMIT"
    )
    for bad in (
        {"taskId": task, "tags": []},
        {"taskId": task, "tags": ["Python!"]},
        {"taskId": task, "tags": ["python"], "limit": 6},
        {"taskId": task, "tags": ["python"], "projectId": learning.org},
    ):
        assert learning.agent.call("security.task.lessons", bad)["isError"], bad
    # Another agent's task is indistinguishable from a missing one.
    other_token, _ = _token(learning.sessions, learning.org, scopes=WRITE)
    from test_agent_mcp import Agent

    other = Agent(learning.client, other_token)
    assert other.call("security.task.lessons", {"taskId": task, "tags": ["python"]})[
        "content"
    ][0]["text"].startswith("NOT_FOUND")
    with learning.sessions() as session:
        purposes = sorted(
            session.scalars(
                select(LessonTaskRetrieval.purpose).where(
                    LessonTaskRetrieval.organisation_id == learning.org,
                    LessonTaskRetrieval.task_id == task,
                )
            )
        )
    assert purposes == ["agent_request"] * 5 + ["task_preparation"]
    with learning.sessions() as session, session.begin():
        now = datetime.now(UTC)
        propose_version(
            session,
            organisation_id=learning.org,
            actor_type="user",
            actor_id=learning.repo.analyst,
            actor_role="security_analyst",
            lesson_id=learning.lesson,
            expected_version=1,
            content=build_content(
                title="Review dependency changes",
                problem="Dependency updates need review.",
                instruction="Review the lockfile before accepting the update.",
                applies_to=["python"],
                exceptions=[],
                evidence=[("finding", learning.finding)],
                contradicts=[],
                confidence="high",
            ),
            request_id="req",
            now=now,
        )
        review_version(
            session,
            organisation_id=learning.org,
            actor_type="user",
            actor_id=learning.repo.admin,
            actor_role="administrator",
            lesson_id=learning.lesson,
            version=2,
            approve=True,
            request_id="req",
            now=now,
        )
    with learning.sessions() as session:
        detail = get_lesson(
            session, organisation_id=learning.org, lesson_id=learning.lesson
        )
        assert detail["activeVersion"] == 2
        retained_tasks = outcome_service.lesson_version_tasks(
            session,
            organisation_id=learning.org,
            lesson_id=learning.lesson,
            version=1,
        )
        (retained_task,) = cast(list[dict[str, Any]], retained_tasks["items"])
        assert retained_task["taskId"] == task
        assert retained_task["purposes"] == ["task_preparation", "agent_request"]
        assert (
            outcome_service.lesson_version_tasks(
                session,
                organisation_id=learning.org,
                lesson_id=learning.lesson,
                version=2,
            )["items"]
            == []
        )
        selected = cast(
            dict[str, Any],
            list_tasks(
                session,
                organisation_id=learning.org,
                finding_id=learning.finding,
                task_id=task,
                now=datetime.now(UTC),
            ),
        )
    assert selected["items"][0]["lessonReferences"] == [
        {"lessonId": learning.lesson, "version": 1, "purpose": "task_preparation"},
        {"lessonId": learning.lesson, "version": 1, "purpose": "agent_request"},
    ]

    with learning.sessions() as session, session.begin():
        cancel_task(
            session,
            actor=learning.analyst(),
            task_id=task,
            expected_version=2,
            request_id="req",
            now=datetime.now(UTC),
        )
    closed = learning.agent.call(
        "security.task.lessons", {"taskId": task, "tags": ["python"]}
    )
    assert closed["content"][0]["text"].startswith("TASK_CLOSED")

    app = learning.client.app
    assert isinstance(app, FastAPI)
    original = app.state.settings
    for switched in (
        replace(original, lesson_context_enabled=False),
        replace(original, lesson_retrieval_enabled=False),
    ):
        app.state.settings = switched
        names = {
            tool["name"] for tool in learning.agent.rpc("tools/list")["result"]["tools"]
        }
        assert "security.task.lessons" not in names
        assert learning.agent.call(
            "security.task.lessons", {"taskId": task, "tags": ["python"]}
        )["content"][0]["text"].startswith("TOOL_DISABLED")
    # The retrieval switch now also pauses the plain search tool.
    assert "security.lessons.search" not in names
    app.state.settings = original


def test_version_task_pages_bind_exact_version_tenant_and_anchor(
    learning: Learning,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outcome_service, "VERSION_TASK_PAGE_SIZE", 1)
    now = datetime.now(UTC)
    task = learning.prepare(now=now)["taskId"]
    with learning.sessions() as session, session.begin():
        cancel_task(
            session,
            actor=learning.analyst(),
            task_id=task,
            expected_version=1,
            request_id="req",
            now=now,
        )
    second = learning.prepare(now=now, idempotency_key="task-key-page-0002")["taskId"]
    newest, oldest = sorted((task, second), reverse=True)
    client = learning.client
    assert isinstance(client.app, FastAPI)
    actor = Actor("user", learning.repo.analyst, learning.org, "viewer")
    monkeypatch.setitem(client.app.dependency_overrides, lesson_actor, lambda: actor)
    route = f"/api/v1/lessons/{learning.lesson}/outcomes"
    first = client.get(route, params={"version": 1})
    assert first.status_code == 200, first.text
    assert first.headers["cache-control"] == "no-store"
    page = first.json()
    assert page["schemaVersion"] == "lesson-version-tasks-v1"
    assert (
        page["lessonId"] == learning.lesson
        and page["version"] == 1
        and page["before"] is None
    )
    assert page["nextBefore"] == newest
    assert [
        (item["taskId"], item["findingId"], item["purposes"]) for item in page["items"]
    ] == [
        (newest, learning.finding, ["task_preparation"]),
    ]
    second_page = client.get(route, params={"version": 1, "before": newest}).json()
    assert second_page["before"] == newest and second_page["nextBefore"] is None
    assert [item["taskId"] for item in second_page["items"]] == [oldest]
    assert client.get(route, params={"before": newest}).status_code == 400
    assert (
        client.get(route, params={"version": 1, "before": uuid4()}).status_code == 404
    )
    assert client.get(route, params={"version": 2, "before": newest}).status_code == 404
    actor = Actor("user", learning.repo.analyst, str(uuid4()), "viewer")
    assert client.get(route, params={"version": 1}).status_code == 404


def test_paused_context_distribution_prepares_without_lessons(
    learning: Learning,
) -> None:
    task = learning.prepare(lessons_enabled=False)
    context = learning.agent.data("security.task.context", {"taskId": task["taskId"]})[
        "context"
    ]
    assert context["lessons"] == [] and context["lessonRetrievalId"] is None
    assert context["lessonDistribution"] == "paused"
    assert task["lessonCount"] == 0
    with learning.sessions() as session:
        assert not session.scalars(select(LessonTaskRetrieval)).all()


def test_convergence_scene_is_bounded_typed_and_inert(learning: Learning) -> None:
    task = learning.started()
    learning.repo.hook(HEAD_C, number=7, updated=T0 + timedelta(minutes=1))
    learning.link(task)
    learning.scan_report(HEAD_C, acceptance._clean_report(learning.repo.fixture.report))
    learning.verify(task)
    scene = learning.scene()
    assert (
        scene["sceneType"] == "learning_convergence" and scene["schemaVersion"] == "1"
    )
    kinds = {node["kind"] for node in scene["nodes"]}
    assert kinds == {"finding", "lesson", "agent_run"}
    by_id = {node["id"]: node for node in scene["nodes"]}
    run = by_id[f"node:agent_run:{task}"]
    assert run["semanticState"] == "verified" and run["label"] == "gpt-5-codex"
    edge_kinds = {
        (by_id[edge["source"]]["kind"], edge["kind"], by_id[edge["target"]]["kind"])
        for edge in scene["edges"]
    }
    assert edge_kinds == {
        ("lesson", "derived_from", "finding"),
        ("lesson", "supplied_to", "agent_run"),
        ("agent_run", "remediates", "finding"),
    }
    evidence = by_id[f"node:finding:{learning.finding}"]
    assert evidence["flags"] == ["evidence"]
    assert evidence["detailHref"] == f"/findings/{learning.finding}"
    assert all(
        edge["source"] in by_id and edge["target"] in by_id for edge in scene["edges"]
    )
    assert scene["summary"]["loadedNodeCount"] == len(scene["nodes"])
    assert scene["summary"]["partial"] is False


def test_tampered_outcome_delta_is_refused(learning: Learning) -> None:
    task = learning.started()
    learning.verify(task)
    with learning.sessions() as session, session.begin():
        row = session.scalar(
            select(AgentTaskOutcome).where(AgentTaskOutcome.task_id == task)
        )
        assert row is not None
        row.delta = {**row.delta, "introduced": ["x"]}
    with pytest.raises(LessonError) as caught:
        learning.outcomes()
    assert caught.value.code == "LESSON_INTEGRITY_ERROR"


def test_http_routes(learning: Learning) -> None:
    client = learning.client
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[lesson_actor] = lambda: Actor(
        "user", learning.repo.analyst, learning.org, "viewer"
    )
    try:
        for path in ("outcomes", "convergence"):
            response = client.get(f"/api/v1/lessons/{learning.lesson}/{path}")
            assert response.status_code == 200, response.text
            assert response.headers["cache-control"] == "no-store"
        missing = client.get(
            "/api/v1/lessons/00000000-0000-4000-8000-000000000000/outcomes"
        )
        assert missing.json()["error"]["code"] == "LESSON_NOT_FOUND"
        assert (
            client.get(f"/api/v1/lessons/{learning.lesson}/outcomes?x=1").status_code
            == 400
        )
        assert client.get("/api/v1/lessons/not-a-uuid/outcomes").status_code == 400
        client.app.dependency_overrides[lesson_actor] = lambda: Actor(
            "service", learning.identity, learning.org, None, scopes=("agent:read",)
        )
        assert (
            client.get(f"/api/v1/lessons/{learning.lesson}/outcomes").status_code == 403
        )
    finally:
        client.app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0026_backfills_preparation_links_and_matches_models(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    path = tmp_path / "attribution.db"
    url = f"sqlite+pysqlite:///{path}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0025")
    org, retrieval, task = "o" * 36, "r" * 36, "t" * 36
    with sqlite3.connect(path) as raw:
        raw.execute(
            "INSERT INTO lesson_retrievals (id, organisation_id, actor_type, actor_id, "
            "project_id, tags, query_digest, retrieved_at) VALUES (?, ?, 'user', ?, NULL, "
            "'[]', ?, '2026-10-24 10:00:00')",
            (retrieval, org, "u" * 36, "a" * 64),
        )
        for task_id, context in (
            (task, {"lessonRetrievalId": retrieval}),
            ("s" * 36, {"lessonRetrievalId": None}),
            ("q" * 36, {"lessonRetrievalId": "missing"}),
        ):
            raw.execute(
                "INSERT INTO agent_tasks (id, organisation_id, finding_id, repository_id, "
                "base_revision, agent_identity_id, capabilities, status, idempotency_key, "
                "context, context_digest, created_by_user_id, created_at, expires_at, "
                "version) VALUES (?, ?, 'f', 'r', ?, 'a', '[]', 'prepared', ?, ?, ?, 'u', "
                "'2026-10-24 10:00:00', '2026-10-25 10:00:00', 1)",
                (
                    task_id,
                    org,
                    "a" * 40,
                    f"key-{task_id[:8]}",
                    json.dumps(context),
                    "b" * 64,
                ),
            )
    command.upgrade(config, "20261024_0026")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["lesson_task_retrievals"]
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
        with engine.connect() as connection:
            rows = connection.exec_driver_sql(
                "SELECT retrieval_id, task_id, purpose FROM lesson_task_retrievals"
            ).all()
        assert [tuple(row) for row in rows] == [(retrieval, task, "task_preparation")]
        with sqlite3.connect(path) as raw:
            raw.execute(
                "INSERT INTO lesson_task_retrievals VALUES (?, ?, ?, 'agent_request', "
                "'2026-10-24 11:00:00')",
                (org, "x" * 36, task),
            )
        with pytest.raises(RuntimeError):
            command.downgrade(config, "20261024_0025")
        with sqlite3.connect(path) as raw:
            raw.execute(
                "DELETE FROM lesson_task_retrievals WHERE purpose = 'agent_request'"
            )
        command.downgrade(config, "20261024_0025")
        assert "lesson_task_retrievals" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
