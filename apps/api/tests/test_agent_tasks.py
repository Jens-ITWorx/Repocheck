from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.agents.router import agent_actor
from repocheck_api.agents.tasks import (
    AgentTaskError,
    agent_task_context,
    cancel_task,
    prepare_task,
)
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.learning.service import build_content, create_lesson, review_version
from repocheck_api.models import AgentTaskEvent, AuditEvent, Finding
from sqlalchemy import CheckConstraint, inspect, select
from test_agent_mcp import Agent, _token
from test_gitea_checks import HEAD_A, Repo

WRITE = ("agent:read", "agent:remediate")


class World:
    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        self.repo = Repo(client, monkeypatch)
        self.client = client
        self.sessions = self.repo.sessions
        self.org = self.repo.org
        self.repo.scan_at(HEAD_A)
        with self.sessions() as session:
            self.finding = cast(
                str,
                session.scalar(
                    select(Finding.id)
                    .where(
                        Finding.organisation_id == self.org,
                        Finding.finding_type == "vulnerability",
                        Finding.state == "active",
                    )
                    .order_by(Finding.id)
                    .limit(1)
                ),
            )
        self.token, self.identity = _token(self.sessions, self.org, scopes=WRITE)
        self.agent = Agent(client, self.token)
        with self.sessions() as session, session.begin():
            lesson = create_lesson(
                session,
                organisation_id=self.org,
                actor_type="user",
                actor_id=self.repo.analyst,
                actor_role="security_analyst",
                key="SEC-DEPS-001",
                project_id=None,
                content=build_content(
                    title="Upgrade vulnerable libraries to the fixed release",
                    problem="Known vulnerable library versions stay exploitable.",
                    instruction="Bump to the first fixed version and keep the lock file consistent.",
                    applies_to=["python"],
                    exceptions=[],
                    evidence=[("finding", self.finding)],
                    contradicts=[],
                    confidence="high",
                ),
                request_id="req",
                now=datetime.now(UTC),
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
                now=datetime.now(UTC),
            )

    def analyst(self) -> Actor:
        return Actor("user", self.repo.analyst, self.org, "security_analyst")

    def prepare(self, **changes: Any) -> dict[str, Any]:
        values: dict[str, Any] = {
            "finding_id": self.finding,
            "agent_identity_id": self.identity,
            "capabilities": [
                "read_repository",
                "create_change_branch",
                "open_pull_request",
            ],
            "tags": ["python"],
            "ttl_hours": 24,
            "idempotency_key": "task-key-0001",
            "request_id": "req",
            "now": datetime.now(UTC),
        }
        values.update(changes)
        actor = values.pop("actor", self.analyst())
        with self.sessions() as session, session.begin():
            return cast(dict[str, Any], prepare_task(session, actor=actor, **values))


@pytest.fixture
def world(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    yield World(client, monkeypatch)
    client.app.state.settings = original


def _code(call) -> str:
    with pytest.raises(AgentTaskError) as caught:
        call()
    return caught.value.code


def test_prepared_context_is_typed_bounded_and_idempotent(world: World) -> None:
    task = world.prepare()
    assert task["status"] == "prepared" and task["baseRevision"] == HEAD_A
    assert task["capabilities"] == [
        "create_change_branch",
        "open_pull_request",
        "read_repository",
    ]
    assert world.prepare()["taskId"] == task["taskId"]  # same key, same task
    other_token, other_identity = _token(world.sessions, world.org, scopes=WRITE)
    assert (
        _code(lambda: world.prepare(agent_identity_id=other_identity))
        == "TASK_IDEMPOTENCY_CONFLICT"
    )
    assert _code(lambda: world.prepare(idempotency_key="task-key-0002")) == "TASK_OPEN"
    assert (
        _code(
            lambda: world.prepare(
                idempotency_key="task-key-0003", capabilities=["merge"]
            )
        )
        == "TASK_INVALID_REQUEST"
    )
    assert (
        _code(
            lambda: world.prepare(
                idempotency_key="task-key-0004",
                actor=Actor("user", world.repo.analyst, world.org, "developer"),
            )
        )
        == "TASK_ACCESS_DENIED"
    )
    ci_token, ci_identity = _token(world.sessions, world.org, kind="ci", scopes=WRITE)
    assert (
        _code(
            lambda: world.prepare(
                idempotency_key="task-key-0005", agent_identity_id=ci_identity
            )
        )
        == "TASK_AGENT_NOT_FOUND"
    )

    context = world.agent.data("security.task.context", {"taskId": task["taskId"]})[
        "context"
    ]
    assert (
        context["scope"]["revision"] == HEAD_A
        and context["scope"]["repositoryId"] == world.repo.fixture.repository_id
    )
    assert (
        context["policies"][0]["class"] == "POLICY"
        and context["policies"][0]["version"] == "pull-request-v1"
    )
    assert [item["key"] for item in context["lessons"]] == ["SEC-DEPS-001"]
    assert context["lessons"][0]["class"] == "LESSON"
    assert (
        context["evidence"][0]["class"] == "EVIDENCE"
        and "untrusted" in context["evidence"][0]["finding"]
    )
    assert context["hypotheses"] == []
    assert set(context["notGranted"]) >= {"merge", "approve_exception", "modify_policy"}
    assert context["requiredVerification"] == ["rescan_at_fix_revision", "policy_check"]

    # Another agent identity sees nothing; a read-only identity has no write tools.
    stranger = Agent(world.client, other_token)
    result = stranger.call("security.task.context", {"taskId": task["taskId"]})
    assert result["isError"] is True and result["content"][0]["text"].startswith(
        "NOT_FOUND"
    )
    reader_token, _ = _token(world.sessions, world.org)
    reader = Agent(world.client, reader_token)
    names = {tool["name"] for tool in reader.rpc("tools/list")["result"]["tools"]}
    assert (
        not {"security.task.context", "security.task.start", "security.task.link"}
        & names
    )
    denied = reader.call(
        "security.task.start",
        {"taskId": task["taskId"], "provider": "x", "model": "y", "harness": "z"},
    )
    assert denied["content"][0]["text"].startswith("ACCESS_DENIED")
    write_names = {
        tool["name"] for tool in world.agent.rpc("tools/list")["result"]["tools"]
    }
    assert {
        "security.task.context",
        "security.task.start",
        "security.task.link",
    } <= write_names


def test_start_link_and_cancel_with_verified_pull_requests(world: World) -> None:
    task = world.prepare()["taskId"]
    early = world.agent.call(
        "security.task.link", {"taskId": task, "branchName": "fix/deps"}
    )
    assert early["content"][0]["text"].startswith("TASK_NOT_STARTED")
    start = {
        "taskId": task,
        "provider": "OpenAI",
        "model": "gpt-5-codex",
        "harness": "codex-cli",
        "harnessVersion": "0.50",
    }
    started = world.agent.data("security.task.start", start)
    assert (
        started["status"] == "started"
        and started["attribution"]["model"] == "gpt-5-codex"
    )
    assert (
        world.agent.data("security.task.start", start)["version"] == started["version"]
    )  # idempotent
    changed = world.agent.call("security.task.start", {**start, "model": "other"})
    assert changed["content"][0]["text"].startswith("TASK_ALREADY_STARTED")

    assert (
        world.agent.data(
            "security.task.link", {"taskId": task, "branchName": "fix/deps"}
        )["branchName"]
        == "fix/deps"
    )
    for bad in (
        {"branchName": "../escape"},
        {"branchName": "-flag"},
        {"pullRequestNumber": "7"},
    ):
        assert (
            world.agent.call("security.task.link", {"taskId": task, **bad})["isError"]
            is True
        )
    unknown = world.agent.call(
        "security.task.link", {"taskId": task, "pullRequestNumber": 7}
    )
    assert unknown["content"][0]["text"].startswith(
        "TASK_PULL_REQUEST_UNKNOWN"
    )  # a fabricated PR
    world.repo.hook("c" * 40, number=7)  # Gitea reports PR #7 for the bound repository
    linked = world.agent.data(
        "security.task.link", {"taskId": task, "pullRequestNumber": 7}
    )
    assert (
        linked["pullRequest"]["number"] == 7
        and linked["pullRequest"]["fullName"] == "team/service"
    )
    assert world.agent.call(
        "security.task.link", {"taskId": task, "branchName": "fix/other"}
    )["content"][0]["text"].startswith("TASK_ALREADY_LINKED")

    with world.sessions() as session, session.begin():
        cancelled = cancel_task(
            session,
            actor=world.analyst(),
            task_id=task,
            expected_version=linked["version"],
            request_id="req",
            now=datetime.now(UTC),
        )
    assert (
        cancelled["status"] == "cancelled"
        and cast(dict[str, Any], cancelled["pullRequest"])["number"] == 7
    )  # the PR link stays
    closed = world.agent.call("security.task.context", {"taskId": task})
    assert closed["content"][0]["text"].startswith("TASK_CLOSED")
    with world.sessions() as session:
        kinds = session.scalars(
            select(AgentTaskEvent.kind)
            .where(AgentTaskEvent.task_id == task)
            .order_by(AgentTaskEvent.sequence)
        ).all()
        assert kinds == [
            "prepared",
            "started",
            "branch_linked",
            "pr_linked",
            "cancelled",
        ]
        actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.target_id == task)
        ).all()
        assert sorted(actions) == sorted(f"agent_task.{kind}" for kind in kinds)


def test_capabilities_expire_and_missing_capabilities_refuse(world: World) -> None:
    task = world.prepare(capabilities=["read_repository"], ttl_hours=1)["taskId"]
    world.agent.data(
        "security.task.start",
        {"taskId": task, "provider": "a", "model": "b", "harness": "c"},
    )
    missing = world.agent.call(
        "security.task.link", {"taskId": task, "branchName": "fix/x"}
    )
    assert missing["content"][0]["text"].startswith("TASK_CAPABILITY_MISSING")
    actor = Actor("service", world.identity, world.org, None, scopes=WRITE)
    with world.sessions() as session:
        later = datetime.now(UTC) + timedelta(hours=2)
        assert (
            _code(
                lambda: agent_task_context(
                    session, actor=actor, task_id=task, now=later
                )
            )
            == "TASK_EXPIRED"
        )
    # An expired task no longer blocks preparing a new one.
    assert (
        world.prepare(
            idempotency_key="task-key-0099", now=datetime.now(UTC) + timedelta(hours=2)
        )["status"]
        == "prepared"
    )


def test_operator_switch_and_http_routes(world: World) -> None:
    client = world.client
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    client.app.state.settings = replace(original, agent_writes_enabled=False)
    names = {tool["name"] for tool in world.agent.rpc("tools/list")["result"]["tools"]}
    assert "security.task.start" not in names and "security.findings.list" in names
    task_id = str(uuid4())
    assert world.agent.call("security.task.context", {"taskId": task_id})["content"][0][
        "text"
    ].startswith("TOOL_DISABLED")
    client.app.state.settings = original

    def as_actor(role: str) -> None:
        actor = Actor("user", world.repo.analyst, world.org, role)
        assert isinstance(client.app, FastAPI)
        client.app.dependency_overrides[agent_actor] = lambda: actor

    body = {
        "schemaVersion": "agent-task-prepare-v1",
        "findingId": world.finding,
        "agentIdentityId": world.identity,
        "capabilities": ["read_repository"],
        "idempotencyKey": "http-key-0001",
    }
    try:
        as_actor("viewer")
        assert client.post("/api/v1/agent-tasks", json=body).status_code == 403
        as_actor("security_analyst")
        assert (
            client.post(
                "/api/v1/agent-tasks", json={**body, "capabilities": ["merge"]}
            ).status_code
            == 400
        )
        assert (
            client.post("/api/v1/agent-tasks", json={**body, "extra": True}).status_code
            == 400
        )
        created = client.post("/api/v1/agent-tasks", json=body)
        assert created.status_code == 201, created.text
        task = created.json()
        listed = client.get(f"/api/v1/agent-tasks?findingId={world.finding}").json()[
            "items"
        ]
        assert [item["taskId"] for item in listed] == [task["taskId"]]
        as_actor("viewer")
        selection = {"findingId": world.finding, "taskId": task["taskId"]}
        exact = client.get("/api/v1/agent-tasks", params=selection)
        assert exact.status_code == 200, exact.text
        assert exact.headers["cache-control"] == "no-store"
        assert exact.json() == {"items": [{**listed[0], "lessonReferences": []}]}
        assert (
            client.get(
                "/api/v1/agent-tasks", params={**selection, "findingId": uuid4()}
            ).status_code
            == 404
        )
        assert (
            client.get(
                "/api/v1/agent-tasks", params={"taskId": task["taskId"]}
            ).status_code
            == 400
        )
        assert (
            client.get(
                "/api/v1/agent-tasks",
                params=[*selection.items(), ("taskId", task["taskId"])],
            ).status_code
            == 400
        )
        foreign = Actor("user", world.repo.analyst, str(uuid4()), "viewer")
        client.app.dependency_overrides[agent_actor] = lambda: foreign
        assert client.get("/api/v1/agent-tasks", params=selection).status_code == 404
        as_actor("security_analyst")
        cancel = {"schemaVersion": "agent-task-cancel-v1", "expectedVersion": 9}
        stale = client.post(f"/api/v1/agent-tasks/{task['taskId']}/cancel", json=cancel)
        assert stale.json()["error"]["code"] == "TASK_VERSION_CONFLICT"
        done = client.post(
            f"/api/v1/agent-tasks/{task['taskId']}/cancel",
            json={**cancel, "expectedVersion": 1},
        )
        assert done.status_code == 200 and done.json()["status"] == "cancelled"
        as_actor("viewer")
        assert client.get("/api/v1/agent-tasks").status_code == 200
    finally:
        client.app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0022_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'tasks.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0022")
    engine = build_engine(url)
    tables = ("agent_tasks", "agent_task_events")
    try:
        inspector = inspect(engine)
        for name in tables:
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            migrated = {
                c["name"]: _normalise(c["sqltext"])
                for c in inspector.get_check_constraints(name)
            }
            modelled = {
                cast(str, c.name): _normalise(str(c.sqltext))
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
            assert migrated == modelled, name
        command.downgrade(config, "20261024_0021")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
