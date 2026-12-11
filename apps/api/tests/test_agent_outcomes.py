from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
import test_findings_processing as acceptance
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.agents.outcomes import list_outcomes, record_outcome
from repocheck_api.agents.router import agent_actor
from repocheck_api.agents.tasks import AgentTaskError
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AgentTaskOutcome, AuditEvent, IssuedScanRun, Scan
from sqlalchemy import CheckConstraint, inspect, select
from test_agent_mcp import _token
from test_agent_tasks import World
from test_gitea_checks import T0

HEAD_C = "e" * 40
HEAD_D = "9" * 40


class Verifier(World):
    def started(self) -> str:
        task = cast(str, self.prepare()["taskId"])
        self.agent.data(
            "security.task.start",
            {
                "taskId": task,
                "provider": "OpenAI",
                "model": "gpt-5-codex",
                "harness": "codex-cli",
            },
        )
        return task

    def link(self, task: str, number: int = 7) -> None:
        self.agent.data(
            "security.task.link", {"taskId": task, "pullRequestNumber": number}
        )

    def verify(self, task: str, actor: Actor | None = None) -> dict[str, Any]:
        with self.sessions() as session, session.begin():
            return cast(
                dict[str, Any],
                record_outcome(
                    session,
                    actor=actor or self.analyst(),
                    task_id=task,
                    request_id="req",
                    now=datetime.now(UTC),
                ),
            )

    def scan_report(self, revision: str, report: bytes) -> str:
        return self.repo.scan_at(revision, report)


@pytest.fixture
def verifier(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    yield Verifier(client, monkeypatch)
    client.app.state.settings = original


def test_outcome_needs_a_linked_scanned_current_head(verifier: Verifier) -> None:
    task = verifier.started()
    first = verifier.verify(task)
    assert (first["result"], first["reason"], first["sequence"]) == (
        "inconclusive",
        "pull_request_not_linked",
        1,
    )
    verifier.repo.hook(HEAD_C, number=7, updated=T0 + timedelta(minutes=1))
    verifier.link(task)
    assert verifier.verify(task)["reason"] == "head_not_scanned"

    clean = acceptance._clean_report(verifier.repo.fixture.report)
    verifier.scan_report(HEAD_C, clean)
    fixed = verifier.verify(task)
    assert (fixed["result"], fixed["reason"], fixed["headSha"]) == (
        "fixed",
        None,
        HEAD_C,
    )
    delta = fixed["delta"]
    assert delta["taskFinding"] == "resolved" and verifier.finding in delta["resolved"]
    assert (
        delta["introducedCount"] == 0 and delta["comparisonStatus"] == "authoritative"
    )

    # The PR moves on: the clean scan of the old head no longer answers.
    verifier.repo.hook(HEAD_D, number=7, updated=T0 + timedelta(minutes=2))
    stale = verifier.verify(task)
    assert (stale["result"], stale["reason"], stale["headSha"]) == (
        "inconclusive",
        "head_not_scanned",
        HEAD_D,
    )
    verifier.scan_report(
        HEAD_D, verifier.repo.fixture.report
    )  # the vulnerability is back
    not_fixed = verifier.verify(task)
    assert not_fixed["result"] == "not_fixed" and not_fixed["delta"]["taskFinding"] in (
        "unchanged",
        "changed",
    )

    # Every attempt stays, newest first; the agent reads only the latest summary.
    with verifier.sessions() as session:
        history = list_outcomes(session, organisation_id=verifier.org, task_id=task)[
            "items"
        ]
    assert [
        (item["sequence"], item["result"])
        for item in cast(list[dict[str, Any]], history)
    ] == [
        (5, "not_fixed"),
        (4, "inconclusive"),
        (3, "fixed"),
        (2, "inconclusive"),
        (1, "inconclusive"),
    ]
    seen = verifier.agent.data("security.task.context", {"taskId": task})["task"][
        "latestOutcome"
    ]
    assert seen["result"] == "not_fixed" and seen["headSha"] == HEAD_D


def test_failed_scanner_and_self_produced_evidence_are_inconclusive(
    verifier: Verifier,
) -> None:
    task = verifier.started()
    verifier.repo.hook(HEAD_C, number=7, updated=T0 + timedelta(minutes=1))
    verifier.link(task)
    scan = verifier.scan_report(
        HEAD_C, acceptance._clean_report(verifier.repo.fixture.report)
    )
    with verifier.sessions() as session, session.begin():
        row = session.get(Scan, scan)
        assert row is not None
        run = session.get(IssuedScanRun, row.issued_run_id)
        assert run is not None
        original = run.report_uploader_service_identity_id
        run.report_uploader_service_identity_id = (
            verifier.identity
        )  # the agent uploaded it
    assert verifier.verify(task)["reason"] == "evidence_not_independent"
    with verifier.sessions() as session, session.begin():
        run = session.scalar(
            select(IssuedScanRun)
            .join(Scan, Scan.issued_run_id == IssuedScanRun.id)
            .where(Scan.id == scan)
        )
        assert run is not None
        run.report_uploader_service_identity_id = original
        row = session.get(Scan, scan)
        assert row is not None
        row.status = "failed"
        row.error_stage = "processing"
        row.error_code = "SCAN_ADAPTER_MALFORMED_REPORT"
        row.safe_error_summary = "The scanner report is malformed."
    assert verifier.verify(task)["reason"] == "head_scan_failed"


def test_agents_cannot_verify_and_bodies_carry_no_claims(verifier: Verifier) -> None:
    task = verifier.started()
    self_actor = Actor(
        "service",
        verifier.identity,
        verifier.org,
        None,
        scopes=("agent:read", "agent:remediate", "policy:evaluate"),
    )
    with pytest.raises(AgentTaskError) as caught:
        verifier.verify(task, self_actor)
    assert caught.value.code == "OUTCOME_SELF_VERIFICATION"
    _, other_agent = _token(
        verifier.sessions, verifier.org, scopes=("policy:evaluate",)
    )
    with pytest.raises(AgentTaskError) as caught:
        verifier.verify(
            task,
            Actor(
                "service", other_agent, verifier.org, None, scopes=("policy:evaluate",)
            ),
        )
    assert caught.value.code == "OUTCOME_SELF_VERIFICATION"
    _, ci = _token(
        verifier.sessions, verifier.org, kind="ci", scopes=("policy:evaluate",)
    )
    ci_outcome = verifier.verify(
        task, Actor("service", ci, verifier.org, None, scopes=("policy:evaluate",))
    )
    assert ci_outcome["recordedBy"] == {"actorType": "service", "actorId": ci}
    with pytest.raises(AgentTaskError):
        verifier.verify(
            task, Actor("user", verifier.repo.analyst, verifier.org, "developer")
        )

    client = verifier.client
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[agent_actor] = lambda: verifier.analyst()
    try:
        for claim in (
            {"schemaVersion": "agent-task-verify-v1", "result": "fixed"},
            {"result": "fixed"},
            {},
        ):
            response = client.post(f"/api/v1/agent-tasks/{task}/outcomes", json=claim)
            assert response.status_code == 400, claim
        created = client.post(
            f"/api/v1/agent-tasks/{task}/outcomes",
            json={"schemaVersion": "agent-task-verify-v1"},
        )
        assert created.status_code == 201 and created.json()["result"] == "inconclusive"
        listed = client.get(f"/api/v1/agent-tasks/{task}/outcomes").json()["items"]
        assert [item["sequence"] for item in listed] == [2, 1]
        assert (
            client.get("/api/v1/agent-tasks").json()["items"][0]["latestOutcome"][
                "result"
            ]
            == "inconclusive"
        )
    finally:
        client.app.dependency_overrides.clear()
    # The agent's MCP surface has no way to submit an outcome.
    names = {
        tool["name"] for tool in verifier.agent.rpc("tools/list")["result"]["tools"]
    }
    assert not any("outcome" in name or "verify" in name for name in names)
    with verifier.sessions() as session:
        rows = session.scalars(select(AgentTaskOutcome)).all()
        assert all(row.actor_id != verifier.identity for row in rows)
        actions = session.scalars(
            select(AuditEvent.payload).where(
                AuditEvent.action == "agent_task.outcome_recorded"
            )
        ).all()
        assert len(actions) == 2 and all(
            "result" in json.dumps(item) for item in actions
        )


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0023_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'outcomes.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0023")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["agent_task_outcomes"]
        assert {c["name"] for c in inspector.get_columns("agent_task_outcomes")} == set(
            table.columns.keys()
        )
        migrated = {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints("agent_task_outcomes")
        }
        modelled = {
            cast(str, c.name): _normalise(str(c.sqltext))
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert migrated == modelled
        command.downgrade(config, "20261024_0022")
        assert "agent_task_outcomes" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
