from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
import test_findings_processing as processing
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.exceptions import (
    ExceptionRequest,
    decide_finding_exception,
    request_finding_exception,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.learning.candidates import (
    _assess,
    dismiss_candidate,
    generate_candidates,
    list_candidates,
    promote_candidate,
    record_feedback,
)
from repocheck_api.learning.router import lesson_actor
from repocheck_api.learning.service import LessonError, get_lesson, review_version
from repocheck_api.models import AuditEvent, Finding
from sqlalchemy import CheckConstraint, inspect, select
from test_agent_mcp import Agent, _token
from test_finding_remediations import FIX, Subject

RULE = "GHSA-8x2x-7p9g-9q4x"
PATTERN = f"vulnerability:{RULE}"


class Proven:
    """Two findings of one rule, each fixed and verified by a clean rescan."""

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        original = processing._all_types_report

        def recurring() -> bytes:
            # The same advisory in a second service's lock file: a recurring pattern.
            report = json.loads(original())
            first = next(r for r in report["Results"] if r.get("Vulnerabilities"))
            copy = json.loads(json.dumps(first))
            copy["Target"] = "services/payments/requirements.lock"
            copy["Vulnerabilities"] = [
                v for v in copy["Vulnerabilities"] if v["VulnerabilityID"] == RULE
            ][:1]
            # Another installed version is another canonical Finding of the same rule.
            for vulnerability in copy["Vulnerabilities"]:
                vulnerability["InstalledVersion"] = "2.2.0"
                if "PkgIdentifier" in vulnerability:
                    vulnerability["PkgIdentifier"] = {
                        key: value.replace("2.2.1", "2.2.0")
                        if isinstance(value, str)
                        else value
                        for key, value in vulnerability["PkgIdentifier"].items()
                    }
            report["Results"].append(copy)
            return json.dumps(report).encode()

        monkeypatch.setattr(processing, "_all_types_report", recurring)
        self.subject = Subject(client, monkeypatch)
        self.client = client
        self.sessions = self.subject.sessions
        self.org = self.subject.org
        with self.sessions() as session:
            rows = session.scalars(
                select(Finding).where(
                    Finding.organisation_id == self.org,
                    Finding.finding_type == "vulnerability",
                )
            ).all()
            self.findings = sorted(
                row.id for row in rows if row.identity_snapshot.get("ruleId") == RULE
            )
        assert len(self.findings) == 2, self.findings
        remediations = []
        with self.sessions() as session, session.begin():
            for finding in self.findings:
                remediations.append(
                    cast(dict[str, Any], self.subject.create(session, finding=finding))[
                        "remediationId"
                    ]
                )
        self.subject.scan(self.subject.head(FIX), self.subject.clean())
        for remediation in remediations:
            with self.sessions() as session, session.begin():
                self.subject.fix(session, remediation, 1)
            with self.sessions() as session, session.begin():
                assert (
                    self.subject.verify(session, remediation, 2)["status"] == "verified"
                )
        self.analyst, self.admin = self.subject.analyst, self.subject.other

    def actor(self, user: str | None = None, role: str = "security_analyst") -> Actor:
        return Actor("user", user or self.analyst, self.org, role)

    def generate(self, now: datetime | None = None) -> dict[str, int]:
        with self.sessions() as session, session.begin():
            return generate_candidates(
                session, organisation_id=self.org, now=now or datetime.now(UTC)
            )

    def candidates(self, status: str | None = "open") -> list[dict[str, Any]]:
        with self.sessions() as session:
            return cast(
                list[dict[str, Any]],
                list_candidates(session, organisation_id=self.org, status=status)[
                    "items"
                ],
            )


@pytest.fixture
def proven(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Proven:
    return Proven(client, monkeypatch)


def test_assessment_guards_against_bad_learning() -> None:
    def entry(**changes: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "findings": 4,
            "verifiedFixes": 2,
            "agentVerifiedFixes": 0,
            "repositories": {"r1"},
            "falsePositiveExceptions": 0,
            "acceptedRiskExceptions": 0,
            "regressedAfterFix": 0,
        }
        base.update(changes)
        return base

    assert _assess(entry()) == (True, "medium", [])
    assert _assess(entry(verifiedFixes=3, repositories={"r1", "r2"})) == (
        True,
        "high",
        [],
    )
    assert (
        _assess(entry(verifiedFixes=1))[0] is False
    )  # one fix in one repository is not a pattern
    assert _assess(entry(verifiedFixes=1, repositories={"r1", "r2"}))[0] is True
    assert (
        _assess(entry(verifiedFixes=0, agentVerifiedFixes=2))[0] is True
    )  # A03 outcomes count too
    assert _assess(entry(falsePositiveExceptions=2)) == (
        False,
        "low",
        ["false_positive_dominant"],
    )
    assert _assess(entry(regressedAfterFix=1)) == (True, "low", ["regressed_after_fix"])
    assert _assess(entry(acceptedRiskExceptions=2)) == (
        True,
        "low",
        ["workaround_common"],
    )


def test_verified_fixes_produce_a_reviewable_candidate_only(proven: Proven) -> None:
    counts = proven.generate()
    assert counts["created"] >= 1
    [candidate] = [
        item for item in proven.candidates() if item["patternKey"] == PATTERN
    ]
    assert (
        candidate["signals"]["verifiedFixes"] == 2
        and candidate["confidence"] == "medium"
    )
    assert candidate["suggestion"]["suggestedTags"] == ["python"]
    assert {item["kind"] for item in candidate["evidence"]} == {
        "remediation",
        "finding",
    }
    assert "Apply the change proven" in candidate["suggestion"]["instruction"]
    assert proven.generate()["unchanged"] >= 1  # same signals, no churn

    with proven.sessions() as session, session.begin():
        promoted = promote_candidate(
            session,
            actor=proven.actor(),
            candidate_id=candidate["candidateId"],
            key="SEC-URLLIB3-001",
            applies_to=["Python"],
            project_id=None,
            title=None,
            instruction=None,
            now=datetime.now(UTC),
        )
    lesson = cast(dict[str, Any], promoted["lesson"])
    # Promotion only proposes: the lesson is not served until someone else reviews it.
    assert (
        lesson["activeVersion"] is None
        and lesson["versions"][0]["status"] == "proposed"
    )
    assert lesson["versions"][0]["appliesTo"] == ["python"]
    with proven.sessions() as session, session.begin():
        with pytest.raises(LessonError) as caught:
            review_version(
                session,
                organisation_id=proven.org,
                actor_type="user",
                actor_id=proven.analyst,
                actor_role="security_analyst",
                lesson_id=lesson["lessonId"],
                version=1,
                approve=True,
                request_id="req",
                now=datetime.now(UTC),
            )
        assert caught.value.code == "LESSON_SELF_REVIEW"
    assert proven.generate()["created"] == 0  # a decided pattern is not suggested again
    with proven.sessions() as session:
        assert session.scalar(
            select(AuditEvent.action).where(
                AuditEvent.action == "lesson_candidate.promoted"
            )
        )


def test_regression_after_fix_and_dismissal(proven: Proven) -> None:
    proven.generate()
    # The vulnerable dependency comes back in a later commit: a real regression.
    proven.subject.scan(proven.subject.head("b" * 40), proven.subject.fixture.report)
    refreshed = proven.generate(datetime.now(UTC) + timedelta(minutes=10))
    assert refreshed["refreshed"] == 1
    [current] = [item for item in proven.candidates() if item["patternKey"] == PATTERN]
    assert current["confidence"] == "low" and current["flags"] == [
        "regressed_after_fix"
    ]
    assert [
        item["status"]
        for item in proven.candidates(None)
        if item["patternKey"] == PATTERN
    ].count("superseded") == 1
    with proven.sessions() as session, session.begin():
        dismissed = dismiss_candidate(
            session,
            actor=proven.actor(),
            candidate_id=current["candidateId"],
            reason="temporary_workaround",
            now=datetime.now(UTC),
        )
    assert dismissed["status"] == "dismissed"
    assert proven.generate()["created"] == 0


def test_false_positive_dominance_prevents_candidates(proven: Proven) -> None:
    expires = datetime.now(UTC) + timedelta(days=10)
    for finding in proven.findings:
        with proven.sessions() as session, session.begin():
            requested = request_finding_exception(
                session,
                organisation_id=proven.org,
                finding_id=finding,
                actor_type="user",
                actor_id=proven.analyst,
                actor_role="security_analyst",
                request=ExceptionRequest(
                    kind="false_positive",
                    justification="Scanner FP.",
                    expires_at=expires,
                ),
                request_id="req",
            )
            decide_finding_exception(
                session,
                organisation_id=proven.org,
                exception_id=cast(str, requested["exceptionId"]),
                actor_type="user",
                actor_id=proven.admin,
                actor_role="administrator",
                expected_version=1,
                approve=True,
                note=None,
                request_id="req",
            )
    proven.generate()
    assert not [
        item for item in proven.candidates(None) if item["patternKey"] == PATTERN
    ]


def test_feedback_is_bounded_to_received_lessons_and_never_edits(
    proven: Proven,
) -> None:
    from repocheck_api.learning.service import build_content, create_lesson

    with proven.sessions() as session, session.begin():
        lesson = create_lesson(
            session,
            organisation_id=proven.org,
            actor_type="user",
            actor_id=proven.analyst,
            actor_role="security_analyst",
            key="SEC-FB-001",
            project_id=None,
            content=build_content(
                title="T",
                problem="P",
                instruction="I",
                applies_to=["python"],
                exceptions=[],
                evidence=[("finding", proven.findings[0])],
                contradicts=[],
                confidence="high",
            ),
            request_id="req",
            now=datetime.now(UTC),
        )
        review_version(
            session,
            organisation_id=proven.org,
            actor_type="user",
            actor_id=proven.admin,
            actor_role="administrator",
            lesson_id=cast(str, lesson["lessonId"]),
            version=1,
            approve=True,
            request_id="req",
            now=datetime.now(UTC),
        )
    token, identity = _token(
        proven.sessions, proven.org, scopes=("agent:read", "agent:remediate")
    )
    agent = Agent(proven.client, token)
    other_token, _ = _token(
        proven.sessions, proven.org, scopes=("agent:read", "agent:remediate")
    )
    found = agent.data("security.lessons.search", {"tags": ["python"]})
    retrieval = found["retrievalId"]
    ok = agent.data(
        "security.lessons.feedback",
        {
            "key": "SEC-FB-001",
            "version": 1,
            "kind": "conflict",
            "retrievalId": retrieval,
        },
    )
    assert ok["recorded"] is True
    again = agent.call(
        "security.lessons.feedback",
        {
            "key": "SEC-FB-001",
            "version": 1,
            "kind": "relevant",
            "retrievalId": retrieval,
        },
    )
    assert again["content"][0]["text"].startswith("FEEDBACK_ALREADY_GIVEN")
    # Another agent never received it in that retrieval.
    stranger = Agent(proven.client, other_token).call(
        "security.lessons.feedback",
        {
            "key": "SEC-FB-001",
            "version": 1,
            "kind": "irrelevant",
            "retrievalId": retrieval,
        },
    )
    assert stranger["content"][0]["text"].startswith("FEEDBACK_NOT_RECEIVED")
    with proven.sessions() as session, session.begin():
        record_feedback(
            session,
            actor=proven.actor(),
            lesson_key="SEC-FB-001",
            version=1,
            kind="relevant",
            retrieval_id=None,
            now=datetime.now(UTC),
        )
        detail = get_lesson(
            session, organisation_id=proven.org, lesson_id=cast(str, lesson["lessonId"])
        )
    [version] = cast(list[dict[str, Any]], detail["versions"])
    assert version["feedback"] == {"conflict": 1, "relevant": 1}
    assert version["status"] == "active" and version["instruction"] == "I"  # unchanged
    assert identity


def test_http_routes(proven: Proven) -> None:
    client = proven.client
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[lesson_actor] = lambda: proven.actor(role="viewer")
    try:
        assert client.get("/api/v1/lesson-candidates?status=open").status_code == 200
        assert (
            client.post(
                "/api/v1/lesson-candidates/generate",
                json={"schemaVersion": "lesson-candidate-generate-v1"},
            ).status_code
            == 403
        )
        client.app.dependency_overrides[lesson_actor] = lambda: proven.actor()
        generated = client.post(
            "/api/v1/lesson-candidates/generate",
            json={"schemaVersion": "lesson-candidate-generate-v1"},
        )
        assert generated.status_code == 200 and "created" in generated.json()
        assert client.get("/api/v1/lesson-candidates?status=bogus").status_code == 400
        items = client.get("/api/v1/lesson-candidates").json()["items"]
        if items:
            candidate = items[0]["candidateId"]
            bad = client.post(
                f"/api/v1/lesson-candidates/{candidate}/dismiss",
                json={
                    "schemaVersion": "lesson-candidate-dismiss-v1",
                    "reason": "boring",
                },
            )
            assert bad.status_code == 400
            done = client.post(
                f"/api/v1/lesson-candidates/{candidate}/dismiss",
                json={
                    "schemaVersion": "lesson-candidate-dismiss-v1",
                    "reason": "duplicate",
                },
            )
            assert done.status_code == 200
            again = client.post(
                f"/api/v1/lesson-candidates/{candidate}/dismiss",
                json={
                    "schemaVersion": "lesson-candidate-dismiss-v1",
                    "reason": "duplicate",
                },
            )
            assert again.json()["error"]["code"] == "CANDIDATE_NOT_OPEN"
    finally:
        client.app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0025_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'candidates.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0025")
    engine = build_engine(url)
    tables = ("lesson_candidates", "lesson_feedback")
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
        command.downgrade(config, "20261024_0024")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
