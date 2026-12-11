"""Canonical credentialless synthetic task story, never model/consumer execution."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.agents import tasks
from repocheck_api.demo import dataset
from repocheck_api.demo.agent_stories import seed_agent_story
from repocheck_api.demo.router import router
from repocheck_api.demo.story_index import DemoPlatformStoryIndex
from repocheck_api.governance.policy_core import digest
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import (
    AgentTask,
    AgentTaskEvent,
    AgentTaskOutcome,
    ApiToken,
    AuditEvent,
    Finding,
    FindingRemediation,
    Lesson,
    LessonTaskRetrieval,
    LessonUse,
    LessonVersion,
    Organisation,
    ServiceIdentity,
)
from sqlalchemy import func, select
from test_demo_domain_stories import run_seed
from test_demo_domain_stories import story_database as story_database


def test_platform_seed_is_composed_without_changing_legacy_definitions(story_database):
    before = (
        dataset.definition_digest(),
        dataset.story_definition_digest(),
        dataset.estate_story_definition_digest(),
    )
    result = run_seed(story_database, dataset.DEMO_PLATFORM_PROFILE)
    index = DemoPlatformStoryIndex.model_validate(
        result.semantic_summary["domainStories"]
    )
    assert (
        index.definitionDigest == "sha256:" + dataset.platform_story_definition_digest()
    )
    assert result.definition_digest == before[0]
    assert before == (
        dataset.definition_digest(),
        dataset.story_definition_digest(),
        dataset.estate_story_definition_digest(),
    )
    definition = dataset.platform_story_definition()
    assert definition["estateDefinitionDigest"] == "sha256:" + before[2]
    assert "DEMO_PLATFORM_PROFILE" not in inspect.getsource(dataset.definition_digest)
    assert "DEMO_PLATFORM_PROFILE" not in inspect.getsource(dataset.story_definition)
    assert "DEMO_PLATFORM_PROFILE" not in inspect.getsource(
        dataset.estate_story_definition
    )
    dataset.check_public_demo_payload(index.model_dump(mode="json"))
    sessions, _ = story_database
    with sessions() as session:
        task = session.get(AgentTask, index.agents.taskId)
        identity = session.get(ServiceIdentity, index.agents.agentIdentityId)
        assert (
            task.organisation_id
            == identity.organisation_id
            == dataset.DEMO_ORGANISATION_ID
        )
        assert identity.kind == "agent" and identity.disabled_at is None
        assert session.scalar(select(func.count()).select_from(ApiToken)) == 0
        assert task.status == "prepared" and task.capabilities == ["read_repository"]
        assert (
            task.started_at is None
            and task.provider is None
            and task.model is None
            and task.harness is None
            and task.harness_version is None
        )
        assert task.branch_name is None and task.pull_request_id is None
        assert (
            task.context_digest
            == digest(task.context)
            == index.agents.contextDigest[7:]
        )
        assert task.finding_id == index.remediation.findingId == index.agents.findingId
        context = task.context
        assert (
            context["hypotheses"] == [] and context["lessonDistribution"] == "included"
        )
        assert {item["class"] for item in context["policies"]} == {"POLICY"}
        assert {item["class"] for item in context["history"]} == {"HISTORY"}
        assert {item["class"] for item in context["evidence"]} == {"EVIDENCE"}
        lesson = session.get(Lesson, index.learning.activeLessonId)
        assert any(
            item["key"] == lesson.key
            and item["version"] == index.learning.activeVersion
            and item["class"] == "LESSON"
            for item in context["lessons"]
        )
        link = session.scalar(
            select(LessonTaskRetrieval).where(
                LessonTaskRetrieval.task_id == task.id,
                LessonTaskRetrieval.organisation_id == task.organisation_id,
            )
        )
        assert (
            link.retrieval_id == context["lessonRetrievalId"]
            and link.purpose == "task_preparation"
        )
        item = session.scalar(
            select(LessonUse)
            .join(LessonVersion, LessonVersion.id == LessonUse.lesson_version_id)
            .where(
                LessonUse.organisation_id == task.organisation_id,
                LessonUse.retrieval_id == link.retrieval_id,
                LessonVersion.lesson_id == lesson.id,
                LessonVersion.version == index.learning.activeVersion,
            )
        )
        assert item is not None
        outcome = session.get(AgentTaskOutcome, index.agents.outcome.outcomeId)
        assert (
            outcome.task_id == task.id
            and outcome.organisation_id == task.organisation_id
        )
        assert (
            outcome.result == "inconclusive"
            and outcome.reason == "pull_request_not_linked"
        )
        assert (
            outcome.actor_type == "user"
            and outcome.actor_id == index.actors.reviewerUserId
        )
        assert (
            outcome.actor_id != identity.id
            and outcome.actor_id != task.created_by_user_id
        )
        assert outcome.target_scan_id is None and outcome.policy_check_id is None
        assert outcome.delta_digest == digest(outcome.delta)
        events = list(
            session.scalars(
                select(AgentTaskEvent).where(AgentTaskEvent.task_id == task.id)
            )
        )
        assert [event.kind for event in events] == ["prepared"]
        assert session.get(Finding, task.finding_id).state == "active"
        audit = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.platform.seeded")
        )
        assert (
            audit.payload == index.model_dump(mode="json")
            and audit.actor_id == index.actors.reviewerUserId
        )


def test_agent_addition_preserves_estate_and_existing_finding_remediation(
    story_database,
):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    prior = cast(dict[str, Any], result.semantic_summary["domainStories"])
    sessions, _ = story_database
    with sessions() as session:
        before_finding = session.get(Finding, prior["remediation"]["findingId"]).state
        before_remediation = session.get(
            FindingRemediation, prior["remediation"]["remediationId"]
        ).status
    with sessions.begin() as session:
        index = seed_agent_story(session, prior)
    for key in (
        "organisationId",
        "source",
        "actors",
        "remediation",
        "learning",
        "policy",
        "passport",
        "runtime",
        "history",
    ):
        assert index[key] == prior[key]
    with sessions() as session:
        assert (
            session.get(Finding, prior["remediation"]["findingId"]).state
            == before_finding
        )
        assert (
            session.get(
                FindingRemediation, prior["remediation"]["remediationId"]
            ).status
            == before_remediation
        )
        assert session.scalar(select(func.count()).select_from(AgentTask)) == 1


def client_for(sessions, index):
    application = FastAPI()
    application.include_router(router)
    application.state.session_factory = sessions
    application.dependency_overrides[current_actor] = lambda: Actor(
        "user",
        index["actors"]["reviewerUserId"],
        dataset.DEMO_ORGANISATION_ID,
        "administrator",
    )
    return TestClient(application)


def test_actual_demo_stories_get_selects_v3_and_retains_after_task_cancel(
    story_database,
):
    result = run_seed(story_database, dataset.DEMO_PLATFORM_PROFILE)
    index = cast(dict[str, Any], result.semantic_summary["domainStories"])
    sessions, _ = story_database
    with client_for(sessions, index) as client:
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 200, response.text
        assert (
            response.json() == index and response.headers["cache-control"] == "no-store"
        )
        with sessions.begin() as session:
            tasks.cancel_task(
                session,
                actor=Actor(
                    "user",
                    index["actors"]["reviewerUserId"],
                    dataset.DEMO_ORGANISATION_ID,
                    "administrator",
                ),
                task_id=index["agents"]["taskId"],
                expected_version=1,
                request_id="platform-test-cancel",
                now=datetime.now(UTC),
            )
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 200 and response.json() == index


@pytest.mark.parametrize("target", ["context", "foreign_identity", "outcome", "delta"])
def test_actual_demo_story_read_rejects_tampered_canonical_agent_refs(
    story_database, target
):
    result = run_seed(story_database, dataset.DEMO_PLATFORM_PROFILE)
    index = cast(dict[str, Any], result.semantic_summary["domainStories"])
    sessions, _ = story_database
    with sessions.begin() as session:
        if target == "context":
            row = session.get(AgentTask, index["agents"]["taskId"])
            row.context = {**row.context, "hypotheses": ["PRIVATE_TAMPER"]}
        elif target == "foreign_identity":
            session.get(
                ServiceIdentity, index["agents"]["agentIdentityId"]
            ).organisation_id = str(uuid4())
        elif target == "outcome":
            outcome = session.get(
                AgentTaskOutcome, index["agents"]["outcome"]["outcomeId"]
            )
            # A schema-valid lie: the retained reason is pull_request_not_linked.
            outcome.reason = "head_not_scanned"
        else:
            session.get(
                AgentTaskOutcome, index["agents"]["outcome"]["outcomeId"]
            ).delta_digest = "f" * 64
    with client_for(sessions, index) as client:
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 500, response.text
        assert (
            response.json()["error"]["code"] == "DEMO_UNAVAILABLE"
            and "PRIVATE_TAMPER" not in response.text
        )


def test_missing_actual_approved_lesson_rolls_back_agent_story_instead_of_inventing_context(
    story_database,
):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    index = cast(dict[str, Any], result.semantic_summary["domainStories"])
    sessions, _ = story_database
    with sessions.begin() as session:
        lesson = session.scalar(
            select(LessonVersion).where(
                LessonVersion.lesson_id == index["learning"]["activeLessonId"],
                LessonVersion.version == 1,
            )
        )
        # A schema-valid unapproved version has no reviewer.
        lesson.status = "proposed"
        lesson.reviewed_by_user_id = lesson.reviewed_at = None
    with pytest.raises(ValueError, match="actually retrieved approved lesson"):
        with sessions.begin() as session:
            seed_agent_story(session, index)
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(AgentTask)) == 0
        assert session.scalar(select(func.count()).select_from(AgentTaskOutcome)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "demo.platform.seeded")
            )
            == 0
        )


def test_real_mode_organisation_refused_before_agent_creation(story_database):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    index = cast(dict[str, Any], result.semantic_summary["domainStories"])
    sessions, _ = story_database
    with sessions.begin() as session:
        session.get(Organisation, dataset.DEMO_ORGANISATION_ID).mode = "real"
    with pytest.raises(ValueError, match="isolated demo organisation"):
        with sessions.begin() as session:
            seed_agent_story(session, index)
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(AgentTask)) == 0
