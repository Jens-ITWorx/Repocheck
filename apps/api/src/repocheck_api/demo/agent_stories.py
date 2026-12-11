"""Credentialless synthetic prepared task through the ordinary agent services.

No start, provider, model, harness, branch, PR or external consumer is invoked.
The independent outcome deliberately retains the missing-PR evidence gap.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID, uuid5

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.agents import outcomes, tasks
from repocheck_api.agents.service import authorise_agent
from repocheck_api.demo.dataset import (
    DEMO_ORGANISATION_ID,
    DEMO_PLATFORM_PROFILE,
    check_public_demo_payload,
    platform_story_definition,
    platform_story_definition_digest,
)
from repocheck_api.demo.story_index import DemoEstateStoryIndex, DemoPlatformStoryIndex
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AgentTask,
    ApiToken,
    Finding,
    Lesson,
    LessonTaskRetrieval,
    LessonUse,
    LessonVersion,
    Organisation,
    OrganisationMembership,
    ServiceIdentity,
    User,
)


def _id(name: str) -> str:
    return str(uuid5(UUID(DEMO_ORGANISATION_ID), DEMO_PLATFORM_PROFILE + ":" + name))


def _human(session: Session, identifier: str, role: str) -> Actor:
    user = session.get(User, identifier)
    membership = session.get(OrganisationMembership, (DEMO_ORGANISATION_ID, identifier))
    if (
        user is None
        or user.disabled_at is not None
        or membership is None
        or membership.role != role
    ):
        raise ValueError("Platform story requires its exact enabled demo humans.")
    return Actor("user", identifier, DEMO_ORGANISATION_ID, role)


def seed_agent_story(
    session: Session, estate_index: dict[str, object]
) -> dict[str, object]:
    estate = DemoEstateStoryIndex.model_validate(estate_index)
    org = session.get(Organisation, DEMO_ORGANISATION_ID)
    if org is None or org.mode != "demo" or estate.organisationId != org.id:
        raise ValueError("Platform story requires the isolated demo organisation.")
    author = _human(session, estate.actors.authorUserId, "security_analyst")
    reviewer = _human(session, estate.actors.reviewerUserId, "administrator")
    if author.actor_id == reviewer.actor_id:
        raise ValueError("Platform story requires independent review.")
    finding = session.scalar(
        select(Finding).where(
            Finding.organisation_id == org.id,
            Finding.id == estate.remediation.findingId,
        )
    )
    if (
        finding is None
        or finding.state != "active"
        or finding.lineage_kind != "repository"
    ):
        raise ValueError("Platform story requires its attributable active regression.")
    definition = platform_story_definition()
    check_public_demo_payload(definition)
    contract = cast(dict[str, Any], definition["agents"])
    now = datetime.now(UTC)
    identifier = _id("prepared-agent")
    identity = session.get(ServiceIdentity, identifier)
    if identity is None:
        identity = ServiceIdentity(
            id=identifier,
            organisation_id=org.id,
            name="Synthetic prepared platform agent",
            kind="agent",
            created_at=now,
        )
        session.add(identity)
        session.flush()
    if (
        identity.organisation_id != org.id
        or identity.kind != "agent"
        or identity.disabled_at is not None
        or session.scalar(
            select(func.count())
            .select_from(ApiToken)
            .where(ApiToken.service_identity_id == identity.id)
        )
    ):
        raise ValueError("Platform story requires an enabled credentialless agent.")
    principal = Actor("service", identity.id, org.id, scopes=tuple(contract["scopes"]))
    authorise_agent(session, principal)
    prepared = tasks.prepare_task(
        session,
        actor=author,
        finding_id=finding.id,
        agent_identity_id=identity.id,
        capabilities=contract["capabilities"],
        tags=contract["lessonTags"],
        ttl_hours=contract["ttlHours"],
        idempotency_key=contract["idempotencyKey"],
        request_id=_id("task-prepare"),
        now=now,
    )
    task_id = str(prepared["taskId"])
    package = tasks.agent_task_context(
        session, actor=principal, task_id=task_id, now=now
    )
    context = cast(dict[str, Any], package["context"])
    lessons = cast(list[dict[str, Any]], context["lessons"])
    approved = session.scalar(
        select(LessonVersion).where(
            LessonVersion.organisation_id == org.id,
            LessonVersion.lesson_id == estate.learning.activeLessonId,
            LessonVersion.version == estate.learning.activeVersion,
            LessonVersion.status == "active",
        )
    )
    lesson = session.scalar(
        select(Lesson).where(
            Lesson.organisation_id == org.id,
            Lesson.id == estate.learning.activeLessonId,
        )
    )
    retrieval = context["lessonRetrievalId"]
    if (
        context["schemaVersion"] != contract["contextSchemaVersion"]
        or context["lessonDistribution"] != "included"
        or approved is None
        or lesson is None
        or not any(
            item["key"] == lesson.key
            and item["version"] == estate.learning.activeVersion
            and item["class"] == "LESSON"
            for item in lessons
        )
        or not isinstance(retrieval, str)
    ):
        raise ValueError(
            "Platform story requires an actually retrieved approved lesson."
        )
    link = session.scalar(
        select(LessonTaskRetrieval).where(
            LessonTaskRetrieval.organisation_id == org.id,
            LessonTaskRetrieval.task_id == task_id,
            LessonTaskRetrieval.retrieval_id == retrieval,
            LessonTaskRetrieval.purpose == "task_preparation",
        )
    )
    included = (
        None
        if approved is None
        else session.scalar(
            select(LessonUse).where(
                LessonUse.organisation_id == org.id,
                LessonUse.retrieval_id == retrieval,
                LessonUse.lesson_version_id == approved.id,
            )
        )
    )
    if (
        link is None
        or included is None
        or prepared["contextDigest"] != "sha256:" + digest(context)
        or prepared["status"] != "prepared"
        or prepared["attribution"] is not None
        or prepared["branchName"] is not None
        or prepared["pullRequest"] is not None
    ):
        raise ValueError("Platform story prepared context is inconsistent.")
    outcome = outcomes.record_outcome(
        session,
        actor=reviewer,
        task_id=task_id,
        request_id=_id("independent-outcome"),
        now=now,
    )
    if (
        outcome["result"] != "inconclusive"
        or outcome["reason"] != "pull_request_not_linked"
    ):
        raise ValueError("Platform story cannot invent independent verification.")
    retained = session.get(AgentTask, task_id)
    if (
        retained is None
        or retained.status != "prepared"
        or retained.provider is not None
        or retained.model is not None
        or retained.harness is not None
        or retained.started_at is not None
    ):
        raise ValueError("Platform story must not start an execution.")
    result = {
        **estate.model_dump(mode="json"),
        "schemaVersion": "demo-story-index-v3",
        "profile": DEMO_PLATFORM_PROFILE,
        "definitionDigest": "sha256:" + platform_story_definition_digest(),
        "agents": {
            "taskId": task_id,
            "agentIdentityId": identity.id,
            "findingId": finding.id,
            "contextDigest": prepared["contextDigest"],
            "status": "prepared",
            "outcome": {
                "outcomeId": outcome["outcomeId"],
                "result": outcome["result"],
                "reason": outcome["reason"],
            },
            "execution": dict(contract["execution"]),
        },
    }
    result = DemoPlatformStoryIndex.model_validate(result).model_dump(mode="json")
    check_public_demo_payload(result)
    _audit(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        action="demo.platform.seeded",
        target_type="demo_story_profile",
        target_id=org.id,
        request_id=_id("platform-index"),
        payload=result,
        now=now,
    )
    return result
