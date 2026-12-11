"""Opt-in canonical synthetic domain records; no credentials or accepted executions."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID, uuid5

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.demo.dataset import (
    DEMO_ORGANISATION_ID,
    DEMO_STORY_PROFILE,
    check_public_demo_payload,
    story_definition_digest,
)
from repocheck_api.demo.story_index import DemoStoryIndex
from repocheck_api.governance import policy, release
from repocheck_api.identity.auth import Actor
from repocheck_api.learning import service as learning
from repocheck_api.models import (
    Finding,
    Organisation,
    OrganisationMembership,
    RepositoryBranchHeadEvent,
    User,
)
from repocheck_api.passports.service import issue_passport
from repocheck_api.remediation import service as remediation
from repocheck_api.scan_provenance.service import (
    advance_repository_branch_head,
    register_repository_revision,
)


def _id(name: str) -> str:
    return str(uuid5(UUID(DEMO_ORGANISATION_ID), f"{DEMO_STORY_PROFILE}:{name}"))


def _human(session: Session, name: str, role: str) -> Actor:
    identifier = _id(name)
    session.add(
        User(
            id=identifier,
            external_subject=f"demo-story:{DEMO_STORY_PROFILE}:{name}",
            display_name=f"Synthetic demo {name}",
        )
    )
    session.flush()
    session.add(
        OrganisationMembership(
            organisation_id=DEMO_ORGANISATION_ID, user_id=identifier, role=role
        )
    )
    session.flush()
    return Actor("user", identifier, DEMO_ORGANISATION_ID, role)


def _kwargs(actor: Actor) -> dict[str, Any]:
    return {
        "organisation_id": actor.organisation_id,
        "actor_type": actor.actor_type,
        "actor_id": actor.actor_id,
        "actor_role": actor.role,
    }


@dataclass(frozen=True)
class WorkflowStory:
    author: Actor
    reviewer: Actor
    finding_id: str
    remediation_id: str
    remediation_version: int
    fix_revision: str
    head_event_id: str


def advance_story_revision(
    session: Session,
    *,
    repository_id: str,
    head_event_id: str,
    verifier: Actor,
    name: str,
) -> tuple[str, str]:
    if verifier.organisation_id != DEMO_ORGANISATION_ID or name not in {
        "fix",
        "regression",
    }:
        raise ValueError("Invalid synthetic revision scope.")
    head = session.scalar(
        select(RepositoryBranchHeadEvent).where(
            RepositoryBranchHeadEvent.organisation_id == DEMO_ORGANISATION_ID,
            RepositoryBranchHeadEvent.id == head_event_id,
            RepositoryBranchHeadEvent.repository_id == repository_id,
        )
    )
    if head is None:
        raise ValueError("Synthetic revision requires its exact prior head.")
    revision = hashlib.sha256(
        f"{story_definition_digest()}:atlas-{name}".encode()
    ).hexdigest()
    row = register_repository_revision(
        session,
        verifier,
        repository_id=repository_id,
        object_format="sha256",
        revision=revision,
        verification_source="demo-story-fixture",
        verification_ref=f"atlas-synthetic-{name}",
        verification_digest=story_definition_digest(),
    )
    advanced = advance_repository_branch_head(
        session,
        verifier,
        repository_id=repository_id,
        branch_id=head.branch_id,
        expected_generation=head.generation,
        revision_id=row.id,
        verification_source="demo-story-fixture",
        source_event_ref=f"atlas-synthetic-{name}-head",
        proof_digest=story_definition_digest(),
    )
    return revision, advanced.id


def begin_workflow_story(
    session: Session, *, repository_id: str, head_event_id: str, verifier: Actor
) -> WorkflowStory:
    org = session.get(Organisation, DEMO_ORGANISATION_ID)
    if (
        org is None
        or org.mode != "demo"
        or verifier.organisation_id != DEMO_ORGANISATION_ID
    ):
        raise ValueError("Synthetic story requires the isolated demo organisation.")
    author = _human(session, "author", "security_analyst")
    reviewer = _human(session, "reviewer", "administrator")
    finding = session.scalar(
        select(Finding).where(
            Finding.organisation_id == DEMO_ORGANISATION_ID,
            Finding.repository_id == repository_id,
            Finding.finding_type == "vulnerability",
            Finding.state == "active",
        )
    )
    head = session.scalar(
        select(RepositoryBranchHeadEvent).where(
            RepositoryBranchHeadEvent.organisation_id == DEMO_ORGANISATION_ID,
            RepositoryBranchHeadEvent.id == head_event_id,
            RepositoryBranchHeadEvent.repository_id == repository_id,
        )
    )
    if finding is None or head is None:
        raise ValueError("Synthetic workflow requires an attributable active baseline.")
    attempt = remediation.create_remediation(
        session,
        **_kwargs(author),
        finding_id=finding.id,
        strategy="Synthetic demonstration: update the vulnerable dependency and verify a separate clean scan at the exact fix revision.",
        request_id=_id("remediation-create"),
    )
    revision, next_head_id = advance_story_revision(
        session,
        repository_id=repository_id,
        head_event_id=head_event_id,
        verifier=verifier,
        name="fix",
    )
    submitted = remediation.submit_fix(
        session,
        **_kwargs(author),
        remediation_id=str(attempt["remediationId"]),
        expected_version=cast(int, attempt["version"]),
        revision=revision,
        pull_request_url=None,
        request_id=_id("remediation-submit"),
    )
    return WorkflowStory(
        author,
        reviewer,
        finding.id,
        str(submitted["remediationId"]),
        cast(int, submitted["version"]),
        revision,
        next_head_id,
    )


def verify_clean_story(session: Session, story: WorkflowStory) -> dict[str, object]:
    value = remediation.verify_remediation(
        session,
        **_kwargs(story.reviewer),
        remediation_id=story.remediation_id,
        expected_version=story.remediation_version,
        request_id=_id("remediation-verify"),
    )
    if value["status"] != "verified":
        raise ValueError(
            "Synthetic clean scan did not establish the requested remediation."
        )
    return value


def finish_workflow_stories(
    session: Session, story: WorkflowStory, *, project_id: str, scan_ids: dict[str, str]
) -> dict[str, object]:
    author, reviewer = story.author, story.reviewer
    clean = policy.evaluate_policy(
        session,
        organisation_id=DEMO_ORGANISATION_ID,
        actor_type="user",
        actor_id=reviewer.actor_id,
        target_scan_id=scan_ids["atlas_clean"],
        baseline_scan_id=scan_ids["atlas_positive"],
        request_id=_id("policy-clean"),
    )
    regression = policy.evaluate_policy(
        session,
        organisation_id=DEMO_ORGANISATION_ID,
        actor_type="user",
        actor_id=reviewer.actor_id,
        target_scan_id=scan_ids["atlas_regression"],
        baseline_scan_id=scan_ids["atlas_clean"],
        request_id=_id("policy-regression"),
    )
    now = datetime.now(UTC)
    content = learning.build_content(
        title="Synthetic dependency remediation review",
        problem="A synthetic vulnerable dependency disappeared in an attributable fix scan and later regressed.",
        instruction="Review the exact fix revision and independent scan evidence. Preserve the historical verification when a later observation regresses.",
        applies_to=["dependency", "python", "remediation"],
        exceptions=[],
        evidence=[
            ("finding", story.finding_id),
            ("remediation", story.remediation_id),
            ("scan", scan_ids["atlas_clean"]),
            ("policy_evaluation", str(clean["evaluationId"])),
        ],
        contradicts=[],
        confidence="high",
    )
    lesson = learning.create_lesson(
        session,
        **_kwargs(author),
        key="DEMO-DEPENDENCY-REVIEW",
        project_id=project_id,
        content=content,
        request_id=_id("lesson-create"),
        now=now,
    )
    active = learning.review_version(
        session,
        **_kwargs(reviewer),
        lesson_id=str(lesson["lessonId"]),
        version=1,
        approve=True,
        request_id=_id("lesson-review"),
        now=now,
    )
    pending = learning.create_lesson(
        session,
        **_kwargs(author),
        key="DEMO-REVIEW-PENDING",
        project_id=project_id,
        content=learning.build_content(
            title="Synthetic lesson awaiting independent review",
            problem="A proposed recommendation has not yet been reviewed.",
            instruction="Keep this recommendation proposed until another authorised human reviews its evidence.",
            applies_to=["dependency", "review"],
            exceptions=[],
            evidence=[("finding", story.finding_id)],
            contradicts=[],
            confidence="low",
        ),
        request_id=_id("lesson-pending"),
        now=now,
    )
    artifact = (
        "sha256:"
        + hashlib.sha256(
            f"{story_definition_digest()}:unscanned-artifact".encode()
        ).hexdigest()
    )
    evaluation = release.evaluate_release_readiness(
        session,
        organisation_id=DEMO_ORGANISATION_ID,
        actor_type="user",
        actor_id=reviewer.actor_id,
        digest=artifact,
        request_id=_id("release-gap"),
    )
    passport = issue_passport(
        session,
        organisation_id=DEMO_ORGANISATION_ID,
        evaluation_id=str(evaluation["evaluationId"]),
        actor_type="user",
        actor_id=reviewer.actor_id,
        request_id=_id("passport-gap"),
    )
    attempts = remediation.list_finding_remediations(
        session, organisation_id=DEMO_ORGANISATION_ID, finding_id=story.finding_id
    )
    retained = next(
        item
        for item in cast(list[dict[str, Any]], attempts["items"])
        if item["remediationId"] == story.remediation_id
    )
    result: dict[str, object] = {
        "schemaVersion": "demo-story-index-v1",
        "profile": DEMO_STORY_PROFILE,
        "definitionDigest": "sha256:" + story_definition_digest(),
        "organisationId": DEMO_ORGANISATION_ID,
        "source": "synthetic",
        "actors": {
            "authorUserId": author.actor_id,
            "reviewerUserId": reviewer.actor_id,
        },
        "remediation": {
            "findingId": story.finding_id,
            "remediationId": story.remediation_id,
            "status": retained["status"],
            "regressedSinceVerification": retained["regressedSinceVerification"],
            "fixRevision": story.fix_revision,
            "fixScanId": scan_ids["atlas_clean"],
            "regressionScanId": scan_ids["atlas_regression"],
        },
        "learning": {
            "activeLessonId": active["lessonId"],
            "activeVersion": active["activeVersion"],
            "proposedLessonId": pending["lessonId"],
        },
        "policy": {
            "clean": {
                "evaluationId": clean["evaluationId"],
                "decision": clean["decision"],
            },
            "regression": {
                "evaluationId": regression["evaluationId"],
                "decision": regression["decision"],
            },
        },
        "passport": {
            "artifactDigest": artifact,
            "releaseEvaluationId": evaluation["evaluationId"],
            "releaseDecision": evaluation["decision"],
            "passportId": passport["passportId"],
            "manifestDigest": passport["manifestDigest"],
        },
    }
    result = DemoStoryIndex.model_validate(result).model_dump(mode="json")
    check_public_demo_payload(result)
    policy._audit(
        session,
        organisation_id=DEMO_ORGANISATION_ID,
        actor_type="user",
        actor_id=reviewer.actor_id,
        action="demo.stories.seeded",
        target_type="demo_story_profile",
        target_id=DEMO_ORGANISATION_ID,
        request_id=_id("story-index"),
        payload=result,
        now=datetime.now(UTC),
    )
    return result
