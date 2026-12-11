"""Canonical SQLite story flow; typed clock shim is not native qualification."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from pydantic import SecretStr
from repocheck_api.db import Base
from repocheck_api.demo import dataset, seed
from repocheck_api.governance import policy, release
from repocheck_api.learning import service as learning
from repocheck_api.models import (
    ApiToken,
    AuditEvent,
    BrowserSession,
    FederatedIdentity,
    Finding,
    FindingRemediationVerification,
    IssuedScanRun,
    LessonVersion,
    OrganisationMembership,
    RepositoryBranchHeadEvent,
    Scan,
    User,
)
from repocheck_api.passports.service import get_passport
from repocheck_api.remediation.service import list_finding_remediations
from repocheck_api.scans import jobs, processing
from sqlalchemy import DateTime, create_engine, func, literal, select
from sqlalchemy.orm import sessionmaker
from test_scan_v2_ingest import MemoryEvidenceStore


@pytest.fixture
def story_database(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'stories.db'}")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)

    def clock():
        return literal(datetime.now(UTC).replace(tzinfo=None), type_=DateTime())

    monkeypatch.setattr(jobs, "func", SimpleNamespace(clock_timestamp=clock))
    monkeypatch.setattr(processing, "func", SimpleNamespace(clock_timestamp=clock))
    try:
        yield sessions, MemoryEvidenceStore()
    finally:
        engine.dispose()


def run_seed(database, profile=None):
    sessions, store = database
    return seed.seed_demo(
        sessions,
        store,
        secret_hmac_key_hex=SecretStr("ab" * 32),
        secret_hmac_key_id="demo-story-test-key",
        story_profile=profile,
    )


def test_opt_in_stories_build_real_reviewed_learning_remediation_policy_and_gap_passport(
    story_database,
):
    result = run_seed(story_database, dataset.DEMO_STORY_PROFILE)
    stories = result.semantic_summary["domainStories"]
    assert stories["schemaVersion"] == "demo-story-index-v1"
    assert stories["definitionDigest"] == "sha256:" + dataset.story_definition_digest()
    assert stories["source"] == "synthetic"
    dataset.check_public_demo_payload(stories)
    sessions, _store = story_database
    with sessions() as session:
        actor_ids = stories["actors"]
        assert actor_ids["authorUserId"] != actor_ids["reviewerUserId"]
        users = list(session.scalars(select(User)))
        assert {u.id for u in users} == set(actor_ids.values())
        assert all(u.email is None for u in users)
        assert {
            m.organisation_id for m in session.scalars(select(OrganisationMembership))
        } == {dataset.DEMO_ORGANISATION_ID}
        for model in (ApiToken, BrowserSession, FederatedIdentity):
            assert session.scalar(select(func.count()).select_from(model)) == 0
        r = stories["remediation"]
        current = list_finding_remediations(
            session,
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            finding_id=r["findingId"],
        )
        attempt = next(
            a
            for a in current["items"]  # type: ignore[attr-defined]
            if a["remediationId"] == r["remediationId"]
        )
        assert attempt["status"] == r["status"] == "verified"
        assert (
            attempt["regressedSinceVerification"]
            is r["regressedSinceVerification"]
            is True
        )
        proof = session.scalar(
            select(FindingRemediationVerification).where(
                FindingRemediationVerification.remediation_id == r["remediationId"]
            )
        )
        assert proof.result == "verified" and proof.scan_id == r["fixScanId"]
        assert proof.requested_by_user_id == actor_ids["reviewerUserId"]
        fix, regression = (
            session.get(Scan, r["fixScanId"]),
            session.get(Scan, r["regressionScanId"]),
        )
        assert fix.target_identity == "git:sha256:" + r["fixRevision"]
        assert fix.target_identity != regression.target_identity
        run = session.get(IssuedScanRun, fix.issued_run_id)
        assert (
            session.scalar(
                select(func.count())
                .select_from(RepositoryBranchHeadEvent)
                .where(RepositoryBranchHeadEvent.repository_id == run.repository_id)
            )
            == 3
        )
        assert session.get(Finding, r["findingId"]).state == "active"
        lessons = stories["learning"]
        active = learning.get_lesson(
            session,
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            lesson_id=lessons["activeLessonId"],
        )
        assert active["activeVersion"] == lessons["activeVersion"] == 1
        version = session.scalar(
            select(LessonVersion).where(
                LessonVersion.lesson_id == lessons["activeLessonId"]
            )
        )
        assert version.author_user_id == actor_ids["authorUserId"]
        assert version.reviewed_by_user_id == actor_ids["reviewerUserId"]
        proposed = learning.get_lesson(
            session,
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            lesson_id=lessons["proposedLessonId"],
        )
        assert (
            proposed["activeVersion"] is None
            and proposed["versions"][0]["status"] == "proposed"  # type: ignore[index]
        )
        for item in stories["policy"].values():
            read = policy.get_policy_evaluation(
                session,
                organisation_id=dataset.DEMO_ORGANISATION_ID,
                evaluation_id=item["evaluationId"],
            )
            assert read["decision"] == item["decision"]
            assert (
                policy.replay_policy_evaluation(
                    session,
                    organisation_id=dataset.DEMO_ORGANISATION_ID,
                    evaluation_id=item["evaluationId"],
                )["reproducible"]
                is True
            )
        p = stories["passport"]
        evaluation = release.get_release_evaluation(
            session,
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            evaluation_id=p["releaseEvaluationId"],
        )
        assert evaluation["scanId"] is None
        assert evaluation["decision"] == p["releaseDecision"]
        passport = get_passport(
            session,
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            passport_id=p["passportId"],
        )
        assert passport["manifestDigest"] == p["manifestDigest"]
        assert passport["manifest"]["sections"]["scans"]["state"] == "unknown"
        audit = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.stories.seeded")
        )
        assert (
            audit.actor_type == "user" and audit.actor_id == actor_ids["reviewerUserId"]
        )
        assert audit.payload == stories


def test_default_seed_keeps_legacy_story_free_shape(story_database):
    before = dataset.definition_digest()
    result = run_seed(story_database)
    assert result.definition_digest == before == dataset.definition_digest()
    assert "domainStories" not in result.semantic_summary
    sessions, _store = story_database
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(User)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "demo.stories.seeded")
            )
            == 0
        )
    assert inspect.signature(seed.seed_demo).parameters["story_profile"].default is None


def test_unknown_story_profile_fails_before_any_boundary_or_store_access():
    with pytest.raises(seed.DemoSeedError, match="Unknown demo story profile"):
        seed.seed_demo(
            object(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            secret_hmac_key_hex=SecretStr("not-a-key"),
            secret_hmac_key_id="",
            story_profile="unapproved",
        )
