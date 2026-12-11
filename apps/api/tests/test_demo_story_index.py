"""Demo index API contracts with canonical synthetic records; no live auth claim."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.demo import dataset, seed
from repocheck_api.demo.router import router
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import AuditEvent, Organisation, Scan
from repocheck_api.scan_provenance import service as provenance
from sqlalchemy import select
from test_demo_domain_stories import run_seed
from test_demo_domain_stories import story_database as story_database


def client_for(sessions, actor):
    application = FastAPI()
    application.state.session_factory = sessions
    application.include_router(router)
    application.dependency_overrides[current_actor] = lambda: actor
    return TestClient(application)


def test_estate_index_exposes_actual_tenant_bound_references_and_no_mutation(
    story_database,
):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    index = result.semantic_summary["domainStories"]
    sessions, _ = story_database
    actor = Actor(
        "user",
        index["actors"]["reviewerUserId"],
        dataset.DEMO_ORGANISATION_ID,
        "administrator",
    )
    with client_for(sessions, actor) as client:
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == index
        assert client.post("/api/v1/demo/stories", json={}).status_code == 405
        assert client.get("/api/v1/demo/stories?limit=1").status_code == 400
        # The existing metadata surface keeps its old exact schema.
        metadata = client.get("/api/v1/demo/metadata")
        assert metadata.status_code == 200
        assert set(metadata.json()) == {
            "version",
            "definitionDigest",
            "organisationId",
            "source",
            "observed",
            "runtimePlaceholders",
        }


def test_workflow_index_is_supported_without_runtime_and_missing_index_is_explicit(
    story_database,
    monkeypatch,
):
    # Step back between Atlas baseline and fix run issuance without changing
    # the clock used by receipt acceptance or remediation verification.
    baseline_time = datetime.now(UTC)
    issued_times = iter((baseline_time, baseline_time - timedelta(seconds=2)))
    issue_scan_run = seed.issue_scan_run

    def issue_with_clock_step(*args, **kwargs):
        issued_at = next(issued_times, None)
        if issued_at is None:
            return issue_scan_run(*args, **kwargs)
        clock_instant: datetime = issued_at

        class IssuanceClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return (
                    clock_instant.replace(tzinfo=None)
                    if tz is None
                    else clock_instant.astimezone(tz)
                )

        with monkeypatch.context() as scoped:
            scoped.setattr(provenance, "datetime", IssuanceClock)
            return issue_scan_run(*args, **kwargs)

    monkeypatch.setattr(seed, "issue_scan_run", issue_with_clock_step)
    result = run_seed(story_database, dataset.DEMO_STORY_PROFILE)
    sessions, _ = story_database
    with sessions() as session:
        baseline = session.get(Scan, result.scan_ids["atlas_positive"])
        clean = session.get(Scan, result.scan_ids["atlas_clean"])
        assert baseline is not None and clean is not None
        assert baseline.source_completed_at is not None
        assert clean.source_completed_at is not None
        assert baseline.source_completed_at < clean.source_completed_at
    actor = Actor(
        "user",
        result.semantic_summary["domainStories"]["actors"]["reviewerUserId"],
        dataset.DEMO_ORGANISATION_ID,
        "security_analyst",
    )
    with client_for(sessions, actor) as client:
        body = client.get("/api/v1/demo/stories").json()
        assert body["schemaVersion"] == "demo-story-index-v1"
        assert "runtime" not in body
    with sessions() as session, session.begin():
        event = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.stories.seeded")
        )
        session.delete(event)
    with client_for(sessions, actor) as client:
        assert client.get("/api/v1/demo/stories").status_code == 404


def test_story_index_rejects_machine_roles_cross_tenant_and_real_mode(story_database):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    sessions, _ = story_database
    user_id = result.semantic_summary["domainStories"]["actors"]["reviewerUserId"]
    for kind, role in (
        ("service", None),
        ("agent", None),
        ("user", "viewer"),
        ("user", "developer"),
    ):
        with client_for(
            sessions, Actor(kind, user_id, dataset.DEMO_ORGANISATION_ID, role)
        ) as client:
            assert client.get("/api/v1/demo/stories").status_code == 403
    other_org = "a1234567-b123-4123-8123-a123456789ab"
    with client_for(
        sessions, Actor("user", user_id, other_org, "administrator")
    ) as client:
        assert client.get("/api/v1/demo/stories").status_code == 404
    with sessions() as session, session.begin():
        session.get(Organisation, dataset.DEMO_ORGANISATION_ID).mode = "real"
    with client_for(
        sessions, Actor("user", user_id, dataset.DEMO_ORGANISATION_ID, "administrator")
    ) as client:
        assert client.get("/api/v1/demo/stories").status_code == 404


def test_tampered_story_reference_is_hidden_without_echoing_payload(story_database):
    result = run_seed(story_database, dataset.DEMO_ESTATE_PROFILE)
    sessions, _ = story_database
    user_id = result.semantic_summary["domainStories"]["actors"]["reviewerUserId"]
    with sessions() as session, session.begin():
        event = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.estate.seeded")
        )
        event.payload = {
            **event.payload,
            "unsafeUrl": "https://private.invalid/DO_NOT_RENDER",
        }
    with client_for(
        sessions, Actor("user", user_id, dataset.DEMO_ORGANISATION_ID, "administrator")
    ) as client:
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "DEMO_UNAVAILABLE"
        assert "DO_NOT_RENDER" not in response.text
