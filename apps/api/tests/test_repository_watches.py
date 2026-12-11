"""Repository watches: CRUD, permissions, deterministic scheduling and lookups.

Fixture-qualified only: no Gitea/GitHub instance, network or native executor.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import test_findings_processing as processing
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine
from repocheck_api.external_assessment import watch_resolver, watches
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.models import (
    AuditEvent,
    ExternalAssessmentJob,
    NotificationOutbox,
    ProjectArchive,
    Repository,
    RepositoryWatch,
)
from repocheck_api.notifications.service import produce_failed_watch_assessments
from repocheck_api.scan_provenance.service import create_project
from sqlalchemy import CheckConstraint, func, inspect, select, text
from test_external_assessments import BASE
from test_external_assessments import assessment as assessment  # noqa: F401
from test_runtime_collectors import admin as admin  # noqa: F401

WATCHES = BASE + "/watches"
GITHUB = "https://github.com/example/project"
GITEA_ORIGIN = "https://git.example.org"
SHA_A, SHA_B = "a" * 40, "b" * 40


def _project(assessment, slug=None):
    with assessment.sessions() as session, session.begin():
        return create_project(
            session,
            assessment.admin,
            slug=slug or f"p-{uuid4().hex[:12]}",
            name="Watched project",
        ).id


def _as(assessment, role):
    assessment.client.app.dependency_overrides[policy_actor] = lambda: replace(
        assessment.admin, role=role
    )


def _settings(assessment, **changes):
    app = assessment.client.app
    app.state.settings = replace(app.state.settings, **changes)
    return app.state.settings


def _create(assessment, project_id, url=GITHUB, branch="main", **extra):
    return assessment.client.post(
        WATCHES,
        json={
            "schemaVersion": "repository-watch-create-v1",
            "projectId": project_id,
            "repositoryUrl": url,
            "branch": branch,
            "profileId": assessment.profile["profileId"],
            **extra,
        },
    )


def _watch(assessment, watch_id):
    with assessment.sessions() as session:
        return session.get(RepositoryWatch, watch_id)


def _set(assessment, watch_id, **values):
    with assessment.sessions() as session, session.begin():
        row = session.get(RepositoryWatch, watch_id)
        for key, value in values.items():
            setattr(row, key, value)


def _run(assessment, resolver=lambda *_: None, now=None, budget=watches.PASS_BUDGET):
    return watches.run_watches(
        assessment.sessions,
        assessment.client.app.state.settings,
        now=now or datetime.now(UTC),
        resolver=resolver,
        budget=budget,
    )


def _actions(assessment, action):
    with assessment.sessions() as session:
        return session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.action == action)
        )


# --- API --------------------------------------------------------------------


def test_create_registers_inventory_once_and_lists(assessment):
    project = _project(assessment)
    response = _create(assessment, project, "https://github.com/Example/Project.git")
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    watch = response.json()
    assert watch["repositoryUrl"] == GITHUB and watch["provider"] == "github"
    assert watch["intervalSeconds"] == 86400 and watch["state"] == "scheduled"
    assert watch["nextDueAt"] is not None and watch["lastAssessment"] is None
    with assessment.sessions() as session:
        repository = session.get(Repository, watch["repositoryId"])
        assert repository.canonical_key == GITHUB and repository.project_id == project
    # The same repository on another branch reuses the inventory record.
    second = _create(assessment, project, GITHUB, "develop").json()
    assert second["repositoryId"] == watch["repositoryId"]
    duplicate = _create(assessment, project, GITHUB, "main")
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "WATCH_EXISTS"
    listed = assessment.client.get(WATCHES, params={"projectId": project}).json()
    assert {item["watchId"] for item in listed["items"]} == {
        watch["watchId"],
        second["watchId"],
    }
    assert listed["nextOffset"] is None
    assert assessment.client.get(f"{WATCHES}/{watch['watchId']}").json() == watch
    # The watch route is not shadowed by the job detail route.
    assert assessment.client.get(WATCHES).status_code == 200
    assert _actions(assessment, "external.watch_created") == 2
    assert _actions(assessment, "provenance.repository.created") == 1


@pytest.mark.parametrize(
    "change",
    [
        {"intervalSeconds": 3600},
        {"intervalSeconds": 8 * 86400},
        {"branch": "../main"},
        {"branch": ""},
        {"repositoryUrl": "https://127.0.0.1/a/b"},
        {"repositoryUrl": "https://github.com/a/b/tree/main"},
        {"unexpected": True},
    ],
)
def test_create_rejects_invalid_bodies(assessment, change):
    response = _create(assessment, _project(assessment), **change)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "EXTERNAL_INVALID_REQUEST"


def test_gitea_origins_require_operator_allowlist(assessment):
    project = _project(assessment)
    url = GITEA_ORIGIN + "/team/app"
    refused = _create(assessment, project, url)
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "EXTERNAL_PROVIDER_NOT_ALLOWED"
    _settings(assessment, assessment_gitea_origins=(GITEA_ORIGIN,))
    created = _create(assessment, project, url)
    assert created.status_code == 201 and created.json()["provider"] == "gitea"
    _settings(assessment, assessment_gitea_origins=(), gitea_base_url=GITEA_ORIGIN)
    assert _create(assessment, project, url, "develop").status_code == 201


def test_roles_follow_assessment_and_inventory_permissions(assessment):
    project = _project(assessment)
    existing = _create(assessment, project).json()
    _as(assessment, "security_analyst")
    # Analysts manage watches but cannot register a new inventory repository.
    assert _create(assessment, project, GITHUB, "release").status_code == 201
    refused = _create(assessment, project, "https://github.com/example/other")
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "WATCH_REPOSITORY_REGISTRATION_DENIED"
    for role in ("project_owner", "developer", "viewer"):
        _as(assessment, role)
        assert assessment.client.get(WATCHES).status_code == 200
        assert _create(assessment, project, GITHUB, "x").status_code == 403
        for action, body in (
            (
                "settings",
                {"schemaVersion": "repository-watch-update-v1", "enabled": False},
            ),
            ("scan", {"schemaVersion": "repository-watch-scan-v1"}),
            ("remove", {"schemaVersion": "repository-watch-remove-v1"}),
        ):
            response = assessment.client.post(
                f"{WATCHES}/{existing['watchId']}/{action}", json=body
            )
            assert response.status_code == 403
            assert response.json()["error"]["code"] == "EXTERNAL_ACCESS_DENIED"
    with assessment.sessions() as session:
        assert session.scalar(select(func.count()).select_from(RepositoryWatch)) == 2


def test_missing_archived_project_and_revoked_profile_are_refused(assessment):
    assert _create(assessment, str(uuid4())).status_code == 404
    project = _project(assessment)
    with assessment.sessions() as session, session.begin():
        session.add(
            ProjectArchive(
                organisation_id=assessment.admin.organisation_id,
                project_id=project,
                archived_at=datetime.now(UTC),
            )
        )
    archived = _create(assessment, project)
    assert archived.status_code == 409
    assert archived.json()["error"]["code"] == "WATCH_PROJECT_ARCHIVED"
    other = _project(assessment)
    assessment.client.post(
        f"{BASE}/profiles/{assessment.profile['profileId']}/revoke",
        json={"schemaVersion": "assessment-revoke-v1"},
    )
    revoked = _create(assessment, other)
    assert revoked.status_code == 409
    assert revoked.json()["error"]["code"] == "EXTERNAL_PROFILE_UNAVAILABLE"


def test_update_pause_resume_branch_and_remove(assessment):
    project = _project(assessment)
    watch = _create(assessment, project).json()
    _create(assessment, project, GITHUB, "develop")
    path = f"{WATCHES}/{watch['watchId']}"
    update = {"schemaVersion": "repository-watch-update-v1"}
    paused = assessment.client.post(
        path + "/settings", json={**update, "enabled": False}
    )
    assert paused.status_code == 200
    assert paused.json()["state"] == "paused" and paused.json()["nextDueAt"] is None
    assert paused.json()["revision"] == 2
    _set(
        assessment,
        watch["watchId"],
        last_completed_sha=SHA_A,
        last_completed_at=datetime.now(UTC),
    )
    clash = assessment.client.post(
        path + "/settings", json={**update, "branch": "develop"}
    )
    assert clash.status_code == 409
    resumed = assessment.client.post(
        path + "/settings",
        json={
            **update,
            "enabled": True,
            "branch": "release/2",
            "intervalSeconds": 21600,
        },
    ).json()
    assert resumed["enabled"] and resumed["branch"] == "release/2"
    assert resumed["intervalSeconds"] == 21600 and resumed["nextDueAt"] is not None
    # A different branch never inherits the old completed SHA.
    assert resumed["lastCompletedSha"] is None
    for bad in ({}, {"intervalSeconds": 60}, {"enabled": "yes"}):
        response = assessment.client.post(path + "/settings", json={**update, **bad})
        assert response.status_code == 400
    removed = assessment.client.post(
        path + "/remove", json={"schemaVersion": "repository-watch-remove-v1"}
    )
    assert removed.status_code == 200
    assert assessment.client.get(path).status_code == 404
    assert _actions(assessment, "external.watch_updated") == 2
    assert _actions(assessment, "external.watch_removed") == 1


def test_scan_now_queues_branch_once_and_refuses_while_running(assessment):
    watch = _create(assessment, _project(assessment)).json()
    path = f"{WATCHES}/{watch['watchId']}/scan"
    body = {"schemaVersion": "repository-watch-scan-v1"}
    first = assessment.client.post(path, json=body)
    assert first.status_code == 200, first.text
    last = first.json()["lastAssessment"]
    assert first.json()["lastDecision"] == "manual"
    assert last["status"] in {"queued", "blocked"}
    job = assessment.client.get(f"{BASE}/{last['jobId']}").json()
    assert job["requestedRef"] == "branch:main" and job["repositoryUrl"] == GITHUB
    again = assessment.client.post(path, json=body)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "WATCH_ASSESSMENT_RUNNING"
    assert _actions(assessment, "external.watch_scan_requested") == 1


# --- Scheduler --------------------------------------------------------------


def _complete(assessment, monkeypatch, job_id):
    """Run the fixture executor protocol for the queued watch assessment."""
    lease = assessment.claim()
    assert lease["job"]["jobId"] == job_id
    body = assessment.source(lease)
    body["fetchManifest"]["requestedRef"] = lease["job"]["requestedRef"]
    bound = assessment.resolve(lease, body)
    response, _, _ = assessment.upload(lease, bound)
    assert response.status_code == 200, response.text
    processing._complete_accepted_scan(
        assessment.sessions, response.json()["scanId"], assessment.store, monkeypatch
    )


def test_scheduler_enqueues_skips_running_unchanged_and_refreshes(
    assessment, monkeypatch
):
    watch_id = _create(assessment, _project(assessment)).json()["watchId"]
    seen = []

    def resolver(url, branch, settings):
        seen.append((url, branch))
        return SHA_A

    result = _run(assessment, resolver)
    assert result == {"due": 1, "enqueued": 1, "skipped": 0, "paused": False}
    assert seen == [(GITHUB, "main")]
    row = _watch(assessment, watch_id)
    assert row.last_decision == "enqueued" and row.last_resolved_sha == SHA_A
    job_id = row.last_assessment_id
    detail = assessment.client.get(f"{BASE}/{job_id}").json()
    assert detail["requestedRef"] == SHA_A
    # Not due again until the interval passed.
    assert _run(assessment, resolver)["due"] == 0
    past = datetime.now(UTC) - timedelta(seconds=1)
    _set(assessment, watch_id, next_due_at=past)
    assert _run(assessment, resolver)["skipped"] == 1
    assert _watch(assessment, watch_id).last_decision == "running"
    _complete(assessment, monkeypatch, job_id)
    _set(assessment, watch_id, next_due_at=past)
    _run(assessment, resolver)
    row = _watch(assessment, watch_id)
    assert row.last_decision == "unchanged" and row.last_completed_sha == SHA_A
    assert row.last_assessment_id == job_id
    # A new head is assessed at its exact SHA.
    _set(assessment, watch_id, next_due_at=past)
    _run(assessment, lambda *_: SHA_B)
    row = _watch(assessment, watch_id)
    assert row.last_decision == "enqueued" and row.last_assessment_id != job_id
    detail = assessment.client.get(f"{BASE}/{row.last_assessment_id}").json()
    assert detail["requestedRef"] == SHA_B
    listed = assessment.client.get(f"{WATCHES}/{watch_id}").json()
    assert listed["lastCompletedSha"] == SHA_A
    assert listed["lastAssessment"]["jobId"] == row.last_assessment_id


def test_unchanged_sha_is_refreshed_after_the_window(assessment, monkeypatch):
    watch_id = _create(assessment, _project(assessment)).json()["watchId"]
    old = datetime.now(UTC) - timedelta(days=watches.REFRESH_MULTIPLIER + 1)
    _set(
        assessment,
        watch_id,
        last_completed_sha=SHA_A,
        last_completed_at=old,
    )
    _run(assessment, lambda *_: SHA_A)
    assert _watch(assessment, watch_id).last_decision == "enqueued"


def test_unknown_head_queues_by_branch_name(assessment):
    watch_id = _create(assessment, _project(assessment)).json()["watchId"]
    _set(
        assessment,
        watch_id,
        last_completed_sha=SHA_A,
        last_completed_at=datetime.now(UTC),
    )
    _run(assessment, lambda *_: "not-a-sha")
    row = _watch(assessment, watch_id)
    assert row.last_decision == "enqueued" and row.last_resolved_sha is None
    job = assessment.client.get(f"{BASE}/{row.last_assessment_id}").json()
    assert job["requestedRef"] == "branch:main"


def test_scheduler_is_bounded_idempotent_and_paused_without_dispatch(assessment):
    project = _project(assessment)
    ids = [
        _create(assessment, project, f"https://github.com/example/r{index}").json()[
            "watchId"
        ]
        for index in range(watches.PASS_BUDGET + 2)
    ]
    _settings(assessment, external_assessment_dispatch_enabled=False)
    paused = _run(assessment)
    assert paused["paused"] and paused["due"] == 0
    _settings(assessment, external_assessment_dispatch_enabled=True)
    instant = datetime.now(UTC)
    first = _run(assessment, now=instant)
    assert first["due"] == watches.PASS_BUDGET == first["enqueued"]
    # Re-running the same instant cannot queue a second job for the same slot.
    second = _run(assessment, now=instant)
    assert second["due"] == 2 and second["enqueued"] == 2
    assert _run(assessment, now=instant)["due"] == 0
    with assessment.sessions() as session:
        assert session.scalar(
            select(func.count()).select_from(ExternalAssessmentJob)
        ) == len(ids)
    with pytest.raises(ValueError):
        _run(assessment, budget=watches.PASS_BUDGET + 1)


def test_scheduler_records_refusals_without_queueing(assessment):
    _settings(assessment, assessment_gitea_origins=(GITEA_ORIGIN,))
    project = _project(assessment)
    gitea = _create(assessment, project, GITEA_ORIGIN + "/team/app").json()["watchId"]
    github = _create(assessment, project).json()["watchId"]
    _settings(assessment, assessment_gitea_origins=())
    _run(assessment)
    assert _watch(assessment, gitea).last_decision == "provider_not_allowed"
    assert _watch(assessment, github).last_assessment_id is not None
    assessment.client.post(
        f"{BASE}/profiles/{assessment.profile['profileId']}/revoke",
        json={"schemaVersion": "assessment-revoke-v1"},
    )
    with assessment.sessions() as session, session.begin():
        row = session.get(RepositoryWatch, github)
        row.next_due_at = datetime.now(UTC) - timedelta(seconds=1)
        job = session.get(ExternalAssessmentJob, row.last_assessment_id)
        job.status, job.error_code = "failed", "EXTERNAL_SOURCE_UNAVAILABLE"
    _run(assessment)
    row = _watch(assessment, github)
    assert row.last_decision == "profile_unavailable"
    assert row.next_due_at.replace(tzinfo=UTC) > datetime.now(UTC)


def test_archived_projects_are_not_scheduled(assessment):
    project = _project(assessment)
    watch_id = _create(assessment, project).json()["watchId"]
    with assessment.sessions() as session, session.begin():
        session.add(
            ProjectArchive(
                organisation_id=assessment.admin.organisation_id,
                project_id=project,
                archived_at=datetime.now(UTC),
            )
        )
    assert _run(assessment)["due"] == 0
    assert _watch(assessment, watch_id).last_decision is None


# --- Branch lookup ----------------------------------------------------------


def _lookup(settings, url, handler, branch="main"):
    return watch_resolver.resolve_branch(
        url, branch, settings, transport=httpx.MockTransport(handler)
    )


def test_lookup_reads_one_branch_head_per_provider(assessment):
    settings = _settings(
        assessment,
        assessment_gitea_origins=(GITEA_ORIGIN,),
        assessment_gitea_token=SecretStr("gitea-read-token-0001"),
    )
    requests = []

    def github(request):
        requests.append(request)
        return httpx.Response(200, json={"name": "main", "commit": {"sha": SHA_A}})

    def gitea(request):
        requests.append(request)
        return httpx.Response(200, json={"name": "release/1", "commit": {"id": SHA_B}})

    assert _lookup(settings, GITHUB, github) == SHA_A
    assert _lookup(settings, GITEA_ORIGIN + "/team/app", gitea, "release/1") == SHA_B
    assert str(requests[0].url) == (
        "https://api.github.com/repos/example/project/branches/main"
    )
    assert "authorization" not in requests[0].headers
    assert str(requests[1].url) == (
        GITEA_ORIGIN + "/api/v1/repos/team/app/branches/release/1"
    )
    assert requests[1].headers["authorization"] == "token gitea-read-token-0001"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"Location": "https://127.0.0.1/"}),
        httpx.Response(404, json={}),
        httpx.Response(200, json={"name": "other", "commit": {"sha": SHA_A}}),
        httpx.Response(200, json={"name": "main", "commit": {"sha": "A" * 40}}),
        httpx.Response(200, content=b'{"name":"main","name":"main"}'),
        httpx.Response(200, content=b"x" * (watch_resolver.MAX_BODY_BYTES + 1)),
        httpx.Response(200, content=b"[]"),
    ],
)
def test_lookup_returns_unknown_for_unusable_answers(assessment, response):
    settings = assessment.client.app.state.settings
    assert _lookup(settings, GITHUB, lambda request: response) is None


def test_lookup_never_contacts_unlisted_origins(assessment):
    settings = assessment.client.app.state.settings

    def fail(request):
        raise AssertionError("network used")

    assert _lookup(settings, "https://evil.example/team/app", fail) is None


# --- Notifications ----------------------------------------------------------


def test_failed_or_expired_watch_assessments_notify_once(assessment):
    project = _project(assessment)
    failed = _create(assessment, project).json()["watchId"]
    expired = _create(assessment, project, GITHUB, "develop").json()["watchId"]
    _run(assessment)
    now = datetime.now(UTC)
    with assessment.sessions() as session, session.begin():
        first = session.get(
            ExternalAssessmentJob,
            session.get(RepositoryWatch, failed).last_assessment_id,
        )
        first.status, first.error_code = "failed", "EXTERNAL_SOURCE_UNAVAILABLE"
        first.updated_at = now
        second = session.get(
            ExternalAssessmentJob,
            session.get(RepositoryWatch, expired).last_assessment_id,
        )
        second.expires_at = now - timedelta(minutes=1)
    with assessment.sessions() as session, session.begin():
        assert produce_failed_watch_assessments(session, now=now) == 2
    with assessment.sessions() as session, session.begin():
        assert produce_failed_watch_assessments(session, now=now) == 0
        rows = session.scalars(select(NotificationOutbox)).all()
    assert {row.kind for row in rows} == {"assessment_failed"}
    bodies = " ".join(row.body for row in rows)
    assert "(EXTERNAL_SOURCE_UNAVAILABLE)" in bodies and "expired" in bodies
    assert "github.com" not in bodies
    assert {row.target_path for row in rows} == {
        f"/assessments/{first.id}",
        f"/assessments/{second.id}",
    }


# --- Executor binding for Gitea sources --------------------------------------


def test_gitea_source_binds_with_origin_in_subject(assessment):
    _settings(assessment, assessment_gitea_origins=(GITEA_ORIGIN,))
    url = GITEA_ORIGIN + "/team/app"
    created = assessment.client.post(
        BASE,
        json={
            "schemaVersion": "external-assessment-request-v1",
            "repositoryUrl": url,
            "requestedRef": "branch:main",
            "profileId": assessment.profile["profileId"],
        },
    )
    assert created.status_code == 201, created.text
    lease = assessment.claim()
    body = assessment.source(lease)
    github_body = json.loads(json.dumps(body))
    github_body["fetchManifest"]["requestedRef"] = "branch:main"
    refused = assessment.post(f"/jobs/{lease['job']['jobId']}/resolve", github_body)
    assert refused.status_code == 409
    body["fetchManifest"] = {
        "schemaVersion": "gitea-fetch-v1",
        "repository": {
            "repositoryId": 1,
            "canonicalUrl": url,
            "origin": GITEA_ORIGIN,
            "owner": "team",
            "name": "app",
        },
        "requestedRef": "branch:main",
        "resolvedSha": SHA_A,
        "archive": {"sha256": "sha256:" + "d" * 64, "bytes": 128},
        "providerBinding": "gitea-api-commit-and-archive-v1",
        "sourceBinding": "provider_asserted",
        "authenticated": False,
    }
    bound = assessment.resolve(lease, body)
    from repocheck_api.external_assessment.jobs import source_document
    from repocheck_api.external_assessment.schemas import FETCH, Tree

    expected = source_document(
        FETCH.validate_python(body["fetchManifest"]),
        Tree.model_validate(body["treeManifest"]),
    )
    assert bound["subjectDigest"] == expected["subjectDigest"]
    detail = assessment.client.get(f"{BASE}/{lease['job']['jobId']}").json()
    assert detail["repositoryUrl"] == url and detail["providerRepositoryId"] == 1


# --- Migration --------------------------------------------------------------


def _normalise(sql):
    return " ".join(str(sql).replace('"', "").split())


def test_0054_migration_matches_the_model_and_downgrades(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'watches.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261209_0054")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        for name in ("repository_watches", "notification_outbox"):
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            assert {
                c["name"]: _normalise(c["sqltext"])
                for c in inspector.get_check_constraints(name)
            } == {
                c.name: _normalise(c.sqltext)
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
        table = Base.metadata.tables["repository_watches"]
        assert {i["name"] for i in inspector.get_indexes(table.name)} == {
            "ix_repository_watches_due",
            "ix_repository_watches_project",
        }
        assert sorted(
            c["column_names"] for c in inspector.get_unique_constraints(table.name)
        ) == [
            ["organisation_id", "id"],
            ["organisation_id", "repository_url", "branch"],
        ]
        assert {fk["name"] for fk in inspector.get_foreign_keys(table.name)} >= {
            "fk_repository_watches_project",
            "fk_repository_watches_repository",
            "fk_repository_watches_profile",
            "fk_repository_watches_assessment",
        }
        organisation = str(uuid4())
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO organisations (id, slug, name, mode) "
                    "VALUES (:id, :slug, 'Org', 'real')"
                ),
                {"id": organisation, "slug": "org-" + organisation[:8]},
            )
            connection.execute(
                text(
                    "INSERT INTO notification_outbox (id, organisation_id, kind, "
                    "dedupe_key, title, body, status, attempts, next_attempt_at, "
                    "created_at) VALUES (:id, :org, 'assessment_failed', 'k', 't', "
                    "'b', 'queued', 0, :at, :at)"
                ),
                {"id": str(uuid4()), "org": organisation, "at": "2026-12-09 00:00:00"},
            )
        command.downgrade(config, "20261209_0053")
        inspector = inspect(engine)
        assert "repository_watches" not in inspector.get_table_names()
        checks = {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints("notification_outbox")
        }
        assert "assessment_failed" not in checks["ck_notification_outbox_kind"]
        with engine.connect() as connection:
            assert (
                connection.scalar(text("SELECT count(*) FROM notification_outbox")) == 0
            )
        command.upgrade(config, "head")
    finally:
        engine.dispose()
