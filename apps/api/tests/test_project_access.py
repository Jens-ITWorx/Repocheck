"""Deferred project permission cases; SQLite is not PostgreSQL concurrency proof."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from repocheck_api.identity import project_access
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    OrganisationMembership,
    ProjectMembership,
    Repository,
    User,
)
from sqlalchemy.dialects import postgresql
from test_human_access import access_facts as access_facts
from test_human_access import make_member, make_project
from test_risk_service import _create_finding


@pytest.fixture
def finding_facts(access_facts):
    sessions, administrator, developer, project = access_facts
    with sessions() as session, session.begin():
        _, finding_id = _create_finding(
            session, organisation_id=administrator.organisation_id
        )
        repository = Repository(
            organisation_id=administrator.organisation_id,
            project_id=project,
            canonical_key=f"https://example.invalid/{uuid4()}",
            created_by_actor_type="user",
            created_by_actor_id=administrator.actor_id,
        )
        session.add(repository)
        session.flush()
        finding = session.get(Finding, finding_id)
        finding.lineage_kind = "repository"
        finding.repository_id = repository.id
        finding.subject_type = finding.subject_identity = None
        owner = make_member(session, administrator.organisation_id, "project_owner")
        session.flush()
    return sessions, administrator, developer, owner, project, finding_id


def grant(session, actor, user_id, project_id):
    session.add(
        ProjectMembership(
            organisation_id=actor.organisation_id,
            user_id=user_id,
            project_id=project_id,
        )
    )
    session.flush()


def test_assignments_grant_only_existing_role_operations(finding_facts):
    sessions, admin, developer, owner, project, finding = finding_facts
    with sessions() as session, session.begin():
        dev_actor = Actor("user", developer, admin.organisation_id, "developer")
        owner_actor = Actor("user", owner, admin.organisation_id, "project_owner")
        assert not any(
            project_access.finding_permissions(session, dev_actor, finding).values()
        )
        assert not any(
            project_access.finding_permissions(session, owner_actor, finding).values()
        )
        grant(session, admin, developer, project)
        grant(session, admin, owner, project)
        permissions = project_access.finding_permissions(
            session, dev_actor, finding, lock=True
        )
        assert set(permissions) == set(project_access.PERMISSIONS)
        assert all(
            permissions[key]
            for key in (
                "canTriage",
                "canAssign",
                "canRequestException",
                "canCreateRemediation",
                "canRecordFix",
                "canCancelRemediation",
            )
        )
        assert (
            not permissions["canDecideException"]
            and not permissions["canVerifyRemediation"]
        )
        assert all(
            project_access.finding_permissions(
                session, owner_actor, finding, lock=True
            ).values()
        )
        assert all(project_access.finding_permissions(session, admin, finding).values())


def test_removal_current_role_disable_and_service_identity_fail_closed(finding_facts):
    sessions, admin, developer, _, project, finding = finding_facts
    actor = Actor("user", developer, admin.organisation_id, "developer")
    with sessions() as session, session.begin():
        grant(session, admin, developer, project)
        assert project_access.finding_permissions(session, actor, finding)["canTriage"]
        membership = session.get(
            OrganisationMembership, (admin.organisation_id, developer)
        )
        membership.role = "project_owner"
        session.flush()
        assert not any(
            project_access.finding_permissions(
                session, actor, finding, lock=True
            ).values()
        )
        membership.role = "developer"
        session.get(User, developer).disabled_at = datetime.now(UTC)
        session.flush()
        assert not any(
            project_access.finding_permissions(session, actor, finding).values()
        )
        session.get(User, developer).disabled_at = None
        session.delete(
            session.get(ProjectMembership, (admin.organisation_id, developer, project))
        )
        session.flush()
        assert not any(
            project_access.finding_permissions(session, actor, finding).values()
        )
        machine = Actor(
            "service", developer, admin.organisation_id, scopes=("findings:read",)
        )
        assert not any(
            project_access.finding_permissions(session, machine, finding).values()
        )


def test_immutable_finding_and_untrusted_metadata_do_not_grant_project_access(
    finding_facts,
):
    sessions, admin, developer, _, project, _ = finding_facts
    with sessions() as session, session.begin():
        _, finding = _create_finding(session, organisation_id=admin.organisation_id)
        row = session.get(Finding, finding)
        row.metadata_snapshot = {**row.metadata_snapshot, "projectId": project}
        grant(session, admin, developer, project)
        actor = Actor("user", developer, admin.organisation_id, "developer")
        assert not any(
            project_access.finding_permissions(session, actor, finding).values()
        )
        analyst = make_member(session, admin.organisation_id, "security_analyst")
        assert all(
            project_access.finding_permissions(
                session,
                Actor("user", analyst, admin.organisation_id, "security_analyst"),
                finding,
            ).values()
        )


def test_repository_project_change_rechecks_exact_current_assignment(finding_facts):
    sessions, admin, developer, _, project, finding = finding_facts
    actor = Actor("user", developer, admin.organisation_id, "developer")
    with sessions() as session, session.begin():
        grant(session, admin, developer, project)
        assert project_access.finding_permissions(session, actor, finding)["canTriage"]
        repository = session.get(
            Repository, session.get(Finding, finding).repository_id
        )
        repository.project_id = make_project(session, admin.organisation_id)
        session.flush()
        assert not any(
            project_access.finding_permissions(session, actor, finding).values()
        )


def test_foreign_and_missing_findings_return_same_not_found(finding_facts):
    sessions, admin, _, _, _, _ = finding_facts
    with sessions() as session, session.begin():
        _, foreign = _create_finding(session)
        for finding in (foreign, str(uuid4())):
            with pytest.raises(
                project_access.AccessError, match="ACCESS_NOT_FOUND"
            ) as caught:
                project_access.finding_permissions(session, admin, finding, lock=True)
            assert caught.value.status_code == 404


def test_organisation_mutex_compiles_no_key_update_not_key_share():
    statements = []

    class Session:
        def flush(self):
            pass

        def scalar(self, statement):
            statements.append(statement)
            return SimpleNamespace(id="organisation")

    project_access.lock_organisation(Session(), "organisation")  # type: ignore[arg-type]
    sql = str(statements[0].compile(dialect=postgresql.dialect()))
    assert "FOR NO KEY UPDATE" in sql
    assert "FOR KEY SHARE" not in sql


def test_lock_is_acquired_before_finding_lookup(finding_facts, monkeypatch):
    sessions, admin, _, _, _, finding = finding_facts
    calls = []
    original = project_access.lock_organisation

    def lock(session, organisation_id):
        calls.append(("organisation", organisation_id))
        return original(session, organisation_id)

    monkeypatch.setattr(project_access, "lock_organisation", lock)
    with sessions() as session, session.begin():
        assert all(
            project_access.finding_permissions(
                session, admin, finding, lock=True
            ).values()
        )
    assert calls == [("organisation", admin.organisation_id)]


def test_finding_access_metadata_is_exact_for_human_and_scoped_service(
    client, finding_facts
):
    _, admin, _, _, _, finding = finding_facts
    headers = {"X-Repocheck-User": "local-admin"}
    response = client.get(f"/api/v1/findings/{finding}/access", headers=headers)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "schemaVersion": "finding-access-v1",
        "organisationId": admin.organisation_id,
        "findingId": finding,
        "permissions": dict.fromkeys(project_access.PERMISSIONS, True),
    }
    token = client.post(
        "/api/v1/admin/access/identities",
        headers=headers,
        json={
            "schemaVersion": "service-identity-create-v1",
            "name": "permission-metadata-reader",
            "kind": "integration",
            "scopes": ["findings:read"],
            "lifetimeDays": 1,
        },
    )
    assert token.status_code == 201
    machine = client.get(
        f"/api/v1/findings/{finding}/access",
        headers={"Authorization": "Bearer " + token.json()["token"]},
    )
    assert machine.status_code == 200
    assert machine.json()["permissions"] == dict.fromkeys(
        project_access.PERMISSIONS, False
    )
    denied = client.get(
        "/api/v1/admin/human-access",
        headers={"Authorization": "Bearer " + token.json()["token"]},
    )
    assert denied.status_code == 403
