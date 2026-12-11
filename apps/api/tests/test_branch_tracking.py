from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Organisation,
    RepositoryBranch,
    ServiceIdentity,
)
from repocheck_api.scan_provenance.service import (
    ProvenanceError,
    add_inventory_verifier,
    create_project,
    create_repository,
    create_repository_branch,
    set_repository_branch_tracking,
)
from sqlalchemy import func, select

_ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}


def _service_token(client: TestClient, name: str, scopes: list[str]) -> str:
    response = client.post(
        "/api/v1/admin/service-identities",
        headers=_ADMIN_HEADERS,
        json={"name": name, "kind": "integration", "scopes": scopes},
    )
    assert response.status_code == 201
    return response.json()["token"]


def _actor(identity_id: str, organisation_id: str) -> Actor:
    return Actor(
        actor_type="service",
        actor_id=identity_id,
        organisation_id=organisation_id,
        scopes=("inventory:write",),
    )


def test_branch_tracking_is_explicit_audited_and_idempotent() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=str(uuid4()),
                slug=f"tracking-{uuid4().hex}",
                name="tracking",
                mode="real",
            )
            identity = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="inventory-verifier",
                kind="integration",
            )
            session.add_all((organisation, identity))
            session.flush()
            actor = _actor(identity.id, organisation.id)
            project = create_project(session, actor, slug="tracking", name="Tracking")
            repository = create_repository(
                session,
                actor,
                project_id=project.id,
                canonical_key="example/tracking",
            )
            add_inventory_verifier(
                session,
                Actor(
                    actor_type="user",
                    actor_id=str(uuid4()),
                    organisation_id=organisation.id,
                    role="administrator",
                ),
                repository_id=repository.id,
                service_identity_id=identity.id,
            )
            branch = create_repository_branch(
                session,
                actor,
                repository_id=repository.id,
                canonical_ref="refs/heads/feature",
            )

            assert branch.is_tracked is False
            initial_generation = branch.head_generation
            set_repository_branch_tracking(
                session,
                actor,
                repository_id=repository.id,
                branch_id=branch.id,
                is_tracked=True,
            )
            set_repository_branch_tracking(
                session,
                actor,
                repository_id=repository.id,
                branch_id=branch.id,
                is_tracked=True,
            )
            changed = session.get(RepositoryBranch, branch.id)
            assert changed is not None
            assert changed.is_tracked is True
            assert changed.head_generation == initial_generation
            session.flush()
            assert (
                session.scalar(
                    select(func.count(AuditEvent.id)).where(
                        AuditEvent.organisation_id == organisation.id,
                        AuditEvent.action
                        == "provenance.repository_branch.tracking_changed",
                    )
                )
                == 1
            )

            set_repository_branch_tracking(
                session,
                actor,
                repository_id=repository.id,
                branch_id=branch.id,
                is_tracked=False,
            )
            assert changed.is_tracked is False
            session.flush()
            assert (
                session.scalar(
                    select(func.count(AuditEvent.id)).where(
                        AuditEvent.organisation_id == organisation.id,
                        AuditEvent.action
                        == "provenance.repository_branch.tracking_changed",
                    )
                )
                == 2
            )
            session.rollback()
    finally:
        engine.dispose()


def test_tracking_rejects_foreign_or_missing_branch_without_leaking_scope() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=str(uuid4()),
                slug=f"tracking-{uuid4().hex}",
                name="tracking",
                mode="real",
            )
            identity = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="inventory-verifier",
                kind="integration",
            )
            session.add_all((organisation, identity))
            session.flush()
            actor = _actor(identity.id, organisation.id)
            with pytest.raises(ProvenanceError) as error:
                set_repository_branch_tracking(
                    session,
                    actor,
                    repository_id=str(uuid4()),
                    branch_id=str(uuid4()),
                    is_tracked=True,
                )
            assert error.value.status_code == 404
            assert (
                error.value.message == "The requested provenance record was not found."
            )
    finally:
        engine.dispose()


def test_tracking_route_requires_inventory_scope_and_strict_boolean(
    client: TestClient,
) -> None:
    inventory_token = _service_token(client, "branch-tracker", ["inventory:write"])
    uploader_token = _service_token(client, "scan-uploader", ["scans:ingest"])
    inventory_headers = {"Authorization": f"Bearer {inventory_token}"}

    project = client.post(
        "/api/v2/projects",
        headers=inventory_headers,
        json={"slug": "tracked-project", "name": "Tracked project"},
    )
    assert project.status_code == 201
    repository = client.post(
        "/api/v2/repositories",
        headers=inventory_headers,
        json={
            "projectId": project.json()["projectId"],
            "canonicalKey": "example/tracked-project",
        },
    )
    assert repository.status_code == 201
    actor = client.get("/api/v1/me", headers=inventory_headers).json()
    verifiers = (
        f"/api/v2/repositories/{repository.json()['repositoryId']}/inventory-verifiers"
    )
    # A service cannot make itself the verifier; an administrator grants it.
    self_grant = client.post(
        verifiers,
        headers=inventory_headers,
        json={"serviceIdentityId": actor["actor_id"]},
    )
    assert self_grant.status_code == 403
    assert self_grant.json()["error"]["code"] == "PROVENANCE_SELF_GRANT"
    grant = client.post(
        verifiers,
        headers=_ADMIN_HEADERS,
        json={"serviceIdentityId": actor["actor_id"]},
    )
    assert grant.status_code == 201
    branch = client.post(
        f"/api/v2/repositories/{repository.json()['repositoryId']}/branches",
        headers=inventory_headers,
        json={"canonicalRef": "refs/heads/main"},
    )
    assert branch.status_code == 201
    assert branch.json()["isTracked"] is False
    path = (
        f"/api/v2/repositories/{repository.json()['repositoryId']}/branches/"
        f"{branch.json()['branchId']}/tracking"
    )

    denied = client.post(
        path,
        headers={"Authorization": f"Bearer {uploader_token}"},
        json={"isTracked": True},
    )
    malformed = client.post(
        path,
        headers=inventory_headers,
        json={"isTracked": "true"},
    )
    assert denied.status_code == 403
    assert malformed.status_code == 422
    assert '"true"' not in malformed.text

    enabled = client.post(path, headers=inventory_headers, json={"isTracked": True})
    replay = client.post(path, headers=inventory_headers, json={"isTracked": True})
    assert enabled.status_code == replay.status_code == 200
    assert enabled.json()["isTracked"] is True
    assert replay.json()["isTracked"] is True
