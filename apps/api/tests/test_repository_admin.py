from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from repocheck_api.browse.repository_admin_router import repository_admin_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import RepositoryBranch, RepositoryInventoryVerifier
from sqlalchemy import select
from test_scan_v2_ingest import build_v2_ingest_fixture


def setup_repository(client, *, role="administrator"):
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    actor = Actor(
        actor_type="user",
        actor_id=str(uuid4()),
        organisation_id=fixture.organisation_id,
        role=role,
    )
    client.app.dependency_overrides[repository_admin_actor] = lambda: actor
    return fixture, actor


def branches(fixture):
    return f"/api/v1/repositories/{fixture.repository_id}/branches"


def grants(fixture):
    return f"/api/v1/admin/repositories/{fixture.repository_id}/inventory-verifiers"


def test_retained_head_and_revoked_grant_history_are_metadata_only(client):
    fixture, actor = setup_repository(client)
    response = client.get(branches(fixture))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["organisationId"] == fixture.organisation_id
    assert body["projectId"] == fixture.project_id
    head = body["items"][0]["head"]
    assert head["revisionId"] == fixture.revision_id
    assert head["commitSha"] == fixture.revision
    assert set(head) == {"revisionId", "commitSha", "objectFormat", "verifiedAt"}
    assert head["verifiedAt"].endswith("Z")
    with client.app.state.session_factory() as session:
        grant = session.scalar(
            select(RepositoryInventoryVerifier).where(
                RepositoryInventoryVerifier.repository_id == fixture.repository_id
            )
        )
        grant.revoked_at = datetime.now(UTC)
        grant.revoked_by_actor_type = actor.actor_type
        grant.revoked_by_actor_id = actor.actor_id
        session.commit()
    response = client.get(grants(fixture))
    assert response.status_code == 200
    item = response.json()["items"][0]
    assert item["revokedAt"].endswith("Z")
    assert set(item) == {
        "verifierGrantId",
        "serviceIdentityId",
        "createdAt",
        "revokedAt",
    }


def test_repository_read_and_admin_grant_permissions_remain_distinct(client):
    fixture, actor = setup_repository(client, role="viewer")
    assert client.get(branches(fixture)).status_code == 200
    denied = client.get(grants(fixture))
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "REPOSITORY_ADMIN_ACCESS_DENIED"
    for scopes, status in [((), 403), (("findings:read",), 200)]:
        service = Actor(
            actor_type="service",
            actor_id=fixture.uploader_id,
            organisation_id=actor.organisation_id,
            scopes=scopes,
        )
        client.app.dependency_overrides[repository_admin_actor] = lambda value=service: (
            value
        )
        assert client.get(branches(fixture)).status_code == status
        assert client.get(grants(fixture)).status_code == 403
    foreign = build_v2_ingest_fixture(client.app.state.session_factory)
    client.app.dependency_overrides[repository_admin_actor] = lambda: actor
    assert client.get(branches(foreign)).status_code == 404
    client.app.dependency_overrides[repository_admin_actor] = lambda: Actor(
        actor_type="user",
        actor_id=actor.actor_id,
        organisation_id=actor.organisation_id,
        role="administrator",
    )
    assert client.get(grants(foreign)).status_code == 404


def test_branch_cursor_is_bound_and_pending_head_is_explicit(client):
    fixture, actor = setup_repository(client)
    with client.app.state.session_factory() as session:
        session.add(
            RepositoryBranch(
                organisation_id=fixture.organisation_id,
                repository_id=fixture.repository_id,
                canonical_ref="refs/heads/pending",
                created_by_actor_type="user",
                created_by_actor_id=actor.actor_id,
            )
        )
        session.commit()
    first = client.get(branches(fixture), params={"limit": "1"}).json()
    cursor = first["nextCursor"]
    assert cursor
    second = client.get(branches(fixture), params={"limit": "1", "cursor": cursor})
    assert second.status_code == 200
    records = first["items"] + second.json()["items"]
    assert len({item["branchId"] for item in records}) == 2
    pending = next(item for item in records if item["headGeneration"] == 0)
    assert pending["head"] is None
    for query in [
        "limit=51",
        "limit=1&limit=1",
        "proof=secret",
        f"limit=2&cursor={cursor}",
    ]:
        response = client.get(f"{branches(fixture)}?{query}")
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "REPOSITORY_ADMIN_INVALID_REQUEST"
    with client.app.state.session_factory() as session:
        branch = session.get(RepositoryBranch, fixture.branch_id)
        branch.head_generation += 1  # No retained event exists for this generation.
        session.commit()
    response = client.get(branches(fixture))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "REPOSITORY_ADMIN_INTEGRITY_FAILED"
