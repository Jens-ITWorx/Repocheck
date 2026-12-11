from __future__ import annotations

import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import ApiToken, AuditEvent
from sqlalchemy import select

ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}


def test_identity_requires_authentication(client: TestClient) -> None:
    response = client.get("/api/v1/me")
    assert response.status_code == 401


def test_local_admin_bootstraps_in_development(client: TestClient) -> None:
    response = client.get("/api/v1/me", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["actor_type"] == "user"
    assert body["role"] == "administrator"
    assert body["organisation_id"]


def test_development_header_is_disabled_in_production(
    production_client: TestClient,
) -> None:
    response = production_client.get("/api/v1/me", headers=ADMIN_HEADERS)
    assert response.status_code == 401


def test_organisation_scope_is_server_enforced(client: TestClient) -> None:
    actor = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    own = client.get(
        f"/api/v1/organisations/{actor['organisation_id']}",
        headers=ADMIN_HEADERS,
    )
    assert own.status_code == 200
    assert own.json()["slug"] == "local"

    foreign = client.get(
        f"/api/v1/organisations/{uuid.uuid4()}",
        headers=ADMIN_HEADERS,
    )
    assert foreign.status_code == 403


def test_service_token_is_returned_once_and_only_hash_is_stored(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={
            "name": "ci",
            "kind": "ci",
            "scopes": ["scans:ingest", "findings:read"],
        },
    )
    assert response.status_code == 201
    created = response.json()
    token = created["token"]
    assert token.startswith("vw_")

    application = client.app
    assert isinstance(application, FastAPI)
    with application.state.session_factory() as session:
        persisted = session.scalar(
            select(ApiToken).where(ApiToken.service_identity_id == created["id"])
        )
        assert persisted is not None
        assert persisted.token_hash == hash_service_token(token)
        assert token not in persisted.token_hash

        audit = session.scalar(
            select(AuditEvent).where(
                AuditEvent.target_id == created["id"],
                AuditEvent.action == "service_identity.created",
            )
        )
        assert audit is not None

    authenticated = client.get(
        "/api/v1/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert authenticated.status_code == 200
    actor = authenticated.json()
    assert actor["actor_type"] == "service"
    assert actor["organisation_id"] == created["organisation_id"]
    assert sorted(actor["scopes"]) == ["findings:read", "scans:ingest"]

    denied = client.post(
        "/api/v1/admin/service-identities",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "forbidden", "kind": "ci", "scopes": []},
    )
    assert denied.status_code == 403


def test_duplicate_service_identity_name_conflicts(client: TestClient) -> None:
    payload = {"name": "collector-a", "kind": "collector", "scopes": []}
    first = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json=payload,
    )
    second = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json=payload,
    )
    assert first.status_code == 201
    assert second.status_code == 409


def test_legacy_identity_route_refuses_scopes_outside_the_catalogue(
    client: TestClient,
) -> None:
    for scopes in (["scans:ingest", "scans:admin"], ["*"], ["Scans:Ingest"]):
        response = client.post(
            "/api/v1/admin/service-identities",
            headers=ADMIN_HEADERS,
            json={
                "name": f"typo-{len(scopes)}-{scopes[-1]}",
                "kind": "ci",
                "scopes": scopes,
            },
        )
        assert response.status_code == 400
        assert response.json()["detail"] == "Unknown scope"

    # Existing automation may still combine catalogued scopes across kinds.
    combined = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={
            "name": "provisioner",
            "kind": "ci",
            "scopes": ["inventory:write", "scan-profiles:write"],
        },
    )
    assert combined.status_code == 201
    assert combined.json()["scopes"] == ["inventory:write", "scan-profiles:write"]
