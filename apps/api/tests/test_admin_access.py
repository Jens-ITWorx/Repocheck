from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import Actor
from repocheck_api.models import ApiToken, AuditEvent, ServiceIdentity
from sqlalchemy import select
from test_identity import ADMIN_HEADERS

ACCESS = "/api/v1/admin/access"


def _create(client: TestClient, **changes: object):
    body: dict[str, object] = {
        "schemaVersion": "service-identity-create-v1",
        "name": "release-pipeline",
        "kind": "ci",
        "scopes": ["scans:ingest", "policy:evaluate"],
        "lifetimeDays": 90,
    }
    body.update(changes)
    return client.post(f"{ACCESS}/identities", headers=ADMIN_HEADERS, json=body)


def _me(client: TestClient, token: str) -> int:
    return client.get(
        "/api/v1/me", headers={"Authorization": f"Bearer {token}"}
    ).status_code


def test_create_lists_and_issues_a_working_token_shown_once(
    client: TestClient,
) -> None:
    created = _create(client)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["token"].startswith("vw_") and body["scopes"] == [
        "policy:evaluate",
        "scans:ingest",
    ]
    expiry = datetime.fromisoformat(body["tokenExpiresAt"].replace("Z", "+00:00"))
    assert timedelta(days=89) < expiry - datetime.now(UTC) <= timedelta(days=90)
    assert _me(client, body["token"]) == 200

    overview = client.get(ACCESS, headers=ADMIN_HEADERS)
    assert overview.status_code == 200
    data = overview.json()
    assert {item["scope"] for item in data["scopes"]} >= {"agent:read", "findings:read"}
    [listed] = [
        item for item in data["identities"] if item["name"] == "release-pipeline"
    ]
    assert listed["activeTokens"] == 1 and listed["revokedAt"] is None
    assert listed["rotationScopes"] == body["scopes"]
    assert listed["lastUsedAt"] is not None
    # The token itself is never listed again.
    assert body["token"] not in overview.text
    exact = client.get(
        f"{ACCESS}/identities/{body['identityId']}", headers=ADMIN_HEADERS
    )
    assert exact.status_code == 200 and exact.headers["cache-control"] == "no-store"
    assert exact.json()["identities"] == [listed]
    assert "nextCursor" not in exact.json()
    assert body["token"] not in exact.text
    assert client.get(f"{ACCESS}/identities/{body['identityId']}").status_code == 401
    assert (
        client.get(
            f"{ACCESS}/identities/{body['identityId']}",
            headers={"Authorization": f"Bearer {body['token']}"},
        ).status_code
        == 403
    )


def test_scopes_are_catalogued_and_limited_per_kind(client: TestClient) -> None:
    unknown = _create(client, scopes=["root:all"])
    assert unknown.json()["error"]["code"] == "ACCESS_INVALID_REQUEST"
    widened = _create(client, kind="agent", scopes=["agent:read", "scans:ingest"])
    assert widened.status_code == 400
    assert widened.json()["error"]["code"] == "ACCESS_SCOPE_NOT_ALLOWED"
    for lifetime in (0, 366, "30"):
        assert _create(client, lifetimeDays=lifetime).status_code == 400
    assert _create(client, scopes=[]).status_code == 400
    assert _create(client, extra=True).status_code == 400
    assert _create(client).status_code == 201
    duplicate = _create(client)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "ACCESS_NAME_EXISTS"


def test_token_history_is_bounded_exact_and_contains_only_metadata(
    client: TestClient,
) -> None:
    from repocheck_api.identity.admin_router import admin_actor

    original = _create(client).json()
    other = _create(client, name="another-identity").json()
    identity = f"{ACCESS}/identities/{original['identityId']}"
    history = identity + "/tokens"
    assert _me(client, original["token"]) == 200
    rotated = client.post(
        identity + "/rotate",
        headers=ADMIN_HEADERS,
        json={
            "schemaVersion": "service-identity-rotate-v1",
            "lifetimeDays": None,
        },
    )
    assert rotated.status_code == 200, rotated.text
    current = rotated.json()
    response = client.get(history, headers=ADMIN_HEADERS, params={"limit": 1})
    assert (
        response.status_code == 200 and response.headers["cache-control"] == "no-store"
    )
    first = response.json()
    assert first["schemaVersion"] == "service-token-history-v1"
    assert first["identityId"] == original["identityId"] and first["nextCursor"]
    assert first["items"][0]["state"] == "active"
    params = {"limit": 1, "cursor": first["nextCursor"]}
    response = client.get(history, headers=ADMIN_HEADERS, params=params)
    assert response.status_code == 200
    second = response.json()
    [retired] = second["items"]
    assert retired["state"] == "expired" and retired["lastUsedAt"] is not None
    assert set(retired) == {"tokenId", "issuedAt", "expiresAt", "lastUsedAt", "state"}
    assert second["nextCursor"] is None
    assert (
        original["token"] not in response.text and current["token"] not in response.text
    )
    assert (
        client.get(
            f"{ACCESS}/identities/{other['identityId']}/tokens",
            headers=ADMIN_HEADERS,
            params=params,
        ).status_code
        == 400
    )
    assert (
        client.get(
            history, headers={"Authorization": f"Bearer {current['token']}"}
        ).status_code
        == 403
    )
    assert client.get(history + "?limit=101", headers=ADMIN_HEADERS).status_code == 400
    revoked = client.post(
        identity + "/revoke",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-revoke-v1"},
    )
    assert revoked.status_code == 200
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session, session.begin():
        events = dict(
            session.execute(
                select(AuditEvent.action, AuditEvent.id).where(
                    AuditEvent.target_id == original["identityId"]
                )
            ).all()
        )
        legacy_id = str(uuid4())
        session.add(
            AuditEvent(
                id=legacy_id,
                organisation_id=first["organisationId"],
                actor_type="user",
                action="service_identity.created",
                target_type="service_identity",
                target_id=original["identityId"],
                payload={"kind": "ci"},
            )
        )
    creation = identity + "/token-issuance/" + events["service_identity.created"]
    rotation = identity + "/token-issuance/" + events["service_identity.rotated"]
    disabled = client.get(history, headers=ADMIN_HEADERS).json()
    assert [row["state"] for row in disabled["items"]] == [
        "identity_revoked",
        "identity_revoked",
    ]
    for path, expected in (
        (creation, disabled["items"][1]),
        (rotation, disabled["items"][0]),
    ):
        response = client.get(path, headers=ADMIN_HEADERS)
        assert (
            response.status_code == 200
            and response.headers["cache-control"] == "no-store"
        )
        data = response.json()
        assert data["schemaVersion"] == "service-token-issuance-v1"
        assert data["eventId"] == path.rsplit("/", 1)[-1]
        assert data["item"] == expected
        assert set(data) == {
            "schemaVersion",
            "organisationId",
            "identityId",
            "eventId",
            "action",
            "requestId",
            "assessedAt",
            "item",
        }
        assert (
            original["token"] not in response.text
            and current["token"] not in response.text
        )
    assert (
        client.get(
            identity + "/token-issuance/" + legacy_id, headers=ADMIN_HEADERS
        ).json()["item"]
        is None
    )
    assert (
        client.get(
            identity + "/token-issuance/" + events["service_identity.revoked"],
            headers=ADMIN_HEADERS,
        ).status_code
        == 404
    )
    assert (
        client.get(
            creation.replace(original["identityId"], other["identityId"]),
            headers=ADMIN_HEADERS,
        ).status_code
        == 404
    )
    assert client.get(creation + "?unused=1", headers=ADMIN_HEADERS).status_code == 400
    try:
        client.app.dependency_overrides[admin_actor] = lambda: Actor(
            "user", str(uuid4()), str(uuid4()), "administrator"
        )
        assert client.get(history).status_code == 404
        assert client.get(creation).status_code == 404
    finally:
        client.app.dependency_overrides.pop(admin_actor, None)


def test_access_pagination_passes_old_limit_and_rejects_foreign_cursor(client):
    from repocheck_api.identity.admin_router import admin_actor

    org = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()["organisation_id"]
    ids = [str(uuid4()) for _ in range(201)]
    created = datetime.now(UTC) - timedelta(minutes=2)
    with client.app.state.session_factory() as session, session.begin():
        session.add_all(
            ServiceIdentity(
                id=identity,
                organisation_id=org,
                kind="integration",
                name=f"pagination-fixture-{index}",
                created_at=created,
            )
            for index, identity in enumerate(ids)
        )
    old = client.get(ACCESS, headers=ADMIN_HEADERS).json()
    assert old["truncated"] and len(old["identities"]) == 200
    assert "nextCursor" not in old
    endpoint = f"{ACCESS}/identities/{max(ids)}"
    selected = client.get(endpoint, headers=ADMIN_HEADERS)
    assert selected.status_code == 200
    assert [item["identityId"] for item in selected.json()["identities"]] == [max(ids)]
    assert client.get(endpoint + "?limit=1", headers=ADMIN_HEADERS).status_code == 400
    items: list[str] = []
    cursor = None
    for _ in range(3):
        params = {"limit": 100}
        if cursor is not None:
            params["cursor"] = cursor
        response = client.get(ACCESS, headers=ADMIN_HEADERS, params=params)
        assert response.status_code == 200, response.text
        page = response.json()
        items.extend(item["identityId"] for item in page["identities"])
        cursor = page["nextCursor"]
        if len(items) == 100:
            first_cursor = cursor
            assert first_cursor
            new = _create(client, name="after-first-page")
            assert new.status_code == 201
    assert items == sorted(ids, reverse=True)
    assert cursor is None
    for query in ("?limit=101", "?limit=2&limit=3", "?cursor=bad", "?other=yes"):
        assert client.get(ACCESS + query, headers=ADMIN_HEADERS).status_code == 400
    try:
        client.app.dependency_overrides[admin_actor] = lambda: Actor(
            "user", str(uuid4()), str(uuid4()), "administrator"
        )
        assert (
            client.get(
                ACCESS,
                headers=ADMIN_HEADERS,
                params={"limit": 100, "cursor": first_cursor},
            ).status_code
            == 400
        )
        for path in (endpoint, f"{ACCESS}/identities/{uuid4()}"):
            missing = client.get(path, headers=ADMIN_HEADERS)
            assert missing.status_code == 404
            assert missing.json()["error"]["code"] == "ACCESS_NOT_FOUND"
    finally:
        client.app.dependency_overrides.pop(admin_actor, None)


def test_rotation_expires_old_tokens_and_revocation_stops_all(
    client: TestClient,
) -> None:
    first = _create(client, lifetimeDays=None).json()
    assert first["tokenExpiresAt"] is None
    identity = first["identityId"]
    rotated = client.post(
        f"{ACCESS}/identities/{identity}/rotate",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-rotate-v1", "lifetimeDays": 7},
    )
    assert rotated.status_code == 200, rotated.text
    second = rotated.json()
    assert second["token"] != first["token"] and second["scopes"] == first["scopes"]
    assert _me(client, first["token"]) == 401
    assert _me(client, second["token"]) == 200

    revoked = client.post(
        f"{ACCESS}/identities/{identity}/revoke",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-revoke-v1"},
    )
    assert revoked.status_code == 200 and revoked.json()["revokedAt"]
    assert _me(client, second["token"]) == 401
    [listed] = [
        item
        for item in client.get(ACCESS, headers=ADMIN_HEADERS).json()["identities"]
        if item["identityId"] == identity
    ]
    assert listed["rotationScopes"] == []
    again = client.post(
        f"{ACCESS}/identities/{identity}/rotate",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-rotate-v1"},
    )
    assert again.json()["error"]["code"] == "ACCESS_REVOKED"

    app = client.app
    assert isinstance(app, FastAPI)
    with app.state.session_factory() as session:
        actions = sorted(
            session.scalars(
                select(AuditEvent.action).where(AuditEvent.target_id == identity)
            )
        )
        tokens = session.scalars(
            select(ApiToken).where(ApiToken.service_identity_id == identity)
        ).all()
    assert actions == [
        "service_identity.created",
        "service_identity.revoked",
        "service_identity.rotated",
    ]
    assert len(tokens) == 2
    # Only hashes are stored.
    assert all(first["token"] != token.token_hash for token in tokens)


@pytest.mark.parametrize("prior_token_state", ["live", "expired", "expired-tie"])
def test_rotation_does_not_restore_historical_scopes(
    client: TestClient, prior_token_state: str
) -> None:
    first = _create(client, kind="agent", scopes=["agent:read"]).json()
    identity = first["identityId"]
    now = datetime.now(UTC)
    app = client.app
    assert isinstance(app, FastAPI)
    with app.state.session_factory() as session:
        current = session.scalars(
            select(ApiToken).where(ApiToken.service_identity_id == identity)
        ).one()
        current.created_at = now - timedelta(days=2)
        if prior_token_state != "live":
            current.expires_at = now - timedelta(days=1)
        historical_issuance = (
            current.created_at
            if prior_token_state == "expired-tie"
            else now - timedelta(days=4)
        )
        session.add(
            ApiToken(
                service_identity_id=identity,
                token_hash="a" * 64,
                scopes=["agent:read", "agent:remediate"],
                created_at=historical_issuance,
                expires_at=now - timedelta(days=1),
            )
        )
        session.commit()

    [listed] = [
        item
        for item in client.get(ACCESS, headers=ADMIN_HEADERS).json()["identities"]
        if item["identityId"] == identity
    ]
    assert listed["scopes"] == (["agent:read"] if prior_token_state == "live" else [])
    assert listed["rotationScopes"] == ["agent:read"]
    rotated = client.post(
        f"{ACCESS}/identities/{identity}/rotate",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-rotate-v1"},
    )
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["scopes"] == ["agent:read"]
    assert _me(client, first["token"]) == 401
    assert _me(client, rotated.json()["token"]) == 200


def test_only_administrators_and_clean_errors(client: TestClient) -> None:
    from repocheck_api.identity.admin_router import admin_actor

    app = client.app
    assert isinstance(app, FastAPI)
    assert client.get(ACCESS).status_code == 401
    token = _create(client, kind="integration", scopes=["findings:read"]).json()[
        "token"
    ]
    service = client.get(ACCESS, headers={"Authorization": f"Bearer {token}"})
    assert service.status_code == 403
    assert service.json()["error"]["code"] == "ACCESS_DENIED"
    missing = client.post(
        f"{ACCESS}/identities/00000000-0000-4000-8000-000000000000/revoke",
        headers=ADMIN_HEADERS,
        json={"schemaVersion": "service-identity-revoke-v1"},
    )
    assert missing.json()["error"]["code"] == "ACCESS_NOT_FOUND"
    assert (
        client.post(
            f"{ACCESS}/identities/not-a-uuid/revoke",
            headers=ADMIN_HEADERS,
            json={"schemaVersion": "service-identity-revoke-v1"},
        ).status_code
        == 400
    )
    assert client.delete(ACCESS, headers=ADMIN_HEADERS).json()["error"]["code"] == (
        "ACCESS_METHOD_NOT_ALLOWED"
    )
    app.dependency_overrides[admin_actor] = lambda: Actor(
        "user", "u", "o", "security_analyst"
    )
    try:
        # Even past the dependency, the service refuses a non-administrator.
        assert client.get(ACCESS).json()["error"]["code"] == "ACCESS_DENIED"
    finally:
        app.dependency_overrides.clear()


def test_platform_overview_reports_switches_never_secrets(client: TestClient) -> None:
    response = client.get("/api/v1/admin/platform", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    data = response.json()
    switches = {item["environmentVariable"]: item for item in data["switches"]}
    assert switches["REPOCHECK_LESSON_CONTEXT"]["enabled"] is True
    assert switches["REPOCHECK_GITEA_INTEGRATION"]["enabled"] is False
    assert set(data["integrations"]) >= {"giteaWebhookSecretConfigured"}
    assert all(type(value) is bool for value in data["integrations"].values())
    assert data["authentication"] == "token"
