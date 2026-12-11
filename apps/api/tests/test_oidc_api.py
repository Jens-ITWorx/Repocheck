from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.oidc_config import OidcConfig
from repocheck_api.identity.oidc_provider import OidcProvider
from repocheck_api.main import create_app
from repocheck_api.models import (
    BrowserSession,
    FederatedIdentity,
    Organisation,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings
from sqlalchemy import select

PUBLIC_ORIGIN = "https://web.example"
ISSUER = "https://id.example/application/o/vulnweave/"
SESSION_COOKIE = "__Host-repocheck_session"


@pytest.fixture
def oidc_client(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'oidc.db'}")
    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    org_id, foreign_id, user_id = (str(uuid.uuid4()) for _ in range(3))
    with sessions() as session, session.begin():
        session.add_all(
            [
                Organisation(id=org_id, slug="sso", name="SSO workspace"),
                Organisation(id=foreign_id, slug="foreign", name="Foreign workspace"),
                User(
                    id=user_id,
                    external_subject=f"federated:{user_id}",
                    display_name="SSO user",
                ),
            ]
        )
        session.flush()
        session.add_all(
            [
                FederatedIdentity(user_id=user_id, issuer=ISSUER, subject="subject-a"),
                OrganisationMembership(
                    organisation_id=org_id, user_id=user_id, role="administrator"
                ),
            ]
        )
    config = OidcConfig(
        public_origin=PUBLIC_ORIGIN,
        issuer=ISSUER,
        client_id="fixture-client",
        client_secret=SecretStr("fixture-client-secret"),
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="fixture-key", use="sig", alg="RS256")
    state: dict[str, Any] = {}

    def transport(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": "https://id.example/authorize",
                    "token_endpoint": "https://id.example/token",
                    "jwks_uri": "https://id.example/jwks",
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "code_challenge_methods_supported": ["S256"],
                    "response_types_supported": ["code"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        if request.url.path == "/jwks":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/token":
            body = parse_qs(request.content.decode())
            verifier = body["code_verifier"][0]
            assert (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .rstrip(b"=")
                .decode()
                == state["challenge"]
            )
            assert body["redirect_uri"] == [config.redirect_uri]
            claims = {
                "iss": ISSUER,
                "sub": state.get("subject", "subject-a"),
                "aud": config.client_id,
                "iat": int(time.time()),
                "exp": int(time.time()) + 600,
                "nonce": state["nonce"],
                "roles": state.get("roles", "Administrator"),
            }
            claims.update(state.get("claims", {}))
            token = jwt.encode(
                claims, key, algorithm="RS256", headers={"kid": "fixture-key"}
            )
            state["token"] = token
            state["exchanges"] = int(state.get("exchanges", 0)) + 1
            return httpx.Response(
                200,
                json={
                    "id_token": token,
                    "access_token": "discarded-fixture-access-token",
                    "token_type": "Bearer",
                },
            )
        raise AssertionError("unexpected provider route")

    app = create_app(
        Settings(environment="production", oidc=config),
        engine=engine,
        session_factory=sessions,
    )
    app.state.oidc_provider.close()
    provider_client = httpx.Client(transport=httpx.MockTransport(transport))
    app.state.oidc_provider = OidcProvider(config, provider_client)
    with TestClient(app, base_url=PUBLIC_ORIGIN) as client:
        yield client, sessions, state, org_id, foreign_id, user_id
    provider_client.close()
    engine.dispose()


def login(
    client: TestClient, state: dict[str, Any], *, organisation_id: str | None = None
) -> httpx.Response:
    response = client.get(
        "/api/v1/auth/login",
        params={"organisationId": organisation_id} if organisation_id else None,
        follow_redirects=False,
    )
    assert response.status_code == 302
    values = parse_qs(urlsplit(response.headers["location"]).query)
    state.update(nonce=values["nonce"][0], challenge=values["code_challenge"][0])
    return client.post(
        "/api/v1/auth/callback/authentik",
        json={"code": "fixture-authorization-code", "state": values["state"][0]},
        follow_redirects=False,
    )


def test_signed_callback_cookie_scope_and_revoked_logout(oidc_client) -> None:
    client, sessions, state, org_id, foreign_id, _ = oidc_client
    response = login(client, state)
    assert response.status_code == 302
    assert response.headers["location"] == f"{PUBLIC_ORIGIN}/"
    cookie = next(
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith(SESSION_COOKIE)
    )
    for attribute in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
        assert attribute.lower() in cookie.lower()
    assert "Domain=" not in cookie
    raw = client.cookies.get(SESSION_COOKIE)
    assert raw and len(raw) == 43
    with sessions() as session:
        persisted = session.scalar(select(BrowserSession))
        assert persisted is not None
        assert persisted.secret_hash == hashlib.sha256(raw.encode()).hexdigest()
    actor = client.get("/api/v1/me")
    assert actor.status_code == 200
    assert actor.json()["organisation_id"] == org_id
    assert client.get(f"/api/v1/organisations/{foreign_id}").status_code == 403
    assert (
        client.post(
            "/api/v1/admin/service-identities",
            json={"name": "blocked", "kind": "ci", "scopes": []},
        ).status_code
        == 403
    )
    csrf = client.get("/api/v1/auth/session").json()["csrfToken"]
    assert raw not in csrf
    created = client.post(
        "/api/v1/admin/service-identities",
        headers={"Origin": PUBLIC_ORIGIN, "X-CSRF-Token": csrf},
        json={"name": "scoped-ci", "kind": "ci", "scopes": ["findings:read"]},
    )
    assert created.status_code == 201
    machine_headers = {"Authorization": f"Bearer {created.json()['token']}"}
    machine = client.get("/api/v1/me", headers=machine_headers)
    assert machine.status_code == 200 and machine.json()["actor_type"] == "service"
    assert (
        client.get("/api/v1/auth/session", headers=machine_headers).status_code == 401
    )
    for headers in (
        {},
        {"Origin": "https://evil.example", "X-CSRF-Token": csrf},
        {"Origin": PUBLIC_ORIGIN},
        {"Origin": PUBLIC_ORIGIN, "X-CSRF-Token": "wrong"},
    ):
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 403
    logout = client.post(
        "/api/v1/auth/logout", headers={"Origin": PUBLIC_ORIGIN, "X-CSRF-Token": csrf}
    )
    assert logout.status_code == 204
    assert (
        client.get(
            "/api/v1/me", headers={"Cookie": f"{SESSION_COOKIE}={raw}"}
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/v1/me",
            headers=[
                ("Cookie", f"{SESSION_COOKIE}={raw}"),
                ("Cookie", f"{SESSION_COOKIE}={raw}"),
            ],
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/v1/me",
            headers={"Cookie": f"{SESSION_COOKIE}={raw}; unrelated=" + "x" * 8192},
        ).status_code
        == 401
    )
    with sessions() as session:
        assert session.scalar(select(BrowserSession.revoked_at)) is not None
    assert state["exchanges"] == 1


@pytest.mark.parametrize(
    "change", ["disable", "remove_membership", "remove_identity", "role_ceiling"]
)
def test_current_db_changes_immediately_deny_existing_session(
    oidc_client, change: str
) -> None:
    client, sessions, state, org_id, _, user_id = oidc_client
    state["roles"] = "ReadOnly" if change == "role_ceiling" else "Administrator"
    if change == "role_ceiling":
        with sessions() as session, session.begin():
            session.get(OrganisationMembership, (org_id, user_id)).role = "viewer"
    assert login(client, state).status_code == 302
    assert client.get("/api/v1/me").status_code == 200
    with sessions() as session, session.begin():
        if change == "disable":
            session.get(User, user_id).disabled_at = datetime.now(UTC)
        elif change == "remove_membership":
            session.delete(session.get(OrganisationMembership, (org_id, user_id)))
        elif change == "remove_identity":
            session.delete(session.scalar(select(FederatedIdentity)))
        else:
            session.get(
                OrganisationMembership, (org_id, user_id)
            ).role = "administrator"
    assert client.get("/api/v1/me").status_code == 401


def test_callback_state_is_browser_bound_one_use_and_does_not_reflect_credentials(
    oidc_client,
) -> None:
    client, _, state, _, _, _ = oidc_client
    first = client.get("/api/v1/auth/login", follow_redirects=False)
    values = parse_qs(urlsplit(first.headers["location"]).query)
    state.update(nonce=values["nonce"][0], challenge=values["code_challenge"][0])
    binding = client.cookies.get("__Host-repocheck_oidc")
    client.cookies.clear()
    body = {"code": "fixture-authorization-code", "state": values["state"][0]}
    unbound = client.post(
        "/api/v1/auth/callback/authentik", json=body, follow_redirects=False
    )
    assert unbound.status_code in {400, 401}
    assert "exchanges" not in state
    client.cookies.set("__Host-repocheck_oidc", binding, domain="web.example", path="/")
    valid = client.post(
        "/api/v1/auth/callback/authentik", json=body, follow_redirects=False
    )
    assert valid.status_code == 302
    client.cookies.set("__Host-repocheck_oidc", binding, domain="web.example", path="/")
    replay = client.post(
        "/api/v1/auth/callback/authentik", json=body, follow_redirects=False
    )
    assert replay.status_code in {400, 401}
    assert state["exchanges"] == 1
    assert body["code"] not in replay.text and body["state"] not in replay.text


def test_no_email_link_no_first_membership_and_no_machine_fallback(oidc_client) -> None:
    client, sessions, state, org_id, foreign_id, user_id = oidc_client
    state["subject"] = "unknown-subject"
    state["claims"] = {"email": "same@example.invalid"}
    with sessions() as session, session.begin():
        session.get(User, user_id).email = "same@example.invalid"
    assert login(client, state).status_code in {401, 403}
    state["subject"] = "subject-a"
    with sessions() as session, session.begin():
        session.add(
            OrganisationMembership(
                user_id=user_id, organisation_id=foreign_id, role="viewer"
            )
        )
    assert login(client, state).status_code in {401, 403}
    assert login(client, state, organisation_id=org_id).status_code == 302
    assert (
        client.get(
            "/api/v1/me",
            headers={
                "Authorization": "Bearer invalid",
                "X-Authentik-Username": "administrator",
            },
        ).status_code
        == 401
    )
    raw = client.cookies.get(SESSION_COOKIE)
    assert (
        client.get(
            "/api/v1/me",
            headers={"Cookie": f"{SESSION_COOKIE}={raw}; {SESSION_COOKIE}={raw}"},
        ).status_code
        == 401
    )
