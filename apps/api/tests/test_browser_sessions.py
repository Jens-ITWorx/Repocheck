from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.identity.browser_sessions import (
    BINDING_COOKIE,
    SESSION_COOKIE,
    csrf_token,
    hash_session_secret,
    issue_browser_session,
    provider_role_allows,
    resolve_browser_actor,
    revoke_browser_session,
    valid_cookie_secret,
)
from repocheck_api.identity.oidc_config import OidcConfig
from repocheck_api.identity.oidc_router import SsoApiError, _store_login_transaction
from repocheck_api.models import (
    BrowserSession,
    FederatedIdentity,
    OidcLoginTransaction,
    Organisation,
    OrganisationMembership,
    User,
)
from sqlalchemy import func, select

ISSUER = "https://auth.example.test/application/o/vulnweave/"
CONFIG = OidcConfig(
    public_origin="https://vulnweave.example.test",
    issuer=ISSUER,
    client_id="vulnweave-test-client",
    client_secret=SecretStr("test-client-secret"),
)


def _sessions(client: TestClient) -> Any:
    return cast(Any, client.app).state.session_factory


def _identity(client: TestClient, role: str = "viewer") -> tuple[str, str, str]:
    with _sessions(client)() as session, session.begin():
        organisation = session.scalar(
            select(Organisation).where(Organisation.slug == "local")
        )
        assert organisation is not None
        user = User(
            external_subject=f"federated:{uuid.uuid4()}",
            display_name="Federated Test User",
        )
        session.add(user)
        session.flush()
        federated = FederatedIdentity(
            user_id=user.id,
            issuer=ISSUER,
            subject=f"subject-{uuid.uuid4()}",
        )
        membership = OrganisationMembership(
            organisation_id=organisation.id,
            user_id=user.id,
            role=role,
        )
        session.add_all([federated, membership])
        session.flush()
        return user.id, federated.id, organisation.id


def _issue(
    client: TestClient,
    *,
    role: str = "viewer",
    provider_role: str = "Administrator",
    now: datetime | None = None,
    token_expires_at: datetime | None = None,
) -> tuple[str, str, str, str]:
    actor_id, federated_id, organisation_id = _identity(client, role)
    current_time = now or datetime.now(UTC)
    with _sessions(client)() as session, session.begin():
        user = session.get(User, actor_id)
        federated = session.get(FederatedIdentity, federated_id)
        assert user is not None and federated is not None
        raw_cookie, stored = issue_browser_session(
            session,
            user=user,
            federated_identity=federated,
            organisation_id=organisation_id,
            provider_role=provider_role,
            token_expires_at=token_expires_at or current_time + timedelta(hours=1),
            config=CONFIG,
            now=current_time,
        )
        session_id = stored.id
    return actor_id, organisation_id, raw_cookie, session_id


def test_session_cookie_is_opaque_hash_only_and_expires_by_provider_or_app_limit(
    client: TestClient,
) -> None:
    now = datetime(2026, 10, 9, 12, tzinfo=UTC)
    actor_id, organisation_id, raw_cookie, session_id = _issue(
        client,
        now=now,
        token_expires_at=now + timedelta(minutes=9),
    )
    assert len(raw_cookie) == 43
    assert valid_cookie_secret(raw_cookie)
    assert not valid_cookie_secret("not-a-session-cookie")
    assert hash_session_secret(raw_cookie) != raw_cookie
    assert re.fullmatch(r"[0-9a-f]{64}", hash_session_secret(raw_cookie))
    assert SESSION_COOKIE == "__Host-repocheck_session"
    assert BINDING_COOKIE == "__Host-repocheck_oidc"
    assert (
        csrf_token(raw_cookie)
        == hashlib.sha256(f"csrf:{raw_cookie}".encode()).hexdigest()
    )

    with _sessions(client)() as session:
        stored = session.get(BrowserSession, session_id)
        assert stored is not None
        assert raw_cookie not in stored.secret_hash
        assert stored.secret_hash == hash_session_secret(raw_cookie)
        stored_expiry = stored.expires_at
        if stored_expiry.tzinfo is None:
            stored_expiry = stored_expiry.replace(tzinfo=UTC)
        assert stored_expiry == now + timedelta(minutes=9)
        actor = resolve_browser_actor(
            session, raw_cookie, CONFIG, now=now + timedelta(minutes=8)
        )
        assert actor is not None
        assert (actor.actor_id, actor.organisation_id, actor.role) == (
            actor_id,
            organisation_id,
            "viewer",
        )
        assert (
            resolve_browser_actor(
                session, raw_cookie, CONFIG, now=now + timedelta(minutes=9)
            )
            is None
        )
        assert resolve_browser_actor(session, None, CONFIG, now=now) is None


def test_application_session_expiry_is_capped_by_configured_maximum(
    client: TestClient,
) -> None:
    now = datetime.now(UTC)
    _, _, raw_cookie, session_id = _issue(
        client, now=now, token_expires_at=now + timedelta(days=1)
    )
    with _sessions(client)() as session:
        stored = session.get(BrowserSession, session_id)
        assert stored is not None
        stored_expiry = stored.expires_at
        if stored_expiry.tzinfo is None:
            stored_expiry = stored_expiry.replace(tzinfo=UTC)
        assert stored_expiry == now + timedelta(seconds=CONFIG.session_seconds)
        assert (
            resolve_browser_actor(session, raw_cookie, CONFIG, now=stored.expires_at)
            is None
        )


@pytest.mark.parametrize(
    ("provider_role", "membership_role", "allowed"),
    [
        ("Administrator", "administrator", True),
        ("Administrator", "project_owner", True),
        ("SupportAgent", "project_owner", True),
        ("SupportAgent", "administrator", False),
        ("ReadOnly", "viewer", True),
        ("ReadOnly", "developer", False),
    ],
)
def test_provider_role_is_only_a_ceiling_on_current_membership(
    client: TestClient,
    provider_role: str,
    membership_role: str,
    allowed: bool,
) -> None:
    assert provider_role_allows(provider_role, membership_role) is allowed
    if not allowed:
        actor_id, federated_id, organisation_id = _identity(client, membership_role)
        with _sessions(client)() as session, session.begin():
            user = session.get(User, actor_id)
            federated = session.get(FederatedIdentity, federated_id)
            assert user is not None and federated is not None
            with pytest.raises(ValueError):
                issue_browser_session(
                    session,
                    user=user,
                    federated_identity=federated,
                    organisation_id=organisation_id,
                    provider_role=provider_role,
                    token_expires_at=datetime.now(UTC) + timedelta(hours=1),
                    config=CONFIG,
                )


def test_current_role_removal_user_disable_and_identity_issuer_mismatch_deny(
    client: TestClient,
) -> None:
    actor_id, organisation_id, raw_cookie, _ = _issue(
        client, role="viewer", provider_role="ReadOnly"
    )
    with _sessions(client)() as session, session.begin():
        membership = session.get(OrganisationMembership, (organisation_id, actor_id))
        assert membership is not None
        membership.role = "administrator"
    with _sessions(client)() as session:
        assert resolve_browser_actor(session, raw_cookie, CONFIG) is None

    with _sessions(client)() as session, session.begin():
        user = session.get(User, actor_id)
        membership = session.get(OrganisationMembership, (organisation_id, actor_id))
        assert user is not None and membership is not None
        membership.role = "viewer"
        user.disabled_at = datetime.now(UTC)
    with _sessions(client)() as session:
        assert resolve_browser_actor(session, raw_cookie, CONFIG) is None

    with _sessions(client)() as session, session.begin():
        user = session.get(User, actor_id)
        assert user is not None
        user.disabled_at = None
        federated = session.scalar(
            select(FederatedIdentity).where(FederatedIdentity.user_id == actor_id)
        )
        assert federated is not None
        federated.issuer = "https://different.example.test/"
    with _sessions(client)() as session:
        assert resolve_browser_actor(session, raw_cookie, CONFIG) is None

    with _sessions(client)() as session, session.begin():
        federated = session.scalar(
            select(FederatedIdentity).where(FederatedIdentity.user_id == actor_id)
        )
        membership = session.get(OrganisationMembership, (organisation_id, actor_id))
        assert federated is not None and membership is not None
        federated.issuer = ISSUER
        session.delete(membership)
    with _sessions(client)() as session:
        assert resolve_browser_actor(session, raw_cookie, CONFIG) is None


def test_revoke_is_server_side_and_idempotent(client: TestClient) -> None:
    actor_id, organisation_id, raw_cookie, _ = _issue(client)
    with _sessions(client)() as session, session.begin():
        assert revoke_browser_session(session, raw_cookie)
    with _sessions(client)() as session:
        assert resolve_browser_actor(session, raw_cookie, CONFIG) is None
    with _sessions(client)() as session, session.begin():
        assert not revoke_browser_session(session, raw_cookie)


def _record_login_start(
    session: Any,
    *,
    now: datetime,
    expires_at: datetime,
) -> str:
    state = secrets.token_urlsafe(32)
    _store_login_transaction(
        session,
        state=state,
        binding=secrets.token_urlsafe(32),
        nonce=secrets.token_urlsafe(32),
        verifier=secrets.token_urlsafe(32),
        organisation_id=None,
        now=now,
        expires_at=expires_at,
    )
    return state


def test_global_login_admission_limit_counts_consumed_starts_and_blocks_new_bindings(
    client: TestClient,
) -> None:
    now = datetime(2026, 10, 9, 12, tzinfo=UTC)
    states: list[str] = []
    with _sessions(client)() as session, session.begin():
        for _ in range(30):
            states.append(
                _record_login_start(
                    session,
                    now=now,
                    expires_at=now + timedelta(minutes=10),
                )
            )

        consumed = session.get(
            OidcLoginTransaction,
            hashlib.sha256(states[0].encode("ascii")).hexdigest(),
        )
        assert consumed is not None
        consumed.consumed_at = now
        session.flush()

    with _sessions(client)() as session:
        with pytest.raises(SsoApiError) as error:
            with session.begin():
                _record_login_start(
                    session,
                    now=now,
                    expires_at=now + timedelta(minutes=10),
                )
        assert error.value.status_code == 429
        assert error.value.code == "LOGIN_RATE_LIMITED"

    with _sessions(client)() as session:
        assert (
            session.scalar(select(func.count()).select_from(OidcLoginTransaction)) == 30
        )
        consumed = session.get(
            OidcLoginTransaction,
            hashlib.sha256(states[0].encode("ascii")).hexdigest(),
        )
        assert consumed is not None and consumed.consumed_at is not None


def test_expired_login_transactions_are_boundedly_cleaned_and_release_admission_budget(
    client: TestClient,
) -> None:
    created = datetime(2026, 10, 9, 12, tzinfo=UTC)
    with _sessions(client)() as session, session.begin():
        for _ in range(30):
            _record_login_start(
                session,
                now=created,
                expires_at=created + timedelta(seconds=60),
            )

    now = created + timedelta(seconds=60)
    with _sessions(client)() as session, session.begin():
        _record_login_start(
            session,
            now=now,
            expires_at=now + timedelta(minutes=10),
        )

    with _sessions(client)() as session:
        assert (
            session.scalar(select(func.count()).select_from(OidcLoginTransaction)) == 1
        )
