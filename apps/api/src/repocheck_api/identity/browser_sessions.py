from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TypeGuard

from sqlalchemy import and_, select, update
from sqlalchemy.orm import Session

from repocheck_api.identity.oidc_config import OidcConfig
from repocheck_api.models import (
    BrowserSession,
    FederatedIdentity,
    OrganisationMembership,
    User,
)

SESSION_COOKIE = "__Host-repocheck_session"
BINDING_COOKIE = "__Host-repocheck_oidc"
_COOKIE_VALUE = re.compile(r"^[A-Za-z0-9_-]{43}$")

_PROVIDER_ROLE_CEILINGS: dict[str, frozenset[str]] = {
    "Administrator": frozenset(
        {
            "viewer",
            "developer",
            "security_analyst",
            "project_owner",
            "administrator",
        }
    ),
    "SupportAgent": frozenset(
        {"viewer", "developer", "security_analyst", "project_owner"}
    ),
    "ReadOnly": frozenset({"viewer"}),
}


@dataclass(frozen=True, slots=True)
class BrowserIdentity:
    actor_id: str
    organisation_id: str
    role: str


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def valid_cookie_secret(raw_cookie: str | None) -> TypeGuard[str]:
    if not isinstance(raw_cookie, str) or not _COOKIE_VALUE.fullmatch(raw_cookie):
        return False
    try:
        decoded = base64.urlsafe_b64decode(raw_cookie + "=")
    except ValueError, TypeError:
        return False
    return (
        len(decoded) == 32
        and base64.urlsafe_b64encode(decoded).decode().rstrip("=") == raw_cookie
    )


def hash_session_secret(raw_cookie: str) -> str:
    if not valid_cookie_secret(raw_cookie):
        raise ValueError("Invalid browser session secret")
    return hashlib.sha256(raw_cookie.encode("ascii")).hexdigest()


def csrf_token(raw_cookie: str) -> str:
    return hashlib.sha256(f"csrf:{raw_cookie}".encode()).hexdigest()


def provider_role_allows(provider_role: str, membership_role: str) -> bool:
    return membership_role in _PROVIDER_ROLE_CEILINGS.get(provider_role, frozenset())


def issue_browser_session(
    session: Session,
    *,
    user: User,
    federated_identity: FederatedIdentity,
    organisation_id: str,
    provider_role: str,
    token_expires_at: datetime,
    config: OidcConfig,
    now: datetime | None = None,
) -> tuple[str, BrowserSession]:
    issued_at = _utc(now or datetime.now(UTC))
    token_expiry = _utc(token_expires_at)
    expires_at = min(
        issued_at + timedelta(seconds=config.session_seconds), token_expiry
    )
    if (
        user.disabled_at is not None
        or federated_identity.user_id != user.id
        or federated_identity.issuer != config.issuer
        or provider_role not in _PROVIDER_ROLE_CEILINGS
        or expires_at <= issued_at
    ):
        raise ValueError("Browser session cannot be issued")

    membership = session.get(OrganisationMembership, (organisation_id, user.id))
    if membership is None or not provider_role_allows(provider_role, membership.role):
        raise ValueError("Browser session cannot be issued")

    raw_secret = secrets.token_urlsafe(32)
    browser_session = BrowserSession(
        secret_hash=hashlib.sha256(raw_secret.encode("ascii")).hexdigest(),
        user_id=user.id,
        federated_identity_id=federated_identity.id,
        organisation_id=organisation_id,
        provider_role=provider_role,
        created_at=issued_at,
        expires_at=expires_at,
    )
    session.add(browser_session)
    session.flush()
    return raw_secret, browser_session


def resolve_browser_actor(
    session: Session,
    raw_cookie: str | None,
    config: OidcConfig,
    now: datetime | None = None,
) -> BrowserIdentity | None:
    if not valid_cookie_secret(raw_cookie):
        return None
    current_time = _utc(now or datetime.now(UTC))
    digest = hashlib.sha256(raw_cookie.encode("ascii")).hexdigest()
    row = session.execute(
        select(BrowserSession, User, FederatedIdentity, OrganisationMembership)
        .join(User, BrowserSession.user_id == User.id)
        .join(
            FederatedIdentity,
            and_(
                BrowserSession.federated_identity_id == FederatedIdentity.id,
                BrowserSession.user_id == FederatedIdentity.user_id,
            ),
        )
        .join(
            OrganisationMembership,
            and_(
                BrowserSession.organisation_id
                == OrganisationMembership.organisation_id,
                BrowserSession.user_id == OrganisationMembership.user_id,
            ),
        )
        .where(BrowserSession.secret_hash == digest)
    ).one_or_none()
    if row is None:
        return None

    browser_session, user, federated_identity, membership = row
    if (
        browser_session.revoked_at is not None
        or _utc(browser_session.expires_at) <= current_time
        or _utc(browser_session.created_at) > current_time
        or user.disabled_at is not None
        or federated_identity.issuer != config.issuer
        or federated_identity.user_id != user.id
        or browser_session.federated_identity_id != federated_identity.id
        or browser_session.user_id != user.id
        or not provider_role_allows(browser_session.provider_role, membership.role)
    ):
        return None

    return BrowserIdentity(
        actor_id=user.id,
        organisation_id=browser_session.organisation_id,
        role=membership.role,
    )


def revoke_browser_session(
    session: Session,
    raw_cookie: str | None,
    now: datetime | None = None,
) -> bool:
    if not valid_cookie_secret(raw_cookie):
        return False
    revoked_at = _utc(now or datetime.now(UTC))
    revoked = session.scalar(
        update(BrowserSession)
        .where(
            BrowserSession.secret_hash
            == hashlib.sha256(raw_cookie.encode("ascii")).hexdigest(),
            BrowserSession.revoked_at.is_(None),
        )
        .values(revoked_at=revoked_at)
        .returning(BrowserSession.id)
    )
    return revoked is not None
