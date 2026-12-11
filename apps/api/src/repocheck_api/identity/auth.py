from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.identity.browser_sessions import (
    SESSION_COOKIE,
    csrf_token,
    resolve_browser_actor,
)
from repocheck_api.models import (
    ApiToken,
    OrganisationMembership,
    ServiceIdentity,
    User,
)


@dataclass(frozen=True, slots=True)
class Actor:
    actor_type: str
    actor_id: str
    organisation_id: str
    role: str | None = None
    scopes: tuple[str, ...] = ()


def hash_service_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _service_actor(session: Session, token: str) -> Actor | None:
    token_hash = hash_service_token(token)
    row = session.execute(
        select(ApiToken, ServiceIdentity)
        .join(
            ServiceIdentity,
            ApiToken.service_identity_id == ServiceIdentity.id,
        )
        .where(ApiToken.token_hash == token_hash)
    ).one_or_none()

    if row is None:
        return None

    api_token, identity = row
    now = datetime.now(UTC)

    if identity.disabled_at is not None:
        return None
    expires_at = api_token.expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        # SQLite returns naive values for timezone-aware columns; they are UTC.
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at is not None and expires_at <= now:
        return None

    api_token.last_used_at = now
    session.commit()

    return Actor(
        actor_type="service",
        actor_id=identity.id,
        organisation_id=identity.organisation_id,
        scopes=tuple(api_token.scopes or []),
    )


def _development_user_actor(
    session: Session,
    request: Request,
    subject: str | None,
) -> Actor | None:
    settings = request.app.state.settings

    if not settings.development or subject != settings.local_admin_subject:
        return None

    row = session.execute(
        select(User, OrganisationMembership)
        .join(
            OrganisationMembership,
            OrganisationMembership.user_id == User.id,
        )
        .where(User.external_subject == subject)
    ).first()

    if row is None:
        return None

    user, membership = row
    if user.disabled_at is not None:
        return None

    return Actor(
        actor_type="user",
        actor_id=user.id,
        organisation_id=membership.organisation_id,
        role=membership.role,
    )


def current_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    with request.app.state.session_factory() as session:
        if authorization is not None:
            scheme, _, credentials = authorization.partition(" ")
            if scheme.lower() == "bearer" and credentials:
                actor = _service_actor(session, credentials)
                if actor is not None:
                    return actor

            # Explicit machine credentials never fall back to another principal.
            raise HTTPException(status_code=401, detail="Authentication required")

        cookie_headers = request.headers.getlist("cookie")
        if len(cookie_headers) > 1 or any(
            len(header) > 8192 for header in cookie_headers
        ):
            raise HTTPException(status_code=401, detail="Authentication required")
        cookie_values = [
            part.partition("=")[2]
            for part in (cookie_headers[0] if cookie_headers else "").split(";")
            if part.partition("=")[0].strip() == SESSION_COOKIE
        ]
        if cookie_values:
            config = request.app.state.oidc_config
            identity = (
                resolve_browser_actor(session, cookie_values[0], config)
                if config is not None and len(cookie_values) == 1
                else None
            )
            if identity is None:
                raise HTTPException(status_code=401, detail="Authentication required")
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                supplied = request.headers.get("x-csrf-token", "")
                if request.headers.get(
                    "origin"
                ) != config.public_origin or not secrets.compare_digest(
                    supplied.encode("utf-8"),
                    csrf_token(cookie_values[0]).encode("ascii"),
                ):
                    raise HTTPException(
                        status_code=403, detail="Browser request denied"
                    )
            return Actor(
                actor_type="user",
                actor_id=identity.actor_id,
                organisation_id=identity.organisation_id,
                role=identity.role,
            )

        actor = _development_user_actor(
            session,
            request,
            x_repocheck_user,
        )
        if actor is not None:
            return actor

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
    )


def administrator_actor(
    actor: Actor = Depends(current_actor),
) -> Actor:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required",
        )
    return actor
