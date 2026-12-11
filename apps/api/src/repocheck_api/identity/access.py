"""Organisation access administration: service identities and their tokens.

Administrators create machine identities with scopes from a fixed catalogue,
limited per identity kind (least privilege), an optional token lifetime, and
can rotate or revoke them. A token is shown exactly once; only its hash is
stored. Rotation issues a new token and expires every earlier one at once.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import cast

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    AgentProjectSummaryBinding,
    ApiToken,
    AuditEvent,
    Project,
    ServiceIdentity,
    new_id,
)

PROJECT_SUMMARY_SCOPE = "agent:project-summary"

# Every scope a service token can carry, with what it allows.
SCOPES: dict[str, str] = {
    "findings:read": "Read findings, risk, SLA and work status",
    "scans:read": "Read scans and comparisons",
    "scans:ingest": "Upload scanner reports",
    "scan-profiles:write": "Provision scan profiles",
    "scan-runs:write": "Issue scan runs",
    "scan-receipts:write": "Submit scanner receipts",
    "evidence:read": "Read evidence metadata",
    "evidence:write": "Store evidence objects",
    "sboms:read": "Read SBOMs and components",
    "sboms:ingest": "Upload SBOMs",
    "policy:read": "Read policies and decisions",
    "policy:evaluate": "Request policy and outcome evaluations",
    "lessons:read": "Read and search lessons",
    "provenance:read": "Read build provenance",
    "provenance:ingest": "Upload build provenance",
    "inventory:write": "Report repository and runtime inventory",
    "agent:read": "Use read-only agent (MCP) tools",
    PROJECT_SUMMARY_SCOPE: "Read the security summary of one selected project only",
    "agent:remediate": "Work on assigned remediation tasks",
}

# Least privilege: each kind may only hold the scopes its job needs.
KIND_SCOPES: dict[str, frozenset[str]] = {
    "ci": frozenset(
        {
            "scans:ingest",
            "scan-profiles:write",
            "scan-runs:write",
            "scan-receipts:write",
            "sboms:ingest",
            "provenance:ingest",
            "evidence:write",
            "findings:read",
            "policy:read",
            "policy:evaluate",
        }
    ),
    "collector": frozenset(
        {
            "inventory:write",
            "scans:ingest",
            "scan-runs:write",
            "scan-receipts:write",
            "sboms:ingest",
        }
    ),
    "agent": frozenset(
        {"agent:read", "agent:remediate", "lessons:read", PROJECT_SUMMARY_SCOPE}
    ),
    "integration": frozenset(
        {
            "findings:read",
            "scans:read",
            "evidence:read",
            "sboms:read",
            "policy:read",
            "lessons:read",
            "provenance:read",
        }
    ),
}
KIND_TEXT = {
    "ci": "CI pipeline",
    "collector": "Inventory collector",
    "agent": "Coding agent",
    "integration": "Read-only integration",
}
MAX_LIFETIME_DAYS = 365
LIST_LIMIT = 200
CURSOR_RESOURCE = "service-identities"
HISTORY_CURSOR_RESOURCE = "service-identity-token-history"
ISSUANCE_ACTIONS = ("service_identity.created", "service_identity.rotated")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class AccessError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def _token_live(token: ApiToken, now: datetime) -> bool:
    return token.expires_at is None or _utc(token.expires_at) > now


def _token_metadata(
    token_id: str,
    issued_at: datetime,
    expires_at: datetime | None,
    last_used_at: datetime | None,
    revoked_at: datetime | None,
    now: datetime,
) -> dict[str, object]:
    state = "active"
    if revoked_at is not None:
        state = "identity_revoked"
    elif expires_at is not None and _utc(expires_at) <= now:
        state = "expired"
    return {
        "tokenId": token_id,
        "issuedAt": utc_text(issued_at),
        "expiresAt": utc_text(expires_at) if expires_at is not None else None,
        "lastUsedAt": utc_text(last_used_at) if last_used_at is not None else None,
        "state": state,
    }


def token_issuance(
    session: Session,
    *,
    actor: Actor,
    identity_id: str,
    event_id: str,
    now: datetime,
) -> dict[str, object]:
    _require_admin(actor)
    event = session.execute(
        select(
            AuditEvent.action,
            AuditEvent.request_id,
            ServiceIdentity.disabled_at,
            ApiToken.id.label("token_id"),
            ApiToken.created_at,
            ApiToken.expires_at,
            ApiToken.last_used_at,
        )
        .select_from(AuditEvent)
        .join(
            ServiceIdentity,
            and_(
                ServiceIdentity.id == AuditEvent.target_id,
                ServiceIdentity.organisation_id == AuditEvent.organisation_id,
            ),
        )
        .outerjoin(
            ApiToken,
            and_(
                ApiToken.id == AuditEvent.payload["issuedTokenId"].as_string(),
                ApiToken.service_identity_id == ServiceIdentity.id,
            ),
        )
        .where(
            AuditEvent.id == event_id,
            AuditEvent.organisation_id == actor.organisation_id,
            AuditEvent.target_type == "service_identity",
            AuditEvent.target_id == identity_id,
            AuditEvent.action.in_(ISSUANCE_ACTIONS),
        )
    ).one_or_none()
    if event is None:
        raise AccessError(404, "ACCESS_NOT_FOUND")
    item = None
    if event.token_id is not None:
        item = _token_metadata(
            event.token_id,
            event.created_at,
            event.expires_at,
            event.last_used_at,
            event.disabled_at,
            now,
        )
    return {
        "schemaVersion": "service-token-issuance-v1",
        "organisationId": actor.organisation_id,
        "identityId": identity_id,
        "eventId": event_id,
        "action": event.action,
        "requestId": event.request_id
        if event.request_id and _UUID.fullmatch(event.request_id)
        else None,
        "assessedAt": utc_text(now),
        "item": item,
    }


def token_history(
    session: Session,
    *,
    actor: Actor,
    identity_id: str,
    page: PageRequest,
    now: datetime,
) -> dict[str, object]:
    _require_admin(actor)
    identity = session.execute(
        select(ServiceIdentity.id, ServiceIdentity.disabled_at).where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.id == identity_id,
        )
    ).one_or_none()
    if identity is None:
        raise AccessError(404, "ACCESS_NOT_FOUND")

    filters = {"identityId": identity_id}
    try:
        position = decode_cursor(
            page,
            organisation_id=actor.organisation_id,
            resource=HISTORY_CURSOR_RESOURCE,
            filters=filters,
        )
    except BrowseError:
        raise AccessError(400, "ACCESS_INVALID_REQUEST") from None
    time_key = timestamp_order_key(session, ApiToken.created_at)
    statement = select(
        ApiToken.id,
        ApiToken.created_at,
        ApiToken.expires_at,
        ApiToken.last_used_at,
    ).where(ApiToken.service_identity_id == identity.id)
    if position is not None:
        cutoff = datetime.fromisoformat(position[0])
        statement = statement.where(
            or_(
                time_key < cutoff,
                and_(time_key == cutoff, ApiToken.id < position[1]),
            )
        )
    rows = session.execute(
        statement.order_by(time_key.desc(), ApiToken.id.desc()).limit(page.limit + 1)
    ).all()
    items = [
        _token_metadata(*row, identity.disabled_at, now) for row in rows[: page.limit]
    ]
    next_cursor = None
    if len(rows) > page.limit:
        last = rows[page.limit - 1]
        next_cursor = encode_cursor(
            page,
            organisation_id=actor.organisation_id,
            resource=HISTORY_CURSOR_RESOURCE,
            filters=filters,
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "service-token-history-v1",
        "organisationId": actor.organisation_id,
        "identityId": identity_id,
        "assessedAt": utc_text(now),
        "items": items,
        "nextCursor": next_cursor,
    }


def _rotation_scopes(
    kind: str,
    previous: Sequence[ApiToken],
    active: list[ApiToken],
    project_summary_id: str | None,
) -> list[str]:
    if active:
        prior_scopes = {scope for token in active for scope in token.scopes}
    elif previous:
        latest = max(_utc(token.created_at) for token in previous)
        # Tied legacy issuances can recover only scopes they agree on.
        prior_scopes = set.intersection(
            *(
                set(token.scopes)
                for token in previous
                if _utc(token.created_at) == latest
            )
        )
    else:
        return []
    if project_summary_id is not None or PROJECT_SUMMARY_SCOPE in prior_scopes:
        if (
            kind == "agent"
            and project_summary_id is not None
            and prior_scopes == {PROJECT_SUMMARY_SCOPE}
        ):
            return [PROJECT_SUMMARY_SCOPE]
        return []
    return sorted(prior_scopes & KIND_SCOPES.get(kind, frozenset()))


def bound_summary_project(
    session: Session, *, organisation_id: str, identity_id: str
) -> str | None:
    return session.scalar(
        select(AgentProjectSummaryBinding.project_id).where(
            AgentProjectSummaryBinding.organisation_id == organisation_id,
            AgentProjectSummaryBinding.service_identity_id == identity_id,
        )
    )


def _require_admin(actor: Actor) -> None:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise AccessError(403, "ACCESS_DENIED")


def _audit(
    session: Session,
    actor: Actor,
    action: str,
    identity: ServiceIdentity,
    payload: dict[str, object],
    request_id: str,
    now: datetime,
) -> None:
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            action=action,
            target_type="service_identity",
            target_id=identity.id,
            request_id=request_id,
            payload=payload,
            occurred_at=now,
        )
    )


def _lifetime(days: int | None) -> timedelta | None:
    if days is None:
        return None
    if not 1 <= days <= MAX_LIFETIME_DAYS:
        raise AccessError(400, "ACCESS_INVALID_REQUEST")
    return timedelta(days=days)


def _issue(
    session: Session,
    identity: ServiceIdentity,
    scopes: list[str],
    expires: datetime | None,
) -> tuple[str, str]:
    token = "vw_" + secrets.token_urlsafe(32)
    token_id = new_id()
    session.add(
        ApiToken(
            id=token_id,
            service_identity_id=identity.id,
            token_hash=hash_service_token(token),
            scopes=scopes,
            expires_at=expires,
        )
    )
    return token, token_id


def access_overview(
    session: Session,
    *,
    actor: Actor,
    now: datetime,
    page: PageRequest | None = None,
    identity_id: str | None = None,
) -> dict[str, object]:
    _require_admin(actor)
    statement = select(ServiceIdentity).where(
        ServiceIdentity.organisation_id == actor.organisation_id
    )
    limit = LIST_LIMIT
    if identity_id is not None:
        if page is not None:
            raise AccessError(400, "ACCESS_INVALID_REQUEST")
        statement = statement.where(ServiceIdentity.id == identity_id)
        limit = 1
    elif page is None:
        statement = statement.order_by(ServiceIdentity.created_at, ServiceIdentity.id)
    else:
        try:
            position = decode_cursor(
                page,
                organisation_id=actor.organisation_id,
                resource=CURSOR_RESOURCE,
                filters={},
            )
        except BrowseError:
            raise AccessError(400, "ACCESS_INVALID_REQUEST") from None
        limit = page.limit
        time_key = timestamp_order_key(session, ServiceIdentity.created_at)
        if position is not None:
            cutoff = datetime.fromisoformat(position[0])
            statement = statement.where(
                or_(
                    time_key < cutoff,
                    and_(time_key == cutoff, ServiceIdentity.id < position[1]),
                )
            )
        statement = statement.order_by(time_key.desc(), ServiceIdentity.id.desc())
    rows = session.scalars(statement.limit(limit + int(page is not None))).all()
    if identity_id is not None and not rows:
        raise AccessError(404, "ACCESS_NOT_FOUND")
    identities = rows[:limit]
    next_cursor = None
    if page is not None and len(rows) > limit:
        last = identities[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=actor.organisation_id,
            resource=CURSOR_RESOURCE,
            filters={},
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    tokens: dict[str, list[ApiToken]] = {}
    for token in session.scalars(
        select(ApiToken).where(
            ApiToken.service_identity_id.in_([row.id for row in identities])
        )
    ):
        tokens.setdefault(token.service_identity_id, []).append(token)

    bindings = {
        identity_id: project_id
        for identity_id, project_id in session.execute(
            select(
                AgentProjectSummaryBinding.service_identity_id,
                AgentProjectSummaryBinding.project_id,
            ).where(
                AgentProjectSummaryBinding.organisation_id == actor.organisation_id,
                AgentProjectSummaryBinding.service_identity_id.in_(
                    [row.id for row in identities]
                ),
            )
        )
    }

    items = []
    for identity in identities:
        project_summary_id = bindings.get(identity.id)
        own = tokens.get(identity.id, [])
        active = [token for token in own if _token_live(token, now)]
        used = [token.last_used_at for token in own if token.last_used_at is not None]
        expiries = [
            token.expires_at for token in active if token.expires_at is not None
        ]
        items.append(
            {
                "identityId": identity.id,
                "name": identity.name,
                "kind": identity.kind,
                "scopes": sorted({scope for token in active for scope in token.scopes}),
                "rotationScopes": []
                if identity.disabled_at is not None
                else _rotation_scopes(identity.kind, own, active, project_summary_id),
                **(
                    {"projectSummaryId": project_summary_id}
                    if project_summary_id
                    else {}
                ),
                "createdAt": _iso(identity.created_at),
                "lastUsedAt": _iso(max(used)) if used else None,
                "activeTokens": len(active),
                # The soonest expiry of a live token; null when one never expires.
                "tokenExpiresAt": _iso(min(expiries))
                if expiries and len(expiries) == len(active)
                else None,
                "revokedAt": None
                if identity.disabled_at is None
                else _iso(identity.disabled_at),
            }
        )
    return {
        "schemaVersion": "access-overview-v1",
        "scopes": [{"scope": key, "description": text} for key, text in SCOPES.items()],
        "kinds": [
            {"kind": kind, "label": KIND_TEXT[kind], "scopes": sorted(scopes)}
            for kind, scopes in KIND_SCOPES.items()
        ],
        "maxLifetimeDays": MAX_LIFETIME_DAYS,
        "identities": items,
        "truncated": len(identities) == LIST_LIMIT
        if page is None
        else next_cursor is not None,
        **({"nextCursor": next_cursor} if page is not None else {}),
    }


def create_identity(
    session: Session,
    *,
    actor: Actor,
    name: str,
    kind: str,
    scopes: list[str],
    lifetime_days: int | None,
    request_id: str,
    now: datetime,
    project_summary_id: str | None = None,
) -> dict[str, object]:
    _require_admin(actor)
    cleaned = name.strip()
    if not 1 <= len(cleaned) <= 120 or kind not in KIND_SCOPES:
        raise AccessError(400, "ACCESS_INVALID_REQUEST")
    chosen = sorted(set(scopes))
    if not chosen or not set(chosen) <= set(SCOPES):
        raise AccessError(400, "ACCESS_INVALID_REQUEST")
    if not set(chosen) <= KIND_SCOPES[kind]:
        raise AccessError(400, "ACCESS_SCOPE_NOT_ALLOWED")
    binding: dict[str, str] = {}
    if project_summary_id is not None or PROJECT_SUMMARY_SCOPE in chosen:
        if (
            kind != "agent"
            or chosen != [PROJECT_SUMMARY_SCOPE]
            or project_summary_id is None
        ):
            raise AccessError(400, "ACCESS_SCOPE_NOT_ALLOWED")
        if (
            session.scalar(
                select(Project.id).where(
                    Project.organisation_id == actor.organisation_id,
                    Project.id == project_summary_id,
                )
            )
            is None
        ):
            raise AccessError(404, "ACCESS_NOT_FOUND")
        binding = {"projectSummaryId": project_summary_id}
    lifetime = _lifetime(lifetime_days)
    if session.scalar(
        select(func.count())
        .select_from(ServiceIdentity)
        .where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.name == cleaned,
        )
    ):
        raise AccessError(409, "ACCESS_NAME_EXISTS")
    identity = ServiceIdentity(
        id=new_id(),
        organisation_id=actor.organisation_id,
        name=cleaned,
        kind=kind,
        created_at=now,
    )
    session.add(identity)
    session.flush()
    if project_summary_id is not None:
        session.add(
            AgentProjectSummaryBinding(
                organisation_id=identity.organisation_id,
                service_identity_id=identity.id,
                project_id=project_summary_id,
            )
        )
    expires = None if lifetime is None else now + lifetime
    token, token_id = _issue(session, identity, chosen, expires)
    _audit(
        session,
        actor,
        "service_identity.created",
        identity,
        {
            "kind": kind,
            "scopes": chosen,
            "lifetimeDays": lifetime_days,
            "issuedTokenId": token_id,
            **binding,
        },
        request_id,
        now,
    )
    session.flush()
    return {
        "identityId": identity.id,
        "name": identity.name,
        "kind": kind,
        "scopes": chosen,
        **binding,
        "tokenExpiresAt": None if expires is None else _iso(expires),
        "token": token,
    }


def _identity(session: Session, actor: Actor, identity_id: str) -> ServiceIdentity:
    identity = session.scalar(
        select(ServiceIdentity)
        .where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.id == identity_id,
        )
        .with_for_update()
    )
    if identity is None:
        raise AccessError(404, "ACCESS_NOT_FOUND")
    return identity


def rotate_identity(
    session: Session,
    *,
    actor: Actor,
    identity_id: str,
    lifetime_days: int | None,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    """Replace live credentials or recover the latest expired issuance."""
    _require_admin(actor)
    identity = _identity(session, actor, identity_id)
    if identity.disabled_at is not None:
        raise AccessError(409, "ACCESS_REVOKED")
    lifetime = _lifetime(lifetime_days)
    previous = session.scalars(
        select(ApiToken).where(ApiToken.service_identity_id == identity.id)
    ).all()
    active = [token for token in previous if _token_live(token, now)]
    project_summary_id = bound_summary_project(
        session, organisation_id=actor.organisation_id, identity_id=identity.id
    )
    scopes = _rotation_scopes(identity.kind, previous, active, project_summary_id)
    if not scopes:
        raise AccessError(409, "ACCESS_SCOPE_NOT_ALLOWED")
    for old in active:
        old.expires_at = now
    new_expiry = None if lifetime is None else now + lifetime
    token, token_id = _issue(session, identity, scopes, new_expiry)
    _audit(
        session,
        actor,
        "service_identity.rotated",
        identity,
        {
            "scopes": scopes,
            "lifetimeDays": lifetime_days,
            "expiredTokens": len(previous),
            "issuedTokenId": token_id,
            **({"projectSummaryId": project_summary_id} if project_summary_id else {}),
        },
        request_id,
        now,
    )
    session.flush()
    return {
        "identityId": identity.id,
        "name": identity.name,
        "kind": identity.kind,
        "scopes": scopes,
        **({"projectSummaryId": project_summary_id} if project_summary_id else {}),
        "tokenExpiresAt": None if new_expiry is None else _iso(new_expiry),
        "token": token,
    }


def revoke_identity(
    session: Session, *, actor: Actor, identity_id: str, request_id: str, now: datetime
) -> dict[str, object]:
    _require_admin(actor)
    identity = _identity(session, actor, identity_id)
    if identity.disabled_at is None:
        identity.disabled_at = now
        _audit(
            session,
            actor,
            "service_identity.revoked",
            identity,
            {"kind": identity.kind},
            request_id,
            now,
        )
        session.flush()
    return {
        "identityId": identity.id,
        "revokedAt": _iso(cast(datetime, identity.disabled_at)),
    }
