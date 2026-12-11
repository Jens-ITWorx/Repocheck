"""Opt-in tenant configuration on top of the existing durable feed leases."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Organisation,
    ThreatIntelProviderConfiguration,
    ThreatIntelProviderState,
)
from repocheck_api.settings import Settings

from .core import IntelligenceError
from .management_schemas import (
    ConfigurationRequest,
    IntelligenceManagementResponse,
    ProviderSnapshotResponse,
)
from .providers import fetch_feed
from .refresh import FeedFetcher, RefreshResult, refresh_provider
from .service import (
    IntelligenceNotFoundError,
    _snapshot,
    _time,
    _verified,
    source_is_fresh,
)

PROVIDERS = ("cisa-kev", "first-epss")
READ_ROLES = frozenset({"project_owner", "security_analyst", "administrator"})


def _instant(value: datetime | None) -> str | None:
    return (
        None
        if value is None
        else _time(value, stored=True)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


class IntelligenceManagementError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code, self.code = status_code, code


def require(session: Session, actor: Actor, *, write: bool = False) -> Organisation:
    if (
        actor.actor_type != "user"
        or actor.role not in READ_ROLES
        or write
        and actor.role != "administrator"
    ):
        raise IntelligenceManagementError(403, "INTELLIGENCE_ACCESS_DENIED")
    organisation = session.get(
        Organisation, actor.organisation_id, populate_existing=True
    )
    if organisation is None:
        raise IntelligenceManagementError(404, "INTELLIGENCE_NOT_FOUND")
    if write and organisation.mode != "real":
        raise IntelligenceManagementError(403, "INTELLIGENCE_DEMO_READ_ONLY")
    return organisation


def read_configurations(
    session: Session, actor: Actor, settings: Settings
) -> dict[str, object]:
    organisation = require(session, actor)
    now = datetime.now(UTC)
    rows = {
        row.provider: row
        for row in session.scalars(
            select(ThreatIntelProviderConfiguration).where(
                ThreatIntelProviderConfiguration.organisation_id
                == actor.organisation_id
            )
        )
    }
    states = {
        row.provider: row
        for row in session.scalars(
            select(ThreatIntelProviderState).where(
                ThreatIntelProviderState.organisation_id == actor.organisation_id
            )
        )
    }
    providers = []
    for provider in PROVIDERS:
        row, state = rows.get(provider), states.get(provider)
        providers.append(
            {
                "provider": provider,
                "revision": 0 if row is None else row.revision,
                "enabled": False if row is None else row.enabled,
                "requestedCves": [] if row is None else row.requested_cves,
                "updatedAt": None if row is None else _instant(row.updated_at),
                "updatedBy": None
                if row is None
                else {"actorType": "user", "actorId": row.updated_by_user_id},
                "lastSuccessfulRefreshAt": None
                if state is None or state.last_success_at is None
                else _instant(state.last_success_at),
                "nextAttemptAt": None
                if state is None
                else _instant(state.next_attempt_at),
                "refreshInProgress": state is not None
                and state.lease_expires_at is not None
                and _time(state.lease_expires_at, stored=True) > now,
                "snapshotId": None if state is None else state.snapshot_id,
                "lastErrorCode": None if state is None else state.last_error_code,
            }
        )
    try:
        return IntelligenceManagementResponse.model_validate(
            {
                "schemaVersion": "intelligence-management-v1",
                "organisationId": actor.organisation_id,
                "dispatchAvailable": settings.intelligence_refresh_enabled
                and organisation.mode == "real",
                "providers": providers,
            }
        ).model_dump(mode="json")
    except ValueError:
        raise IntelligenceManagementError(
            503, "INTELLIGENCE_CONFIGURATION_INVALID"
        ) from None


def read_snapshot_metadata(
    session: Session, actor: Actor, provider: str, snapshot_id: str
) -> dict[str, object]:
    require(session, actor)
    try:
        snapshot = _snapshot(session, actor.organisation_id, snapshot_id, provider)
    except IntelligenceNotFoundError:
        raise IntelligenceManagementError(404, "INTELLIGENCE_NOT_FOUND") from None
    except IntelligenceError:
        raise IntelligenceManagementError(
            400, "INTELLIGENCE_CONFIGURATION_INVALID"
        ) from None
    now = datetime.now(UTC)
    try:
        feed = _verified(snapshot)
        return ProviderSnapshotResponse.model_validate(
            {
                "schemaVersion": "intelligence-provider-snapshot-v1",
                "organisationId": actor.organisation_id,
                "provider": provider,
                "snapshotId": snapshot.id,
                "contentDigest": "sha256:" + feed.content_digest,
                "sourceTime": _instant(feed.source_time),
                "fetchedAt": _instant(snapshot.fetched_at),
                "asOf": _instant(now),
                "status": "fresh" if source_is_fresh(snapshot, feed, now) else "stale",
            }
        ).model_dump(mode="json")
    except ValueError:
        raise IntelligenceManagementError(503, "INTELLIGENCE_UNAVAILABLE") from None


def update_configuration(
    session: Session,
    actor: Actor,
    settings: Settings,
    provider: str,
    body: ConfigurationRequest,
    request_id: str,
) -> dict[str, object]:
    if (
        provider not in PROVIDERS
        or provider == "cisa-kev"
        and body.requestedCves
        or provider == "first-epss"
        and body.enabled
        and not body.requestedCves
    ):
        raise IntelligenceManagementError(400, "INTELLIGENCE_CONFIGURATION_INVALID")
    require(session, actor, write=True)
    _lock_organisation(session, actor.organisation_id)
    require(session, actor, write=True)
    row = session.get(
        ThreatIntelProviderConfiguration,
        (actor.organisation_id, provider),
        populate_existing=True,
    )
    revision = 0 if row is None else row.revision
    if body.expectedRevision != revision:
        raise IntelligenceManagementError(409, "INTELLIGENCE_CONFIGURATION_CONFLICT")
    now = datetime.now(UTC)
    if row is None:
        row = ThreatIntelProviderConfiguration(
            organisation_id=actor.organisation_id, provider=provider
        )
        session.add(row)
    row.revision, row.enabled = revision + 1, body.enabled
    row.requested_cves = list(body.requestedCves)
    row.updated_at, row.updated_by_user_id = now, actor.actor_id
    state = session.get(
        ThreatIntelProviderState,
        (actor.organisation_id, provider),
        populate_existing=True,
    )
    if state is not None:
        # The old fetch may still finish, but its token can no longer publish.
        # Keep its last good snapshot, daily cache and failure backoff intact.
        state.refresh_token, state.lease_expires_at = None, None
    session.flush()
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="intelligence.configuration_updated",
        target_type="intelligence_provider",
        target_id=actor.organisation_id,
        request_id=request_id,
        payload={
            "provider": provider,
            "revision": row.revision,
            "enabled": row.enabled,
            "requestedCveCount": len(row.requested_cves),
        },
        now=now,
    )
    return read_configurations(session, actor, settings)


@dataclass(frozen=True, slots=True)
class DueConfiguration:
    organisation_id: str
    provider: str
    revision: int
    requested_cves: tuple[str, ...]


def refresh_due(
    sessions: sessionmaker[Session],
    settings: Settings,
    *,
    fetcher: FeedFetcher = fetch_feed,
) -> RefreshResult:
    """At most one fixed-provider fetch per pass, using the existing SQL lease.

    Configuration reads never fetch. The production caller is the worker; tests
    may inject only the bounded feed transport, not a public endpoint or result.
    """
    if not settings.intelligence_refresh_enabled:
        return RefreshResult("not_due")
    now = datetime.now(UTC)
    with sessions() as session:
        state = ThreatIntelProviderState
        row = session.scalar(
            select(ThreatIntelProviderConfiguration)
            .join(
                Organisation,
                Organisation.id == ThreatIntelProviderConfiguration.organisation_id,
            )
            .outerjoin(
                state,
                and_(
                    state.organisation_id
                    == ThreatIntelProviderConfiguration.organisation_id,
                    state.provider == ThreatIntelProviderConfiguration.provider,
                ),
            )
            .where(
                Organisation.mode == "real",
                ThreatIntelProviderConfiguration.enabled.is_(True),
                or_(
                    state.organisation_id.is_(None),
                    and_(
                        state.next_attempt_at <= now,
                        or_(
                            state.lease_expires_at.is_(None),
                            state.lease_expires_at <= now,
                        ),
                    ),
                ),
            )
            .order_by(
                func.coalesce(
                    state.next_attempt_at, ThreatIntelProviderConfiguration.updated_at
                ),
                ThreatIntelProviderConfiguration.organisation_id,
                ThreatIntelProviderConfiguration.provider,
            )
            .limit(1)
        )
        if row is None:
            return RefreshResult("not_due")
        selected = DueConfiguration(
            row.organisation_id, row.provider, row.revision, tuple(row.requested_cves)
        )

    def guard(session: Session) -> bool:
        # The same tenant mutex protects configuration changes and provider
        # publication. It is released before the bounded network read.
        _lock_organisation(session, selected.organisation_id)
        organisation = session.get(
            Organisation, selected.organisation_id, populate_existing=True
        )
        current = session.get(
            ThreatIntelProviderConfiguration,
            (selected.organisation_id, selected.provider),
            populate_existing=True,
        )
        return bool(
            settings.intelligence_refresh_enabled
            and organisation is not None
            and organisation.mode == "real"
            and current is not None
            and current.enabled
            and current.revision == selected.revision
            and tuple(current.requested_cves) == selected.requested_cves
        )

    return refresh_provider(
        sessions,
        organisation_id=selected.organisation_id,
        provider=selected.provider,
        requested_cves=selected.requested_cves,
        fetcher=fetcher,
        guard=guard,
    )
