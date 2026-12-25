"""Trusted worker operation: durable claim, bounded fetch, fenced completion.

There is deliberately no browser refresh endpoint and no automatic startup
network access. Scheduling this operation is an explicit deployment decision.
The opt-in production worker passes a tenant configuration guard. It holds the
tenant mutex only while claiming or accepting a result, never during HTTP.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, Protocol

from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.intelligence.core import IntelFeed, IntelligenceError, canonical_cve
from repocheck_api.intelligence.providers import fetch_feed
from repocheck_api.intelligence.service import (
    DAILY,
    claim_refresh,
    finish_refresh,
)
from repocheck_api.models import ThreatIntelSnapshot


class FeedFetcher(Protocol):
    def __call__(
        self,
        provider: str,
        *,
        requested_cves: tuple[str, ...],
        fetched_at: datetime,
    ) -> IntelFeed: ...


@dataclass(frozen=True, slots=True)
class RefreshResult:
    status: Literal["not_due", "updated", "failed", "superseded"]
    snapshot_id: str | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def refresh_provider(
    session_factory: sessionmaker[Session],
    *,
    organisation_id: str,
    provider: str,
    requested_cves: tuple[str, ...] = (),
    fetcher: FeedFetcher = fetch_feed,
    clock: Callable[[], datetime] = _now,
    guard: Callable[[Session], bool] | None = None,
    next_check: timedelta = DAILY,
) -> RefreshResult:
    """Refresh one configured tenant/provider without holding DB locks over HTTP.

    The caller is trusted server configuration, never scanner/model/browser
    input. EPSS is a small explicit lookup, not an estate-wide API crawler.
    """
    if provider not in {"cisa-kev", "first-epss"} or type(requested_cves) is not tuple:
        raise IntelligenceError()
    if provider == "first-epss":
        if not 1 <= len(requested_cves) <= 100:
            raise IntelligenceError()
        checked = tuple(sorted({canonical_cve(cve) for cve in requested_cves}))
        if len(checked) != len(requested_cves) or len(",".join(checked)) > 2000:
            raise IntelligenceError()
    else:
        if requested_cves:
            raise IntelligenceError()
        checked = ()
    with session_factory() as session, session.begin():
        if guard is not None and not guard(session):
            return RefreshResult("superseded")
        token = claim_refresh(
            session, organisation_id=organisation_id, provider=provider, clock=clock
        )
    if token is None:
        return RefreshResult("not_due")

    # No database transaction or scan organisation lock spans the network read.
    try:
        feed = fetcher(provider, requested_cves=checked, fetched_at=clock())
        if feed.provider != provider or feed.requested_cves != checked:
            raise IntelligenceError()
        with session_factory() as session, session.begin():
            if guard is not None and not guard(session):
                return RefreshResult("superseded")
            snapshot = finish_refresh(
                session,
                organisation_id=organisation_id,
                provider=provider,
                token=token,
                clock=clock,
                feed=feed,
                next_check=next_check,
            )
            if not isinstance(snapshot, ThreatIntelSnapshot):
                return RefreshResult("superseded")
            return RefreshResult("updated", snapshot.id)
    except IntelligenceError:
        with session_factory() as session, session.begin():
            if guard is not None and not guard(session):
                return RefreshResult("superseded")
            # Failure retains the last good snapshot. A stale lease cannot
            # record failure against a newer owner's successful refresh.
            accepted = finish_refresh(
                session,
                organisation_id=organisation_id,
                provider=provider,
                token=token,
                clock=clock,
                feed=None,
            )
            if accepted is not True:
                return RefreshResult("superseded")
        return RefreshResult("failed")
