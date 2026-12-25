"""Tenant-scoped immutable intelligence and durable refresh scheduling.

Source timestamp, never arrival order, selects a CVE's retained record. Same-day
conflicting facts are rejected, including conflicts against noncurrent history.
The caller owns commit; the organisation lock serializes all provider writers.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.intelligence.core import (
    IntelFeed,
    IntelligenceError,
    IntelRecord,
    canonical_cve,
)
from repocheck_api.models import (
    Organisation,
    ThreatIntelProviderState,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
)

PROVIDERS = ("cisa-kev", "first-epss")
_ERROR_CODE = "INTELLIGENCE_PROVIDER_UNAVAILABLE"
MAX_CHECK_AGE = timedelta(hours=48)
# FIRST publishes every day. CISA publishes only when it adds a vulnerability:
# since 2025 its newest addition was up to twelve days old. A recent successful
# check, not a recent catalogue, shows that such a catalogue is still current.
MAX_SOURCE_AGE = {"cisa-kev": timedelta(days=14), "first-epss": MAX_CHECK_AGE}
DAILY = timedelta(days=1)


def utc_now() -> datetime:
    return datetime.now(UTC)


class IntelligenceNotFoundError(Exception):
    def __init__(self) -> None:
        super().__init__("Intelligence snapshot was not found.")


def _time(value: datetime, *, stored: bool = False) -> datetime:
    if not isinstance(value, datetime):
        raise IntelligenceError()
    if value.tzinfo is None:
        # SQLite strips timezone metadata for database timestamptz values only.
        if not stored:
            raise IntelligenceError()
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _uuid(value: str) -> str:
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError
    except ValueError, TypeError, AttributeError:
        raise IntelligenceError() from None
    return value


def _provider(provider: str) -> str:
    if provider not in PROVIDERS:
        raise IntelligenceError()
    return provider


def _organisation(
    session: Session, organisation_id: str, *, lock: bool = False
) -> None:
    query = select(Organisation.id).where(Organisation.id == _uuid(organisation_id))
    if lock:
        # Match the risk mutex: serialize writers without conflicting with the
        # KEY SHARE locks taken by tenant foreign-key inserts (including audit).
        query = query.with_for_update(key_share=True)
    if session.scalar(query) is None:
        raise IntelligenceNotFoundError()


def _state(
    session: Session, organisation_id: str, provider: str
) -> ThreatIntelProviderState | None:
    return session.scalar(
        select(ThreatIntelProviderState)
        .where(
            ThreatIntelProviderState.organisation_id == organisation_id,
            ThreatIntelProviderState.provider == provider,
        )
        .execution_options(populate_existing=True)
    )


def _verified(snapshot: ThreatIntelSnapshot) -> IntelFeed:
    feed = IntelFeed.from_dict(snapshot.payload)
    if (
        feed.content_digest != snapshot.content_digest
        or feed.provider != snapshot.provider
        or feed.source_time != _time(snapshot.source_at, stored=True)
        or _time(snapshot.fetched_at, stored=True) < feed.source_time
    ):
        raise IntelligenceError()
    return feed


def source_is_fresh(
    snapshot: ThreatIntelSnapshot, feed: IntelFeed, now: datetime
) -> bool:
    return (
        timedelta(0) <= now - feed.source_time <= MAX_SOURCE_AGE[feed.provider]
        and _time(snapshot.fetched_at, stored=True) <= now
    )


def _snapshot(
    session: Session,
    organisation_id: str,
    snapshot_id: str,
    provider: str | None = None,
) -> ThreatIntelSnapshot:
    query = select(ThreatIntelSnapshot).where(
        ThreatIntelSnapshot.organisation_id == organisation_id,
        ThreatIntelSnapshot.id == _uuid(snapshot_id),
    )
    if provider is not None:
        query = query.where(ThreatIntelSnapshot.provider == provider)
    row = session.scalar(query.execution_options(populate_existing=True))
    if row is None:
        raise IntelligenceNotFoundError()
    return row


def _record(feed: IntelFeed, cve_id: str) -> IntelRecord | None:
    return next((record for record in feed.records if record.cve_id == cve_id), None)


def _bound_feed(
    session: Session, row: ThreatIntelRecord
) -> tuple[ThreatIntelSnapshot, IntelFeed]:
    snapshot = _snapshot(session, row.organisation_id, row.snapshot_id, row.provider)
    return snapshot, _bind_record(row, _verified(snapshot))


def _bind_record(row: ThreatIntelRecord, feed: IntelFeed) -> IntelFeed:
    """Check that a retained CVE record is exactly bound to its verified feed."""
    if (
        _time(row.source_at, stored=True) != feed.source_time
        or row.source_date != feed.source_time.date().isoformat()
        or _record(feed, row.cve_id) is None
    ):
        raise IntelligenceError()
    return feed


def store_feed(
    session: Session,
    *,
    organisation_id: str,
    feed: IntelFeed,
    fetched_at: datetime,
    next_check: timedelta = DAILY,
) -> ThreatIntelSnapshot:
    """Retain an accepted feed atomically; replay changes only scheduling state."""
    fetched_at = _time(fetched_at)
    # Revalidation prevents forged/mutated dataclass instances crossing this boundary.
    feed = IntelFeed.from_dict(feed.as_dict())
    if not feed.records or feed.source_time > fetched_at:
        raise IntelligenceError()
    _organisation(session, organisation_id, lock=True)
    with session.begin_nested():
        state = _state(session, organisation_id, feed.provider)
        snapshot = session.scalar(
            select(ThreatIntelSnapshot)
            .where(
                ThreatIntelSnapshot.organisation_id == organisation_id,
                ThreatIntelSnapshot.provider == feed.provider,
                ThreatIntelSnapshot.content_digest == feed.content_digest,
            )
            .execution_options(populate_existing=True)
        )
        if snapshot is not None:
            _verified(snapshot)
            if fetched_at < _time(snapshot.fetched_at, stored=True):
                raise IntelligenceError()
        else:
            # Bound IN queries to protect database parameter limits for full KEV feeds.
            existing: dict[str, ThreatIntelRecord] = {}
            exact_source_cves: set[str] = set()
            for offset in range(0, len(feed.records), 200):
                ids = [record.cve_id for record in feed.records[offset : offset + 200]]
                # The latest same-day fact is sufficient to enforce the immutable
                # daily fact rule. Group before materializing to bound the result
                # even when a source has published many intraday catalogs.
                latest = (
                    select(
                        ThreatIntelRecord.cve_id.label("cve_id"),
                        func.max(ThreatIntelRecord.source_at).label("source_at"),
                    )
                    .where(
                        ThreatIntelRecord.organisation_id == organisation_id,
                        ThreatIntelRecord.provider == feed.provider,
                        ThreatIntelRecord.source_date
                        == feed.source_time.date().isoformat(),
                        ThreatIntelRecord.cve_id.in_(ids),
                    )
                    .group_by(ThreatIntelRecord.cve_id)
                    .subquery()
                )
                rows = session.scalars(
                    select(ThreatIntelRecord)
                    .join(
                        latest,
                        (ThreatIntelRecord.cve_id == latest.c.cve_id)
                        & (ThreatIntelRecord.source_at == latest.c.source_at),
                    )
                    .where(
                        ThreatIntelRecord.organisation_id == organisation_id,
                        ThreatIntelRecord.provider == feed.provider,
                    )
                )
                existing.update((row.cve_id, row) for row in rows)
                exact_source_cves.update(
                    session.scalars(
                        select(ThreatIntelRecord.cve_id).where(
                            ThreatIntelRecord.organisation_id == organisation_id,
                            ThreatIntelRecord.provider == feed.provider,
                            ThreatIntelRecord.source_at == feed.source_time,
                            ThreatIntelRecord.cve_id.in_(ids),
                        )
                    )
                )
            verified_feeds: dict[str, IntelFeed] = {}
            verified_records: dict[str, dict[str, IntelRecord]] = {}
            for record in feed.records:
                prior = existing.get(record.cve_id)
                if prior is None:
                    continue
                if prior.snapshot_id not in verified_feeds:
                    _, retained = _bound_feed(session, prior)
                    verified_feeds[prior.snapshot_id] = retained
                    verified_records[prior.snapshot_id] = {
                        entry.cve_id: entry for entry in retained.records
                    }
                if (
                    verified_records[prior.snapshot_id].get(record.cve_id) != record
                    or _time(prior.source_at, stored=True)
                    != verified_feeds[prior.snapshot_id].source_time
                    or prior.source_date
                    != verified_feeds[prior.snapshot_id].source_time.date().isoformat()
                ):
                    raise IntelligenceError()
            snapshot = ThreatIntelSnapshot(
                organisation_id=organisation_id,
                provider=feed.provider,
                content_digest=feed.content_digest,
                payload=feed.as_dict(),
                source_at=feed.source_time,
                fetched_at=fetched_at,
            )
            session.add(snapshot)
            session.flush()
            for record in feed.records:
                if record.cve_id not in exact_source_cves:
                    session.add(
                        ThreatIntelRecord(
                            organisation_id=organisation_id,
                            provider=feed.provider,
                            cve_id=record.cve_id,
                            source_date=feed.source_time.date().isoformat(),
                            source_at=feed.source_time,
                            snapshot_id=snapshot.id,
                        )
                    )
        if state is None:
            state = ThreatIntelProviderState(
                organisation_id=organisation_id, provider=feed.provider
            )
            session.add(state)
        if state.snapshot_id is None:
            state.snapshot_id = snapshot.id
        else:
            current = _snapshot(
                session, organisation_id, state.snapshot_id, feed.provider
            )
            _verified(current)
            if feed.source_time > _time(current.source_at, stored=True):
                state.snapshot_id = snapshot.id
        if state.last_attempt_at is None or fetched_at >= _time(
            state.last_attempt_at, stored=True
        ):
            state.last_attempt_at = fetched_at
            state.last_success_at = fetched_at
            state.next_attempt_at = fetched_at + next_check
            state.consecutive_failures = 0
            state.last_error_code = None
        session.flush()
        return snapshot


def record_failure(
    session: Session,
    *,
    organisation_id: str,
    provider: str,
    attempted_at: datetime,
    code: str = _ERROR_CODE,
) -> None:
    _provider(provider)
    attempted_at = _time(attempted_at)
    if code != _ERROR_CODE:
        raise IntelligenceError()
    _organisation(session, organisation_id, lock=True)
    state = _state(session, organisation_id, provider)
    if state is not None:
        last_attempt = _time(state.last_attempt_at, stored=True)
        if attempted_at < last_attempt or (
            attempted_at == last_attempt and state.last_error_code is not None
        ):
            return
    if state is None:
        state = ThreatIntelProviderState(
            organisation_id=organisation_id, provider=provider, consecutive_failures=0
        )
        session.add(state)
    state.consecutive_failures = min(state.consecutive_failures + 1, 31)
    state.last_attempt_at = attempted_at
    state.next_attempt_at = attempted_at + timedelta(
        seconds=min(60 * 2 ** (state.consecutive_failures - 1), 86400)
    )
    state.last_error_code = _ERROR_CODE
    session.flush()


def refresh_due(
    session: Session, *, organisation_id: str, provider: str, now: datetime
) -> bool:
    _provider(provider)
    now = _time(now)
    _organisation(session, organisation_id)
    state = _state(session, organisation_id, provider)
    return state is None or (
        now >= _time(state.next_attempt_at, stored=True)
        and (
            state.lease_expires_at is None
            or now >= _time(state.lease_expires_at, stored=True)
        )
    )


def claim_refresh(
    session: Session,
    *,
    organisation_id: str,
    provider: str,
    clock: Callable[[], datetime] = utc_now,
) -> str | None:
    """Claim a short lease; commit before performing any provider network I/O.

    The clock is a trusted injection point and is sampled only after locking.
    """
    _provider(provider)
    _organisation(session, organisation_id, lock=True)
    state = _state(session, organisation_id, provider)
    now = _time(clock())
    if state is not None and (
        now < _time(state.next_attempt_at, stored=True)
        or (
            state.lease_expires_at is not None
            and now < _time(state.lease_expires_at, stored=True)
        )
    ):
        return None
    if state is None:
        state = ThreatIntelProviderState(
            organisation_id=organisation_id,
            provider=provider,
            last_attempt_at=now,
            next_attempt_at=now,
            consecutive_failures=0,
        )
        session.add(state)
    token = secrets.token_hex(32)
    state.refresh_token = token
    state.lease_expires_at = now + timedelta(seconds=120)
    session.flush()
    return token


def finish_refresh(
    session: Session,
    *,
    organisation_id: str,
    provider: str,
    token: str,
    feed: IntelFeed | None,
    clock: Callable[[], datetime] = utc_now,
    next_check: timedelta = DAILY,
) -> ThreatIntelSnapshot | Literal[True] | None:
    """Only an unexpired lease owner can publish a result or record failure.

    Sample the trusted clock after locking, including any database lock wait.
    """
    _provider(provider)
    _organisation(session, organisation_id, lock=True)
    state = _state(session, organisation_id, provider)
    completed_at = _time(clock())
    if (
        state is None
        or type(token) is not str
        or state.refresh_token is None
        or not secrets.compare_digest(state.refresh_token, token)
        or state.lease_expires_at is None
        or completed_at >= _time(state.lease_expires_at, stored=True)
        or completed_at
        < _time(state.lease_expires_at, stored=True) - timedelta(seconds=120)
    ):
        return None
    with session.begin_nested():
        if feed is not None:
            if feed.provider != provider:
                raise IntelligenceError()
            snapshot = store_feed(
                session,
                organisation_id=organisation_id,
                feed=feed,
                fetched_at=completed_at,
                next_check=next_check,
            )
        else:
            record_failure(
                session,
                organisation_id=organisation_id,
                provider=provider,
                attempted_at=completed_at,
            )
            snapshot = None
        state.refresh_token = None
        state.lease_expires_at = None
        session.flush()
        return snapshot if snapshot is not None else True


def _iso(value: datetime | None) -> str | None:
    return (
        _time(value, stored=True).isoformat().replace("+00:00", "Z")
        if value is not None
        else None
    )


def lookup_intelligence(
    session: Session,
    *,
    organisation_id: str,
    cve_id: str,
    now: datetime,
    snapshot_id: str | None = None,
) -> dict[str, object]:
    cve_id = canonical_cve(cve_id)
    now = _time(now)
    _organisation(session, organisation_id)
    historical = (
        _snapshot(session, organisation_id, snapshot_id)
        if snapshot_id is not None
        else None
    )
    historical_feed = _verified(historical) if historical is not None else None
    if historical_feed is not None and _record(historical_feed, cve_id) is None:
        raise IntelligenceNotFoundError()
    providers: list[dict[str, object]] = []
    for provider in PROVIDERS:
        state = (
            _state(session, organisation_id, provider) if historical is None else None
        )
        snapshot = None
        feed = None
        if historical is not None and historical.provider == provider:
            snapshot, feed = historical, historical_feed
        elif historical is None:
            retained = session.scalar(
                select(ThreatIntelRecord)
                .where(
                    ThreatIntelRecord.organisation_id == organisation_id,
                    ThreatIntelRecord.provider == provider,
                    ThreatIntelRecord.cve_id == cve_id,
                )
                .order_by(ThreatIntelRecord.source_at.desc())
                .limit(1)
            )
            if retained is not None:
                snapshot, feed = _bound_feed(session, retained)
        last_success = (
            historical.fetched_at
            if historical is not None and snapshot is not None
            else state.last_success_at
            if state is not None
            else None
        )
        record = _record(feed, cve_id) if feed is not None else None
        status = "missing"
        if snapshot is not None and feed is not None:
            success_age = (
                now - _time(last_success, stored=True)
                if last_success is not None
                else None
            )
            status = (
                "fresh"
                if (
                    source_is_fresh(snapshot, feed, now)
                    and success_age is not None
                    and timedelta(0) <= success_age <= MAX_CHECK_AGE
                )
                else "stale"
            )
        providers.append(
            {
                "provider": provider,
                "status": status,
                "snapshotId": snapshot.id if snapshot is not None else None,
                "contentDigest": "sha256:" + snapshot.content_digest
                if snapshot is not None
                else None,
                "sourceTime": _iso(snapshot.source_at)
                if snapshot is not None
                else None,
                "fetchedAt": _iso(snapshot.fetched_at)
                if snapshot is not None
                else None,
                "lastSuccessfulRefreshAt": _iso(last_success),
                "nextAttemptAt": _iso(state.next_attempt_at)
                if state is not None
                else None,
                "lastErrorCode": state.last_error_code if state is not None else None,
                "knownExploited": record.known_exploited
                if record is not None
                else None,
                "epss": record.epss if record is not None else None,
                "percentile": record.percentile if record is not None else None,
            }
        )
    return {
        "schemaVersion": "intel-lookup-v1",
        "cveId": cve_id,
        "asOf": _iso(now),
        "providers": providers,
    }
