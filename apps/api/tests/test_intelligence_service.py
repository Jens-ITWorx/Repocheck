from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
from repocheck_api.db import Base, build_engine
from repocheck_api.intelligence.core import IntelFeed, IntelligenceError, IntelRecord
from repocheck_api.intelligence.service import (
    IntelligenceNotFoundError,
    claim_refresh,
    finish_refresh,
    lookup_intelligence,
    record_failure,
    refresh_due,
    store_feed,
)
from repocheck_api.models import (
    Organisation,
    ThreatIntelProviderState,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
)
from sqlalchemy import event, func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

NOW = datetime(2026, 10, 10, 12, tzinfo=UTC)
CVE = "CVE-2026-1234"
OTHER_CVE = "CVE-2026-5678"


@pytest.fixture
def intel_session():
    engine = build_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        prior = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = prior

    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def organisation(session: Session, mode: str = "real") -> str:
    row = Organisation(
        id=str(uuid4()), slug=uuid4().hex, name="Intelligence test", mode=mode
    )
    session.add(row)
    session.flush()
    return row.id


def feed(*, provider="first-epss", source=NOW, cves=(CVE,), epss="0.2", raw="a"):
    records = tuple(
        IntelRecord(cve, True)
        if provider == "cisa-kev"
        else IntelRecord(cve, None, epss, "0.8")
        for cve in sorted(cves)
    )
    return IntelFeed(
        provider,
        source,
        "v1",
        raw * 64,
        records,
        tuple(sorted(cves)) if provider == "first-epss" else (),
    )


def lookup(session, org, cve=CVE, now=NOW, **kwargs):
    result = lookup_intelligence(
        session, organisation_id=org, cve_id=cve, now=now, **kwargs
    )
    providers = cast(list[dict[str, Any]], result["providers"])
    return {row["provider"]: row for row in providers}


def test_replay_preserves_identity_first_receipt_and_advances_check(intel_session):
    session = intel_session
    org = organisation(session)
    initial = store_feed(session, organisation_id=org, feed=feed(), fetched_at=NOW)
    identity = initial.id
    session.commit()
    replay = store_feed(
        session, organisation_id=org, feed=feed(), fetched_at=NOW + timedelta(hours=1)
    )
    assert replay.id == identity
    assert session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 1
    assert session.scalar(select(func.count()).select_from(ThreatIntelRecord)) == 1
    dto = lookup(session, org, now=NOW + timedelta(hours=1))["first-epss"]
    assert dto["fetchedAt"] == "2026-10-10T12:00:00Z"
    assert dto["lastSuccessfulRefreshAt"] == "2026-10-10T13:00:00Z"
    assert dto["status"] == "fresh"
    assert dto["contentDigest"] == "sha256:" + feed().content_digest


def test_partial_batches_and_kev_absence_preserve_prior_cves(intel_session):
    session = intel_session
    org = organisation(session)
    for provider in ("cisa-kev", "first-epss"):
        original = store_feed(
            session, organisation_id=org, feed=feed(provider=provider), fetched_at=NOW
        )
        store_feed(
            session,
            organisation_id=org,
            feed=feed(
                provider=provider, source=NOW + timedelta(days=1), cves=(OTHER_CVE,)
            ),
            fetched_at=NOW + timedelta(days=1),
        )
        current = lookup(session, org, now=NOW + timedelta(days=1))[provider]
        assert current["snapshotId"] == original.id
        assert (
            current["knownExploited"] is True
            if provider == "cisa-kev"
            else current["epss"] == "0.2"
        )
        assert (
            lookup(session, org, OTHER_CVE, now=NOW + timedelta(days=1))[provider][
                "status"
            ]
            == "fresh"
        )


def test_source_ordering_and_same_day_conflicts_against_history(intel_session):
    session = intel_session
    org = organisation(session)
    old = feed(source=NOW - timedelta(days=1), epss="0.1")
    current = store_feed(session, organisation_id=org, feed=feed(), fetched_at=NOW)
    historical = store_feed(
        session, organisation_id=org, feed=old, fetched_at=NOW + timedelta(hours=1)
    )
    assert (
        lookup(session, org, now=NOW + timedelta(hours=1))["first-epss"]["snapshotId"]
        == current.id
    )
    assert (
        lookup(session, org, now=NOW + timedelta(hours=1), snapshot_id=historical.id)[
            "first-epss"
        ]["epss"]
        == "0.1"
    )
    with pytest.raises(IntelligenceError):
        store_feed(
            session,
            organisation_id=org,
            feed=replace(old, records=(IntelRecord(CVE, None, "0.9", "0.8"),)),
            fetched_at=NOW + timedelta(hours=2),
        )
    assert session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 2
    # Different bytes/partial batch with the same date and same facts is accepted.
    store_feed(
        session,
        organisation_id=org,
        feed=feed(cves=(CVE, OTHER_CVE), raw="b"),
        fetched_at=NOW + timedelta(hours=3),
    )
    assert (
        lookup(session, org, OTHER_CVE, NOW + timedelta(hours=3))["first-epss"]["epss"]
        == "0.2"
    )


def test_tenant_and_historical_cve_boundaries(intel_session):
    session = intel_session
    org, other = organisation(session), organisation(session, "demo")
    snapshot = store_feed(session, organisation_id=org, feed=feed(), fetched_at=NOW)
    assert all(row["status"] == "missing" for row in lookup(session, other).values())
    for tenant, cve in ((other, CVE), (org, OTHER_CVE)):
        with pytest.raises(IntelligenceNotFoundError):
            lookup(session, tenant, cve, snapshot_id=snapshot.id)
    copy = store_feed(session, organisation_id=other, feed=feed(), fetched_at=NOW)
    assert copy.id != snapshot.id
    assert copy.content_digest == snapshot.content_digest


def test_failure_backoff_survives_commit_and_success_resets(intel_session):
    session = intel_session
    org = organisation(session)
    assert refresh_due(session, organisation_id=org, provider="first-epss", now=NOW)
    snapshot = store_feed(session, organisation_id=org, feed=feed(), fetched_at=NOW)
    attempted = NOW + timedelta(seconds=1)
    for attempt in range(1, 14):
        record_failure(
            session, organisation_id=org, provider="first-epss", attempted_at=attempted
        )
        session.commit()
        session.expire_all()
        state = session.get(ThreatIntelProviderState, (org, "first-epss"))
        delay = min(60 * 2 ** (attempt - 1), 86400)
        assert state.next_attempt_at - state.last_attempt_at == timedelta(seconds=delay)
        assert not refresh_due(
            session, organisation_id=org, provider="first-epss", now=attempted
        )
        assert refresh_due(
            session,
            organisation_id=org,
            provider="first-epss",
            now=attempted + timedelta(seconds=delay),
        )
        attempted += timedelta(seconds=delay)
    dto = lookup(session, org, now=attempted)["first-epss"]
    assert dto["snapshotId"] == snapshot.id
    assert dto["epss"] == "0.2"
    assert dto["lastErrorCode"] == "INTELLIGENCE_PROVIDER_UNAVAILABLE"
    store_feed(session, organisation_id=org, feed=feed(), fetched_at=attempted)
    assert (
        session.get(ThreatIntelProviderState, (org, "first-epss")).consecutive_failures
        == 0
    )
    assert lookup(session, org, now=attempted)["first-epss"]["lastErrorCode"] is None
    assert lookup(session, org, now=attempted)["first-epss"]["status"] == "stale"


def test_failure_without_snapshot_is_missing_and_has_safe_error(intel_session):
    org = organisation(intel_session)
    record_failure(
        intel_session, organisation_id=org, provider="cisa-kev", attempted_at=NOW
    )
    row = lookup(intel_session, org)["cisa-kev"]
    assert row["status"] == "missing"
    assert row["knownExploited"] is None
    assert row["lastErrorCode"] == "INTELLIGENCE_PROVIDER_UNAVAILABLE"
    with pytest.raises(IntelligenceError):
        record_failure(
            intel_session,
            organisation_id=org,
            provider="cisa-kev",
            attempted_at=NOW,
            code="secret text",
        )


@pytest.mark.parametrize(
    "offset,expected", [(0, "fresh"), (48, "fresh"), (49, "stale"), (-1, "stale")]
)
def test_source_and_check_freshness(intel_session, offset, expected):
    org = organisation(intel_session)
    store_feed(intel_session, organisation_id=org, feed=feed(), fetched_at=NOW)
    assert (
        lookup(intel_session, org, now=NOW + timedelta(hours=offset))["first-epss"][
            "status"
        ]
        == expected
    )


@pytest.mark.parametrize(
    "source_age,check_age,expected",
    [
        (timedelta(days=12), timedelta(hours=1), "fresh"),
        (timedelta(days=14), timedelta(hours=48), "fresh"),
        (timedelta(days=14, hours=1), timedelta(hours=1), "stale"),
        (timedelta(days=5), timedelta(hours=49), "stale"),
    ],
)
def test_kev_catalogue_stays_fresh_between_releases_while_checks_succeed(
    intel_session, source_age, check_age, expected
):
    org = organisation(intel_session)
    store_feed(
        intel_session,
        organisation_id=org,
        feed=feed(provider="cisa-kev", source=NOW - source_age),
        fetched_at=NOW - check_age,
    )
    assert lookup(intel_session, org)["cisa-kev"]["status"] == expected


def test_empty_naive_future_invalid_feed_cannot_erase_history(intel_session):
    org = organisation(intel_session)
    snapshot = store_feed(
        intel_session, organisation_id=org, feed=feed(), fetched_at=NOW
    )
    with pytest.raises(IntelligenceError):
        store_feed(
            intel_session,
            organisation_id=org,
            feed=replace(feed(), records=()),
            fetched_at=NOW,
        )
    with pytest.raises(IntelligenceError):
        store_feed(
            intel_session,
            organisation_id=org,
            feed=feed(),
            fetched_at=NOW.replace(tzinfo=None),
        )
    with pytest.raises(IntelligenceError):
        store_feed(
            intel_session,
            organisation_id=org,
            feed=feed(source=NOW + timedelta(days=1)),
            fetched_at=NOW,
        )
    assert lookup(intel_session, org)["first-epss"]["snapshotId"] == snapshot.id


@pytest.mark.parametrize(
    "field,value",
    [
        ("content_digest", "b" * 64),
        ("payload", {"schemaVersion": "bad"}),
        ("source_at", NOW - timedelta(days=1)),
    ],
)
def test_corrupt_snapshot_fails_closed(intel_session, field, value):
    org = organisation(intel_session)
    snapshot = store_feed(
        intel_session, organisation_id=org, feed=feed(), fetched_at=NOW
    )
    setattr(snapshot, field, value)
    intel_session.flush()
    with pytest.raises(IntelligenceError):
        lookup(intel_session, org)


def test_composite_fk_rejects_cross_tenant_and_provider_binding(intel_session):
    session = intel_session
    org, other = organisation(session), organisation(session)
    snapshot = store_feed(session, organisation_id=org, feed=feed(), fetched_at=NOW)
    for tenant, provider in ((other, "first-epss"), (org, "cisa-kev")):
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(
                ThreatIntelRecord(
                    organisation_id=tenant,
                    provider=provider,
                    cve_id=OTHER_CVE,
                    source_date=NOW.date().isoformat(),
                    source_at=NOW,
                    snapshot_id=snapshot.id,
                )
            )
            session.flush()


def test_caller_rollback_removes_entire_acceptance(intel_session):
    org = organisation(intel_session)
    intel_session.commit()
    store_feed(intel_session, organisation_id=org, feed=feed(), fetched_at=NOW)
    intel_session.rollback()
    assert (
        intel_session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
    )
    assert (
        intel_session.scalar(select(func.count()).select_from(ThreatIntelProviderState))
        == 0
    )


def test_older_failure_receipt_does_not_rewind_scheduling(intel_session):
    org = organisation(intel_session)
    store_feed(intel_session, organisation_id=org, feed=feed(), fetched_at=NOW)
    record_failure(
        intel_session,
        organisation_id=org,
        provider="first-epss",
        attempted_at=NOW - timedelta(seconds=1),
    )
    assert lookup(intel_session, org)["first-epss"]["lastErrorCode"] is None


def test_refresh_claim_finish_and_success_schedule(intel_session):
    session = intel_session
    org = organisation(session)
    token = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: NOW
    )
    assert token is not None
    session.commit()
    assert isinstance(token, str) and len(token) == 64
    assert (
        claim_refresh(
            session, organisation_id=org, provider="first-epss", clock=lambda: NOW
        )
        is None
    )
    assert not refresh_due(session, organisation_id=org, provider="first-epss", now=NOW)
    result = finish_refresh(
        session,
        organisation_id=org,
        provider="first-epss",
        token=token,
        clock=lambda: NOW + timedelta(seconds=1),
        feed=feed(),
    )
    assert result is not None
    state = session.get(ThreatIntelProviderState, (org, "first-epss"))
    assert state.refresh_token is None and state.lease_expires_at is None
    assert (
        claim_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            clock=lambda: NOW + timedelta(hours=1),
        )
        is None
    )
    assert (
        claim_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            clock=lambda: NOW + timedelta(days=1, seconds=1),
        )
        is not None
    )


def test_refresh_expiry_reclaim_and_foreign_tokens_are_fenced(intel_session):
    session = intel_session
    org, other = organisation(session), organisation(session)
    token = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: NOW
    )
    assert token is not None
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=token,
            clock=lambda: NOW - timedelta(seconds=1),
            feed=feed(),
        )
        is None
    )
    assert (
        finish_refresh(
            session,
            organisation_id=other,
            provider="first-epss",
            token=token,
            clock=lambda: NOW,
            feed=feed(),
        )
        is None
    )
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="cisa-kev",
            token=token,
            clock=lambda: NOW,
            feed=feed(provider="cisa-kev"),
        )
        is None
    )
    expired = NOW + timedelta(seconds=120)
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=token,
            clock=lambda: expired,
            feed=feed(),
        )
        is None
    )
    reclaimed = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: expired
    )
    assert reclaimed is not None and reclaimed != token
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=token,
            clock=lambda: expired,
            feed=feed(),
        )
        is None
    )
    assert session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=reclaimed,
            clock=lambda: expired,
            feed=feed(),
        )
        is not None
    )


def test_refresh_invalid_feed_preserves_lease_then_records_fixed_failure(intel_session):
    session = intel_session
    org = organisation(session)
    token = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: NOW
    )
    assert token is not None
    session.commit()
    with pytest.raises(IntelligenceError):
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=token,
            clock=lambda: NOW,
            feed=feed(provider="cisa-kev"),
        )
    state = session.get(ThreatIntelProviderState, (org, "first-epss"))
    assert state.refresh_token == token
    assert session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
    accepted_failure = finish_refresh(
        session,
        organisation_id=org,
        provider="first-epss",
        token=token,
        clock=lambda: NOW,
        feed=None,
    )
    assert accepted_failure is True
    assert state.refresh_token is None
    assert state.consecutive_failures == 1
    assert state.next_attempt_at.replace(tzinfo=UTC) == NOW + timedelta(seconds=60)


def test_lookup_queries_one_cve_without_loading_all_retained_records(intel_session):
    session = intel_session
    org = organisation(session)
    store_feed(
        session, organisation_id=org, feed=feed(cves=(CVE, OTHER_CVE)), fetched_at=NOW
    )
    statements = []

    def capture(_connection, _cursor, statement, _parameters, _context, _many):
        statements.append(statement)

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", capture)
    try:
        lookup(session, org)
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    record_queries = [sql for sql in statements if "FROM threat_intel_records" in sql]
    assert len(record_queries) == 2
    assert all(
        "LIMIT" in sql and "cve_id =" in sql and "organisation_id =" in sql
        for sql in record_queries
    )


def test_claim_lease_starts_after_lock_acquisition(intel_session, monkeypatch):
    from repocheck_api.intelligence import service

    session = intel_session
    org = organisation(session)
    current = NOW
    actual_organisation = service._organisation

    def delayed_lock(session, organisation_id, *, lock=False):
        nonlocal current
        actual_organisation(session, organisation_id, lock=lock)
        if lock:
            current += timedelta(seconds=180)

    monkeypatch.setattr(service, "_organisation", delayed_lock)
    token = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: current
    )
    assert token is not None
    state = session.get(ThreatIntelProviderState, (org, "first-epss"))
    assert token is not None
    assert state.last_attempt_at.replace(tzinfo=UTC) == NOW + timedelta(seconds=180)
    assert state.lease_expires_at.replace(tzinfo=UTC) == NOW + timedelta(seconds=300)


@pytest.mark.parametrize("result", ["success", "failure"])
def test_completion_expiring_during_lock_wait_is_discarded(
    intel_session, monkeypatch, result
):
    from repocheck_api.intelligence import service

    session = intel_session
    org = organisation(session)
    token = claim_refresh(
        session, organisation_id=org, provider="first-epss", clock=lambda: NOW
    )
    assert token is not None
    current = NOW + timedelta(seconds=30)
    actual_organisation = service._organisation

    def delayed_lock(session, organisation_id, *, lock=False):
        nonlocal current
        actual_organisation(session, organisation_id, lock=lock)
        if lock:
            current += timedelta(seconds=100)

    monkeypatch.setattr(service, "_organisation", delayed_lock)
    assert (
        finish_refresh(
            session,
            organisation_id=org,
            provider="first-epss",
            token=token,
            feed=feed() if result == "success" else None,
            clock=lambda: current,
        )
        is None
    )
    assert session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
    state = session.get(ThreatIntelProviderState, (org, "first-epss"))
    assert state.refresh_token == token
    assert state.last_success_at is None
    assert state.consecutive_failures == 0
    assert state.last_error_code is None


@pytest.mark.parametrize("provider", ["cisa-kev", "first-epss"])
def test_later_same_day_catalog_advances_equal_cve_fact_and_retains_history(
    intel_session, provider
):
    session = intel_session
    org = organisation(session)
    midnight = NOW.replace(hour=0)
    evening = midnight + timedelta(hours=20)
    first = store_feed(
        session,
        organisation_id=org,
        feed=feed(provider=provider, source=midnight),
        fetched_at=midnight,
    )
    later_feed = feed(provider=provider, source=evening, cves=(CVE, OTHER_CVE), raw="b")
    later = store_feed(
        session, organisation_id=org, feed=later_feed, fetched_at=evening
    )
    # At 50 hours since midnight, the newer catalog's repeated CVE is only 30h old.
    at = midnight + timedelta(hours=50)
    current = lookup(session, org, now=at)[provider]
    assert current["sourceTime"] == "2026-10-10T20:00:00Z"
    assert current["snapshotId"] == later.id
    assert current["status"] == "fresh"
    original = lookup(session, org, now=at, snapshot_id=first.id)[provider]
    assert original["sourceTime"] == "2026-10-10T00:00:00Z"
    assert original["snapshotId"] == first.id
    assert original["status"] == "stale"
    # Equal facts at the exact timestamp retain one binding, even with new bytes.
    store_feed(
        session,
        organisation_id=org,
        feed=replace(later_feed, raw_digest="c" * 64),
        fetched_at=evening + timedelta(minutes=1),
    )
    assert session.scalar(select(func.count()).select_from(ThreatIntelRecord)) == 3
    assert lookup(session, org, now=at)[provider]["snapshotId"] == later.id
    # Out-of-order intraday receipt appends history but cannot regress current.
    store_feed(
        session,
        organisation_id=org,
        feed=feed(provider=provider, source=midnight + timedelta(hours=10), raw="d"),
        fetched_at=evening + timedelta(minutes=2),
    )
    assert session.scalar(select(func.count()).select_from(ThreatIntelRecord)) == 4
    assert lookup(session, org, now=at)[provider]["snapshotId"] == later.id


def test_later_same_day_changed_epss_fact_is_rejected(intel_session):
    org = organisation(intel_session)
    snapshot = store_feed(
        intel_session, organisation_id=org, feed=feed(), fetched_at=NOW
    )
    with pytest.raises(IntelligenceError):
        store_feed(
            intel_session,
            organisation_id=org,
            feed=feed(source=NOW + timedelta(hours=1), epss="0.9"),
            fetched_at=NOW + timedelta(hours=1),
        )
    assert lookup(intel_session, org)["first-epss"]["snapshotId"] == snapshot.id
    assert (
        intel_session.scalar(select(func.count()).select_from(ThreatIntelRecord)) == 1
    )


def test_intelligence_writer_mutex_compiles_to_no_key_update(
    intel_session, monkeypatch
):
    from repocheck_api.intelligence import service

    org = organisation(intel_session)
    actual_scalar = intel_session.scalar
    statements = []

    def capture(statement, *args, **kwargs):
        statements.append(str(statement.compile(dialect=postgresql.dialect())))
        return actual_scalar(statement, *args, **kwargs)

    monkeypatch.setattr(intel_session, "scalar", capture)
    service._organisation(intel_session, org, lock=True)
    assert len(statements) == 1
    assert statements[0].endswith("FOR NO KEY UPDATE")
