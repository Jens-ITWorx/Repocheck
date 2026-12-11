from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.intelligence.core import IntelFeed, IntelligenceError, IntelRecord
from repocheck_api.intelligence.refresh import refresh_provider
from repocheck_api.intelligence.service import claim_refresh, lookup_intelligence
from repocheck_api.models import (
    Organisation,
    ThreatIntelProviderState,
    ThreatIntelSnapshot,
    new_id,
)
from sqlalchemy import event, func, select

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2021-44228"


@pytest.fixture
def refresh_store(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'intel-refresh.db'}")
    event.listen(
        engine,
        "connect",
        lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"),
    )
    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    org = new_id()
    with sessions() as session, session.begin():
        session.add(Organisation(id=org, slug="refresh-test", name="Refresh test"))
    yield sessions, org
    engine.dispose()


def _feed() -> IntelFeed:
    return IntelFeed(
        provider="first-epss",
        source_time=NOW.replace(hour=0),
        source_version="1.0",
        raw_digest="a" * 64,
        records=(IntelRecord(cve_id=CVE, epss="0.7", percentile="0.9"),),
        requested_cves=(CVE,),
    )


def test_fetch_occurs_outside_db_transaction_and_daily_replay_is_cached(refresh_store):
    sessions, org = refresh_store
    calls = []

    def fetch(provider, *, requested_cves, fetched_at):
        # A separate transaction sees the committed claim while HTTP runs.
        with sessions() as session:
            state = session.get(ThreatIntelProviderState, (org, provider))
            assert state is not None and state.refresh_token is not None
        calls.append(requested_cves)
        return _feed()

    result = refresh_provider(
        sessions,
        organisation_id=org,
        provider="first-epss",
        requested_cves=(CVE,),
        fetcher=fetch,
        clock=lambda: NOW,
    )
    assert result.status == "updated" and result.snapshot_id is not None
    cached = refresh_provider(
        sessions,
        organisation_id=org,
        provider="first-epss",
        requested_cves=(CVE,),
        fetcher=fetch,
        clock=lambda: NOW + timedelta(hours=1),
    )
    assert cached.status == "not_due" and calls == [(CVE,)]


def test_provider_failure_keeps_prior_snapshot_and_records_backoff(refresh_store):
    sessions, org = refresh_store
    refresh_provider(
        sessions,
        organisation_id=org,
        provider="first-epss",
        requested_cves=(CVE,),
        fetcher=lambda *a, **kw: _feed(),
        clock=lambda: NOW,
    )

    def unavailable(*a, **kw):
        raise IntelligenceError()

    result = refresh_provider(
        sessions,
        organisation_id=org,
        provider="first-epss",
        requested_cves=(CVE,),
        fetcher=unavailable,
        clock=lambda: NOW + timedelta(days=1),
    )
    assert result.status == "failed"
    with sessions() as session:
        state = session.get(ThreatIntelProviderState, (org, "first-epss"))
        assert state is not None and state.consecutive_failures == 1
        assert state.refresh_token is None
        data = lookup_intelligence(
            session, organisation_id=org, cve_id=CVE, now=NOW + timedelta(days=1)
        )
        providers = cast(list[dict[str, Any]], data["providers"])
        assert providers[1]["epss"] == "0.7"
        assert providers[1]["lastErrorCode"] == "INTELLIGENCE_PROVIDER_UNAVAILABLE"
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 1
        )


@pytest.mark.parametrize("failed", [False, True])
def test_expired_worker_cannot_complete_or_fail_new_lease(refresh_store, failed):
    sessions, org = refresh_store
    times = iter([NOW, NOW, NOW + timedelta(seconds=121)])

    def slow_fetch(*a, **kw):
        with sessions() as session, session.begin():
            newer = claim_refresh(
                session,
                organisation_id=org,
                provider="first-epss",
                clock=lambda: NOW + timedelta(seconds=121),
            )
            assert newer is not None
        if failed:
            raise IntelligenceError()
        return _feed()

    result = refresh_provider(
        sessions,
        organisation_id=org,
        provider="first-epss",
        requested_cves=(CVE,),
        fetcher=slow_fetch,
        clock=lambda: next(times),
    )
    assert result.status == "superseded"
    with sessions() as session:
        state = session.get(ThreatIntelProviderState, (org, "first-epss"))
        assert state is not None and state.refresh_token is not None
        assert state.consecutive_failures == 0
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
        )


def test_wrong_provider_result_is_not_retained(refresh_store):
    sessions, org = refresh_store
    result = refresh_provider(
        sessions,
        organisation_id=org,
        provider="cisa-kev",
        fetcher=lambda *a, **kw: _feed(),
        clock=lambda: NOW,
    )
    assert result.status == "failed"
    with sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
        )


@pytest.mark.parametrize(
    "provider,cves",
    [
        ("user-url", ()),
        ("cisa-kev", (CVE,)),
        ("first-epss", ()),
        ("first-epss", (CVE, CVE)),
        ("first-epss", ("untrusted",)),
    ],
)
def test_invalid_refresh_configuration_does_not_claim(refresh_store, provider, cves):
    sessions, org = refresh_store
    with pytest.raises(IntelligenceError):
        refresh_provider(
            sessions,
            organisation_id=org,
            provider=provider,
            requested_cves=cves,
            clock=lambda: NOW,
        )
    with sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelProviderState))
            == 0
        )
