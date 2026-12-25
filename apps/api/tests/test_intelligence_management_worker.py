"""Owned SQLite/parsed-feed worker contracts; no live transport or PG qualification."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.intelligence import management, refresh
from repocheck_api.intelligence.core import IntelligenceError, parse_epss, parse_kev
from repocheck_api.intelligence.management_schemas import ConfigurationRequest
from repocheck_api.intelligence.service import claim_refresh, finish_refresh
from repocheck_api.models import (
    Finding,
    Organisation,
    OrganisationMembership,
    ThreatIntelProviderState,
    ThreatIntelSnapshot,
    User,
)
from repocheck_api.settings import Settings
from sqlalchemy import event, func, select
from sqlalchemy.orm import sessionmaker
from test_risk_intelligence_context import subject

NOW = datetime(2026, 11, 8, 12, tzinfo=UTC)
CVE = "CVE-2026-1234"
ENABLED = Settings(intelligence_refresh_enabled=True)


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'management-worker.db'}")

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        prior = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = prior

    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    clock = SimpleNamespace(value=NOW)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.value if tz is not None else clock.value.replace(tzinfo=None)

    monkeypatch.setattr(management, "datetime", Clock)
    monkeypatch.setattr(refresh, "datetime", Clock)
    try:
        yield sessions, clock
    finally:
        engine.dispose()


def actor(session):
    org, user = str(uuid4()), str(uuid4())
    session.add(
        Organisation(
            id=org,
            slug="worker-" + uuid4().hex,
            name="Worker test organisation",
            mode="real",
        )
    )
    session.add(
        User(
            id=user,
            external_subject="worker-test:" + uuid4().hex,
            display_name="Worker test administrator",
        )
    )
    session.flush()
    session.add(
        OrganisationMembership(organisation_id=org, user_id=user, role="administrator")
    )
    session.flush()
    return Actor("user", user, org, "administrator")


def configure(session, admin, provider="first-epss", *, revision=0, enabled=True):
    return management.update_configuration(
        session,
        admin,
        ENABLED,
        provider,
        ConfigurationRequest(
            schemaVersion="intelligence-configuration-request-v1",
            expectedRevision=revision,
            enabled=enabled,
            requestedCves=[CVE] if provider == "first-epss" else [],
        ),
        "worker-test-configuration",
    )


def parsed(provider, *, requested_cves, fetched_at):
    """Real canonical parsers over a fixed bounded transport response."""
    date = fetched_at.date().isoformat()
    if provider == "cisa-kev":
        assert requested_cves == ()
        return parse_kev(
            json.dumps(
                {
                    "catalogVersion": "test-v1",
                    "dateReleased": date + "T00:00:00Z",
                    "count": 1,
                    "vulnerabilities": [{"cveID": CVE, "dateAdded": date}],
                }
            ).encode(),
            fetched_at=fetched_at,
        )
    assert provider == "first-epss" and requested_cves == (CVE,)
    return parse_epss(
        json.dumps(
            {
                "status": "OK",
                "status-code": 200,
                "version": "1.0",
                "total": 1,
                "offset": 0,
                "limit": 100,
                "data": [
                    {"cve": CVE, "epss": "0.2", "percentile": "0.8", "date": date}
                ],
            }
        ).encode(),
        requested_cves=requested_cves,
        fetched_at=fetched_at,
    )


def test_default_off_touches_neither_database_nor_provider(monkeypatch):
    monkeypatch.delenv("REPOCHECK_INTELLIGENCE_REFRESH_ENABLED", raising=False)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("Disabled dispatch must not touch database or transport")

    assert (
        management.refresh_due(forbidden, Settings(), fetcher=forbidden).status  # type: ignore[arg-type]
        == "not_due"
    )


def test_each_tick_fetches_one_fixed_provider_then_success_is_daily_cached(database):
    sessions, _clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        configure(session, admin, "cisa-kev")
        configure(session, admin, "first-epss")
    calls = []

    def fetch(provider, *, requested_cves, fetched_at):
        calls.append((provider, requested_cves))
        with sessions() as session:
            state = session.get(
                ThreatIntelProviderState, (admin.organisation_id, provider)
            )
            assert (
                state.refresh_token is not None
            )  # Claim was committed before transport.
        return parsed(provider, requested_cves=requested_cves, fetched_at=fetched_at)

    first = management.refresh_due(sessions, ENABLED, fetcher=fetch)
    assert first.status == "updated" and len(calls) == 1
    second = management.refresh_due(sessions, ENABLED, fetcher=fetch)
    assert second.status == "updated" and len(calls) == 2
    assert {provider for provider, _ in calls} == {"cisa-kev", "first-epss"}
    assert management.refresh_due(sessions, ENABLED, fetcher=fetch).status == "not_due"
    assert len(calls) == 2
    with sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 2
        )
        for provider, _ in calls:
            state = session.get(
                ThreatIntelProviderState, (admin.organisation_id, provider)
            )
            assert state.last_success_at == NOW.replace(tzinfo=None)
            assert state.next_attempt_at == (NOW + timedelta(days=1)).replace(
                tzinfo=None
            )
            assert state.refresh_token is None and state.lease_expires_at is None


def test_failure_preserves_good_snapshot_and_enforces_existing_backoff(database):
    sessions, clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        configure(session, admin)
    good = management.refresh_due(sessions, ENABLED, fetcher=parsed)
    assert good.status == "updated"
    clock.value += timedelta(days=1)
    calls = []

    def unavailable(*_args, **_kwargs):
        calls.append(True)
        raise IntelligenceError()

    assert (
        management.refresh_due(sessions, ENABLED, fetcher=unavailable).status
        == "failed"
    )
    assert (
        management.refresh_due(sessions, ENABLED, fetcher=unavailable).status
        == "not_due"
    )
    assert len(calls) == 1
    with sessions() as session:
        state = session.get(
            ThreatIntelProviderState, (admin.organisation_id, "first-epss")
        )
        assert state.snapshot_id == good.snapshot_id
        assert state.last_success_at == NOW.replace(tzinfo=None)
        assert state.consecutive_failures == 1
        assert state.next_attempt_at == (clock.value + timedelta(seconds=60)).replace(
            tzinfo=None
        )
        assert state.last_error_code == "INTELLIGENCE_PROVIDER_UNAVAILABLE"
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 1
        )


@pytest.mark.parametrize("disable", [False, True])
@pytest.mark.parametrize("provider_fails", [False, True])
def test_configuration_change_inside_transport_supersedes_success_or_failure(
    database, disable, provider_fails
):
    sessions, clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        configure(session, admin)
    old = management.refresh_due(sessions, ENABLED, fetcher=parsed)
    clock.value += timedelta(days=1)

    def fetch(provider, *, requested_cves, fetched_at):
        # A separate committed CAS during transport would fail if the refresh
        # held its tenant write transaction over the HTTP boundary.
        with sessions() as session, session.begin():
            state = session.get(
                ThreatIntelProviderState, (admin.organisation_id, provider)
            )
            assert state.refresh_token is not None
            configure(session, admin, revision=1, enabled=not disable)
        if provider_fails:
            raise IntelligenceError()
        return parsed(provider, requested_cves=requested_cves, fetched_at=fetched_at)

    result = management.refresh_due(sessions, ENABLED, fetcher=fetch)
    assert result.status == "superseded" and result.snapshot_id is None
    with sessions() as session:
        state = session.get(
            ThreatIntelProviderState, (admin.organisation_id, "first-epss")
        )
        assert state.snapshot_id == old.snapshot_id
        assert state.last_success_at == NOW.replace(tzinfo=None)
        assert state.consecutive_failures == 0 and state.last_error_code is None
        assert state.refresh_token is None and state.lease_expires_at is None
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 1
        )


def test_demo_disabled_and_unconfigured_tenants_do_not_dispatch(database):
    sessions, _clock = database
    with sessions() as session, session.begin():
        demo = actor(session)
        configure(session, demo)
        session.get(Organisation, demo.organisation_id).mode = "demo"
        disabled = actor(session)
        configure(session, disabled, enabled=False)
        actor(session)  # Unconfigured real tenant.

    def forbidden(*_args, **_kwargs):
        raise AssertionError("No eligible real configuration exists")

    assert (
        management.refresh_due(sessions, ENABLED, fetcher=forbidden).status == "not_due"
    )
    with sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelProviderState))
            == 0
        )


@pytest.mark.parametrize("provider_fails", [False, True])
def test_expired_transport_cannot_replace_newer_lease_success_or_record_failure(
    database, provider_fails
):
    sessions, clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        configure(session, admin)
    accepted = []

    def slow(provider, *, requested_cves, fetched_at):
        stale_feed = parsed(
            provider, requested_cves=requested_cves, fetched_at=fetched_at
        )
        clock.value += timedelta(seconds=121)
        with sessions() as session, session.begin():
            newer = claim_refresh(
                session,
                organisation_id=admin.organisation_id,
                provider=provider,
                clock=lambda: clock.value,
            )
            assert newer is not None
        with sessions() as session, session.begin():
            new_feed = parsed(
                provider, requested_cves=requested_cves, fetched_at=clock.value
            )
            result = finish_refresh(
                session,
                organisation_id=admin.organisation_id,
                provider=provider,
                token=newer,
                feed=new_feed,
                clock=lambda: clock.value,
            )
            accepted.append(result.id)  # type: ignore[union-attr]
        if provider_fails:
            raise IntelligenceError()
        return stale_feed

    assert (
        management.refresh_due(sessions, ENABLED, fetcher=slow).status == "superseded"
    )
    with sessions() as session:
        state = session.get(
            ThreatIntelProviderState, (admin.organisation_id, "first-epss")
        )
        assert state.snapshot_id == accepted[0]
        assert state.last_success_at == clock.value.replace(tzinfo=None)
        assert state.consecutive_failures == 0 and state.last_error_code is None
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 1
        )


def follow(session, admin, *, revision=0):
    """Enable EPSS without a fixed selection: follow the active findings."""
    return management.update_configuration(
        session,
        admin,
        ENABLED,
        "first-epss",
        ConfigurationRequest(
            schemaVersion="intelligence-configuration-request-v1",
            expectedRevision=revision,
            enabled=True,
            requestedCves=[],
        ),
        "worker-test-follow",
    )


def finding(session, organisation_id, cve, *, state="active", finding_type=None):
    _, identifier = subject(session, organisation_id=organisation_id, cve=cve)
    row = session.get(Finding, identifier)
    if state != "active":
        row.state = row.operational_state = state
        row.resolved_at = NOW if state == "resolved" else None
    if finding_type is not None:
        row.finding_type = finding_type
    session.flush()


class Epss:
    """FIRST as a transport: records each lookup and omits CVEs it does not know."""

    def __init__(self, unknown=()):
        self.calls: list[tuple[str, ...]] = []
        self.unknown = set(unknown)

    def __call__(self, provider, *, requested_cves, fetched_at):
        assert provider == "first-epss"
        self.calls.append(requested_cves)
        data = [
            {
                "cve": cve,
                "epss": "0.6",
                "percentile": "0.9",
                "date": fetched_at.date().isoformat(),
            }
            for cve in requested_cves
            if cve not in self.unknown
        ]
        return parse_epss(
            json.dumps(
                {
                    "status": "OK",
                    "status-code": 200,
                    "version": "1.0",
                    "total": len(data),
                    "offset": 0,
                    "limit": 100,
                    "data": data,
                }
            ).encode(),
            requested_cves=requested_cves,
            fetched_at=fetched_at,
        )


def test_epss_without_a_selection_follows_only_this_tenants_active_cve_findings(
    database,
):
    sessions, _clock = database
    with sessions() as session, session.begin():
        admin, other = actor(session), actor(session)
        follow(session, admin)
        for cve in ("CVE-2026-2000", "CVE-2026-1000", "CVE-2026-1000"):
            finding(session, admin.organisation_id, cve)
        finding(session, admin.organisation_id, "CVE-2026-3000", state="resolved")
        finding(session, admin.organisation_id, "CVE-2026-4000", state="historical")
        finding(session, admin.organisation_id, "CVE-2026-5000", finding_type="license")
        finding(session, admin.organisation_id, "GHSA-aaaa-bbbb-cccc")
        finding(session, admin.organisation_id, "CVE-invalid")
        finding(session, other.organisation_id, "CVE-2026-6000")
    epss = Epss()
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
    assert epss.calls == [("CVE-2026-1000", "CVE-2026-2000")]
    # The saved selection stays empty; the lookup itself is kept with the snapshot.
    with sessions() as session:
        snapshot = session.scalar(select(ThreatIntelSnapshot))
        assert snapshot.payload["requestedCves"] == ["CVE-2026-1000", "CVE-2026-2000"]


def test_epss_follow_looks_up_a_new_finding_within_the_hour_and_the_rest_daily(
    database,
):
    sessions, clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        follow(session, admin)
        finding(session, admin.organisation_id, "CVE-2026-1000")
    epss = Epss()

    def tick(**elapsed):
        clock.value += timedelta(**elapsed)
        return management.refresh_due(sessions, ENABLED, fetcher=epss).status

    assert tick() == "updated"
    # Everything is covered today: the hourly check itself sends nothing.
    assert tick(minutes=61) == "not_due" and len(epss.calls) == 1
    with sessions() as session, session.begin():
        finding(session, admin.organisation_id, "CVE-2026-2000")
    assert tick(seconds=15) == "updated"
    assert "CVE-2026-2000" in epss.calls[-1] and len(epss.calls) == 2
    with sessions() as session, session.begin():
        finding(session, admin.organisation_id, "CVE-2026-3000")
    # Never more than one lookup an hour, however many findings arrive.
    assert tick(minutes=5) == "not_due"
    assert tick(minutes=56) == "updated" and len(epss.calls) == 3
    assert tick(minutes=61) == "not_due"
    assert tick(days=1) == "updated" and len(epss.calls) == 4
    assert epss.calls[-1] == ("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")


def test_epss_follow_rotates_through_more_cves_than_one_lookup_can_hold(database):
    sessions, clock = database
    cves = [f"CVE-2026-{number}" for number in range(1000, 1230)]
    with sessions() as session, session.begin():
        admin = actor(session)
        follow(session, admin)
        for cve in cves:
            finding(session, admin.organisation_id, cve)
    # More than a full batch FIRST never scores must not crowd out the others.
    epss = Epss(unknown=cves[:99])
    for _ in range(3):
        assert (
            management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
        )
        clock.value += timedelta(minutes=61)
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "not_due"
    assert all(len(call) == 100 for call in epss.calls)
    assert {cve for call in epss.calls for cve in call} == set(cves)


def test_epss_follow_survives_a_wave_of_cves_that_first_has_not_scored_yet(database):
    sessions, clock = database
    wave = [f"CVE-2026-{number}" for number in range(5000, 5150)]
    with sessions() as session, session.begin():
        admin = actor(session)
        follow(session, admin)
        finding(session, admin.organisation_id, "CVE-2026-9000")
    epss = Epss(unknown=wave)
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
    with sessions() as session, session.begin():
        for cve in wave:
            finding(session, admin.organisation_id, cve)
    # An answer without a single score counts as an outage and starts a backoff.
    for _ in range(2):
        clock.value += timedelta(minutes=61)
        assert (
            management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
        )
    assert {cve for call in epss.calls for cve in call} == {"CVE-2026-9000", *wave}


def test_epss_follow_keeps_long_identifiers_within_the_lookup_limit(database):
    sessions, _clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        follow(session, admin)
        for number in range(100):
            finding(session, admin.organisation_id, f"CVE-2026-{'1' * 16}{number:03d}")
    epss = Epss()
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
    assert 1 <= len(epss.calls[0]) < 100 and len(",".join(epss.calls[0])) <= 2000


def test_epss_follow_without_active_cves_neither_fetches_nor_blocks_others(database):
    sessions, clock = database
    with sessions() as session, session.begin():
        empty = actor(session)
        follow(session, empty)
    clock.value += timedelta(minutes=1)
    with sessions() as session, session.begin():
        busy = actor(session)
        follow(session, busy)
        finding(session, busy.organisation_id, "CVE-2026-1000")
    epss = Epss()
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "updated"
    assert management.refresh_due(sessions, ENABLED, fetcher=epss).status == "not_due"
    assert len(epss.calls) == 1
    with sessions() as session:
        assert (
            session.get(ThreatIntelProviderState, (empty.organisation_id, "first-epss"))
            is None
        )


def test_switching_from_follow_to_a_fixed_selection_supersedes_the_running_lookup(
    database,
):
    sessions, _clock = database
    with sessions() as session, session.begin():
        admin = actor(session)
        follow(session, admin)
        finding(session, admin.organisation_id, "CVE-2026-1000")
    epss = Epss()

    def fetch(provider, *, requested_cves, fetched_at):
        with sessions() as session, session.begin():
            configure(session, admin, revision=1)
        return epss(provider, requested_cves=requested_cves, fetched_at=fetched_at)

    assert (
        management.refresh_due(sessions, ENABLED, fetcher=fetch).status == "superseded"
    )
    with sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(ThreatIntelSnapshot)) == 0
        )
