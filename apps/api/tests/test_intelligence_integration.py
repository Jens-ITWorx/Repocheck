"""Managed real-service gates; never substitute SQLite for these checks."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier, Event
from typing import Any, cast

import pytest
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import (
    claim_refresh,
    finish_refresh,
    lookup_intelligence,
    store_feed,
)
from repocheck_api.models import AuditEvent, Organisation, ThreatIntelSnapshot, new_id
from scan_test_support import isolated_scan_services
from sqlalchemy import func, select, text

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2021-44228"


def _feed():
    return IntelFeed(
        provider="first-epss",
        source_time=NOW.replace(hour=0),
        source_version="1.0",
        raw_digest="a" * 64,
        records=(IntelRecord(cve_id=CVE, epss="0.7", percentile="0.9"),),
        requested_cves=(CVE,),
    )


def _org(sessions):
    org = new_id()
    with sessions() as session, session.begin():
        session.add(
            Organisation(
                id=org, slug=f"intel-{org[-12:]}", name="Managed intelligence test"
            )
        )
    return org


def test_actual_services_concurrent_refresh_claims_have_one_owner():
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        org = _org(services.sessions)
        barrier = Barrier(2)

        def claim():
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                barrier.wait(timeout=10)
                return claim_refresh(
                    session,
                    organisation_id=org,
                    provider="first-epss",
                    clock=lambda: NOW,
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(claim) for _ in range(2)]
            tokens = [future.result(timeout=20) for future in futures]
        assert sum(token is not None for token in tokens) == 1
        token = next(token for token in tokens if token is not None)
        with services.sessions() as session, session.begin():
            result = finish_refresh(
                session,
                organisation_id=org,
                provider="first-epss",
                token=token,
                feed=_feed(),
                clock=lambda: NOW + timedelta(seconds=1),
            )
            assert isinstance(result, ThreatIntelSnapshot)
        with services.sessions() as session:
            data = lookup_intelligence(
                session, organisation_id=org, cve_id=CVE, now=NOW
            )
            providers = cast(list[dict[str, Any]], data["providers"])
            assert providers[1]["epss"] == "0.7"


def test_actual_services_lock_wait_samples_completion_clock_after_lock():
    with isolated_scan_services() as services:
        org = _org(services.sessions)
        with services.sessions() as session, session.begin():
            token = claim_refresh(
                session, organisation_id=org, provider="first-epss", clock=lambda: NOW
            )
        assert token is not None
        started = Event()
        clock_called = Event()
        current_time = [NOW]

        def clock():
            clock_called.set()
            return current_time[0]

        def complete():
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                started.set()
                return finish_refresh(
                    session,
                    organisation_id=org,
                    provider="first-epss",
                    token=token,
                    feed=_feed(),
                    clock=clock,
                )

        with ThreadPoolExecutor(max_workers=1) as pool:
            with services.sessions() as blocker, blocker.begin():
                blocker.scalar(
                    select(Organisation)
                    .where(Organisation.id == org)
                    .with_for_update(key_share=True)
                )
                future = pool.submit(complete)
                assert started.wait(timeout=5)
                assert not clock_called.wait(timeout=0.1)
                current_time[0] = NOW + timedelta(seconds=121)
            assert future.result(timeout=15) is None
        assert clock_called.is_set()
        with services.sessions() as session:
            assert (
                session.scalar(select(func.count()).select_from(ThreatIntelSnapshot))
                == 0
            )


def test_actual_services_intelligence_writers_coexist_with_audit_fk_locks():
    with isolated_scan_services() as services:
        org = _org(services.sessions)
        barrier = Barrier(2)

        def retain(index):
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                session.add(
                    AuditEvent(
                        id=new_id(),
                        organisation_id=org,
                        actor_type="service",
                        actor_id=None,
                        action="intelligence.test",
                        target_type="organisation",
                        target_id=org,
                        payload={"test": index},
                    )
                )
                session.flush()
                barrier.wait(timeout=10)
                return store_feed(
                    session, organisation_id=org, feed=_feed(), fetched_at=NOW
                ).id

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(retain, index) for index in range(2)]
            ids = [future.result(timeout=20) for future in futures]
        assert ids[0] == ids[1]
        with services.sessions() as session:
            assert (
                session.scalar(select(func.count()).select_from(ThreatIntelSnapshot))
                == 1
            )
