"""Human feed configuration contracts; these HTTP tests perform no provider I/O."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.intelligence import management
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.management_router import router
from repocheck_api.intelligence.service import finish_refresh, store_feed
from repocheck_api.models import (
    Organisation,
    OrganisationMembership,
    ThreatIntelProviderState,
    ThreatIntelSnapshot,
    User,
)
from repocheck_api.settings import Settings
from sqlalchemy.orm import sessionmaker


@pytest.fixture
def feed_database(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'feed-management.db'}")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    org_id, user_id = str(uuid4()), str(uuid4())
    with sessions() as session, session.begin():
        session.add(
            Organisation(
                id=org_id,
                slug="feed-management-test",
                name="Feed management test",
                mode="real",
            )
        )
        session.add(
            User(
                id=user_id,
                external_subject="feed-management-test-author",
                display_name="Test author",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=org_id, user_id=user_id, role="administrator"
            )
        )
    try:
        yield sessions, org_id, user_id
    finally:
        engine.dispose()


def client_for(database, *, role="administrator", kind="user", dispatch=False):
    sessions, org_id, user_id = database
    application = FastAPI()
    application.state.session_factory = sessions
    application.state.settings = Settings(intelligence_refresh_enabled=dispatch)
    application.include_router(router)
    application.dependency_overrides[current_actor] = lambda: Actor(
        kind, user_id, org_id, role
    )
    return TestClient(application)


def body(revision=0, enabled=True, cves=None):
    return {
        "schemaVersion": "intelligence-configuration-request-v1",
        "expectedRevision": revision,
        "enabled": enabled,
        "requestedCves": [] if cves is None else cves,
    }


def test_retained_provider_snapshot_metadata_is_scoped_and_verified(feed_database):
    sessions, org, _ = feed_database
    now = datetime.now(UTC)
    source_time = (now - timedelta(days=3)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    old = IntelFeed(
        provider="first-epss",
        source_time=source_time,
        source_version="1.0",
        raw_digest="a" * 64,
        records=(IntelRecord(cve_id="CVE-2026-1000", epss="0.3", percentile="0.4"),),
        requested_cves=("CVE-2026-1000",),
    )
    with sessions.begin() as session:
        snapshot = store_feed(session, organisation_id=org, feed=old, fetched_at=now)
        snapshot_id = snapshot.id
        new = store_feed(
            session,
            organisation_id=org,
            feed=replace(
                old, source_time=now.replace(hour=0, minute=0, second=0, microsecond=0)
            ),
            fetched_at=now + timedelta(microseconds=1),
        )
        new_id = new.id
        foreign_id = str(uuid4())
        session.add(
            Organisation(
                id=foreign_id,
                slug="another-feed-test",
                name="Another tenant",
                mode="real",
            )
        )
    path = f"/api/v1/intelligence/providers/first-epss/snapshots/{snapshot_id}"
    with client_for(feed_database, role="project_owner") as client:
        response = client.get(path)
        assert (
            response.status_code == 200
            and response.headers["cache-control"] == "no-store"
        )
        data = response.json()
        assert data.pop("asOf") >= data["fetchedAt"]
        assert data == {
            "schemaVersion": "intelligence-provider-snapshot-v1",
            "organisationId": org,
            "provider": "first-epss",
            "snapshotId": snapshot_id,
            "contentDigest": f"sha256:{old.content_digest}",
            "sourceTime": source_time.isoformat(timespec="microseconds").replace(
                "+00:00", "Z"
            ),
            "fetchedAt": now.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "status": "stale",
        }
        assert client.get(path.replace("first-epss", "cisa-kev")).status_code == 404
        assert client.get(path.replace(snapshot_id, new_id)).json()["status"] == "fresh"
        assert client.get(path + "?refresh=true").status_code == 400
        assert client.post(path).status_code == 405
    with client_for((sessions, foreign_id, feed_database[2])) as client:
        assert client.get(path).status_code == 404
    with client_for(feed_database, kind="service") as client:
        assert client.get(path).status_code == 403
    with sessions.begin() as session:
        session.get(ThreatIntelSnapshot, snapshot_id).content_digest = "b" * 64
    with client_for(feed_database) as client:
        response = client.get(path)
        assert response.status_code == 503
        assert old.content_digest not in response.text


def test_feed_configuration_is_opt_in_cas_and_does_not_fetch(
    feed_database, monkeypatch
):
    def forbidden_fetch(*args, **kwargs):
        raise AssertionError("HTTP configuration must not invoke the refresh producer")

    monkeypatch.setattr(management, "refresh_provider", forbidden_fetch)
    with client_for(feed_database) as client:
        empty = client.get("/api/v1/intelligence/providers")
        assert empty.status_code == 200 and empty.headers["cache-control"] == "no-store"
        assert empty.json()["dispatchAvailable"] is False
        assert [p["provider"] for p in empty.json()["providers"]] == [
            "cisa-kev",
            "first-epss",
        ]
        assert all(
            p["revision"] == 0 and p["enabled"] is False
            for p in empty.json()["providers"]
        )
        changed = client.post(
            "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
        )
        assert changed.status_code == 200
        configured = changed.json()["providers"][0]
        assert configured["revision"] == 1 and configured["enabled"] is True
        assert configured["updatedBy"]["actorId"] == feed_database[2]
        assert (
            configured["snapshotId"] is None
            and configured["lastSuccessfulRefreshAt"] is None
        )
        stale = client.post(
            "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
        )
        assert stale.status_code == 409
        assert stale.json()["error"]["code"] == "INTELLIGENCE_CONFIGURATION_CONFLICT"


@pytest.mark.parametrize(
    "change",
    [
        {"expectedRevision": True},
        {"enabled": "true"},
        {"endpoint": "https://DO_NOT_ECHO.invalid"},
        {"requestedCves": ["CVE-2026-2000", "CVE-2026-1000"]},
        {"requestedCves": ["CVE-2026-1000", "CVE-2026-1000"]},
        {"requestedCves": ["cve-2026-1000"]},
        {"requestedCves": ["CVE-2026-1000"] * 101},
    ],
)
def test_configuration_rejects_noncanonical_or_unbounded_input(feed_database, change):
    with client_for(feed_database) as client:
        response = client.post(
            "/api/v1/intelligence/providers/first-epss/configuration",
            json={**body(cves=["CVE-2026-1000"]), **change},
        )
        assert response.status_code == 400
        assert "DO_NOT_ECHO" not in response.text


def test_fixed_provider_and_body_boundaries(feed_database):
    with client_for(feed_database) as client:
        for provider, payload in (
            ("cisa-kev", body(cves=["CVE-2026-1000"])),
            ("arbitrary", body()),
        ):
            assert (
                client.post(
                    f"/api/v1/intelligence/providers/{provider}/configuration",
                    json=payload,
                ).status_code
                == 400
            )
        assert (
            client.get("/api/v1/intelligence/providers?refresh=true").status_code == 400
        )
        assert (
            client.post(
                "/api/v1/intelligence/providers/cisa-kev/configuration",
                content=b" " * 8193,
                headers={"content-type": "application/json"},
            ).status_code
            == 413
        )
        assert (
            client.post(
                "/api/v1/intelligence/providers/cisa-kev/configuration",
                content='{"enabled":true,"enabled":false}',
                headers={"content-type": "application/json"},
            ).status_code
            == 400
        )


def test_epss_without_a_selection_is_saved_and_read_back_as_enabled(feed_database):
    path = "/api/v1/intelligence/providers"
    with client_for(feed_database, dispatch=True) as client:
        saved = client.post(f"{path}/first-epss/configuration", json=body())
        assert saved.status_code == 200
        provider = client.get(path).json()["providers"][1]
        assert (provider["enabled"], provider["requestedCves"]) == (True, [])


def test_disabled_config_fences_previous_lease_without_erasing_backoff(feed_database):
    sessions, org_id, _ = feed_database
    with client_for(feed_database, dispatch=True) as client:
        assert (
            client.post(
                "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
            ).status_code
            == 200
        )
        now = datetime.now(UTC)
        next_attempt = now + timedelta(minutes=15)
        with sessions() as session, session.begin():
            session.add(
                ThreatIntelProviderState(
                    organisation_id=org_id,
                    provider="cisa-kev",
                    last_attempt_at=now,
                    next_attempt_at=next_attempt,
                    consecutive_failures=3,
                    last_error_code="INTELLIGENCE_PROVIDER_UNAVAILABLE",
                    refresh_token="a" * 64,
                    lease_expires_at=now + timedelta(seconds=120),
                )
            )
        changed = client.post(
            "/api/v1/intelligence/providers/cisa-kev/configuration",
            json=body(revision=1, enabled=False),
        )
        assert (
            changed.status_code == 200
            and changed.json()["providers"][0]["refreshInProgress"] is False
        )
        with sessions() as session, session.begin():
            state = session.get(ThreatIntelProviderState, (org_id, "cisa-kev"))
            assert state.refresh_token is None and state.lease_expires_at is None
            assert state.consecutive_failures == 3
            assert state.next_attempt_at.replace(tzinfo=UTC) == next_attempt
            assert (
                finish_refresh(
                    session,
                    organisation_id=org_id,
                    provider="cisa-kev",
                    token="a" * 64,
                    feed=None,
                )
                is None
            )


def test_machine_and_demo_boundaries(feed_database):
    for role, kind in (
        (None, "service"),
        (None, "agent"),
        ("viewer", "user"),
        ("developer", "user"),
    ):
        with client_for(feed_database, role=role, kind=kind) as client:
            assert client.get("/api/v1/intelligence/providers").status_code == 403
            assert (
                client.post(
                    "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
                ).status_code
                == 403
            )
    for role in ("project_owner", "security_analyst"):
        with client_for(feed_database, role=role) as client:
            assert client.get("/api/v1/intelligence/providers").status_code == 200
            assert (
                client.post(
                    "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
                ).status_code
                == 403
            )
    sessions, org_id, _ = feed_database
    with sessions() as session, session.begin():
        session.get(Organisation, org_id).mode = "demo"
    with client_for(feed_database, dispatch=True) as client:
        assert (
            client.get("/api/v1/intelligence/providers").json()["dispatchAvailable"]
            is False
        )
        response = client.post(
            "/api/v1/intelligence/providers/cisa-kev/configuration", json=body()
        )
        assert (
            response.status_code == 403
            and response.json()["error"]["code"] == "INTELLIGENCE_DEMO_READ_ONLY"
        )
