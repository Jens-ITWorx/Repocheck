from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import store_feed
from repocheck_api.models import RiskContextVersion, RiskEvaluation
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from sqlalchemy import func, select
from test_evidence_api import ADMIN_HEADERS
from test_intelligence_api import _subject

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2021-44228"


def _app(client: TestClient) -> FastAPI:
    assert isinstance(client.app, FastAPI)
    return client.app


def _epss() -> IntelFeed:
    return IntelFeed(
        provider="first-epss",
        source_time=NOW.replace(hour=0),
        source_version="1.0",
        raw_digest="a" * 64,
        records=(IntelRecord(cve_id=CVE, epss="0.8", percentile="0.9"),),
        requested_cves=(CVE,),
    )


def _apply(client, org, finding_id, now=NOW):
    with _app(client).state.session_factory() as session, session.begin():
        result = apply_finding_intelligence_context(
            session, organisation_id=org, finding_id=finding_id, clock=lambda: now
        )
        return None if result is None else result.id


def _capture(client):
    org, finding_id = _subject(client)
    with _app(client).state.session_factory() as session, session.begin():
        store_feed(session, organisation_id=org, feed=_epss(), fetched_at=NOW)
    evaluation_id = _apply(client, org, finding_id)
    assert evaluation_id is not None
    return org, finding_id, evaluation_id


def test_risk_http_exposes_exact_captured_sources_and_idempotent_score(
    client: TestClient,
):
    org, finding_id, evaluation_id = _capture(client)
    path = f"/api/v1/findings/{finding_id}/risk"
    response = client.get(path, headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["score"] == 50
    assert data["evaluationId"] == evaluation_id
    source = data["contextSources"]
    assert source["schemaVersion"] == "risk-context-sources-v1"
    assert source["cveId"] == CVE
    context = data["inputSnapshot"]["context"]
    assert context["schemaVersion"] == "risk-context-v2"
    assert context["intelligenceContextId"] == source["contextId"]
    assert "sha256:" + context["sourceDigest"] == source["contentDigest"]
    assert source["providers"][0]["epss"] == "0.8"
    assert source["providers"][0]["statusAtSelection"] == "fresh"
    with _app(client).state.session_factory() as session:
        count = session.scalar(select(func.count()).select_from(RiskEvaluation))
    assert _apply(client, org, finding_id, NOW + timedelta(minutes=1)) == evaluation_id
    with _app(client).state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(RiskEvaluation)) == count


def test_new_facts_do_not_rewrite_historical_http_risk_sources(client: TestClient):
    org, finding_id, first_id = _capture(client)
    path = f"/api/v1/findings/{finding_id}/risk"
    first = client.get(path, headers=ADMIN_HEADERS).json()
    newer = NOW + timedelta(days=1)
    with _app(client).state.session_factory() as session, session.begin():
        store_feed(
            session,
            organisation_id=org,
            fetched_at=newer,
            feed=IntelFeed(
                provider="cisa-kev",
                source_time=newer.replace(hour=0),
                source_version="2026.10.15",
                raw_digest="b" * 64,
                records=(IntelRecord(cve_id=CVE, known_exploited=True),),
            ),
        )
    # Feed storage and reads alone leave the evaluated context untouched.
    assert client.get(path, headers=ADMIN_HEADERS).json() == first
    second_id = _apply(client, org, finding_id, newer)
    assert second_id != first_id
    current = client.get(path, headers=ADMIN_HEADERS).json()
    assert current["score"] == 75
    historic = client.get(
        path, params={"evaluationId": first_id}, headers=ADMIN_HEADERS
    )
    assert historic.status_code == 200
    assert historic.json()["score"] == first["score"]
    assert historic.json()["contextSources"] == first["contextSources"]
    assert historic.json()["inputSnapshot"] == first["inputSnapshot"]
    assert historic.json()["isCurrent"] is False


def test_legacy_risk_has_no_invented_sources(client: TestClient):
    _, finding_id = _subject(client)
    response = client.get(f"/api/v1/findings/{finding_id}/risk", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json()["contextSources"] is None
    assert (
        response.json()["inputSnapshot"]["context"]["schemaVersion"]
        == "risk-context-v1"
    )


def test_corrupt_bound_context_returns_fixed_safe_http_error(client: TestClient):
    _, finding_id, _ = _capture(client)
    path = f"/api/v1/findings/{finding_id}/risk"
    context_id = client.get(path, headers=ADMIN_HEADERS).json()["contextSources"][
        "contextId"
    ]
    with _app(client).state.session_factory() as session, session.begin():
        version = session.get(RiskContextVersion, context_id)
        assert version is not None
        version.payload = {**version.payload, "hostile": "private-context-canary"}
    response = client.get(path, headers=ADMIN_HEADERS)
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "RISK_INTEGRITY_ERROR"
    assert "private-context-canary" not in response.text
    assert "Traceback" not in response.text


def test_foreign_evaluation_and_bound_sources_are_hidden(client: TestClient):
    _, own, foreign_id = _capture(client)
    _, foreign = _subject(client, foreign=True)
    response = client.get(
        f"/api/v1/findings/{foreign}/risk",
        params={"evaluationId": foreign_id},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 404
    own_path = f"/api/v1/findings/{own}/risk"
    assert client.get(own_path).status_code == 401
