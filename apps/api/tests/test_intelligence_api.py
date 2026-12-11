from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import store_feed
from repocheck_api.models import Finding, RiskEvaluation
from repocheck_api.risk.service import evaluate_findings
from sqlalchemy import func, select
from test_evidence_api import ADMIN_HEADERS, create_service
from test_risk_service import _create_finding


def _app(client: TestClient) -> FastAPI:
    assert isinstance(client.app, FastAPI)
    return client.app


def _subject(
    client: TestClient, *, foreign: bool = False, rule: str = "CVE-2021-44228"
):
    assert isinstance(client.app, FastAPI)
    own_org = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()["organisation_id"]
    with _app(client).state.session_factory() as session, session.begin():
        org, finding_id = _create_finding(
            session, organisation_id=None if foreign else own_org
        )
        finding = session.get(Finding, finding_id)
        assert finding is not None
        finding.identity_snapshot = {**finding.identity_snapshot, "ruleId": rule}
        session.flush()
        evaluate_findings(session, organisation_id=org, finding_ids=[finding_id])
    return org, finding_id


def _feed() -> IntelFeed:
    return IntelFeed(
        provider="first-epss",
        source_time=datetime.now(UTC).replace(
            hour=0, minute=0, second=0, microsecond=0
        ),
        source_version="1.0",
        raw_digest="a" * 64,
        records=(IntelRecord(cve_id="CVE-2021-44228", epss="0.8", percentile="0.9"),),
        requested_cves=("CVE-2021-44228",),
    )


def test_auth_precedes_invalid_identifier_and_query(client: TestClient):
    path = "/api/v1/findings/not-a-uuid/intelligence?unexpected=private-input"
    assert client.get(path).status_code == 401
    for scope in ("scans:read", "evidence:read", "scans:ingest"):
        service = create_service(
            client, f"intel-denied-{scope.replace(':', '-')}", [scope]
        )
        response = client.get(
            path, headers={"Authorization": f"Bearer {service['token']}"}
        )
        assert response.status_code == 403
        assert "private-input" not in response.text
    reader = create_service(client, "intel-reader", ["findings:read"])
    response = client.get(
        "/api/v1/findings/not-a-uuid/intelligence",
        headers={"Authorization": f"Bearer {reader['token']}"},
    )
    assert response.status_code == 404


def test_current_feed_does_not_mutate_retained_risk(client: TestClient):
    org, finding_id = _subject(client)
    path = f"/api/v1/findings/{finding_id}/intelligence"
    risk_before = client.get(
        f"/api/v1/findings/{finding_id}/risk", headers=ADMIN_HEADERS
    ).json()
    absent = client.get(path, headers=ADMIN_HEADERS)
    assert absent.status_code == 200
    assert all(row["status"] == "missing" for row in absent.json()["providers"])
    with _app(client).state.session_factory() as session, session.begin():
        snapshot = store_feed(
            session, organisation_id=org, feed=_feed(), fetched_at=datetime.now(UTC)
        )
        snapshot_id = snapshot.id
        count = session.scalar(select(func.count()).select_from(RiskEvaluation))
    current = client.get(path, headers=ADMIN_HEADERS)
    assert current.status_code == 200
    assert current.headers["cache-control"] == "no-store"
    assert current.json()["cveId"] == "CVE-2021-44228"
    epss = current.json()["providers"][1]
    assert epss["epss"] == "0.8"
    assert epss["status"] == "fresh"
    assert epss["snapshotId"] == snapshot_id
    assert epss["contentDigest"].startswith("sha256:")
    retained = client.get(
        path, params={"snapshotId": snapshot_id}, headers=ADMIN_HEADERS
    )
    assert retained.status_code == 200
    assert retained.json()["providers"][1]["epss"] == "0.8"
    risk_after = client.get(
        f"/api/v1/findings/{finding_id}/risk", headers=ADMIN_HEADERS
    ).json()
    assert risk_after == risk_before
    with _app(client).state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(RiskEvaluation)) == count


def test_foreign_and_wrong_cve_snapshots_return_uniform_404(client: TestClient):
    org, own = _subject(client)
    _, other_cve = _subject(client, rule="CVE-2020-1234")
    foreign_org, foreign = _subject(client, foreign=True)
    with _app(client).state.session_factory() as session, session.begin():
        snapshot_id = store_feed(
            session, organisation_id=org, feed=_feed(), fetched_at=datetime.now(UTC)
        ).id
        foreign_snapshot = store_feed(
            session,
            organisation_id=foreign_org,
            feed=_feed(),
            fetched_at=datetime.now(UTC),
        ).id
    urls = [
        f"/api/v1/findings/{foreign}/intelligence",
        f"/api/v1/findings/{uuid4()}/intelligence",
        "/api/v1/findings/not-a-uuid/intelligence",
        f"/api/v1/findings/{own}/intelligence?snapshotId={foreign_snapshot}",
        f"/api/v1/findings/{other_cve}/intelligence?snapshotId={snapshot_id}",
        f"/api/v1/findings/{own}/intelligence?snapshotId=invalid",
    ]
    for url in urls:
        response = client.get(url, headers=ADMIN_HEADERS)
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "BROWSE_NOT_FOUND"
        assert foreign_org not in response.text


@pytest.mark.parametrize("query", ["unexpected=secret", "snapshotId=x&snapshotId=y"])
def test_query_rejects_unknown_and_duplicate_values(client: TestClient, query: str):
    _, finding_id = _subject(client)
    response = client.get(
        f"/api/v1/findings/{finding_id}/intelligence?{query}", headers=ADMIN_HEADERS
    )
    assert response.status_code == 400
    assert "secret" not in response.text


def test_non_cve_does_not_turn_missing_intelligence_into_zero(client: TestClient):
    _, finding_id = _subject(client, rule="GHSA-example")
    response = client.get(
        f"/api/v1/findings/{finding_id}/intelligence", headers=ADMIN_HEADERS
    )
    assert response.status_code == 200
    assert response.json()["cveId"] is None
    assert all(
        row["epss"] is None and row["knownExploited"] is None
        for row in response.json()["providers"]
    )


def test_corrupt_snapshot_returns_safe_error(client: TestClient):
    org, finding_id = _subject(client)
    with _app(client).state.session_factory() as session, session.begin():
        snapshot = store_feed(
            session, organisation_id=org, feed=_feed(), fetched_at=datetime.now(UTC)
        )
        snapshot.payload = {"hostile": "private-canary"}
    response = client.get(
        f"/api/v1/findings/{finding_id}/intelligence", headers=ADMIN_HEADERS
    )
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "INTELLIGENCE_INTEGRITY_ERROR"
    assert "private-canary" not in response.text
    assert "Traceback" not in response.text
