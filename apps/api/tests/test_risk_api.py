from __future__ import annotations

import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.models import RiskEvaluation
from repocheck_api.risk.service import evaluate_findings
from sqlalchemy import select
from test_evidence_api import ADMIN_HEADERS, assert_error, create_service
from test_risk_service import _create_finding


def test_risk_resource_requires_authentication_before_lookup(
    client: TestClient,
) -> None:
    response = client.get(
        "/api/v1/findings/not-a-uuid/risk",
        params={"evaluationId": "also-not-a-uuid"},
    )

    error = assert_error(response, 401)
    assert error["code"] == "RISK_AUTHENTICATION_REQUIRED"


@pytest.mark.parametrize("scope", ["scans:read", "scans:ingest", "evidence:read"])
def test_scanner_and_evidence_scopes_do_not_grant_risk_read(
    client: TestClient, scope: str
) -> None:
    service = create_service(client, f"risk-denied-{scope.replace(':', '-')}", [scope])
    response = client.get(
        "/api/v1/findings/not-a-uuid/risk",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    error = assert_error(response, 403)
    assert error["code"] == "RISK_ACCESS_DENIED"


def test_findings_read_scope_reaches_tenant_scoped_lookup(client: TestClient) -> None:
    service = create_service(client, "risk-reader", ["findings:read"])
    response = client.get(
        "/api/v1/findings/not-a-uuid/risk",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    error = assert_error(response, 404)
    assert error["code"] == "RISK_NOT_FOUND"
    assert response.headers.get("x-request-id")
    assert uuid.UUID(response.headers["x-request-id"])


def test_human_administrator_may_read_but_unknown_finding_is_hidden(
    client: TestClient,
) -> None:
    response = client.get(
        "/api/v1/findings/not-a-uuid/risk",
        headers={**ADMIN_HEADERS, "X-Request-ID": "attacker-request-id"},
    )

    error = assert_error(response, 404)
    assert error["code"] == "RISK_NOT_FOUND"
    request_id = response.headers["x-request-id"]
    assert uuid.UUID(request_id)
    assert request_id != "attacker-request-id"


def test_risk_lookup_hides_cross_tenant_and_cross_finding_evaluations(
    client: TestClient,
) -> None:
    assert isinstance(client.app, FastAPI)
    actor = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    organisation_id = actor["organisation_id"]
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        own_org, first_finding = _create_finding(
            session, organisation_id=organisation_id
        )
        _, second_finding = _create_finding(session, organisation_id=organisation_id)
        foreign_org, foreign_finding = _create_finding(session)

    with sessions() as session, session.begin():
        first_eval = evaluate_findings(
            session, organisation_id=own_org, finding_ids=[first_finding]
        )[0]
        evaluate_findings(
            session, organisation_id=own_org, finding_ids=[second_finding]
        )
        evaluate_findings(
            session, organisation_id=foreign_org, finding_ids=[foreign_finding]
        )

    wrong_finding = client.get(
        f"/api/v1/findings/{second_finding}/risk",
        params={"evaluationId": first_eval},
        headers=ADMIN_HEADERS,
    )
    foreign = client.get(
        f"/api/v1/findings/{foreign_finding}/risk", headers=ADMIN_HEADERS
    )
    absent = client.get(f"/api/v1/findings/{uuid.uuid4()}/risk", headers=ADMIN_HEADERS)

    assert_error(wrong_finding, 404)
    assert_error(foreign, 404)
    assert_error(absent, 404)
    assert wrong_finding.json() == {
        "error": {
            **wrong_finding.json()["error"],
            "code": "RISK_NOT_FOUND",
        }
    }
    assert foreign.json()["error"]["code"] == absent.json()["error"]["code"]


def test_known_unassessed_finding_is_409_and_corruption_is_safe_500(
    client: TestClient,
) -> None:
    assert isinstance(client.app, FastAPI)
    actor = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    organisation_id = actor["organisation_id"]
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        _, finding_id = _create_finding(session, organisation_id=organisation_id)

    not_evaluated = client.get(
        f"/api/v1/findings/{finding_id}/risk", headers=ADMIN_HEADERS
    )
    error = assert_error(not_evaluated, 409)
    assert error["code"] == "RISK_NOT_EVALUATED"
    history_path = f"/api/v1/findings/{finding_id}/risk/history"
    empty = client.get(history_path, headers=ADMIN_HEADERS)
    assert empty.status_code == 200
    assert empty.json()["items"] == []
    assert empty.json()["nextOffset"] is None
    assert_error(client.get(history_path + "?limit=26", headers=ADMIN_HEADERS), 400)

    with sessions() as session, session.begin():
        evaluation_id = evaluate_findings(
            session, organisation_id=organisation_id, finding_ids=[finding_id]
        )[0]
    with sessions() as session, session.begin():
        evaluation = session.scalar(
            select(RiskEvaluation).where(RiskEvaluation.id == evaluation_id)
        )
        assert evaluation is not None
        contribution = dict(evaluation.contributions[0])
        contribution["value"] = int(contribution["value"]) + 1
        evaluation.contributions = [contribution, *evaluation.contributions[1:]]

    corrupted = client.get(f"/api/v1/findings/{finding_id}/risk", headers=ADMIN_HEADERS)
    error = assert_error(corrupted, 500)
    assert error["code"] == "RISK_INTEGRITY_ERROR"
    assert "Traceback" not in corrupted.text
    assert "CRITICAL" not in corrupted.text
    history_error = assert_error(client.get(history_path, headers=ADMIN_HEADERS), 500)
    assert history_error["code"] == "RISK_INTEGRITY_ERROR"
