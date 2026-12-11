from __future__ import annotations

import json
from typing import cast
from uuid import uuid4

import pytest
import test_oidc_api
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    Organisation,
    Project,
    Repository,
    RiskEvaluation,
    new_id,
)
from repocheck_api.risk.service import evaluate_findings
from repocheck_api.sla.router import sla_actor
from sqlalchemy import select
from test_evidence_api import ADMIN_HEADERS, assert_error, create_service
from test_oidc_api import PUBLIC_ORIGIN, login
from test_risk_service import _create_finding

oidc_client = test_oidc_api.oidc_client


def test_sla_openapi_documents_bounded_queries_and_exact_policy_body(
    client: TestClient,
) -> None:
    schema = client.get("/openapi.json").json()
    queue = schema["paths"]["/api/v1/action-queue"]["get"]
    parameters = {
        item["name"]: item["schema"]
        for item in queue["parameters"]
        if item["in"] == "query"
    }
    assert set(parameters) == {"limit", "cursor", "projectId", "status", "riskBand"}
    assert "not_evaluated" in parameters["riskBand"]["enum"]
    assert parameters["limit"]["maximum"] == 250
    assert parameters["cursor"]["maxLength"] == 4096
    policy = schema["paths"]["/api/v1/admin/projects/{project_id}/sla-policy"]["post"][
        "requestBody"
    ]["content"]["application/json"]["schema"]
    assert policy["additionalProperties"] is False
    assert set(policy["required"]) == {
        "schemaVersion",
        "version",
        "criticality",
        "bandDays",
    }
    assert policy["properties"]["bandDays"]["properties"]["immediate"]["minimum"] == 1


def test_sla_browser_configuration_enforces_csrf_and_current_membership(
    oidc_client,
) -> None:
    client, sessions, state, org_id, _, user_id = oidc_client
    assert login(client, state).status_code == 302
    project_id = new_id()
    with sessions() as session, session.begin():
        session.add(
            Project(
                id=project_id,
                organisation_id=org_id,
                slug="sso-sla",
                name="SSO SLA",
                created_by_actor_type="user",
                created_by_actor_id=user_id,
            )
        )
    csrf = client.get("/api/v1/auth/session").json()["csrfToken"]
    path = f"/api/v1/admin/projects/{project_id}/sla-policy"
    for headers in (
        {},
        {"Origin": PUBLIC_ORIGIN},
        {"Origin": "https://evil.example", "X-CSRF-Token": csrf},
        {"Origin": PUBLIC_ORIGIN, "X-CSRF-Token": "wrong"},
    ):
        for method in ("post", "delete"):
            response = getattr(client, method)(path, headers=headers)
            assert assert_error(response, 403)["code"] == "SLA_ACCESS_DENIED"
    headers = {"Origin": PUBLIC_ORIGIN, "X-CSRF-Token": csrf}
    configured = client.post(path, json=_definition(), headers=headers)
    assert configured.status_code == 200, configured.text
    from repocheck_api.models import OrganisationMembership

    with sessions() as session, session.begin():
        membership = session.get(OrganisationMembership, (org_id, user_id))
        assert membership is not None
        membership.role = "viewer"
    assert (
        assert_error(client.delete(path, headers=headers), 403)["code"]
        == "SLA_ACCESS_DENIED"
    )
    assert (
        client.get(f"/api/v1/projects/{project_id}/sla-policy").json()["status"]
        == "active"
    )


def _actor(client: TestClient) -> dict[str, str]:
    return client.get("/api/v1/me", headers=ADMIN_HEADERS).json()


def _subjects(client: TestClient, *, foreign: bool = False) -> tuple[str, str]:
    assert isinstance(client.app, FastAPI)
    actor = _actor(client)
    org_id = actor["organisation_id"]
    project_id, repository_id = new_id(), new_id()
    with client.app.state.session_factory() as session, session.begin():
        if foreign:
            org_id = new_id()
            session.add(
                Organisation(
                    id=org_id,
                    slug=f"foreign-{uuid4().hex[:16]}",
                    name="Foreign",
                    mode="real",
                )
            )
            session.flush()
        session.add(
            Project(
                id=project_id,
                organisation_id=org_id,
                slug=f"sla-{uuid4().hex[:16]}",
                name="SLA project",
                created_by_actor_type="user",
                created_by_actor_id=actor["actor_id"],
            )
        )
        session.flush()
        session.add(
            Repository(
                id=repository_id,
                organisation_id=org_id,
                project_id=project_id,
                canonical_key=f"repo-{repository_id}",
                created_by_actor_type="user",
                created_by_actor_id=actor["actor_id"],
            )
        )
        session.flush()
        _, finding_id = _create_finding(session, organisation_id=org_id)
        finding = session.get(Finding, finding_id)
        assert finding is not None
        finding.lineage_kind = "repository"
        finding.repository_id = repository_id
        finding.subject_type = finding.subject_identity = None
        session.flush()
        evaluate_findings(session, organisation_id=org_id, finding_ids=[finding_id])
    return project_id, finding_id


def _definition(version: str = "ops-v1") -> dict[str, object]:
    return {
        "schemaVersion": "sla-policy-v1",
        "version": version,
        "criticality": "critical",
        "bandDays": {"low": 90, "moderate": 30, "high": 7, "severe": 2, "immediate": 1},
    }


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/action-queue?limit=garbage",
        "/api/v1/findings/invalid/sla",
        "/api/v1/projects/invalid/sla-policy",
    ],
)
def test_sla_authentication_precedes_resource_and_query_validation(
    client: TestClient, path: str
) -> None:
    response = client.get(path)
    assert assert_error(response, 401)["code"] == "SLA_AUTHENTICATION_REQUIRED"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("scope", ["scans:read", "scans:ingest", "evidence:read"])
def test_sla_read_requires_findings_scope(client: TestClient, scope: str) -> None:
    service = create_service(client, f"sla-{scope.replace(':', '-')}", [scope])
    response = client.get(
        "/api/v1/action-queue?limit=garbage",
        headers={"Authorization": f"Bearer {service['token']}"},
    )
    assert assert_error(response, 403)["code"] == "SLA_ACCESS_DENIED"


def test_services_and_nonadmin_humans_cannot_configure_policy(
    client: TestClient,
) -> None:
    # Invented administrative scopes can no longer be minted at all.
    invented = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={"name": "sla-forged", "kind": "ci", "scopes": ["policy:write", "admin"]},
    )
    assert invented.status_code == 400
    service = create_service(
        client, "sla-reader", ["findings:read", "policy:read", "policy:evaluate"]
    )
    for method in ("post", "delete"):
        response = getattr(client, method)(
            "/api/v1/admin/projects/invalid/sla-policy",
            headers={"Authorization": f"Bearer {service['token']}"},
        )
        assert assert_error(response, 403)["code"] == "SLA_ACCESS_DENIED"
    assert isinstance(client.app, FastAPI)
    actor = _actor(client)
    client.app.dependency_overrides[sla_actor] = lambda: Actor(
        "user", actor["actor_id"], actor["organisation_id"], "security_analyst"
    )
    try:
        response = client.post(
            "/api/v1/admin/projects/invalid/sla-policy", content="invalid-json"
        )
        assert assert_error(response, 403)["code"] == "SLA_ACCESS_DENIED"
    finally:
        client.app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "query",
    [
        "limit=0",
        "limit=251",
        "limit=1&limit=2",
        "status=overdue&status=due",
        "riskBand=immediate&riskBand=severe",
        "riskBand=unknown",
        "projectId=",
        "unknown=1",
        "cursor=",
        "limit=1.0",
    ],
)
def test_invalid_and_duplicate_queue_parameters_are_rejected(
    client: TestClient, query: str
) -> None:
    response = client.get(f"/api/v1/action-queue?{query}", headers=ADMIN_HEADERS)
    assert assert_error(response, 400)["code"] == "SLA_INVALID_QUERY"


def test_sla_policy_is_explicit_idempotent_audited_and_does_not_rewrite_risk(
    client: TestClient,
) -> None:
    project_id, finding_id = _subjects(client)
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session:
        before = [
            (r.id, r.input_digest, r.evaluation_digest)
            for r in session.scalars(select(RiskEvaluation))
        ]
    initial = client.get(f"/api/v1/findings/{finding_id}/sla", headers=ADMIN_HEADERS)
    assert initial.status_code == 200, initial.text
    assert initial.json()["status"] == "not_configured"
    path = f"/api/v1/admin/projects/{project_id}/sla-policy"
    first = client.post(path, json=_definition(), headers=ADMIN_HEADERS)
    repeat = client.post(path, json=_definition(), headers=ADMIN_HEADERS)
    assert first.status_code == repeat.status_code == 200, first.text
    assert first.json() == repeat.json()
    active = client.get(f"/api/v1/findings/{finding_id}/sla", headers=ADMIN_HEADERS)
    assert active.status_code == 200, active.text
    assert active.json()["deadlineAt"] is not None
    assert active.json()["policy"]["versionId"] == first.json()["policy"]["versionId"]
    assert active.headers["cache-control"] == "no-store"
    queue = client.get(
        "/api/v1/action-queue", params={"projectId": project_id}, headers=ADMIN_HEADERS
    )
    assert queue.status_code == 200, queue.text
    assert [r["findingId"] for r in queue.json()["items"]] == [finding_id]
    band = queue.json()["items"][0]["risk"]["band"]
    filtered = client.get(
        "/api/v1/action-queue",
        params={"projectId": project_id, "riskBand": band},
        headers=ADMIN_HEADERS,
    )
    assert filtered.status_code == 200
    assert [row["findingId"] for row in filtered.json()["items"]] == [finding_id]
    no_match = client.get(
        "/api/v1/action-queue",
        params={"projectId": project_id, "riskBand": "not_evaluated"},
        headers=ADMIN_HEADERS,
    )
    assert no_match.status_code == 200 and no_match.json()["items"] == []
    disabled = client.delete(path, headers=ADMIN_HEADERS)
    assert disabled.status_code == 200 and disabled.json()["status"] == "not_configured"
    original = first.json()["policy"]
    version_path = (
        f"/api/v1/projects/{project_id}/sla-policy/versions/{original['versionId']}"
    )
    retained = client.get(version_path, headers=ADMIN_HEADERS)
    assert retained.status_code == 200, retained.text
    assert retained.json() == {
        "schemaVersion": "project-sla-policy-version-v1",
        "organisationId": _actor(client)["organisation_id"],
        "projectId": project_id,
        "policy": original,
    }
    assert retained.headers["cache-control"] == "no-store"
    assert (
        client.get(
            version_path.replace(project_id, str(uuid4())), headers=ADMIN_HEADERS
        ).status_code
        == 404
    )
    assert (
        client.get(f"/api/v1/findings/{finding_id}/sla", headers=ADMIN_HEADERS).json()[
            "status"
        ]
        == "not_configured"
    )
    with client.app.state.session_factory() as session:
        after = [
            (r.id, r.input_digest, r.evaluation_digest)
            for r in session.scalars(select(RiskEvaluation))
        ]
        assert before == after
        audit = list(
            session.scalars(
                select(AuditEvent).where(AuditEvent.target_id == project_id)
            )
        )
        assert len(audit) == 2
        assert all(
            r.actor_type == "user" and r.actor_id == _actor(client)["actor_id"]
            for r in audit
        )


def test_sla_foreign_and_missing_resources_share_safe_not_found(
    client: TestClient,
) -> None:
    project_id, finding_id = _subjects(client, foreign=True)
    for resource, identifier in [("projects", project_id), ("findings", finding_id)]:
        suffix = "sla-policy" if resource == "projects" else "sla"
        actual = client.get(
            f"/api/v1/{resource}/{identifier}/{suffix}", headers=ADMIN_HEADERS
        )
        missing = client.get(
            f"/api/v1/{resource}/{uuid4()}/{suffix}", headers=ADMIN_HEADERS
        )
        assert (
            assert_error(actual, 404)["code"]
            == assert_error(missing, 404)["code"]
            == "SLA_NOT_FOUND"
        )
    denied = client.post(
        f"/api/v1/admin/projects/{project_id}/sla-policy",
        json=_definition(),
        headers=ADMIN_HEADERS,
    )
    assert assert_error(denied, 404)["code"] == "SLA_NOT_FOUND"
    queue = client.get(
        "/api/v1/action-queue", params={"projectId": project_id}, headers=ADMIN_HEADERS
    )
    assert assert_error(queue, 404)["code"] == "SLA_NOT_FOUND"


@pytest.mark.parametrize("bad", [False, 0, 3651, 1.5, "7"])
def test_policy_days_reject_coercion_and_out_of_bounds(
    client: TestClient, bad: object
) -> None:
    project_id, _ = _subjects(client)
    data = _definition()
    data["bandDays"] = {**cast(dict[str, object], data["bandDays"]), "immediate": bad}
    response = client.post(
        f"/api/v1/admin/projects/{project_id}/sla-policy",
        json=data,
        headers=ADMIN_HEADERS,
    )
    assert assert_error(response, 400)["code"] == "SLA_INVALID_QUERY"


def test_policy_payload_bounded_duplicate_free_and_actor_tenant_only(
    client: TestClient,
) -> None:
    project_id, _ = _subjects(client)
    path = f"/api/v1/admin/projects/{project_id}/sla-policy"
    definition = json.dumps(_definition())
    payloads = [
        definition[:-1] + ', "version":"duplicate"}',
        " " * 8193,
        json.dumps({**_definition(), "organisationId": str(uuid4())}),
        '{"deep":' + "[" * 1500 + "0" + "]" * 1500 + "}",
    ]
    for payload in payloads:
        response = client.post(
            path,
            content=payload,
            headers={**ADMIN_HEADERS, "Content-Type": "application/json"},
        )
        assert assert_error(response, 400)["code"] == "SLA_INVALID_QUERY"
        assert "Traceback" not in response.text


def test_policy_version_conflict_retains_active_configuration(
    client: TestClient,
) -> None:
    project_id, _ = _subjects(client)
    path = f"/api/v1/admin/projects/{project_id}/sla-policy"
    first = client.post(path, json=_definition(), headers=ADMIN_HEADERS)
    assert first.status_code == 200, first.text
    conflict = client.post(
        path, json={**_definition(), "criticality": "low"}, headers=ADMIN_HEADERS
    )
    assert assert_error(conflict, 409)["code"] == "SLA_CONFLICT"
    retained = client.get(
        f"/api/v1/projects/{project_id}/sla-policy", headers=ADMIN_HEADERS
    )
    assert retained.json() == first.json()
