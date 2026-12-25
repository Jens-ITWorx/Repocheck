from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.main import create_app
from repocheck_api.settings import Settings
from test_evidence_api import ADMIN_HEADERS, assert_error, create_service


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'browse-api.db'}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    app = create_app(
        Settings(database_url=database_url),
        engine=engine,
        session_factory=build_session_factory(engine),
    )
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()


def test_authentication_hides_invalid_browse_query(client: TestClient) -> None:
    response = client.get("/api/v1/findings?limit=0&type=not-a-type&unexpected=value")

    error = assert_error(response, 401)
    assert error["code"] == "RISK_AUTHENTICATION_REQUIRED"
    assert uuid.UUID(response.headers["x-request-id"]).version == 7
    assert "not-a-type" not in response.text


def test_scans_read_authorization_precedes_query_validation(client: TestClient) -> None:
    ingest_only = create_service(client, "browse-ingest-only", ["scans:ingest"])
    findings_only = create_service(client, "browse-findings-only", ["findings:read"])
    scans_reader = create_service(client, "browse-scans-reader", ["scans:read"])

    ingest_denied = client.get(
        "/api/v1/scans?limit=invalid",
        headers={"Authorization": f"Bearer {ingest_only['token']}"},
    )
    findings_denied = client.get(
        "/api/v1/scans?limit=invalid",
        headers={"Authorization": f"Bearer {findings_only['token']}"},
    )
    authorized_invalid = client.get(
        "/api/v1/scans?limit=invalid",
        headers={"Authorization": f"Bearer {scans_reader['token']}"},
    )

    assert ingest_denied.status_code == 403
    assert findings_denied.status_code == 403
    assert_error(authorized_invalid, 400)
    assert "invalid" not in ingest_denied.text
    assert "invalid" not in findings_denied.text


@pytest.mark.parametrize(
    "query",
    [
        "unexpected=value",
        "limit=1&limit=2",
        "limit=251",
        "limit=01",
        "state=ACTIVE",
        "projectId=AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
        "sort=risk",
        "sort=firstSeenAt&sort=lastSeenAt",
        "order=up",
        "order=DESC",
        "fixAvailable=yes",
        "kev=1",
        "minAgeDays=0",
        "minAgeDays=030",
        "minAgeDays=3651",
        "minAgeDays=-1",
        "q=",
        "q=%20padded",
        "q=bell%07",
        "q=" + "a" * 129,
    ],
)
def test_findings_reject_unknown_duplicate_and_noncanonical_query_values(
    client: TestClient,
    query: str,
) -> None:
    response = client.get(f"/api/v1/findings?{query}", headers=ADMIN_HEADERS)

    error = assert_error(response, 400)
    assert error["code"] == "BROWSE_INVALID_QUERY"
    assert uuid.UUID(response.headers["x-request-id"]).version == 7
    assert query not in response.text


def test_findings_list_maps_alias_filters_and_filters_unsafe_fields(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from repocheck_api.browse import findings

    project_id = str(uuid.uuid4())
    repository_id = str(uuid.uuid4())
    captured: dict[str, Any] = {}
    row: dict[str, object] = {
        "findingId": str(uuid.uuid4()),
        "organisationId": str(uuid.uuid4()),
        "projectId": project_id,
        "repositoryId": repository_id,
        "type": "secret",
        "state": "active",
        "operationalState": "active",
        "ruleId": "secret.rule",
        "componentIdentity": "package:example/library",
        "installedVersion": None,
        "secretCategory": "generic",
        "location": {"path": "src/config.py"},
        "title": "Credential exposed",
        "scannerSeverity": "high",
        "fixedVersions": [],
        "firstSeenAt": "2026-09-01T00:00:00Z",
        "lastSeenAt": "2026-09-02T00:00:00Z",
        "resolvedAt": None,
        "latestTransition": None,
        "currentRisk": {
            "status": "not_evaluated",
            "evaluationId": None,
            "modelVersion": None,
            "score": None,
            "band": None,
        },
        "work": {
            "status": "triaged",
            "assigneeUserId": None,
            "dueOn": None,
            "version": 1,
            "overdue": False,
        },
        "exception": None,
        "secretValueHmacSha256": "secret-hmac-canary",
        "secretKeyId": "secret-key-canary",
        "identity_snapshot": {"correlationFingerprint": "fingerprint-canary"},
    }

    def fake_list_findings(
        session: object,
        *,
        organisation_id: str,
        page: object,
        state: str | None = None,
        severity: str | None = None,
        finding_type: str | None = None,
        project_id: str | None = None,
        repository_id: str | None = None,
        scan_id: str | None = None,
        change: str | None = None,
        transition: str | None = None,
        risk_band: str | None = None,
        work_status: str | None = None,
        assignee: str | None = None,
        overdue: bool = False,
        exception: str | None = None,
        q: str | None = None,
        fix_available: bool | None = None,
        kev: bool | None = None,
        min_age_days: int | None = None,
        sort: str | None = None,
        order: str | None = None,
    ) -> dict[str, object]:
        del session
        captured.update(
            q=q,
            fix_available=fix_available,
            kev=kev,
            min_age_days=min_age_days,
            sort=sort,
            order=order,
        )
        captured.update(
            work_status=work_status,
            assignee=assignee,
            overdue=overdue,
            exception=exception,
        )
        captured.update(
            organisation_id=organisation_id,
            page=page,
            state=state,
            severity=severity,
            finding_type=finding_type,
            project_id=project_id,
            repository_id=repository_id,
            scan_id=scan_id,
            change=change,
            transition=transition,
            risk_band=risk_band,
        )
        return {
            "items": [row],
            "nextCursor": "next-page-token",
            "previousCursor": "previous-page-token",
            "total": 7,
        }

    monkeypatch.setattr(findings, "list_findings", fake_list_findings)
    response = client.get(
        "/api/v1/findings?limit=3&cursor=opaque-token&state=active&severity=high"
        f"&type=secret&projectId={project_id}&repositoryId={repository_id}"
        "&change=new&riskBand=severe&workStatus=triaged&assignee=unassigned"
        "&overdue=true&exception=none&q=CVE-2026%25_1&fixAvailable=false&kev=true"
        "&minAgeDays=30&sort=severity&order=asc",
        headers=ADMIN_HEADERS,
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["nextCursor"] == "next-page-token"
    assert payload["previousCursor"] == "previous-page-token"
    assert payload["total"] == 7
    assert (captured["q"], captured["fix_available"], captured["kev"]) == (
        "CVE-2026%_1",
        False,
        True,
    )
    assert captured["min_age_days"] == 30
    assert (captured["sort"], captured["order"]) == ("severity", "asc")
    assert payload["items"][0]["currentRisk"]["status"] == "not_evaluated"
    assert payload["items"][0]["componentIdentity"] == "package:example/library"
    assert "secretValueHmacSha256" not in response.text
    assert "secretKeyId" not in response.text
    assert "fingerprint-canary" not in response.text
    assert captured["state"] == "active"
    assert captured["severity"] == "high"
    assert captured["finding_type"] == "secret"
    assert captured["project_id"] == project_id
    assert captured["repository_id"] == repository_id
    assert captured["change"] == "new"
    assert captured["transition"] is None
    assert captured["risk_band"] == "severe"
    assert (captured["work_status"], captured["assignee"]) == ("triaged", "unassigned")
    assert (captured["overdue"], captured["exception"]) == (True, "none")
    assert captured["page"].limit == 3
    assert captured["page"].cursor == "opaque-token"
    assert uuid.UUID(response.headers["x-request-id"]).version == 7


def test_missing_project_is_safe_tenant_scoped_404(client: TestClient) -> None:
    missing = str(uuid.uuid4())
    invalid = client.get("/api/v1/projects/not-a-uuid", headers=ADMIN_HEADERS)
    absent = client.get(f"/api/v1/projects/{missing}", headers=ADMIN_HEADERS)

    invalid_error = assert_error(invalid, 404)
    absent_error = assert_error(absent, 404)
    assert invalid_error["code"] == absent_error["code"] == "BROWSE_NOT_FOUND"
    assert invalid_error["message"] == absent_error["message"]
    assert "not-a-uuid" not in invalid.text


def test_backend_exception_uses_safe_error_envelope(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from repocheck_api.browse import inventory

    def fail(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise RuntimeError("private backend canary")

    monkeypatch.setattr(inventory, "list_projects", fail)
    response = client.get("/api/v1/projects", headers=ADMIN_HEADERS)

    error = assert_error(response, 500)
    assert error["code"] == "BROWSE_INTERNAL_ERROR"
    assert "private backend canary" not in response.text
    assert "Traceback" not in response.text


def test_openapi_uses_typed_browse_dtos_and_safe_error_models(
    client: TestClient,
) -> None:
    schema = client.get("/openapi.json").json()
    operation = schema["paths"]["/api/v1/findings"]["get"]
    response_schema = operation["responses"]["200"]["content"]["application/json"][
        "schema"
    ]
    page_schema = schema["components"]["schemas"][
        response_schema["$ref"].split("/")[-1]
    ]
    item_schema = page_schema["properties"]["items"]["items"]

    assert item_schema["$ref"].endswith("FindingResponse")
    assert {
        "limit",
        "cursor",
        "state",
        "severity",
        "type",
        "projectId",
        "repositoryId",
        "change",
        "riskBand",
        "scanId",
        "q",
        "fixAvailable",
        "kev",
        "minAgeDays",
        "sort",
        "order",
    } <= {parameter["name"] for parameter in operation["parameters"]}
    assert {"previousCursor", "total", "nextCursor"} <= set(page_schema["properties"])
    assert {"authorization", "x-repocheck-user"} <= {
        parameter["name"] for parameter in operation["parameters"]
    }
    assert "400" in operation["responses"]
    assert "401" in operation["responses"]
    assert "403" in operation["responses"]
    assert "500" in operation["responses"]
    assert operation["responses"]["422"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("BrowseErrorEnvelope")
    assert operation["responses"]["400"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("BrowseErrorEnvelope")
