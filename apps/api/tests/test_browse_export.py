from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

import pytest
import test_findings_processing as processing_support
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import findings
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.schemas import FindingExportResponse
from test_browse_findings import _seed_findings
from test_evidence_api import ADMIN_HEADERS, create_service

EXPORTED_AT = datetime(2026, 10, 22, 21, 0, tzinfo=UTC)


def _export(
    session, organisation_id: str, *, finding_type: str | None = None
) -> dict[str, Any]:
    result = findings.export_findings(
        session,
        organisation_id=organisation_id,
        now=EXPORTED_AT,
        finding_type=finding_type,
    )
    FindingExportResponse.model_validate(result)
    return cast(dict[str, Any], result)


def test_export_matches_the_explorer_projection_and_explains_its_filters(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    _, organisation_id = _seed_findings(client, monkeypatch)
    with client.app.state.session_factory() as session:
        listed = findings.list_findings(
            session, organisation_id=organisation_id, page=PageRequest(limit=250)
        )["items"]
        exported = _export(session, organisation_id)
        assert exported["items"] == listed
        assert exported["rowCount"] == len(cast(list[object], listed))
        assert exported["truncated"] is False
        assert exported["truncationReason"] is None
        assert exported["exportedAt"] == "2026-10-22T21:00:00.000000Z"
        assert exported["filters"]["overdue"] is False
        assert {
            value for key, value in exported["filters"].items() if key != "overdue"
        } == {None}

        secrets_only = _export(session, organisation_id, finding_type="secret")
        assert secrets_only["rowCount"] >= 1
        assert {item["type"] for item in secrets_only["items"]} == {"secret"}
        assert secrets_only["filters"]["findingType"] == "secret"

        # Redaction is the Explorer projection: no raw secret, no description.
        serialized = json.dumps(exported)
        assert processing_support._CANARY not in serialized
        assert all("description" not in item for item in exported["items"])


def test_export_is_tenant_scoped_and_rejects_foreign_or_unknown_scopes(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    with client.app.state.session_factory() as session:
        project_id = cast(
            str,
            _export(session, organisation_id)["items"][0]["projectId"],
        )
        assert project_id is not None
        foreign_org = str(uuid4())
        empty = _export(session, foreign_org)
        assert empty["rowCount"] == 0 and empty["items"] == []

        for kwargs in (
            {"project_id": project_id},
            {"project_id": str(uuid4())},
            {"scan_id": str(uuid4())},
        ):
            with pytest.raises(BrowseError) as missing:
                findings.export_findings(
                    session,
                    organisation_id=foreign_org,
                    project_id=kwargs.get("project_id"),
                    scan_id=kwargs.get("scan_id"),
                )
            assert missing.value.status_code == 404
        with pytest.raises(BrowseError) as invalid:
            findings.export_findings(
                session, organisation_id=organisation_id, state="open"
            )
        assert invalid.value.status_code == 400
    assert fixture.organisation_id == organisation_id


def test_export_stops_at_row_and_byte_budgets_and_says_which(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    _, organisation_id = _seed_findings(client, monkeypatch)
    with client.app.state.session_factory() as session:
        total = _export(session, organisation_id)["rowCount"]
        assert total >= 3

        monkeypatch.setattr(findings, "EXPORT_ROW_LIMIT", 2)
        by_rows = _export(session, organisation_id)
        assert by_rows["rowCount"] == 2 and by_rows["rowLimit"] == 2
        assert by_rows["truncated"] is True
        assert by_rows["truncationReason"] == "rows"

        monkeypatch.setattr(findings, "EXPORT_ROW_LIMIT", 1000)
        monkeypatch.setattr(findings, "EXPORT_BYTE_BUDGET", 1)
        by_bytes = _export(session, organisation_id)
        assert by_bytes["rowCount"] == 0
        assert by_bytes["truncated"] is True
        assert by_bytes["truncationReason"] == "bytes"

        monkeypatch.setattr(findings, "EXPORT_ROW_LIMIT", total)
        monkeypatch.setattr(findings, "EXPORT_BYTE_BUDGET", 1536 * 1024)
        exact = _export(session, organisation_id)
        assert exact["rowCount"] == total and exact["truncated"] is False


def test_export_route_is_read_scoped_strict_and_not_cached(
    client: TestClient,
) -> None:
    response = client.get("/api/v1/findings/export", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["schemaVersion"] == "findings-export-v1"
    assert body["rowCount"] == 0 and body["truncated"] is False
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"]

    for query in (
        "limit=10",
        "cursor=abc",
        "state=open",
        "state=active&state=resolved",
    ):
        rejected = client.get(f"/api/v1/findings/export?{query}", headers=ADMIN_HEADERS)
        assert rejected.status_code == 400, query
        assert rejected.json()["error"]["code"] == "BROWSE_INVALID_QUERY"

    assert client.get("/api/v1/findings/export").status_code == 401

    scans_only = create_service(client, "export-scans-only", ["scans:read"])
    denied = client.get(
        "/api/v1/findings/export",
        headers={"Authorization": f"Bearer {scans_only['token']}"},
    )
    assert denied.status_code == 403
    findings_reader = create_service(client, "export-findings", ["findings:read"])
    allowed = client.get(
        "/api/v1/findings/export?type=secret",
        headers={"Authorization": f"Bearer {findings_reader['token']}"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["filters"]["findingType"] == "secret"


def test_export_route_is_documented_with_filters_only(client: TestClient) -> None:
    operation = client.get("/openapi.json").json()["paths"]["/api/v1/findings/export"][
        "get"
    ]
    names = {
        parameter["name"]
        for parameter in operation["parameters"]
        if parameter["in"] == "query"
    }
    assert names == {
        "state",
        "severity",
        "type",
        "projectId",
        "repositoryId",
        "scanId",
        "change",
        "transition",
        "riskBand",
        "workStatus",
        "assignee",
        "overdue",
        "exception",
        "q",
        "fixAvailable",
        "kev",
        "minAgeDays",
    }
