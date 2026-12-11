from __future__ import annotations

import secrets
from typing import Any

import pytest
import test_findings_processing as processing
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import ApiToken, Finding, Organisation, new_id
from sqlalchemy import event, select, text
from sqlalchemy.engine import Connection
from test_scan_v2_ingest import build_v2_ingest_fixture

_CANARY = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"


def _get(client: TestClient, path: str, headers: dict[str, str], **params: Any) -> Any:
    response = client.get(path, headers=headers, params=params)
    assert response.status_code == 200, response.text
    if not path.startswith("/api/v1/evidence/"):
        assert response.headers["X-Request-ID"]
    assert _CANARY not in response.text
    assert "secretValueHmacSha256" not in response.text
    assert "secretKeyId" not in response.text
    return response.json()


def _rows(
    client: TestClient,
    path: str,
    headers: dict[str, str],
    *,
    page_limit: int = 2,
    **params: Any,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cursor = None
    seen_cursors: set[str] = set()
    for _ in range(30):
        query = {**params, "limit": page_limit}
        if cursor is not None:
            query["cursor"] = cursor
        page = _get(client, path, headers, **query)
        assert len(page["items"]) <= page_limit
        rows.extend(page["items"])
        cursor = page["nextCursor"]
        if cursor is None:
            return rows
        assert cursor not in seen_cursors, "browse cursor repeated without progress"
        seen_cursors.add(cursor)
    pytest.fail("browse pagination did not terminate")


def _worker_to_browse(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    assert isinstance(client.app, FastAPI)
    app = client.app
    sessions = app.state.session_factory
    first = build_v2_ingest_fixture(sessions, report=processing._all_types_report())
    with sessions() as session, session.begin():
        organisation = session.get(Organisation, first.organisation_id)
        assert organisation is not None
        organisation.mode = mode
        token = secrets.token_urlsafe(32)
        session.add(
            ApiToken(
                service_identity_id=first.uploader_id,
                token_hash=hash_service_token(token),
                scopes=["findings:read", "scans:read", "evidence:read"],
            )
        )
    headers = {"Authorization": f"Bearer {token}"}
    store = processing._evidence_store()
    app.state.evidence_store = store
    processing._set_tracking(sessions, first, tracked=True)
    scan_id = processing._process_fixture(sessions, first, store, monkeypatch)
    foreign = build_v2_ingest_fixture(sessions, report=processing._all_types_report())
    foreign_scan_id = processing._process_fixture(sessions, foreign, store, monkeypatch)
    with sessions() as session:
        expected_ids = set(
            session.scalars(
                select(Finding.id).where(
                    Finding.organisation_id == first.organisation_id
                )
            )
        )
        history_before = tuple(
            session.execute(
                text(
                    "SELECT (SELECT count(*) FROM finding_events),"
                    "(SELECT count(*) FROM risk_evaluations)"
                )
            ).one()
        )
        foreign_finding_id = session.scalar(
            select(Finding.id).where(Finding.organisation_id == foreign.organisation_id)
        )
    assert foreign_finding_id is not None
    assert expected_ids

    business_writes: list[str] = []

    def observe(
        _connection: Connection,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        normalised = statement.strip().lower()
        if normalised.startswith(("insert ", "update ", "delete ")) and not (
            normalised.startswith("update api_tokens ")
        ):
            business_writes.append(normalised)
        assert "for update" not in normalised
        assert "for no key update" not in normalised

    event.listen(app.state.engine, "before_cursor_execute", observe)
    try:
        for template, foreign_id in (
            ("/api/v1/projects/{}", foreign.project_id),
            ("/api/v1/projects/{}/security-summary", foreign.project_id),
            ("/api/v1/repositories/{}", foreign.repository_id),
            ("/api/v1/findings/{}", foreign_finding_id),
            ("/api/v1/findings/{}/events", foreign_finding_id),
            ("/api/v1/findings/{}/evidence", foreign_finding_id),
            ("/api/v1/findings?projectId={}", foreign.project_id),
            ("/api/v1/findings?scanId={}", foreign_scan_id),
            ("/api/v1/repositories?projectId={}", foreign.project_id),
            ("/api/v1/scans?projectId={}", foreign.project_id),
            ("/api/v1/scans?findingId={}", foreign_finding_id),
        ):
            cross_tenant = client.get(template.format(foreign_id), headers=headers)
            missing = client.get(template.format(new_id()), headers=headers)
            assert cross_tenant.status_code == missing.status_code == 404
            cross_error = cross_tenant.json()["error"]
            missing_error = missing.json()["error"]
            assert cross_error["code"] == missing_error["code"] == "BROWSE_NOT_FOUND"
            assert cross_error["message"] == missing_error["message"]
            assert foreign_id not in cross_tenant.text
        projects = _rows(client, "/api/v1/projects", headers)
        assert first.project_id in {row["projectId"] for row in projects}
        assert foreign.project_id not in {row["projectId"] for row in projects}
        repositories = _rows(
            client, "/api/v1/repositories", headers, projectId=first.project_id
        )
        assert {row["repositoryId"] for row in repositories} == {first.repository_id}
        scans = _rows(client, "/api/v1/scans", headers, projectId=first.project_id)
        assert {row["scanId"] for row in scans} == {scan_id}
        assert scans[0]["state"] == "completed"
        rows = _rows(
            client,
            "/api/v1/findings",
            headers,
            projectId=first.project_id,
            state="active",
        )
        assert {row["findingId"] for row in rows} == expected_ids
        assert len(rows) == len(expected_ids)
        assert {row["type"] for row in rows} == {
            "vulnerability",
            "misconfiguration",
            "secret",
            "license",
        }
        observed = _rows(
            client,
            "/api/v1/findings",
            headers,
            scanId=scan_id,
            projectId=first.project_id,
            state="active",
            page_limit=1,
        )
        assert {row["findingId"] for row in observed} == expected_ids
        assert len(observed) == len(expected_ids)
        assert not _rows(
            client, "/api/v1/findings", headers, scanId=scan_id, state="resolved"
        )
        secrets_only = _rows(
            client,
            "/api/v1/findings",
            headers,
            scanId=scan_id,
            type="secret",
            repositoryId=first.repository_id,
        )
        assert secrets_only and all(row["type"] == "secret" for row in secrets_only)
        for invalid_scan in ("not-a-uuid", scan_id.upper()):
            assert (
                client.get(
                    "/api/v1/findings", headers=headers, params={"scanId": invalid_scan}
                ).status_code
                == 400
            )
        assert (
            client.get(
                f"/api/v1/findings?scanId={scan_id}&scanId={scan_id}", headers=headers
            ).status_code
            == 400
        )
        for row in rows:
            finding_id = row["findingId"]
            detail = _get(client, f"/api/v1/findings/{finding_id}", headers)
            assert detail["findingId"] == finding_id
            assert detail["projectId"] == first.project_id
            risk = _get(client, detail["links"]["risk"], headers)
            assert risk["evaluationId"] == row["currentRisk"]["evaluationId"]
            assert risk["score"] == row["currentRisk"]["score"]
            assert risk["isCurrent"] is True
            events = _rows(client, detail["links"]["events"], headers)
            assert events[0]["kind"] == "new"
            assert events[0]["scanId"] == scan_id
            evidence = _rows(client, detail["links"]["evidence"], headers)
            assert evidence and all(item["scanId"] == scan_id for item in evidence)
            for item in evidence:
                metadata = _get(client, item["metadataUrl"], headers)
                assert metadata["evidenceId"] == item["evidenceId"]
                scan_detail = _get(client, item["scanUrl"], headers)
                assert scan_detail["scanId"] == scan_id
                assert scan_detail["evidenceId"] == metadata["evidenceId"]
            linked_scans = _rows(client, detail["links"]["scans"], headers)
            assert {item["scanId"] for item in linked_scans} == {scan_id}
        summary = _get(
            client, f"/api/v1/projects/{first.project_id}/security-summary", headers
        )
        assert summary["counts"]["total"] == len(expected_ids)
        assert summary["counts"]["byState"]["active"] == len(expected_ids)
        assert summary["latestScan"]["scanId"] == scan_id
        assert sum(summary["counts"]["byRiskBand"].values()) == len(expected_ids)
        assert summary["releaseGate"]["status"] == "not_configured"
        assert summary["overdue"] == {"status": "unavailable", "count": None}
    finally:
        event.remove(app.state.engine, "before_cursor_execute", observe)
    assert not business_writes
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text(
                        "SELECT (SELECT count(*) FROM finding_events),"
                        "(SELECT count(*) FROM risk_evaluations)"
                    )
                ).one()
            )
            == history_before
        )

    clean = processing._repeat_run(
        sessions, first, processing._clean_report(first.report)
    )
    clean_scan_id = processing._process_fixture(sessions, clean, store, monkeypatch)
    resolved = _rows(
        client,
        "/api/v1/findings",
        headers,
        projectId=first.project_id,
        state="resolved",
    )
    assert {row["findingId"] for row in resolved} == expected_ids
    assert not _rows(client, "/api/v1/findings", headers, scanId=clean_scan_id)
    old_observed = _rows(client, "/api/v1/findings", headers, scanId=scan_id)
    assert {row["findingId"] for row in old_observed} == expected_ids
    assert all(row["state"] == "resolved" for row in old_observed)
    cursor_page = _get(client, "/api/v1/findings", headers, scanId=scan_id, limit=1)
    assert cursor_page["nextCursor"]
    assert (
        client.get(
            "/api/v1/findings",
            headers=headers,
            params={
                "scanId": clean_scan_id,
                "limit": 1,
                "cursor": cursor_page["nextCursor"],
            },
        ).status_code
        == 400
    )
    assert not _rows(
        client, "/api/v1/findings", headers, projectId=first.project_id, change="new"
    )
    again = processing._repeat_run(sessions, first, first.report)
    processing._process_fixture(sessions, again, store, monkeypatch)
    regressed = _rows(
        client,
        "/api/v1/findings",
        headers,
        projectId=first.project_id,
        state="active",
        change="regressed",
    )
    assert {row["findingId"] for row in regressed} == expected_ids
    assert all(row["latestTransition"]["kind"] == "regressed" for row in regressed)
    summary = _get(
        client, f"/api/v1/projects/{first.project_id}/security-summary", headers
    )
    assert summary["regressedFindings"] == len(expected_ids)
    unchanged = processing._repeat_run(sessions, first, first.report)
    unchanged_scan_id = processing._process_fixture(
        sessions, unchanged, store, monkeypatch
    )
    same_findings = _rows(
        client,
        "/api/v1/findings",
        headers,
        projectId=first.project_id,
        change="regressed",
    )
    assert {row["findingId"] for row in same_findings} == expected_ids
    assert all(row["latestTransition"]["kind"] == "regressed" for row in same_findings)
    for row in same_findings:
        finding_id = row["findingId"]
        events = _rows(
            client,
            f"/api/v1/findings/{finding_id}/events",
            headers,
            page_limit=1,
        )
        assert [item["kind"] for item in events] == [
            "unchanged",
            "regressed",
            "resolved",
            "new",
        ]
        assert len({item["eventId"] for item in events}) == 4
        assert events[0]["scanId"] == unchanged_scan_id
        evidence = _rows(
            client,
            f"/api/v1/findings/{finding_id}/evidence",
            headers,
            page_limit=1,
        )
        assert len(evidence) == 3
        assert len({item["observationId"] for item in evidence}) == 3
        assert {item["scanId"] for item in evidence} == {
            item["scanId"] for item in events if item["kind"] != "resolved"
        }
    scans = _rows(client, "/api/v1/scans", headers, projectId=first.project_id)
    assert len(scans) == 4


@pytest.mark.parametrize("mode", ["real", "demo"])
def test_completed_worker_evidence_and_lifecycle_use_same_browse_api(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    _worker_to_browse(client, monkeypatch, mode)
