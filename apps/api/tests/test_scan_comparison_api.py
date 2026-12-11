from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from repocheck_api.browse import comparison
from repocheck_api.browse.common import BrowseError
from repocheck_api.browse.comparison_schemas import ScanComparisonResponse
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.main import create_app
from repocheck_api.models import Organisation, new_id
from repocheck_api.settings import Settings
from test_browse_comparison import build_history
from test_evidence_api import ADMIN_HEADERS, assert_error, create_service
from test_scan_v2_ingest import _create_service

BASELINE = "a1234567-b123-4123-8123-a123456789ab"
TARGET = "b1234567-b123-4123-8123-a123456789ab"
PATH = "/api/v1/scan-comparisons"
PAIR = f"baselineScanId={BASELINE}&targetScanId={TARGET}"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'comparison-api.db'}"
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


def _response() -> dict[str, Any]:
    return {
        "baselineScanId": BASELINE,
        "targetScanId": TARGET,
        "status": "observed_only",
        "reasons": ["coverage_not_authoritative"],
        "coverage": [
            {
                "type": kind,
                "baseline": {
                    "status": "partial",
                    "reasons": [],
                    "authoritative": False,
                },
                "target": {"status": "partial", "reasons": [], "authoritative": False},
                "comparable": False,
            }
            for kind in ("vulnerability", "misconfiguration", "secret", "license")
        ],
        "items": [],
        "nextCursor": None,
    }


def assert_retained_http_comparison(client: TestClient, history: Any) -> None:
    fixture, sessions, process, compare = history
    baseline, target = process(), process()
    expected = ScanComparisonResponse.model_validate(compare(baseline, target))
    with sessions() as session, session.begin():
        _, token, _ = _create_service(
            session,
            organisation_id=fixture.organisation_id,
            name="historical-comparison-reader",
            scopes=("findings:read", "scans:read"),
        )
        foreign_id = new_id()
        session.add(
            Organisation(id=foreign_id, slug=f"foreign-{foreign_id}", name="Foreign")
        )
        session.flush()
        _, foreign_token, _ = _create_service(
            session,
            organisation_id=foreign_id,
            name="foreign-comparison-reader",
            scopes=("findings:read", "scans:read"),
        )
    response = client.get(
        PATH,
        params={"baselineScanId": baseline, "targetScanId": target},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    assert response.json() == expected.model_dump(mode="json", by_alias=True)
    assert {row["classification"] for row in response.json()["items"]} == {"unchanged"}
    assert response.headers["cache-control"] == "no-store"
    foreign = client.get(
        PATH,
        params={"baselineScanId": baseline, "targetScanId": target},
        headers={"Authorization": f"Bearer {foreign_token}"},
    )
    assert_error(foreign, 404)

    selected = response.json()["items"][0]
    event_path = f"/api/v1/findings/{selected['findingId']}/events"
    event_scope = {"eventId": selected["eventId"], "scanId": target, "limit": 1}
    headers = {"Authorization": f"Bearer {token}"}
    later_scan = process()
    assert (
        client.get(event_path, params={"limit": 1}, headers=headers).json()["items"][0][
            "scanId"
        ]
        == later_scan
    )
    retained = client.get(event_path, params=event_scope, headers=headers)
    assert retained.status_code == 200, retained.text
    page = retained.json()
    assert page["nextCursor"] is None
    (event,) = page["items"]
    assert (event["eventId"], event["findingId"], event["scanId"], event["kind"]) == (
        selected["eventId"],
        selected["findingId"],
        target,
        "unchanged",
    )
    assert_error(
        client.get(
            event_path, params={**event_scope, "scanId": baseline}, headers=headers
        ),
        404,
    )
    assert_error(
        client.get(
            event_path,
            params=event_scope,
            headers={"Authorization": f"Bearer {foreign_token}"},
        ),
        404,
    )
    assert_error(
        client.get(
            event_path, params={"eventId": selected["eventId"]}, headers=headers
        ),
        400,
    )
    assert_error(
        client.get(
            event_path, params={**event_scope, "cursor": "unexpected"}, headers=headers
        ),
        400,
    )


def test_retained_lifecycle_through_http(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert_retained_http_comparison(client, build_history(client, monkeypatch))


def test_authentication_precedes_pair_validation(client: TestClient) -> None:
    response = client.get(f"{PATH}?baselineScanId=invalid")
    assert_error(response, 401)
    assert "invalid" not in response.text


@pytest.mark.parametrize(
    "scopes", [["scans:ingest"], ["findings:read"], ["scans:read"], ["evidence:read"]]
)
def test_service_requires_both_read_capabilities(
    client: TestClient, scopes: list[str]
) -> None:
    service = create_service(client, f"compare-{scopes[0].replace(':', '-')}", scopes)
    response = client.get(
        f"{PATH}?baselineScanId=invalid",
        headers={"Authorization": f"Bearer {service['token']}"},
    )
    assert_error(response, 403)
    assert "invalid" not in response.text


@pytest.mark.parametrize(
    "scopes", [["findings:read", "scans:read"], ["findings:read", "evidence:read"]]
)
def test_scoped_service_can_compare(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, scopes: list[str]
) -> None:
    monkeypatch.setattr(
        comparison, "compare_scans", lambda *args, **kwargs: _response()
    )
    service = create_service(client, "compare-reader", scopes)
    response = client.get(
        f"{PATH}?{PAIR}", headers={"Authorization": f"Bearer {service['token']}"}
    )
    assert response.status_code == 200
    assert response.json()["baselineScanId"] == BASELINE
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "query",
    [
        "",
        f"baselineScanId={BASELINE}",
        f"targetScanId={TARGET}",
        f"baselineScanId={BASELINE}&targetScanId={BASELINE}",
        f"baselineScanId={BASELINE.upper()}&targetScanId={TARGET}",
        PAIR + "&limit=0",
        PAIR + "&limit=251",
        PAIR + "&limit=01",
        PAIR + "&limit=2&limit=3",
        PAIR + f"&targetScanId={TARGET}",
        PAIR + "&unexpected=secret-canary",
        PAIR + "&cursor=",
    ],
)
def test_pair_query_is_strict(client: TestClient, query: str) -> None:
    response = client.get(f"{PATH}?{query}", headers=ADMIN_HEADERS)
    assert assert_error(response, 400)["code"] == "BROWSE_INVALID_QUERY"
    assert "secret-canary" not in response.text


def test_projection_and_parameters_are_bounded(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    data = _response()
    data["rawReport"] = "canary-secret"
    data["items"] = [
        {
            "findingId": str(uuid4()),
            "type": "secret",
            "classification": "observed_only",
            "reasons": ["coverage_not_authoritative"],
            "eventId": None,
            "baseline": None,
            "target": {
                "scanId": TARGET,
                "evidenceId": str(uuid4()),
                "observationIds": [str(uuid4())],
                "observationCount": 1,
                "observationIdsTruncated": False,
                "scannerSeverity": "high",
                "ruleId": "dummy-rule",
                "componentIdentity": None,
                "installedVersion": None,
                "secretKeyId": "canary-secret",
            },
            "currentRisk": "canary-secret",
        }
    ]

    def compare(session: object, **kwargs: object) -> dict[str, Any]:
        seen.update(kwargs)
        return data

    monkeypatch.setattr(comparison, "compare_scans", compare)
    response = client.get(f"{PATH}?{PAIR}&limit=2&cursor=opaque", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert "canary-secret" not in response.text
    assert seen["baseline_scan_id"] == BASELINE
    assert seen["target_scan_id"] == TARGET
    assert seen["page"].limit == 2
    assert seen["page"].cursor == "opaque"
    assert "organisation_id" in seen


@pytest.mark.parametrize(
    "failure", ["not_found", "integrity", "unexpected", "invalid_result"]
)
def test_errors_never_echo_storage_or_report_content(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    def compare(*args: object, **kwargs: object) -> dict[str, Any]:
        if failure == "not_found":
            raise BrowseError(
                status_code=404, code="BROWSE_NOT_FOUND", message="canary-secret"
            )
        if failure == "integrity":
            raise BrowseError(
                status_code=500, code="BROWSE_INTEGRITY_ERROR", message="canary-secret"
            )
        if failure == "unexpected":
            raise RuntimeError("canary-secret")
        data = _response()
        data["reasons"] = ["canary-secret"]
        return data

    monkeypatch.setattr(comparison, "compare_scans", compare)
    response = client.get(f"{PATH}?{PAIR}", headers=ADMIN_HEADERS)
    assert_error(response, 404 if failure == "not_found" else 500)
    assert "canary-secret" not in response.text


def test_method_and_openapi_contract(client: TestClient) -> None:
    assert (
        assert_error(client.post(PATH, headers=ADMIN_HEADERS), 405)["code"]
        == "BROWSE_METHOD_NOT_ALLOWED"
    )
    operation = client.get("/openapi.json").json()["paths"][PATH]["get"]
    params = {item["name"]: item for item in operation["parameters"]}
    assert params["baselineScanId"]["required"] is True
    assert params["targetScanId"]["required"] is True
    assert params["limit"]["required"] is False
    assert operation["responses"]["200"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("ScanComparisonResponse")
