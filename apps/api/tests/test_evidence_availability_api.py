"""Read-adapter checks; lifecycle/proof verification belongs to the core tests."""

from __future__ import annotations

from repocheck_api.evidence import EvidenceError, blob_retention
from test_evidence_api import ADMIN_HEADERS, RAW_REPORT, create_service, upload_headers
from test_evidence_api import evidence_client as evidence_client


def _upload(client, headers=ADMIN_HEADERS):
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**headers, **upload_headers()},
    )
    assert response.status_code == 201, response.text
    return response.json()["evidenceId"]


def test_availability_is_not_a_storage_check_and_does_not_change_metadata(
    evidence_client,
):
    client, store = evidence_client
    identifier = _upload(client)
    store.failure = RuntimeError("Storage must not be consulted by this read")
    metadata = client.get(
        f"/api/v1/evidence/{identifier}/metadata", headers=ADMIN_HEADERS
    )
    result = client.get(
        f"/api/v1/evidence/{identifier}/availability", headers=ADMIN_HEADERS
    )
    assert result.status_code == 200, result.text
    assert result.headers["cache-control"] == "no-store"
    assert set(result.json()) == {
        "schemaVersion",
        "organisationId",
        "evidenceId",
        "rawAvailability",
    }
    assert result.json()["schemaVersion"] == "evidence-raw-availability-v1"
    assert result.json()["evidenceId"] == identifier
    assert result.json()["rawAvailability"] == "not_checked"
    assert (
        client.get(
            f"/api/v1/evidence/{identifier}/metadata", headers=ADMIN_HEADERS
        ).json()
        == metadata.json()
    )


def test_availability_keeps_metadata_ownership_and_auth_before_state_reads(
    evidence_client, monkeypatch
):
    client, _ = evidence_client
    first = create_service(client, "availability-first", ["scans:ingest"])
    second = create_service(client, "availability-second", ["scans:ingest"])
    first_headers = {"Authorization": f"Bearer {first['token']}"}
    second_headers = {"Authorization": f"Bearer {second['token']}"}
    identifier = _upload(client, first_headers)
    calls = []

    def state(_session, organisation_id, evidence_id):
        calls.append(evidence_id)
        return {
            "schemaVersion": "evidence-raw-availability-v1",
            "organisationId": organisation_id,
            "evidenceId": evidence_id,
            "rawAvailability": "not_checked",
        }

    monkeypatch.setattr(blob_retention, "raw_state", state)
    path = f"/api/v1/evidence/{identifier}/availability"
    assert client.get(path).status_code == 401
    denied = client.get(path, headers=second_headers)
    assert denied.status_code == 404
    assert denied.headers["cache-control"] == "no-store"
    assert calls == []
    assert client.get(path, headers=first_headers).status_code == 200
    assert calls == [identifier]


def test_availability_exposes_only_verified_state_and_sanitizes_integrity_errors(
    evidence_client, monkeypatch
):
    client, _ = evidence_client
    identifier = _upload(client)
    path = f"/api/v1/evidence/{identifier}/availability"
    for value in ("retiring", "retired"):

        def state(_session, organisation_id, evidence_id, value=value):
            return {
                "schemaVersion": "evidence-raw-availability-v1",
                "organisationId": organisation_id,
                "evidenceId": evidence_id,
                "rawAvailability": value,
            }

        monkeypatch.setattr(blob_retention, "raw_state", state)
        response = client.get(path, headers=ADMIN_HEADERS)
        assert response.status_code == 200
        assert response.json()["rawAvailability"] == value
        assert (
            client.get(
                f"/api/v1/evidence/{identifier}/metadata", headers=ADMIN_HEADERS
            ).status_code
            == 200
        )

    def corrupt(*_):
        raise EvidenceError(
            "EVIDENCE_RAW_RETENTION_INTEGRITY", "PRIVATE_OBJECT_KEY", 503
        )

    monkeypatch.setattr(blob_retention, "raw_state", corrupt)
    response = client.get(path, headers=ADMIN_HEADERS)
    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["error"]["code"] == "EVIDENCE_RAW_RETENTION_INTEGRITY"
    assert "PRIVATE_OBJECT_KEY" not in response.text
