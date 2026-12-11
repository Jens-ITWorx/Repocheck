from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.main import create_app
from repocheck_api.models import EvidenceObject, Organisation
from repocheck_api.settings import Settings

ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}
RAW_REPORT = json.dumps(
    {"SchemaVersion": 2, "ArtifactName": "repo", "Results": []},
    separators=(",", ":"),
).encode()


class MemoryEvidenceStore:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.put_calls = 0
        self.failure: Exception | None = None

    def put_if_absent(
        self,
        key: str,
        payload,
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        if self.failure is not None:
            raise self.failure
        data = payload.read()
        assert len(data) == size_bytes
        assert hashlib.sha256(data).hexdigest() == sha256
        if key not in self.objects:
            self.objects[key] = data
            self.put_calls += 1


@pytest.fixture
def evidence_client(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'evidence.db'}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    store = MemoryEvidenceStore()
    settings = Settings(database_url=database_url, evidence_max_bytes=1024)
    app = create_app(
        settings,
        engine=engine,
        session_factory=build_session_factory(engine),
        evidence_store=store,
    )
    with TestClient(app) as client:
        yield client, store
    engine.dispose()


def upload_headers(payload: bytes = RAW_REPORT, **extra: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "X-Evidence-SHA256": hashlib.sha256(payload).hexdigest(),
        **extra,
    }


def create_service(client: TestClient, name: str, scopes: list[str]) -> dict:
    response = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={"name": name, "kind": "ci", "scopes": scopes},
    )
    assert response.status_code == 201
    return response.json()


def assert_error(response, status_code: int) -> dict:
    assert response.status_code == status_code
    error = response.json()["error"]
    assert set(error) == {"code", "message", "requestId", "details"}
    assert isinstance(uuid.UUID(error["requestId"]), uuid.UUID)
    assert isinstance(error["details"], dict)
    assert "detail" not in response.json()
    return error


def test_evidence_upload_requires_authentication_before_digest_validation(
    evidence_client,
) -> None:
    client, store = evidence_client
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={"Content-Type": "application/json"},
    )

    assert_error(response, 401)
    assert store.put_calls == 0


def test_evidence_upload_rejects_service_without_ingest_scope(evidence_client) -> None:
    client, store = evidence_client
    service = create_service(client, "findings-reader", ["findings:read"])
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **upload_headers(),
            "Authorization": f"Bearer {service['token']}",
        },
    )

    assert_error(response, 403)
    assert store.put_calls == 0


def test_evidence_write_scope_can_upload_without_scan_ingest(evidence_client) -> None:
    client, store = evidence_client
    service = create_service(client, "evidence-writer", ["evidence:write"])
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **upload_headers(),
            "Authorization": f"Bearer {service['token']}",
        },
    )

    assert response.status_code == 201
    assert response.json()["deduplicated"] is False
    assert store.put_calls == 1


def test_evidence_upload_and_metadata_have_separate_explicit_responses(
    evidence_client,
) -> None:
    client, _ = evidence_client
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**ADMIN_HEADERS, **upload_headers(), "X-Request-ID": "attacker-value"},
    )

    assert response.status_code == 201
    assert uuid.UUID(response.headers["x-request-id"])
    assert response.headers["x-request-id"] != "attacker-value"
    body = response.json()
    assert set(body) == {"evidenceId", "sha256", "sizeBytes", "deduplicated"}
    assert body["sha256"] == hashlib.sha256(RAW_REPORT).hexdigest()
    assert body["sizeBytes"] == len(RAW_REPORT)
    assert body["deduplicated"] is False
    metadata = client.get(
        f"/api/v1/evidence/{body['evidenceId']}/metadata", headers=ADMIN_HEADERS
    )
    assert metadata.status_code == 200
    metadata_body = metadata.json()
    assert set(metadata_body) == {
        "evidenceId",
        "sha256",
        "sizeBytes",
        "contentType",
        "evidenceClass",
        "sourceIdentity",
        "createdAt",
        "retentionUntil",
        "immutable",
    }
    assert metadata_body["contentType"] == "application/json"
    assert metadata_body["evidenceClass"] == "raw_scan_report"
    assert metadata_body["sourceIdentity"].startswith("user:")
    assert metadata_body["immutable"] is True
    assert metadata_body["createdAt"].endswith("Z")
    assert "object_key" not in metadata_body
    assert "objectKey" not in metadata_body
    assert "download" not in json.dumps(metadata_body).lower()


def test_evidence_upload_is_idempotent_for_same_digest(evidence_client) -> None:
    client, store = evidence_client
    first = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **ADMIN_HEADERS,
            "Content-Type": "application/json",
            "X-Evidence-SHA256": hashlib.sha256(RAW_REPORT).hexdigest().upper(),
        },
    )
    second = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **ADMIN_HEADERS,
            "Content-Type": "application/json",
            "X-Evidence-SHA256": hashlib.sha256(RAW_REPORT).hexdigest(),
        },
    )

    assert first.status_code == 201
    assert second.status_code == 200
    assert first.json()["evidenceId"] == second.json()["evidenceId"]
    assert first.json()["deduplicated"] is False
    assert second.json()["deduplicated"] is True
    assert store.put_calls == 1


def test_duplicate_upload_does_not_disclose_original_source_metadata(
    evidence_client,
) -> None:
    client, _ = evidence_client
    first_service = create_service(client, "ci-first", ["scans:ingest"])
    second_service = create_service(client, "ci-second", ["scans:ingest"])
    first = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **upload_headers(),
            "Authorization": f"Bearer {first_service['token']}",
        },
    )
    duplicate = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **upload_headers(),
            "Authorization": f"Bearer {second_service['token']}",
        },
    )
    duplicate_body = duplicate.json()

    assert first.status_code == 201
    assert duplicate.status_code == 200
    assert set(duplicate_body) == {"evidenceId", "sha256", "sizeBytes", "deduplicated"}
    assert duplicate_body["deduplicated"] is True
    assert duplicate_body["evidenceId"] == first.json()["evidenceId"]
    assert "sourceIdentity" not in duplicate_body
    assert "evidenceClass" not in duplicate_body
    denied = client.get(
        f"/api/v1/evidence/{duplicate_body['evidenceId']}/metadata",
        headers={"Authorization": f"Bearer {second_service['token']}"},
    )
    assert_error(denied, 404)


def test_evidence_upload_rejects_digest_mismatch_without_storing(
    evidence_client,
) -> None:
    client, store = evidence_client
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **ADMIN_HEADERS,
            "Content-Type": "application/json",
            "X-Evidence-SHA256": "0" * 64,
        },
    )

    assert response.status_code == 422
    error = assert_error(response, 422)
    assert error["code"] == "EVIDENCE_DIGEST_MISMATCH"
    assert store.put_calls == 0


def test_errors_ignore_hostile_client_request_id(evidence_client) -> None:
    client, store = evidence_client
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **ADMIN_HEADERS,
            "Content-Type": "application/json",
            "X-Request-ID": "attacker-controlled-value",
        },
    )

    error = assert_error(response, 422)
    assert error["code"] == "EVIDENCE_INVALID_DIGEST"
    assert error["requestId"] != "attacker-controlled-value"
    assert store.put_calls == 0


def test_actual_stream_size_is_enforced_when_content_length_is_too_small(
    evidence_client,
) -> None:
    client, store = evidence_client
    payload = RAW_REPORT + b" " * 1100
    response = client.post(
        "/api/v1/evidence",
        content=payload,
        headers={
            **ADMIN_HEADERS,
            **upload_headers(payload),
            "Content-Length": "1",
        },
    )

    assert_error(response, 413)
    assert store.put_calls == 0


def test_metadata_read_allows_ingester_to_read_own_evidence(evidence_client) -> None:
    client, _ = evidence_client
    service = create_service(client, "ci-ingester", ["scans:ingest"])
    upload = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={
            **upload_headers(),
            "Authorization": f"Bearer {service['token']}",
        },
    )
    assert upload.status_code == 201

    response = client.get(
        f"/api/v1/evidence/{upload.json()['evidenceId']}/metadata",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    assert response.status_code == 200
    assert response.json()["evidenceId"] == upload.json()["evidenceId"]
    assert response.json()["sourceIdentity"] == f"service:{service['id']}"


def test_evidence_read_scope_can_read_shared_metadata(evidence_client) -> None:
    client, _ = evidence_client
    upload = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**ADMIN_HEADERS, **upload_headers()},
    )
    service = create_service(client, "evidence-reader", ["evidence:read"])
    response = client.get(
        f"/api/v1/evidence/{upload.json()['evidenceId']}/metadata",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    assert upload.status_code == 201
    assert response.status_code == 200
    assert response.json()["sourceIdentity"] != service["id"]


def test_cross_organisation_and_missing_evidence_are_indistinguishable(
    evidence_client,
) -> None:
    client, _ = evidence_client
    with client.app.state.session_factory() as session:
        foreign_org = Organisation(slug="foreign", name="Foreign")
        session.add(foreign_org)
        session.flush()
        foreign = EvidenceObject(
            organisation_id=foreign_org.id,
            sha256="a" * 64,
            object_key="private/foreign/object",
            content_type="application/json",
            size_bytes=2,
            evidence_class="raw_scan_report",
            source_identity=str(uuid.uuid4()),
            immutable=True,
        )
        session.add(foreign)
        session.commit()
        foreign_id = foreign.id

    foreign_response = client.get(
        f"/api/v1/evidence/{foreign_id}/metadata", headers=ADMIN_HEADERS
    )
    missing_response = client.get(
        f"/api/v1/evidence/{uuid.uuid4()}/metadata", headers=ADMIN_HEADERS
    )

    foreign_error = assert_error(foreign_response, 404)
    missing_error = assert_error(missing_response, 404)
    assert foreign_error["code"] == missing_error["code"]
    assert foreign_response.json() == missing_response.json() | {
        "error": {**missing_error, "requestId": foreign_error["requestId"]}
    }
    assert "private/foreign/object" not in foreign_response.text


def test_metadata_read_requires_read_scope_or_human_role(evidence_client) -> None:
    client, _ = evidence_client
    upload = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**ADMIN_HEADERS, **upload_headers()},
    )
    service = create_service(client, "no-evidence-read", ["findings:read"])
    response = client.get(
        f"/api/v1/evidence/{upload.json()['evidenceId']}/metadata",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    assert upload.status_code == 201
    assert_error(response, 403)


def test_evidence_metadata_route_is_read_only(evidence_client) -> None:
    client, _ = evidence_client
    upload = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**ADMIN_HEADERS, **upload_headers()},
    )
    path = f"/api/v1/evidence/{upload.json()['evidenceId']}/metadata"

    assert upload.status_code == 201
    assert_error(client.put(path, headers=ADMIN_HEADERS, json={}), 405)
    assert_error(client.patch(path, headers=ADMIN_HEADERS, json={}), 405)
    assert_error(client.delete(path, headers=ADMIN_HEADERS), 405)
    assert_error(
        client.get(
            f"/api/v1/evidence/{upload.json()['evidenceId']}",
            headers=ADMIN_HEADERS,
        ),
        404,
    )


def test_evidence_backend_failure_returns_safe_error(evidence_client) -> None:
    client, store = evidence_client
    store.failure = RuntimeError("secret=backend-token bucket=private/internal")
    response = client.post(
        "/api/v1/evidence",
        content=RAW_REPORT,
        headers={**ADMIN_HEADERS, **upload_headers()},
    )

    assert response.status_code == 503
    error = assert_error(response, 503)
    assert "backend-token" not in response.text
    assert "private/internal" not in response.text
    assert error["code"] == "EVIDENCE_STORAGE_UNAVAILABLE"


def test_raw_report_with_secret_content_is_rejected_without_echoing_secret(
    evidence_client,
) -> None:
    client, store = evidence_client
    secret = "dummy-secret-value"
    payload = json.dumps(
        {"SchemaVersion": 2, "Results": [{"Secrets": [{"Match": secret}]}]},
        separators=(",", ":"),
    ).encode()
    response = client.post(
        "/api/v1/evidence",
        content=payload,
        headers={**ADMIN_HEADERS, **upload_headers(payload)},
    )

    assert response.status_code == 422
    error = assert_error(response, 422)
    assert error["code"] == "EVIDENCE_SECRET_CONTENT"
    assert secret not in response.text
    assert store.put_calls == 0


def test_json_evidence_cannot_bypass_secret_rejection_with_another_class(
    evidence_client,
) -> None:
    client, store = evidence_client
    secret = "dummy-secret-value"
    payload = json.dumps(
        {"SchemaVersion": 2, "Results": [{"Secrets": [{"Match": secret}]}]},
        separators=(",", ":"),
    ).encode()
    response = client.post(
        "/api/v1/evidence",
        content=payload,
        headers={
            **ADMIN_HEADERS,
            **upload_headers(payload),
            "X-Evidence-Class": "export",
        },
    )

    assert response.status_code == 422
    error = assert_error(response, 422)
    assert error["code"] == "EVIDENCE_SECRET_CONTENT"
    assert secret not in response.text
    assert store.put_calls == 0
