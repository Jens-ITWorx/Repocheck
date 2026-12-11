from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, timedelta
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.models import IssuedScanRun
from repocheck_api.scans import router_v2, service_v2
from test_scan_v2_ingest import MemoryEvidenceStore, build_v2_ingest_fixture

_BOUNDARY = b"scan-v2-api-boundary"
_SECRET_REPORT = (
    Path(__file__).parent / "fixtures" / "trivy" / "positive-secret-canary.json"
).read_bytes()
_SECRET_CANARY = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"


def _multipart(metadata: bytes, report: bytes) -> bytes:
    delimiter = b"--" + _BOUNDARY
    return b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"Content-Type: application/json; charset=utf-8",
            b"",
            metadata,
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="report.json"',
            b"Content-Type: application/json",
            b"",
            report,
            delimiter + b"--",
            b"",
        )
    )


def _post(
    client: TestClient,
    token: str,
    metadata: bytes,
    report: bytes,
    *,
    key: str = "scan-v2-api-key",
):
    return client.post(
        "/api/v2/scans/ingest",
        content=_multipart(metadata, report),
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": key,
            "Content-Type": f"multipart/form-data; boundary={_BOUNDARY.decode()}",
        },
    )


def test_v2_api_accepts_service_upload_and_returns_exact_replay(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    store = MemoryEvidenceStore()
    client.app.state.evidence_store = store
    metadata = fixture.envelope.model_dump_json(
        by_alias=True, exclude_none=False
    ).encode()

    first = _post(
        client,
        fixture.uploader_token,
        metadata,
        fixture.report,
    )
    assert first.status_code == 201
    assert first.headers["x-request-id"]
    first_body = first.json()
    assert first_body["state"] == "accepted"
    assert first_body["reportDigest"].startswith("sha256:")
    assert first_body["deduplicated"] is False
    assert store.put_calls == 1

    replay = _post(
        client,
        fixture.uploader_token,
        metadata,
        fixture.report,
        key="scan-v2-alias-key",
    )
    assert replay.status_code == 200
    assert replay.json()["scanId"] == first_body["scanId"]
    assert replay.json()["deduplicated"] is True
    assert store.put_calls == 1


def test_v2_secret_replay_after_run_expiry_needs_no_hmac_or_storage(
    client, monkeypatch
) -> None:
    fixture = build_v2_ingest_fixture(
        client.app.state.session_factory,
        report=_SECRET_REPORT,
    )
    store = MemoryEvidenceStore()
    client.app.state.evidence_store = store
    client.app.state.settings = replace(
        client.app.state.settings,
        scan_secret_hmac_key_hex=SecretStr("ab" * 32),
        scan_secret_hmac_key_id="api-replay-test-key",
    )
    metadata = fixture.envelope.model_dump_json(
        by_alias=True,
        exclude_none=False,
    ).encode()

    accepted = _post(
        client,
        fixture.uploader_token,
        metadata,
        fixture.report,
        key="secret-before-expiry",
    )
    assert accepted.status_code == 201
    assert _SECRET_CANARY not in accepted.text
    assert store.put_calls == 1
    assert all(_SECRET_CANARY.encode() not in value for value in store.objects.values())

    with client.app.state.session_factory() as session:
        run = session.get(IssuedScanRun, fixture.run_id)
        assert run is not None
        expired_at = run.expires_at
        if expired_at.tzinfo is None:
            expired_at = expired_at.replace(tzinfo=UTC)

    def now_after_expiry(_timezone):
        return expired_at + timedelta(seconds=1)

    monkeypatch.setattr(
        service_v2,
        "datetime",
        SimpleNamespace(now=now_after_expiry),
    )
    assert service_v2.datetime.now(UTC) > expired_at

    # An exact replay is resolved from the immutable accepted request before
    # requiring the active projection key or constructing an object store.
    client.app.state.settings = replace(
        client.app.state.settings,
        scan_secret_hmac_key_hex=None,
        scan_secret_hmac_key_id=None,
    )
    client.app.state.evidence_store = None

    def store_must_not_be_resolved(*_args, **_kwargs):
        raise AssertionError("replay attempted to initialize evidence storage")

    monkeypatch.setattr(router_v2, "_resolve_store", store_must_not_be_resolved)
    replay = _post(
        client,
        fixture.uploader_token,
        metadata,
        fixture.report,
        key="secret-expired-run-alias",
    )
    assert replay.status_code == 200
    assert replay.json()["scanId"] == accepted.json()["scanId"]
    assert replay.json()["deduplicated"] is True
    assert _SECRET_CANARY not in replay.text
    assert store.put_calls == 1


def test_v2_api_checks_scope_before_multipart_parser(client, monkeypatch) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    client.app.state.evidence_store = MemoryEvidenceStore()

    async def parser_must_not_run(*_args, **_kwargs):
        raise AssertionError("multipart parsing began before ingest authorization")

    monkeypatch.setattr(router_v2, "parse_scan_multipart", parser_must_not_run)
    response = client.post(
        "/api/v2/scans/ingest",
        content=b"not parsed for an unauthorized token",
        headers={
            "Authorization": f"Bearer {fixture.producer_token}",
            "Idempotency-Key": "unauthorized-v2",
            "Content-Type": "multipart/form-data; boundary=x",
        },
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "SCAN_INGEST_FORBIDDEN"


def test_v2_api_errors_use_safe_envelope_and_document_strict_multipart(client) -> None:
    fixture = build_v2_ingest_fixture(client.app.state.session_factory)
    client.app.state.evidence_store = MemoryEvidenceStore()
    metadata = json.loads(
        fixture.envelope.model_dump_json(by_alias=True, exclude_none=False)
    )
    metadata["unexpected-secret-field"] = "CANARY_V2_SHOULD_NOT_ECHO"
    response = _post(
        client,
        fixture.uploader_token,
        json.dumps(metadata).encode(),
        fixture.report,
    )
    assert response.status_code == 422
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "requestId", "details"}
    assert body["error"]["code"] == "SCAN_INVALID_METADATA"
    assert "CANARY_V2_SHOULD_NOT_ECHO" not in response.text

    spec = client.get("/openapi.json").json()
    operation = spec["paths"]["/api/v2/scans/ingest"]["post"]
    multipart_schema = operation["requestBody"]["content"]["multipart/form-data"][
        "schema"
    ]
    assert multipart_schema["required"] == ["metadata", "report"]
    assert multipart_schema["additionalProperties"] is False
    assert multipart_schema["properties"]["metadata"]["type"] == "string"
    assert multipart_schema["properties"]["report"]["format"] == "binary"
    assert "200" in operation["responses"]
    assert "201" in operation["responses"]
