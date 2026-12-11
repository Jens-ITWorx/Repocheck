from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import IO

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.main import create_app
from repocheck_api.models import EvidenceObject, Scan
from repocheck_api.settings import Settings
from sqlalchemy import select

_REPORT = (
    Path(__file__).parent / "fixtures" / "trivy" / "positive-secret-canary.json"
).read_bytes()
_CANARY = b"VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"
_BOUNDARY = "scan-secret-api-boundary"


class MemoryEvidenceStore:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.calls = 0

    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        data = payload.read()
        assert content_type == "application/json"
        assert len(data) == size_bytes
        assert hashlib.sha256(data).hexdigest() == sha256
        if key not in self.objects:
            self.objects[key] = data
            self.calls += 1


def _metadata(report: bytes) -> bytes:
    return json.dumps(
        {
            "schemaVersion": "1",
            "source": {
                "kind": "trivy",
                "version": "0.57.1",
                "adapterHint": "trivy-json",
            },
            "subject": {"type": "repository", "revision": "c" * 40},
            "execution": {
                "runId": "secret-api-run",
                "pipeline": "release",
                "environment": "ci",
                "startedAt": "2026-10-01T09:00:00Z",
                "completedAt": "2026-10-01T09:01:00Z",
            },
            "report": {
                "format": "trivy-json",
                "sha256": hashlib.sha256(report).hexdigest(),
                "size": len(report),
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _multipart_body(report: bytes) -> bytes:
    delimiter = f"--{_BOUNDARY}".encode("ascii")
    metadata = _metadata(report)
    return b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"Content-Type: application/json; charset=utf-8",
            b"",
            metadata,
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="scan.json"',
            b"Content-Type: application/json",
            b"",
            report,
            delimiter + b"--",
            b"",
        )
    )


@pytest.fixture
def secret_scan_app(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'scan-secret-api.db'}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    store = MemoryEvidenceStore()
    settings = Settings(
        database_url=database_url,
        scan_secret_hmac_key_hex=SecretStr("c1" * 32),
        scan_secret_hmac_key_id="kms-api-2026-10",
    )
    app = create_app(
        settings,
        engine=engine,
        session_factory=build_session_factory(engine),
        evidence_store=store,
    )
    yield app, store, build_session_factory(engine)
    engine.dispose()


def _post(client: TestClient, *, key: str = "secret-api-key"):
    return client.post(
        "/api/v1/scans/ingest",
        content=_multipart_body(_REPORT),
        headers={
            "X-Repocheck-User": "local-admin",
            "Idempotency-Key": key,
            "Content-Type": f"multipart/form-data; boundary={_BOUNDARY}",
        },
    )


def test_route_passes_dedicated_hmac_config_and_replay_needs_no_active_key(
    secret_scan_app,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, store, session_factory = secret_scan_app

    with TestClient(app) as client:
        first = _post(client)
        assert first.status_code == 201
        first_body = first.json()
        assert (
            first_body["reportDigest"]
            == f"sha256:{hashlib.sha256(_REPORT).hexdigest()}"
        )
        assert first_body["deduplicated"] is False
        assert _CANARY.decode() not in first.text
        assert store.calls == 1
        retained = next(iter(store.objects.values()))
        assert retained != _REPORT
        assert _CANARY not in retained

        app.state.settings = replace(
            app.state.settings,
            scan_secret_hmac_key_hex=None,
            scan_secret_hmac_key_id=None,
        )
        replay = _post(client)
        assert replay.status_code == 200
        assert replay.json()["scanId"] == first_body["scanId"]
        assert replay.json()["deduplicated"] is True
        assert store.calls == 1

    assert _CANARY.decode() not in caplog.text

    with session_factory() as session:
        scan = session.scalar(select(Scan))
        assert scan is not None
        assert scan.report_digest == f"sha256:{hashlib.sha256(_REPORT).hexdigest()}"
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        assert evidence.sha256 == hashlib.sha256(retained).hexdigest()
        assert evidence.size_bytes == len(retained)


def test_route_returns_fixed_config_error_without_echoing_bad_key(
    secret_scan_app,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, store, _ = secret_scan_app
    app.state.settings = replace(
        app.state.settings,
        scan_secret_hmac_key_hex=SecretStr(_CANARY.decode()),
        scan_secret_hmac_key_id="kms-api-2026-10",
    )

    with TestClient(app) as client:
        response = _post(client, key="bad-secret-config")

    assert response.status_code == 503
    body = response.json()
    assert body["error"]["code"] == "SCAN_SECRET_KEY_UNAVAILABLE"
    assert _CANARY.decode() not in response.text
    assert _CANARY.decode() not in caplog.text
    assert store.calls == 0
    assert store.objects == {}
