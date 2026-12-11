from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Iterable
from tempfile import SpooledTemporaryFile
from typing import Any

import pytest
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.main import create_app
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
)
from repocheck_api.scans.multipart import (
    MAX_METADATA_BYTES,
    MAX_MULTIPART_WIRE_OVERHEAD,
    MultipartRequestError,
    parse_scan_multipart,
)
from repocheck_api.scans.router import scan_actor
from repocheck_api.settings import Settings
from starlette import formparsers
from starlette.requests import Request

ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}
IDEMPOTENCY_HEADER = {"Idempotency-Key": "upload-1"}
REPORT = b'{"SchemaVersion":2,"ArtifactName":"repo","Results":[]}'
BOUNDARY = b"scan-test-boundary"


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


def envelope_value(
    report: bytes = REPORT,
    *,
    revision: str = "a" * 40,
    run_id: str | None = "ci-run-123",
    source_version: str = "0.58.1",
) -> dict[str, Any]:
    execution: dict[str, object] = {
        "environment": "ci",
        "startedAt": "2026-10-01T08:00:00Z",
        "completedAt": "2026-10-01T08:01:00Z",
    }
    if run_id is not None:
        execution["runId"] = run_id
    return {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": source_version,
            "adapterHint": "trivy-json",
        },
        "subject": {"type": "repository", "revision": revision},
        "execution": execution,
        "report": {
            "format": "trivy-json",
            "sha256": hashlib.sha256(report).hexdigest(),
            "size": len(report),
        },
    }


def metadata_bytes(
    *,
    report: bytes = REPORT,
    revision: str = "a" * 40,
    run_id: str | None = "ci-run-123",
    source_version: str = "0.58.1",
) -> bytes:
    return json.dumps(
        envelope_value(
            report=report,
            revision=revision,
            run_id=run_id,
            source_version=source_version,
        ),
        separators=(",", ":"),
    ).encode("utf-8")


def multipart_parts(
    metadata: bytes = b"{}",
    report: bytes = b"report-bytes",
    *,
    boundary: bytes = BOUNDARY,
    report_filename: bytes = b"../../untrusted-report.json",
) -> bytes:
    delimiter = b"--" + boundary
    return b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"Content-Type: application/json; charset=utf-8",
            b"",
            metadata,
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="'
            + report_filename
            + b'"',
            b"Content-Type: application/octet-stream",
            b"",
            report,
            delimiter + b"--",
            b"",
        )
    )


def asgi_request(
    body: bytes | Iterable[bytes],
    *,
    content_length: bytes | None = None,
    boundary: bytes = BOUNDARY,
    disconnect_after_chunks: int | None = None,
    cancel_after_chunks: int | None = None,
) -> Request:
    chunks = [body] if isinstance(body, bytes) else list(body)
    raw_headers = [(b"content-type", b"multipart/form-data; boundary=" + boundary)]
    if content_length is not None:
        raw_headers.append((b"content-length", content_length))
    count = 0

    async def receive() -> dict[str, object]:
        nonlocal count
        if disconnect_after_chunks is not None and count >= disconnect_after_chunks:
            return {"type": "http.disconnect"}
        if cancel_after_chunks is not None and count >= cancel_after_chunks:
            raise asyncio.CancelledError
        if count >= len(chunks):
            return {"type": "http.request", "body": b"", "more_body": False}
        chunk = chunks[count]
        count += 1
        return {
            "type": "http.request",
            "body": chunk,
            "more_body": count < len(chunks)
            or disconnect_after_chunks is not None
            or cancel_after_chunks is not None,
        }

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/scans/ingest",
        "raw_path": b"/api/v1/scans/ingest",
        "query_string": b"",
        "headers": raw_headers,
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope, receive)


@pytest.fixture
def tracked_spools(monkeypatch: pytest.MonkeyPatch):
    created: list[SpooledTemporaryFile[bytes]] = []
    original = formparsers.SpooledTemporaryFile

    def create_spool(*, max_size: int = 0) -> SpooledTemporaryFile[bytes]:
        spool = original(max_size=max_size)
        created.append(spool)
        return spool

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", create_spool)
    return created


@pytest.fixture
def scan_app(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'scan-api.db'}"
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
    yield app, store
    engine.dispose()


@pytest.fixture
def scan_client(scan_app):
    app, store = scan_app
    with TestClient(app) as client:
        yield client, store


def post_scan(
    client: TestClient,
    *,
    metadata: bytes | None = None,
    report: bytes = REPORT,
    headers: dict[str, str] | None = None,
    filename: str = "report.json",
    boundary: bytes = BOUNDARY,
):
    encoded_metadata = (
        metadata if metadata is not None else metadata_bytes(report=report)
    )
    all_headers = {**ADMIN_HEADERS, **IDEMPOTENCY_HEADER}
    if headers:
        all_headers.update(headers)
    all_headers.setdefault(
        "Content-Type",
        f"multipart/form-data; boundary={boundary.decode('ascii')}",
    )
    return client.post(
        "/api/v1/scans/ingest",
        content=multipart_parts(
            encoded_metadata,
            report,
            boundary=boundary,
            report_filename=filename.encode("utf-8"),
        ),
        headers=all_headers,
    )


def assert_scan_error(response, status_code: int) -> dict[str, Any]:
    assert response.status_code == status_code
    body = response.json()
    assert set(body) == {"error"}
    error = body["error"]
    assert set(error) == {"code", "message", "requestId", "details"}
    assert isinstance(uuid.UUID(error["requestId"]), uuid.UUID)
    assert response.headers["x-request-id"] == error["requestId"]
    assert isinstance(error["details"], dict)
    return error


def test_multipart_parser_returns_utf8_metadata_bytes_and_file_and_closes_spool(
    tracked_spools,
) -> None:
    request = asgi_request(multipart_parts(metadata='{"label":"é"}'.encode()))

    async def run() -> tuple[bytes, bytes]:
        parsed = await parse_scan_multipart(request, max_report_bytes=1024)
        try:
            return parsed.metadata, parsed.report.file.read()
        finally:
            await parsed.close()

    metadata, report = asyncio.run(run())

    assert metadata == '{"label":"é"}'.encode()
    assert report == b"report-bytes"
    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_callback_file_limit_closes_spool_created_before_oversize(
    tracked_spools,
) -> None:
    request = asgi_request(
        multipart_parts(report=b"x" * 20),
        content_length=b"1",
    )

    with pytest.raises(MultipartRequestError) as raised:
        asyncio.run(parse_scan_multipart(request, max_report_bytes=10))

    assert raised.value.status_code == 413
    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_wire_limit_closes_spool_after_first_body_chunk_created_report(
    tracked_spools,
) -> None:
    prefix = (
        b"--" + BOUNDARY + b"\r\n"
        b'Content-Disposition: form-data; name="report"; filename="x"\r\n\r\n'
        b"x\r\n"
    )
    excessive = b"x" * (MAX_METADATA_BYTES + MAX_MULTIPART_WIRE_OVERHEAD + 2048)
    request = asgi_request([prefix, excessive], boundary=BOUNDARY)

    with pytest.raises(MultipartRequestError) as raised:
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1))

    assert raised.value.status_code == 413
    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_disconnect_closes_partial_report_spool(tracked_spools) -> None:
    prefix = (
        b"--" + BOUNDARY + b"\r\n"
        b'Content-Disposition: form-data; name="report"; filename="x"\r\n\r\n'
        b"partial"
    )
    request = asgi_request(prefix, disconnect_after_chunks=1)

    with pytest.raises(MultipartRequestError) as raised:
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert raised.value.code == "SCAN_UPLOAD_INTERRUPTED"
    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_cancelled_parse_closes_partial_report_spool(tracked_spools) -> None:
    prefix = (
        b"--" + BOUNDARY + b"\r\n"
        b'Content-Disposition: form-data; name="report"; filename="x"\r\n\r\n'
        b"partial"
    )
    request = asgi_request(prefix, cancel_after_chunks=1)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_duplicate_part_after_file_creation_closes_all_spools(tracked_spools) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"report",
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"",
            b"{}",
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"",
            b"{}",
            delimiter + b"--",
            b"",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_duplicate_part_header_after_file_creation_closes_all_spools(
    tracked_spools,
) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"report",
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b'Content-Disposition: form-data; name="metadata"',
            b"",
            b"{}",
            delimiter + b"--",
            b"",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_missing_metadata_after_file_creation_closes_spool(tracked_spools) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"report",
            delimiter + b"--",
            b"",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_swapped_part_type_after_file_creation_closes_spool(tracked_spools) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"report",
            delimiter,
            b'Content-Disposition: form-data; name="metadata"; filename="x"',
            b"",
            b"{}",
            delimiter + b"--",
            b"",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_extra_part_after_valid_parts_closes_spool(tracked_spools) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"report",
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"",
            b"{}",
            delimiter,
            b'Content-Disposition: form-data; name="unexpected"',
            b"",
            b"extra",
            delimiter + b"--",
            b"",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_truncated_report_without_terminal_boundary_rejected_and_spool_closed(
    tracked_spools,
) -> None:
    delimiter = b"--" + BOUNDARY
    body = b"\r\n".join(
        (
            delimiter,
            b'Content-Disposition: form-data; name="metadata"',
            b"",
            b"{}",
            delimiter,
            b'Content-Disposition: form-data; name="report"; filename="x"',
            b"",
            b"incomplete report bytes",
        )
    )
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


def test_missing_closing_delimiter_is_not_accepted_as_complete_multipart(
    tracked_spools,
) -> None:
    complete = multipart_parts()
    terminal = b"--" + BOUNDARY + b"--\r\n"
    body = complete.removesuffix(terminal) + b"--" + BOUNDARY
    request = asgi_request(body)

    with pytest.raises(MultipartRequestError):
        asyncio.run(parse_scan_multipart(request, max_report_bytes=1024))

    assert len(tracked_spools) == 1
    assert all(spool.closed for spool in tracked_spools)


class _ReceiveCounter:
    def __init__(self, app) -> None:
        self.app = app
        self.body_reads = 0

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") == "http" and scope.get("path") == "/api/v1/scans/ingest":

            async def counted_receive():
                self.body_reads += 1
                return await receive()

            await self.app(scope, counted_receive, send)
        else:
            await self.app(scope, receive, send)


def create_service(client: TestClient, name: str, scopes: list[str]) -> dict[str, Any]:
    response = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={"name": name, "kind": "ci", "scopes": scopes},
    )
    assert response.status_code == 201
    return response.json()


def test_scan_authentication_and_scope_denial_happen_before_receive_or_spooling(
    scan_app,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = scan_app
    receive_counter = _ReceiveCounter(app)
    spool_calls = 0

    def reject_spool(*_args: object, **_kwargs: object):
        nonlocal spool_calls
        spool_calls += 1
        raise AssertionError("multipart spool created before authorization")

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", reject_spool)
    raw = multipart_parts(metadata_bytes(), REPORT)
    with TestClient(receive_counter) as client:
        unauthenticated = client.post(
            "/api/v1/scans/ingest",
            content=raw,
            headers={
                "Content-Type": f"multipart/form-data; boundary={BOUNDARY.decode()}",
                **IDEMPOTENCY_HEADER,
            },
        )
        assert_scan_error(unauthenticated, 401)
        assert receive_counter.body_reads == 0

        service = create_service(client, "no-scan-ingest", ["findings:read"])
        denied = client.post(
            "/api/v1/scans/ingest",
            content=raw,
            headers={
                "Content-Type": f"multipart/form-data; boundary={BOUNDARY.decode()}",
                "Authorization": f"Bearer {service['token']}",
                **IDEMPOTENCY_HEADER,
            },
        )
        assert_scan_error(denied, 403)
        assert receive_counter.body_reads == 0
    assert spool_calls == 0


def test_duplicate_idempotency_headers_rejected_before_body_receive_or_spool(
    scan_app,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = scan_app
    receive_counter = _ReceiveCounter(app)
    spool_calls = 0

    def reject_spool(*_args: object, **_kwargs: object):
        nonlocal spool_calls
        spool_calls += 1
        raise AssertionError("multipart spool created for duplicate key")

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", reject_spool)
    raw = multipart_parts(metadata_bytes(), REPORT)
    with TestClient(receive_counter) as client:
        response = client.post(
            "/api/v1/scans/ingest",
            content=raw,
            headers=[
                ("X-Repocheck-User", "local-admin"),
                ("Content-Type", f"multipart/form-data; boundary={BOUNDARY.decode()}"),
                ("Idempotency-Key", "first"),
                ("Idempotency-Key", "second"),
            ],
        )

    error = assert_scan_error(response, 422)
    assert error["code"] == "SCAN_INVALID_IDEMPOTENCY_KEY"
    assert receive_counter.body_reads == 0
    assert spool_calls == 0


def test_ingest_route_returns_minimal_accepted_dto_and_generated_request_id(
    scan_client,
) -> None:
    client, store = scan_client
    response = post_scan(
        client,
        headers={"X-Request-ID": "untrusted-correlation-value"},
    )

    assert response.status_code == 201
    body = response.json()
    assert set(body) == {"scanId", "state", "reportDigest", "deduplicated"}
    assert uuid.UUID(body["scanId"])
    assert body["state"] == "accepted"
    assert body["reportDigest"] == f"sha256:{hashlib.sha256(REPORT).hexdigest()}"
    assert body["deduplicated"] is False
    assert uuid.UUID(response.headers["x-request-id"])
    assert response.headers["x-request-id"] != "untrusted-correlation-value"
    assert store.put_calls == 1
    assert "object_key" not in response.text
    assert "idempotency" not in response.text.lower()


def test_replay_ignores_filename_and_multipart_boundary_but_changed_request_conflicts(
    scan_client,
) -> None:
    client, store = scan_client
    first = post_scan(
        client, headers={"Idempotency-Key": "same-key"}, filename="a.json"
    )
    replay = post_scan(
        client,
        headers={"Idempotency-Key": "same-key"},
        filename="../b.json",
        boundary=b"another-boundary",
    )
    changed = post_scan(
        client,
        metadata=metadata_bytes(source_version="0.58.2"),
        headers={"Idempotency-Key": "same-key"},
    )

    assert first.status_code == 201
    assert replay.status_code == 200
    assert replay.json()["scanId"] == first.json()["scanId"]
    assert replay.json()["deduplicated"] is True
    error = assert_scan_error(changed, 409)
    assert error["code"] == "SCAN_IDEMPOTENCY_CONFLICT"
    assert store.put_calls == 1


def test_same_execution_new_key_reuses_scan_and_same_evidence_new_target_creates_scan(
    scan_client,
) -> None:
    client, store = scan_client
    first = post_scan(client, headers={"Idempotency-Key": "first-key"})
    execution_alias = post_scan(client, headers={"Idempotency-Key": "second-key"})
    new_scope = post_scan(
        client,
        metadata=metadata_bytes(revision="c" * 40, run_id=None),
        headers={"Idempotency-Key": "third-key"},
    )

    assert first.status_code == 201
    assert execution_alias.status_code == 200
    assert execution_alias.json()["scanId"] == first.json()["scanId"]
    assert execution_alias.json()["deduplicated"] is True
    assert new_scope.status_code == 201
    assert new_scope.json()["scanId"] != first.json()["scanId"]
    assert store.put_calls == 1


@pytest.mark.parametrize(
    ("metadata", "report", "expected_status", "expected_code", "secret"),
    [
        (b"{\xff", REPORT, 422, "SCAN_INVALID_METADATA", None),
        (b"{}", REPORT, 422, "SCAN_INVALID_METADATA", None),
        (
            json.dumps(
                {
                    **envelope_value(),
                    "report": {
                        "format": "trivy-json",
                        "sha256": "0" * 64,
                        "size": len(REPORT),
                    },
                },
                separators=(",", ":"),
            ).encode(),
            REPORT,
            422,
            "SCAN_REPORT_DIGEST_MISMATCH",
            None,
        ),
        (
            json.dumps(
                {
                    **envelope_value(),
                    "report": {
                        "format": "trivy-json",
                        "sha256": hashlib.sha256(REPORT).hexdigest(),
                        "size": len(REPORT) + 1,
                    },
                },
                separators=(",", ":"),
            ).encode(),
            REPORT,
            422,
            "SCAN_REPORT_SIZE_MISMATCH",
            None,
        ),
    ],
)
def test_invalid_metadata_or_digest_never_writes_business_or_object_state(
    scan_client,
    metadata: bytes,
    report: bytes,
    expected_status: int,
    expected_code: str,
    secret: str | None,
) -> None:
    client, store = scan_client
    response = post_scan(client, metadata=metadata, report=report)

    error = assert_scan_error(response, expected_status)
    assert error["code"] == expected_code
    if secret:
        assert secret not in response.text
    assert store.put_calls == 0
    with client.app.state.session_factory() as session:
        assert session.query(Scan).count() == 0
        assert session.query(EvidenceObject).count() == 0
        assert session.query(ScanIngestKey).count() == 0
        assert session.query(ScanProcessingJob).count() == 0
        assert session.query(AuditEvent).count() == 0


def test_malformed_secret_report_is_rejected_before_storage_without_echoing_plaintext(
    scan_client,
) -> None:
    client, store = scan_client
    secret = "test-secret-value-never-returned"
    unsafe_report = json.dumps(
        {"SchemaVersion": 2, "Results": [{"Secrets": [{"Match": secret}]}]},
        separators=(",", ":"),
    ).encode()
    response = post_scan(client, report=unsafe_report)

    error = assert_scan_error(response, 422)
    assert error["code"] == "SCAN_SECRET_REPORT_INVALID"
    assert secret not in response.text
    assert store.put_calls == 0
    with client.app.state.session_factory() as session:
        assert session.query(Scan).count() == 0
        assert session.query(EvidenceObject).count() == 0
        assert session.query(ScanIngestKey).count() == 0
        assert session.query(ScanProcessingJob).count() == 0


def test_actual_report_size_is_enforced_with_misleading_content_length(
    scan_client,
) -> None:
    client, store = scan_client
    large_report = json.dumps(
        {"SchemaVersion": 2, "Results": [], "padding": "x" * 1500},
        separators=(",", ":"),
    ).encode()
    encoded = metadata_bytes(report=large_report)
    raw = multipart_parts(encoded, large_report)
    response = client.post(
        "/api/v1/scans/ingest",
        content=raw,
        headers={
            **ADMIN_HEADERS,
            **IDEMPOTENCY_HEADER,
            "Content-Type": f"multipart/form-data; boundary={BOUNDARY.decode()}",
            "Content-Length": "1",
        },
    )

    error = assert_scan_error(response, 413)
    assert error["code"] == "SCAN_TOO_LARGE"
    assert store.put_calls == 0


def test_get_metadata_is_org_scoped_safe_and_visible_to_read_scopes(
    scan_client,
) -> None:
    client, _ = scan_client
    created = post_scan(client)
    assert created.status_code == 201
    scan_id = created.json()["scanId"]
    body = client.get(f"/api/v1/scans/{scan_id}", headers=ADMIN_HEADERS)

    assert body.status_code == 200
    dto = body.json()
    assert set(dto) == {
        "scanId",
        "evidenceId",
        "state",
        "stage",
        "createdAt",
        "sourceStartedAt",
        "sourceCompletedAt",
        "startedAt",
        "completedAt",
        "source",
        "target",
        "scopeFingerprint",
        "scopeFingerprintVersion",
        "error",
    }
    assert dto["scanId"] == scan_id
    assert dto["state"] == "accepted"
    assert dto["source"]["kind"] == "trivy"
    assert dto["source"]["reportDigest"].startswith("sha256:")
    assert dto["target"]["identity"] == f"git:sha1:{'a' * 40}"
    assert dto["createdAt"].endswith("Z")
    assert "object_key" not in body.text.lower()
    assert "objectkey" not in body.text.lower()
    assert "lease" not in body.text.lower()
    assert "idempotency" not in body.text.lower()
    assert "download" not in body.text.lower()

    reader = create_service(client, "scan-reader", ["scans:read"])
    shared = client.get(
        f"/api/v1/scans/{scan_id}",
        headers={"Authorization": f"Bearer {reader['token']}"},
    )
    assert shared.status_code == 200

    foreign_actor = Actor(
        actor_type="user",
        actor_id=str(uuid.uuid4()),
        organisation_id=str(uuid.uuid4()),
        role="administrator",
    )
    client.app.dependency_overrides[scan_actor] = lambda: foreign_actor
    try:
        foreign = client.get(f"/api/v1/scans/{scan_id}")
        missing = client.get(f"/api/v1/scans/{uuid.uuid4()}")
    finally:
        client.app.dependency_overrides.pop(scan_actor, None)

    foreign_error = assert_scan_error(foreign, 404)
    missing_error = assert_scan_error(missing, 404)
    assert foreign_error["code"] == missing_error["code"] == "SCAN_NOT_FOUND"
    assert foreign_error["message"] == missing_error["message"]


def test_ingest_only_service_can_read_own_scan_but_other_owner_gets_same_404(
    scan_client,
) -> None:
    client, _ = scan_client
    first = create_service(client, "ci-first", ["scans:ingest"])
    other = create_service(client, "ci-other", ["scans:ingest"])
    created = post_scan(
        client,
        headers={
            "Authorization": f"Bearer {first['token']}",
            "Idempotency-Key": "first",
        },
    )
    scan_id = created.json()["scanId"]

    owner_response = client.get(
        f"/api/v1/scans/{scan_id}",
        headers={"Authorization": f"Bearer {first['token']}"},
    )
    other_response = client.get(
        f"/api/v1/scans/{scan_id}",
        headers={"Authorization": f"Bearer {other['token']}"},
    )
    missing_response = client.get(
        f"/api/v1/scans/{uuid.uuid4()}",
        headers={"Authorization": f"Bearer {other['token']}"},
    )

    assert owner_response.status_code == 200
    other_error = assert_scan_error(other_response, 404)
    missing_error = assert_scan_error(missing_response, 404)
    assert other_error["code"] == missing_error["code"] == "SCAN_NOT_FOUND"
    assert other_error["message"] == missing_error["message"]


def test_service_without_scan_read_or_ingest_scope_cannot_read(scan_client) -> None:
    client, _ = scan_client
    created = post_scan(client)
    service = create_service(client, "finding-reader", ["findings:read"])
    response = client.get(
        f"/api/v1/scans/{created.json()['scanId']}",
        headers={"Authorization": f"Bearer {service['token']}"},
    )

    error = assert_scan_error(response, 403)
    assert error["code"] == "SCAN_READ_FORBIDDEN"


def test_backend_failure_uses_safe_error_envelope(scan_client) -> None:
    client, store = scan_client
    store.failure = RuntimeError("secret=backend-canary bucket=private/internal")
    response = post_scan(client)

    error = assert_scan_error(response, 503)
    assert error["code"] == "EVIDENCE_STORAGE_UNAVAILABLE"
    assert "backend-canary" not in response.text
    assert "private/internal" not in response.text


def test_openapi_describes_bounded_multipart_contract(scan_client) -> None:
    client, _ = scan_client
    schema = client.get("/openapi.json").json()
    operation = schema["paths"]["/api/v1/scans/ingest"]["post"]

    multipart_schema = operation["requestBody"]["content"]["multipart/form-data"][
        "schema"
    ]
    assert multipart_schema["required"] == ["metadata", "report"]
    assert multipart_schema["properties"]["metadata"]["type"] == "string"
    assert multipart_schema["properties"]["report"]["format"] == "binary"
    assert "200" in operation["responses"]
    assert "201" in operation["responses"]
    assert operation["responses"]["400"]["content"]["application/json"]["schema"]
