from __future__ import annotations

import asyncio
import io
import json
import uuid
from hashlib import sha256 as sha256_hash
from pathlib import Path
from typing import IO, cast

import pytest
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import ALLOWED_CONTENT_TYPES, EvidenceError
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Organisation,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
)
from repocheck_api.scans.processing import _metadata_matches, _VerifiedReference
from repocheck_api.scans.schemas import IngestEnvelope, parse_envelope
from repocheck_api.scans.secret_projection import prepare_secret_projection
from repocheck_api.scans.service import ScanError, ingest_scan
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

_CANARY = b"VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"
_SECRET_REPORT = (
    Path(__file__).parent / "fixtures" / "trivy" / "positive-secret-canary.json"
).read_bytes()


class MemoryEvidenceStore:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.calls: list[str] = []
        self.failure: BaseException | None = None

    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        if self.failure is not None:
            raise self.failure
        assert content_type in ALLOWED_CONTENT_TYPES
        payload.seek(0)
        body = payload.read()
        payload.seek(0)
        assert len(body) == size_bytes
        assert sha256_hash(body).hexdigest() == sha256
        self.calls.append(key)
        old = self.objects.get(key)
        assert old is None or old == body
        self.objects[key] = body


@pytest.fixture
def secret_scan_db(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'scan-secrets.db'}")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    organisation_id = str(uuid.uuid4())
    with factory() as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug="scan-secret-test",
                name="Scan Secret Test",
                mode="real",
            )
        )
        session.commit()
    yield factory, organisation_id
    engine.dispose()


def _actor(organisation_id: str, actor_id: str | None = None) -> Actor:
    return Actor(
        actor_type="service",
        actor_id=actor_id or str(uuid.uuid4()),
        organisation_id=organisation_id,
        scopes=("scans:ingest",),
    )


def _envelope(
    report: bytes,
    *,
    run_id: str = "secret-run-1",
    pipeline: str = "release",
) -> IngestEnvelope:
    value: dict[str, object] = {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": "0.57.1",
            "adapterHint": "trivy-json",
        },
        "subject": {"type": "repository", "revision": "b" * 40},
        "execution": {
            "runId": run_id,
            "pipeline": pipeline,
            "environment": "ci",
            "startedAt": "2026-10-01T09:00:00Z",
            "completedAt": "2026-10-01T09:01:00Z",
        },
        "report": {
            "format": "trivy-json",
            "sha256": sha256_hash(report).hexdigest(),
            "size": len(report),
        },
    }
    return parse_envelope(json.dumps(value).encode("utf-8"))


def _ingest(
    session: Session,
    store: MemoryEvidenceStore,
    actor: Actor,
    *,
    body: bytes = _SECRET_REPORT,
    key: str = "secret-idempotency-1",
    run_id: str = "secret-run-1",
    pipeline: str = "release",
    secret_hmac_key_hex: SecretStr | None = None,
    secret_hmac_key_id: str | None = None,
):
    return ingest_scan(
        session,
        store,
        actor,
        _envelope(body, run_id=run_id, pipeline=pipeline),
        io.BytesIO(body),
        idempotency_key=key,
        request_id="req_secret_projection_test",
        secret_hmac_key_hex=secret_hmac_key_hex,
        secret_hmac_key_id=secret_hmac_key_id,
    )


def _rows[ModelType: Base](session: Session, model: type[ModelType]) -> list[ModelType]:
    return list(session.scalars(select(model)).all())


def test_positive_report_without_key_fails_before_any_durable_write(secret_scan_db):
    factory, organisation_id = secret_scan_db
    store = MemoryEvidenceStore()

    with factory() as session:
        with pytest.raises(ScanError) as raised:
            _ingest(session, store, _actor(organisation_id))

        assert raised.value.code == "SCAN_SECRET_KEY_UNAVAILABLE"
        assert str(raised.value) == raised.value.message
        assert _CANARY.decode() not in str(raised.value)
        assert store.calls == []
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, ScanProcessingJob) == []
        assert _rows(session, AuditEvent) == []


def test_new_positive_report_persists_only_retained_projection_and_bound_manifest(
    secret_scan_db,
):
    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        result = _ingest(
            session,
            store,
            actor,
            secret_hmac_key_hex=SecretStr("a1" * 32),
            secret_hmac_key_id="kms-prod-2026-10",
        )
        scan = result.scan
        retained = next(iter(store.objects.values()))
        manifest = scan.secret_manifest

        assert result.deduplicated is False
        assert scan.report_digest == f"sha256:{sha256_hash(_SECRET_REPORT).hexdigest()}"
        assert scan.report_size_bytes == len(_SECRET_REPORT)
        assert (
            scan.retained_report_digest == f"sha256:{sha256_hash(retained).hexdigest()}"
        )
        assert scan.retained_report_size_bytes == len(retained)
        assert scan.evidence_transform_version == "trivy-secret-projection-v1"
        assert retained != _SECRET_REPORT
        assert _CANARY not in retained
        assert isinstance(manifest, dict)
        assert manifest == {
            "schemaVersion": "trivy-secret-manifest-v1",
            "organisationId": organisation_id,
            "scanId": scan.id,
            "evidenceId": scan.evidence_id,
            "originalReportDigest": scan.report_digest,
            "originalReportSizeBytes": len(_SECRET_REPORT),
            "retainedReportDigest": scan.retained_report_digest,
            "retainedReportSizeBytes": len(retained),
            "transformVersion": "trivy-secret-projection-v1",
            "keyId": "kms-prod-2026-10",
            "records": manifest["records"],
        }
        records = manifest["records"]
        assert isinstance(records, list)
        assert len(records) == 1
        record = records[0]
        assert isinstance(record, dict)
        assert set(record) == {
            "ruleId",
            "category",
            "severity",
            "location",
            "valueHmacSha256",
            "keyId",
            "sourceLocator",
        }
        assert record["sourceLocator"] == "/Results/0/Secrets/0"
        assert record["keyId"] == "kms-prod-2026-10"
        assert record["valueHmacSha256"] != _CANARY.decode()
        assert _CANARY.decode() not in repr(manifest)
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        assert evidence.sha256 == sha256_hash(retained).hexdigest()
        assert evidence.size_bytes == len(retained)
        audit_text = json.dumps([event.payload for event in _rows(session, AuditEvent)])
        assert _CANARY.decode() not in audit_text


def test_same_key_replay_after_key_removal_returns_original_scan_unchanged(
    secret_scan_db,
):
    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        first = _ingest(
            session,
            store,
            actor,
            secret_hmac_key_hex=SecretStr("a2" * 32),
            secret_hmac_key_id="kms-prod-2026-10",
        )
        saved_manifest = dict(first.scan.secret_manifest or {})
        saved_evidence_id = first.scan.evidence_id
        saved_retained_digest = first.scan.retained_report_digest
        store_calls = list(store.calls)

        replay = _ingest(session, store, actor)

        assert replay.deduplicated is True
        assert replay.scan.id == first.scan.id
        assert replay.scan.evidence_id == saved_evidence_id
        assert replay.scan.retained_report_digest == saved_retained_digest
        assert replay.scan.secret_manifest == saved_manifest
        assert store.calls == store_calls
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 1


def test_execution_alias_replay_after_key_rotation_does_not_retransform(secret_scan_db):
    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        first = _ingest(
            session,
            store,
            actor,
            key="secret-first-key",
            secret_hmac_key_hex=SecretStr("a3" * 32),
            secret_hmac_key_id="kms-prod-2026-10",
        )
        calls = list(store.calls)

        alias = _ingest(
            session,
            store,
            actor,
            key="secret-alias-key",
            secret_hmac_key_hex=SecretStr("not-hex"),
            secret_hmac_key_id="kms-prod-rotated",
        )

        assert alias.deduplicated is True
        assert alias.scan.id == first.scan.id
        assert alias.scan.secret_manifest == first.scan.secret_manifest
        assert store.calls == calls
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 2


def test_changed_request_conflicts_before_active_key_is_validated(secret_scan_db):
    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        _ingest(
            session,
            store,
            actor,
            key="same-secret-key",
            secret_hmac_key_hex=SecretStr("a4" * 32),
            secret_hmac_key_id="kms-prod-2026-10",
        )
        calls = list(store.calls)

        with pytest.raises(ScanError) as raised:
            _ingest(
                session,
                store,
                actor,
                key="same-secret-key",
                pipeline="changed-pipeline",
                secret_hmac_key_hex=SecretStr("not-hex-canary"),
                secret_hmac_key_id="bad key id canary",
            )

        assert raised.value.code == "SCAN_IDEMPOTENCY_CONFLICT"
        assert "not-hex-canary" not in str(raised.value)
        assert "bad key id canary" not in str(raised.value)
        assert store.calls == calls
        assert len(_rows(session, Scan)) == 1


def test_positive_loser_rechecks_winner_before_reporting_missing_key(
    secret_scan_db,
    monkeypatch: pytest.MonkeyPatch,
):
    import repocheck_api.scans.service as scan_service

    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    original_resolver = scan_service._resolve_secret_hmac_config
    winner_created = False

    def create_winner_before_key_error(
        key_hex: SecretStr | None,
        key_id: str | None,
    ) -> tuple[bytes, str]:
        nonlocal winner_created
        if not winner_created:
            winner_created = True
            _ingest(
                session,
                store,
                actor,
                secret_hmac_key_hex=SecretStr("ac" * 32),
                secret_hmac_key_id="kms-prod-2026-10",
            )
        return original_resolver(key_hex, key_id)

    with factory() as session:
        monkeypatch.setattr(
            scan_service,
            "_resolve_secret_hmac_config",
            create_winner_before_key_error,
        )
        loser = _ingest(session, store, actor)

        assert winner_created is True
        assert loser.deduplicated is True
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 1
        assert len(_rows(session, ScanProcessingJob)) == 1
        assert len(_rows(session, AuditEvent)) == 2
        assert store.calls == [next(iter(store.objects))]


@pytest.mark.parametrize(
    ("key_hex", "key_id"),
    [
        ("zz" * 32, "kms-prod-2026-10"),
        ("a5" * 31, "kms-prod-2026-10"),
        ("a5" * 32, "bad id"),
    ],
)
def test_invalid_hmac_config_fails_safely_before_storage(
    secret_scan_db,
    key_hex: str,
    key_id: str,
):
    factory, organisation_id = secret_scan_db
    store = MemoryEvidenceStore()

    with factory() as session:
        with pytest.raises(ScanError) as raised:
            _ingest(
                session,
                store,
                _actor(organisation_id),
                secret_hmac_key_hex=SecretStr(key_hex),
                secret_hmac_key_id=key_id,
            )

        assert raised.value.code == "SCAN_SECRET_KEY_UNAVAILABLE"
        assert key_hex not in str(raised.value)
        assert key_id not in str(raised.value)
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []


def test_client_cannot_supply_reserved_secret_manifest_marker(secret_scan_db):
    factory, organisation_id = secret_scan_db
    store = MemoryEvidenceStore()
    report = json.loads(_SECRET_REPORT)
    report["VulnWeaveSecretManifest"] = {"keyId": "attacker-key"}
    body = json.dumps(report).encode("utf-8")

    with factory() as session:
        with pytest.raises(ScanError) as raised:
            _ingest(
                session,
                store,
                _actor(organisation_id),
                body=body,
                secret_hmac_key_hex=SecretStr("a6" * 32),
                secret_hmac_key_id="kms-prod-2026-10",
            )

        assert raised.value.code == "SCAN_SECRET_CONTENT_UNSAFE"
        assert "attacker-key" not in str(raised.value)
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []


def test_malformed_positive_candidate_fails_before_missing_key_error(secret_scan_db):
    factory, organisation_id = secret_scan_db
    store = MemoryEvidenceStore()
    body = _SECRET_REPORT.replace(
        b'"Match": "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"',
        b'"Match": "short"',
    )

    with factory() as session:
        with pytest.raises(ScanError) as raised:
            _ingest(session, store, _actor(organisation_id), body=body)

        assert raised.value.code == "SCAN_SECRET_REPORT_INVALID"
        assert "short" not in str(raised.value)
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []


def test_candidate_reflected_in_validated_envelope_is_rejected(secret_scan_db):
    factory, organisation_id = secret_scan_db
    store = MemoryEvidenceStore()

    with factory() as session:
        with pytest.raises(ScanError) as raised:
            _ingest(
                session,
                store,
                _actor(organisation_id),
                pipeline=_CANARY.decode(),
                secret_hmac_key_hex=SecretStr("a7" * 32),
                secret_hmac_key_id="kms-prod-2026-10",
            )

        assert raised.value.code == "SCAN_SECRET_CONTENT_UNSAFE"
        assert _CANARY.decode() not in str(raised.value)
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []


def test_generic_evidence_upload_keeps_positive_secret_fail_closed(secret_scan_db):
    factory, organisation_id = secret_scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        with pytest.raises(EvidenceError) as raised:
            ingest_evidence(
                session,
                store,
                actor,
                io.BytesIO(_SECRET_REPORT),
                sha256=sha256_hash(_SECRET_REPORT).hexdigest(),
                content_type="application/json",
                evidence_class="raw_scan_report",
            )

        assert raised.value.code == "EVIDENCE_SECRET_CONTENT"
        assert _CANARY.decode() not in str(raised.value)
        assert store.calls == []
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, AuditEvent) == []


def test_evidence_dedupe_first_uploader_does_not_supply_scan_manifest_authority(
    secret_scan_db,
):
    factory, organisation_id = secret_scan_db
    first_actor = _actor(organisation_id)
    second_actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    active_key = SecretStr("a8" * 32)
    active_key_id = "kms-prod-2026-10"
    retained_payload = prepare_secret_projection(
        _SECRET_REPORT,
        organisation_id=organisation_id,
        envelope_data=_envelope(_SECRET_REPORT).model_dump(
            mode="json",
            by_alias=True,
            exclude_none=True,
        ),
        hmac_key=bytes.fromhex(active_key.get_secret_value()),
        key_id=active_key_id,
    ).retained_payload

    with factory() as session:
        generic_evidence, generic_deduplicated = ingest_evidence(
            session,
            store,
            first_actor,
            io.BytesIO(retained_payload),
            sha256=sha256_hash(retained_payload).hexdigest(),
            content_type="application/sarif+json",
            evidence_class="sbom",
        )
        first_scan = _ingest(
            session,
            store,
            second_actor,
            key="second-source-key",
            secret_hmac_key_hex=active_key,
            secret_hmac_key_id=active_key_id,
        )
        second_scan = _ingest(
            session,
            store,
            _actor(organisation_id),
            key="third-source-key",
            run_id="secret-run-2",
            secret_hmac_key_hex=active_key,
            secret_hmac_key_id=active_key_id,
        )

        evidence = session.get(EvidenceObject, generic_evidence.id)
        assert evidence is not None
        assert generic_deduplicated is False
        assert first_scan.scan.evidence_id == evidence.id
        assert second_scan.scan.evidence_id == evidence.id
        assert evidence.source_identity == f"service:{first_actor.actor_id}"
        assert evidence.evidence_class == "sbom"
        assert evidence.content_type == "application/sarif+json"
        assert first_scan.scan.secret_manifest is not None
        assert second_scan.scan.secret_manifest is not None
        assert first_scan.scan.secret_manifest["scanId"] == first_scan.scan.id
        assert second_scan.scan.secret_manifest["scanId"] == second_scan.scan.id
        assert first_scan.scan.secret_manifest["evidenceId"] == evidence.id
        assert second_scan.scan.secret_manifest["evidenceId"] == evidence.id
        assert first_scan.scan.secret_manifest != second_scan.scan.secret_manifest
        reference = _VerifiedReference(
            scan_id=first_scan.scan.id,
            organisation_id=organisation_id,
            evidence_id=evidence.id,
            object_key=evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            adapter_hint=first_scan.scan.adapter_hint,
            source_kind=first_scan.scan.source_kind,
            scanner_version=first_scan.scan.scanner_version,
            report_format=first_scan.scan.report_format,
            expected_digest=first_scan.scan.retained_report_digest,
            original_digest=first_scan.scan.report_digest,
            original_size_bytes=first_scan.scan.report_size_bytes,
            retained_size_bytes=first_scan.scan.retained_report_size_bytes,
            transform_version=first_scan.scan.evidence_transform_version,
            secret_manifest=first_scan.scan.secret_manifest,
            target_type=first_scan.scan.target_type,
            target_identity=first_scan.scan.target_identity,
            evidence_class=evidence.evidence_class,
            content_type=evidence.content_type,
            immutable=evidence.immutable,
        )
        assert _metadata_matches(reference)
        assert len(_rows(session, EvidenceObject)) == 1
        assert len(_rows(session, Scan)) == 2


def test_original_upload_spool_closes_when_input_read_is_cancelled(
    secret_scan_db,
    monkeypatch: pytest.MonkeyPatch,
):
    import repocheck_api.scans.service as scan_service

    factory, organisation_id = secret_scan_db
    original_factory = scan_service.SpooledTemporaryFile
    created: list[IO[bytes]] = []

    def tracked_spool(*, max_size: int, mode: str) -> IO[bytes]:
        spool = cast(IO[bytes], original_factory(max_size=max_size, mode=mode))
        created.append(spool)
        return spool

    monkeypatch.setattr(scan_service, "SpooledTemporaryFile", tracked_spool)

    class CancelRead:
        def read(self, _size: int) -> bytes:
            raise asyncio.CancelledError

    with factory() as session:
        with pytest.raises(asyncio.CancelledError):
            ingest_scan(
                session,
                MemoryEvidenceStore(),
                _actor(organisation_id),
                _envelope(_SECRET_REPORT),
                CancelRead(),  # type: ignore[arg-type]
                idempotency_key="cancelled-secret-read",
            )

    assert len(created) == 1
    assert all(spool.closed for spool in created)


def test_original_and_retained_spools_close_on_storage_failure(
    secret_scan_db,
    monkeypatch: pytest.MonkeyPatch,
):
    import repocheck_api.scans.service as scan_service

    factory, organisation_id = secret_scan_db
    original_factory = scan_service.SpooledTemporaryFile
    created: list[IO[bytes]] = []

    def tracked_spool(*, max_size: int, mode: str) -> IO[bytes]:
        spool = cast(IO[bytes], original_factory(max_size=max_size, mode=mode))
        created.append(spool)
        return spool

    monkeypatch.setattr(scan_service, "SpooledTemporaryFile", tracked_spool)
    store = MemoryEvidenceStore()
    store.failure = RuntimeError("storage credential canary")

    with factory() as session:
        with pytest.raises(EvidenceError) as raised:
            _ingest(
                session,
                store,
                _actor(organisation_id),
                secret_hmac_key_hex=SecretStr("a9" * 32),
                secret_hmac_key_id="kms-prod-2026-10",
            )
        assert raised.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
        assert "storage credential canary" not in str(raised.value)
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []

    assert len(created) == 2
    assert all(spool.closed for spool in created)


def test_original_and_retained_spools_close_on_storage_cancellation(
    secret_scan_db,
    monkeypatch: pytest.MonkeyPatch,
):
    import repocheck_api.scans.service as scan_service

    factory, organisation_id = secret_scan_db
    original_factory = scan_service.SpooledTemporaryFile
    created: list[IO[bytes]] = []

    def tracked_spool(*, max_size: int, mode: str) -> IO[bytes]:
        spool = cast(IO[bytes], original_factory(max_size=max_size, mode=mode))
        created.append(spool)
        return spool

    monkeypatch.setattr(scan_service, "SpooledTemporaryFile", tracked_spool)
    store = MemoryEvidenceStore()
    store.failure = asyncio.CancelledError()

    with factory() as session:
        with pytest.raises(asyncio.CancelledError):
            _ingest(
                session,
                store,
                _actor(organisation_id),
                secret_hmac_key_hex=SecretStr("ab" * 32),
                secret_hmac_key_id="kms-prod-2026-10",
            )

    assert len(created) == 2
    assert all(spool.closed for spool in created)
    assert store.objects == {}


def test_original_and_retained_spools_close_on_database_failure_after_store_write(
    secret_scan_db,
    monkeypatch: pytest.MonkeyPatch,
):
    import repocheck_api.scans.service as scan_service

    factory, organisation_id = secret_scan_db
    original_factory = scan_service.SpooledTemporaryFile
    created: list[IO[bytes]] = []

    def tracked_spool(*, max_size: int, mode: str) -> IO[bytes]:
        spool = cast(IO[bytes], original_factory(max_size=max_size, mode=mode))
        created.append(spool)
        return spool

    def fail_scan_flush(
        session: Session,
        _flush_context: object,
        _instances: object,
    ) -> None:
        if any(isinstance(item, Scan) for item in session.new):
            raise OperationalError("scan insert", {}, RuntimeError("db canary"))

    monkeypatch.setattr(scan_service, "SpooledTemporaryFile", tracked_spool)
    event.listen(Session, "before_flush", fail_scan_flush)
    store = MemoryEvidenceStore()
    try:
        with factory() as session:
            with pytest.raises(ScanError) as raised:
                _ingest(
                    session,
                    store,
                    _actor(organisation_id),
                    secret_hmac_key_hex=SecretStr("aa" * 32),
                    secret_hmac_key_id="kms-prod-2026-10",
                )
            assert raised.value.code == "SCAN_PERSISTENCE_FAILED"
            assert "db canary" not in str(raised.value)
            assert _rows(session, Scan) == []
            assert _rows(session, EvidenceObject) == []
    finally:
        event.remove(Session, "before_flush", fail_scan_flush)

    assert store.objects
    assert all(_CANARY not in stored for stored in store.objects.values())
    assert len(created) == 2
    assert all(spool.closed for spool in created)
