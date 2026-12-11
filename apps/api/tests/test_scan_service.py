from __future__ import annotations

import io
import json
import uuid
from hashlib import sha256
from typing import IO

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import EvidenceError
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
from repocheck_api.scans.schemas import IngestEnvelope, parse_envelope
from repocheck_api.scans.service import ScanError, ingest_scan
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

_REPORT = b'{"SchemaVersion":2,"Results":[]}'
_hash_bytes = sha256


class MemoryEvidenceStore:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.calls: list[str] = []
        self.fail = False

    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        del content_type
        if self.fail:
            raise RuntimeError("private storage credentials must not escape")
        payload.seek(0)
        body = payload.read()
        payload.seek(0)
        assert len(body) == size_bytes
        assert sha256 == _hash_bytes(body).hexdigest()
        self.calls.append(key)
        old = self.objects.get(key)
        if old is not None:
            assert old == body
        else:
            self.objects[key] = body


@pytest.fixture
def scan_db(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'scan.db'}")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    organisation_id = str(uuid.uuid4())
    with factory() as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug="scan-service-test",
                name="Scan Service Test",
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
    report: bytes = _REPORT,
    *,
    revision: str = "a" * 40,
    run_id: str | None = "ci-run-17",
    pipeline: str = "release",
    report_size: int | None = None,
    report_digest: str | None = None,
) -> IngestEnvelope:
    value: dict[str, object] = {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": "0.57.1",
            "adapterHint": "trivy-json",
        },
        "subject": {"type": "repository", "revision": revision},
        "execution": {
            "environment": "ci",
            "startedAt": "2026-09-30T10:00:00Z",
            "completedAt": "2026-09-30T10:01:00Z",
            "pipeline": pipeline,
        },
        "report": {
            "format": "trivy-json",
            "sha256": report_digest or sha256(report).hexdigest(),
            "size": len(report) if report_size is None else report_size,
        },
    }
    execution = value["execution"]
    assert isinstance(execution, dict)
    if run_id is not None:
        execution["runId"] = run_id
    return parse_envelope(json.dumps(value).encode())


def _ingest(
    session: Session,
    store: MemoryEvidenceStore,
    actor: Actor,
    envelope: IngestEnvelope | None = None,
    *,
    body: bytes = _REPORT,
    key: str = "request-key-001",
    max_bytes: int = 100 * 1024 * 1024,
):
    return ingest_scan(
        session,
        store,
        actor,
        envelope or _envelope(body),
        io.BytesIO(body),
        idempotency_key=key,
        request_id="req_scan_service_test",
        max_bytes=max_bytes,
    )


def _rows[ModelType: Base](session: Session, model: type[ModelType]) -> list[ModelType]:
    return list(session.scalars(select(model)).all())


def test_first_ingest_persists_evidence_scan_job_and_audit_atomically(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()

    with factory() as session:
        result = _ingest(session, store, actor)
        assert result.deduplicated is False
        assert result.scan.status == "accepted"
        assert result.scan.source_identity == f"service:{actor.actor_id}"
        assert result.scan.report_digest == f"sha256:{sha256(_REPORT).hexdigest()}"
        assert session.scalar(select(EvidenceObject)) is not None
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 1
        assert len(_rows(session, ScanProcessingJob)) == 1
        actions = [event.action for event in _rows(session, AuditEvent)]
        assert actions.count("evidence.stored") == 1
        assert actions.count("scan.accepted") == 1


def test_trivy_omitted_results_is_accepted_without_inventing_coverage(scan_db):
    factory, organisation_id = scan_db
    report = b'{"SchemaVersion":2}'
    store = MemoryEvidenceStore()
    with factory() as session:
        result = _ingest(session, store, _actor(organisation_id), body=report)
        assert result.scan.status == "accepted"
        assert result.scan.report_digest == f"sha256:{sha256(report).hexdigest()}"
        assert list(store.objects.values()) == [report]


@pytest.mark.parametrize("results", [None, {}, "", False])
def test_trivy_present_mistyped_results_rejected_before_storage(scan_db, results):
    factory, organisation_id = scan_db
    report = json.dumps({"SchemaVersion": 2, "Results": results}).encode()
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as error:
            _ingest(session, store, _actor(organisation_id), body=report)
        assert error.value.code == "SCAN_SECRET_REPORT_INVALID"
        assert store.calls == []
        assert _rows(session, Scan) == []


def test_nonfinite_exponent_is_rejected_before_scan_or_evidence_storage(scan_db):
    factory, organisation_id = scan_db
    report = b'{"SchemaVersion":2,"Results":[],"score":1e9999}'
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as error:
            _ingest(session, store, _actor(organisation_id), body=report)
        assert error.value.code == "SCAN_SECRET_REPORT_INVALID"
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, EvidenceObject) == []


def test_scan_reuses_evidence_by_org_and_digest_without_rewriting_provenance(scan_db):
    factory, organisation_id = scan_db
    original_uploader = _actor(organisation_id)
    scan_actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    report_digest = sha256(_REPORT).hexdigest()

    with factory() as session:
        original, deduplicated = ingest_evidence(
            session,
            store,
            original_uploader,
            io.BytesIO(_REPORT),
            sha256=report_digest,
            content_type="application/vnd.cyclonedx+json",
            evidence_class="sbom",
            request_id="req_sbom_upload",
        )
        assert deduplicated is False
        assert original.content_type == "application/vnd.cyclonedx+json"
        assert original.evidence_class == "sbom"
        assert original.source_identity == f"service:{original_uploader.actor_id}"

        result = _ingest(session, store, scan_actor)

        assert result.deduplicated is False
        assert result.scan.evidence_id == original.id
        assert result.scan.source_identity == f"service:{scan_actor.actor_id}"
        assert original.content_type == "application/vnd.cyclonedx+json"
        assert original.evidence_class == "sbom"
        assert original.source_identity == f"service:{original_uploader.actor_id}"
        assert len(_rows(session, EvidenceObject)) == 1
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanProcessingJob)) == 1
        actions = [event.action for event in _rows(session, AuditEvent)]
        assert actions.count("evidence.stored") == 1
        assert actions.count("scan.accepted") == 1

    assert len(store.calls) == 2
    assert len(store.objects) == 1


@pytest.mark.parametrize(
    ("execution_fingerprint", "execution_fingerprint_version"),
    [(None, "scan-execution-v1"), ("f" * 64, None)],
)
def test_scan_model_rejects_half_null_execution_fingerprint_pair(
    scan_db,
    execution_fingerprint: str | None,
    execution_fingerprint_version: str | None,
):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    with factory() as session:
        original = _ingest(session, MemoryEvidenceStore(), actor).scan
        invalid = Scan(
            id=str(uuid.uuid4()),
            organisation_id=organisation_id,
            evidence_id=original.evidence_id,
            source_identity=original.source_identity,
            source_kind=original.source_kind,
            scanner_version=original.scanner_version,
            adapter_hint=original.adapter_hint,
            report_format=original.report_format,
            report_digest=original.report_digest,
            report_size_bytes=original.report_size_bytes,
            retained_report_digest=original.retained_report_digest,
            retained_report_size_bytes=original.retained_report_size_bytes,
            evidence_transform_version=original.evidence_transform_version,
            secret_manifest=original.secret_manifest,
            target_type=original.target_type,
            target_identity=original.target_identity,
            scope_fingerprint=original.scope_fingerprint,
            scope_fingerprint_version=original.scope_fingerprint_version,
            request_digest=original.request_digest,
            request_digest_version=original.request_digest_version,
            execution_fingerprint=execution_fingerprint,
            execution_fingerprint_version=execution_fingerprint_version,
            status="accepted",
        )
        with pytest.raises(IntegrityError):
            with session.begin():
                session.add(invalid)
                session.flush()


def test_same_key_and_semantic_request_replays_one_scan_without_duplicate_effects(
    scan_db,
):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    envelope = _envelope()
    reordered_envelope = parse_envelope(
        json.dumps(
            envelope.model_dump(mode="json", by_alias=True), sort_keys=True
        ).encode()
    )
    with factory() as session:
        first = _ingest(session, store, actor, envelope)
        replay = _ingest(session, store, actor, reordered_envelope)
        assert replay.deduplicated is True
        assert replay.scan.id == first.scan.id
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 1
        assert len(_rows(session, ScanProcessingJob)) == 1
        assert len(_rows(session, AuditEvent)) == 2


def test_changed_request_under_same_key_conflicts_before_storage(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    with factory() as session:
        _ingest(session, store, actor)
        calls = len(store.calls)
        with pytest.raises(ScanError) as conflict:
            _ingest(session, store, actor, _envelope(pipeline="changed"))
        assert conflict.value.code == "SCAN_IDEMPOTENCY_CONFLICT"
        assert conflict.value.status_code == 409
        assert len(store.calls) == calls
        assert len(_rows(session, Scan)) == 1


def test_same_evidence_for_a_second_target_creates_a_distinct_scan(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    with factory() as session:
        first = _ingest(session, store, actor, key="target-one")
        second = _ingest(
            session,
            store,
            actor,
            _envelope(revision="b" * 40),
            key="target-two",
        )
        assert first.scan.id != second.scan.id
        assert first.scan.evidence_id == second.scan.evidence_id
        assert first.scan.target_identity != second.scan.target_identity
        assert len(_rows(session, ScanProcessingJob)) == 2


def test_execution_identity_reuses_scan_through_new_idempotency_alias(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    envelope = _envelope()
    with factory() as session:
        first = _ingest(session, store, actor, envelope, key="execution-key-a")
        second = _ingest(session, store, actor, envelope, key="execution-key-b")
        assert second.deduplicated is True
        assert second.scan.id == first.scan.id
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 2
        assert len(_rows(session, ScanProcessingJob)) == 1
        assert len(_rows(session, AuditEvent)) == 2


def test_execution_identity_with_changed_request_conflicts(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    with factory() as session:
        _ingest(session, store, actor, key="execution-key-a")
        calls = len(store.calls)
        with pytest.raises(ScanError) as conflict:
            _ingest(
                session,
                store,
                actor,
                _envelope(pipeline="other-pipeline"),
                key="execution-key-b",
            )
        assert conflict.value.code == "SCAN_EXECUTION_CONFLICT"
        assert len(store.calls) == calls


def test_absent_run_id_does_not_dedupe_execution(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    envelope = _envelope(run_id=None)
    with factory() as session:
        first = _ingest(session, store, actor, envelope, key="runless-a")
        second = _ingest(session, store, actor, envelope, key="runless-b")
        assert first.scan.id != second.scan.id
        assert first.scan.execution_fingerprint is None
        assert second.scan.execution_fingerprint is None


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"report_size": len(_REPORT) + 1}, "SCAN_REPORT_SIZE_MISMATCH"),
        ({"report_digest": "0" * 64}, "SCAN_REPORT_DIGEST_MISMATCH"),
    ],
)
def test_report_digest_or_size_mismatch_has_no_persistent_effects(
    scan_db, kwargs, expected_code
):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as failure:
            _ingest(
                session,
                store,
                _actor(organisation_id),
                _envelope(**kwargs),
            )
        assert failure.value.code == expected_code
        assert store.calls == []
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, Scan) == []
        assert _rows(session, AuditEvent) == []


def test_report_size_limit_checked_before_any_storage_or_database_write(scan_db):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(EvidenceError) as too_large:
            _ingest(session, store, _actor(organisation_id), max_bytes=4)
        assert too_large.value.code == "EVIDENCE_TOO_LARGE"
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, AuditEvent) == []


def test_positive_secret_without_key_fails_closed_before_storage_or_audit(scan_db):
    factory, organisation_id = scan_db
    body = (
        b'{"SchemaVersion":2,"Results":[{"Class":"secret","Target":"repo/config.yml",'
        b'"Secrets":[{"Match":"VW_DUMMY_SECRET_CANARY_001",'
        b'"RuleID":"generic-api-key","Category":"Generic","Severity":"HIGH"}]}]}'
    )
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as failure:
            _ingest(session, store, _actor(organisation_id), body=body)
        assert failure.value.code == "SCAN_SECRET_KEY_UNAVAILABLE"
        assert "dummy-secret-value" not in str(failure.value)
        assert store.calls == []
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, AuditEvent) == []


def test_idempotency_conflict_precedes_secret_key_requirement(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    body = (
        b'{"SchemaVersion":2,"Results":[{"Class":"secret","Target":"repo/config.yml",'
        b'"Secrets":[{"Match":"VW_DUMMY_SECRET_CANARY_001",'
        b'"RuleID":"generic-api-key","Category":"Generic","Severity":"HIGH"}]}]}'
    )
    with factory() as session:
        _ingest(session, store, actor, key="secret-replay")
        calls = len(store.calls)
        with pytest.raises(ScanError) as failure:
            _ingest(
                session,
                store,
                actor,
                _envelope(body),
                body=body,
                key="secret-replay",
            )
        assert failure.value.code == "SCAN_IDEMPOTENCY_CONFLICT"
        assert len(store.calls) == calls
        assert len(_rows(session, Scan)) == 1
        assert len(_rows(session, ScanIngestKey)) == 1


def test_invalid_idempotency_key_has_no_persistent_effects(scan_db):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as failure:
            _ingest(session, store, _actor(organisation_id), key="bad\nkey")
        assert failure.value.code == "SCAN_INVALID_IDEMPOTENCY_KEY"
        assert store.calls == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, AuditEvent) == []


def test_storage_failure_leaves_no_scan_key_job_or_audit(scan_db):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    store.fail = True
    with factory() as session:
        with pytest.raises(EvidenceError) as failure:
            _ingest(session, store, _actor(organisation_id))
        assert failure.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
        assert "private storage credentials" not in str(failure.value)
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, ScanProcessingJob) == []
        assert _rows(session, AuditEvent) == []


def test_scan_audit_failure_rolls_back_sql_and_retry_reuses_immutable_object(scan_db):
    factory, organisation_id = scan_db
    actor = _actor(organisation_id)
    store = MemoryEvidenceStore()
    with factory() as session:

        def fail_scan_audit(
            flush_session: Session,
            _flush_context: object,
            _instances: object,
        ) -> None:
            if any(
                isinstance(item, AuditEvent) and item.action == "scan.accepted"
                for item in flush_session.new
            ):
                raise SQLAlchemyError("private scan audit detail")

        from sqlalchemy import event

        event.listen(session, "before_flush", fail_scan_audit)
        try:
            with pytest.raises(ScanError) as failure:
                _ingest(session, store, actor)
        finally:
            event.remove(session, "before_flush", fail_scan_audit)
        assert failure.value.code == "SCAN_PERSISTENCE_FAILED"
        assert "private scan audit detail" not in str(failure.value)
        assert _rows(session, EvidenceObject) == []
        assert _rows(session, Scan) == []
        assert _rows(session, ScanIngestKey) == []
        assert _rows(session, ScanProcessingJob) == []
        assert _rows(session, AuditEvent) == []
        assert len(store.objects) == 1

    with factory() as retry_session:
        result = _ingest(retry_session, store, actor)
        retry_session.commit()

    with factory() as verify_session:
        assert verify_session.get(Scan, result.scan.id) is not None
        assert len(_rows(verify_session, EvidenceObject)) == 1
        assert len(_rows(verify_session, ScanProcessingJob)) == 1
        assert [event.action for event in _rows(verify_session, AuditEvent)].count(
            "evidence.stored"
        ) == 1
        assert [event.action for event in _rows(verify_session, AuditEvent)].count(
            "scan.accepted"
        ) == 1
    assert len(store.objects) == 1


def test_caller_owned_transaction_rolls_back_scan_evidence_key_job_and_audits(scan_db):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    actor = _actor(organisation_id)
    with factory() as session:
        session.add(
            AuditEvent(
                organisation_id=organisation_id,
                actor_type="service",
                actor_id=actor.actor_id,
                action="caller.pending",
                target_type="test",
                target_id=None,
                payload={},
            )
        )
        session.flush()
        result = _ingest(session, store, actor)
        assert session.in_transaction()
        assert session.get(Scan, result.scan.id) is not None
        session.rollback()

    with factory() as verify_session:
        assert _rows(verify_session, EvidenceObject) == []
        assert _rows(verify_session, Scan) == []
        assert _rows(verify_session, ScanIngestKey) == []
        assert _rows(verify_session, ScanProcessingJob) == []
        assert _rows(verify_session, AuditEvent) == []
    assert len(store.objects) == 1


def test_empty_caller_owned_transaction_rolls_back_service_rows(scan_db):
    factory, organisation_id = scan_db
    store = MemoryEvidenceStore()
    actor = _actor(organisation_id)
    with factory() as session:
        session.begin()
        result = _ingest(session, store, actor)
        assert session.in_transaction()
        assert session.get(Scan, result.scan.id) is not None
        session.rollback()

    with factory() as verify_session:
        assert _rows(verify_session, EvidenceObject) == []
        assert _rows(verify_session, Scan) == []
        assert _rows(verify_session, ScanIngestKey) == []
        assert _rows(verify_session, ScanProcessingJob) == []
        assert _rows(verify_session, AuditEvent) == []
    assert len(store.objects) == 1


def test_idempotency_scope_includes_organisation_and_actor(scan_db):
    factory, organisation_id = scan_db
    other_org_id = str(uuid.uuid4())
    with factory() as session:
        session.add(
            Organisation(
                id=other_org_id,
                slug="scan-service-test-other",
                name="Other Organization",
                mode="real",
            )
        )
        session.commit()
    store = MemoryEvidenceStore()
    with factory() as session:
        first = _ingest(session, store, _actor(organisation_id), key="same-key")
        same_org_other_actor = _ingest(
            session,
            store,
            _actor(organisation_id),
            key="same-key",
        )
        other_org = _ingest(
            session,
            store,
            _actor(other_org_id),
            key="same-key",
        )
        assert same_org_other_actor.scan.id != first.scan.id
        assert other_org.scan.id != first.scan.id
        assert len(_rows(session, ScanIngestKey)) == 3


def test_service_requires_scan_ingest_scope_for_service_actors(scan_db):
    factory, organisation_id = scan_db
    actor = Actor(
        actor_type="service",
        actor_id=str(uuid.uuid4()),
        organisation_id=organisation_id,
        scopes=("evidence:write",),
    )
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(ScanError) as failure:
            _ingest(session, store, actor)
        assert failure.value.code == "SCAN_INGEST_FORBIDDEN"
        assert store.calls == []
        assert _rows(session, Scan) == []
