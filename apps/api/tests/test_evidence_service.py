from __future__ import annotations

import io
import uuid
from hashlib import sha256 as hash_bytes
from typing import IO

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import EvidenceError, EvidencePersistenceError
from repocheck_api.evidence.json_preflight import MAX_JSON_STRUCTURAL_ENTRIES
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, EvidenceObject, Organisation
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session


class MemoryEvidenceStore:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.calls: list[tuple[str, bytes, dict[str, object]]] = []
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
        if self.fail:
            raise RuntimeError("secret client detail must not escape")
        payload.seek(0)
        body = payload.read()
        payload.seek(0)
        assert len(body) == size_bytes
        assert hash_bytes(body).hexdigest() == sha256
        self.calls.append(
            (
                key,
                body,
                {
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                    "content_type": content_type,
                },
            )
        )
        if key in self.objects:
            existing = self.objects[key]
            assert len(existing) == size_bytes
            assert hash_bytes(existing).hexdigest() == sha256
        else:
            self.objects[key] = body


@pytest.fixture
def evidence_db(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'evidence.db'}")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    organisation_id = str(uuid.uuid4())
    actor_id = str(uuid.uuid4())
    with factory() as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug="evidence-test",
                name="Evidence Test",
                mode="real",
            )
        )
        session.commit()
    yield factory, organisation_id, actor_id
    engine.dispose()


def _actor(organisation_id: str, actor_id: str) -> Actor:
    return Actor(
        actor_type="service",
        actor_id=actor_id,
        organisation_id=organisation_id,
        scopes=("scans:ingest",),
    )


def _ingest(
    session: Session,
    store: MemoryEvidenceStore,
    actor: Actor,
    body: bytes,
    *,
    evidence_class: str = "sbom",
    content_type: str = "application/json",
    max_bytes: int = 100 * 1024 * 1024,
):
    return ingest_evidence(
        session,
        store,
        actor,
        io.BytesIO(body),
        sha256=hash_bytes(body).hexdigest(),
        content_type=content_type,
        evidence_class=evidence_class,
        request_id="req_evidence_test",
        max_bytes=max_bytes,
    )


def test_digest_mismatch_and_size_limit_write_neither_object_nor_rows(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    actor = _actor(organisation_id, actor_id)
    store = MemoryEvidenceStore()
    body = b'{"safe":true}'
    with factory() as session:
        with pytest.raises(EvidenceError) as mismatch:
            ingest_evidence(
                session,
                store,
                actor,
                io.BytesIO(body),
                sha256=hash_bytes(b"different").hexdigest(),
                content_type="application/octet-stream",
                evidence_class="export",
            )
        assert mismatch.value.code == "EVIDENCE_DIGEST_MISMATCH"
        assert store.calls == []

        with pytest.raises(EvidenceError) as too_large:
            _ingest(session, store, actor, body, max_bytes=3)
        assert too_large.value.code == "EVIDENCE_TOO_LARGE"
        assert store.calls == []
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None


def test_same_org_duplicate_is_deterministic_and_audits_only_creation(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    actor = _actor(organisation_id, actor_id)
    store = MemoryEvidenceStore()
    body = b'{"components":[]}'
    with factory() as session:
        first, first_duplicate = _ingest(session, store, actor, body)
        second, second_duplicate = _ingest(session, store, actor, body)

        assert first_duplicate is False
        assert second_duplicate is True
        assert first.id == second.id
        assert (
            first.object_key
            == f"{organisation_id}/{hash_bytes(body).hexdigest()[:2]}/{hash_bytes(body).hexdigest()}"
        )
        assert first.source_identity == f"service:{actor_id}"
        assert len(store.calls) == 2
        assert len(session.scalars(select(EvidenceObject)).all()) == 1
        audits = session.scalars(select(AuditEvent)).all()
        assert len(audits) == 1
        assert audits[0].action == "evidence.stored"


def test_same_digest_is_scoped_to_organisation(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    second_org_id = str(uuid.uuid4())
    with factory() as session:
        session.add(
            Organisation(
                id=second_org_id,
                slug="evidence-test-2",
                name="Evidence Test 2",
                mode="real",
            )
        )
        session.commit()

    store = MemoryEvidenceStore()
    body = b'{"sbom":true}'
    with factory() as session:
        first, _ = _ingest(
            session,
            store,
            _actor(organisation_id, actor_id),
            body,
        )
        second, _ = _ingest(
            session,
            store,
            _actor(second_org_id, str(uuid.uuid4())),
            body,
        )
        assert first.id != second.id
        assert first.object_key != second.object_key
        assert len(store.objects) == 2
        assert len(session.scalars(select(EvidenceObject)).all()) == 2


def test_storage_failure_persists_neither_evidence_nor_audit(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    store = MemoryEvidenceStore()
    store.fail = True
    body = b'{"ordinary":"evidence"}'
    with factory() as session:
        with pytest.raises(EvidenceError) as failure:
            _ingest(session, store, _actor(organisation_id, actor_id), body)
        assert failure.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
        assert "secret client detail" not in str(failure.value)
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None


@pytest.mark.parametrize("transaction_aborted", [False, True])
def test_audit_failure_rolls_back_metadata_and_retry_reuses_orphan_object(
    evidence_db,
    transaction_aborted,
):
    factory, organisation_id, actor_id = evidence_db
    store = MemoryEvidenceStore()
    actor = _actor(organisation_id, actor_id)
    body = b'{"safe":"database retry"}'

    class SerializationFailure(Exception):
        sqlstate = "40001"

    with factory() as session:

        def fail_audit_flush(
            flush_session: Session,
            _flush_context: object,
            _instances: object,
        ) -> None:
            if any(isinstance(item, AuditEvent) for item in flush_session.new):
                if transaction_aborted:
                    raise OperationalError(
                        None, None, SerializationFailure("sensitive database detail")
                    )
                raise SQLAlchemyError("sensitive database detail")

        event.listen(session, "before_flush", fail_audit_flush)
        try:
            with pytest.raises(EvidencePersistenceError) as failure:
                _ingest(session, store, actor, body)
        finally:
            event.remove(session, "before_flush", fail_audit_flush)

        assert failure.value.code == "EVIDENCE_PERSISTENCE_FAILED"
        assert failure.value.transaction_aborted is transaction_aborted
        assert "sensitive database detail" not in str(failure.value)
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None
        assert len(store.objects) == 1

    with factory() as retry_session:
        evidence, deduplicated = _ingest(retry_session, store, actor, body)
        assert deduplicated is False
        retry_session.commit()

    with factory() as verify_session:
        assert verify_session.get(EvidenceObject, evidence.id) is not None
        audits = verify_session.scalars(select(AuditEvent)).all()
        assert len(audits) == 1
        assert audits[0].target_id == evidence.id
    assert len(store.objects) == 1
    assert len(store.calls) == 2


def test_caller_owned_transaction_remains_uncommitted_and_rolls_back_atomically(
    evidence_db,
):
    factory, organisation_id, actor_id = evidence_db
    store = MemoryEvidenceStore()
    body = b'{"safe":"outer transaction"}'

    with factory() as session:
        session.add(
            AuditEvent(
                organisation_id=organisation_id,
                actor_type="user",
                actor_id=actor_id,
                action="caller.pending",
                target_type="test",
                target_id=None,
                payload={},
            )
        )
        session.flush()
        evidence, deduplicated = _ingest(
            session,
            store,
            _actor(organisation_id, actor_id),
            body,
        )
        assert deduplicated is False
        assert session.in_transaction()
        assert session.get(EvidenceObject, evidence.id) is not None
        assert len(session.scalars(select(AuditEvent)).all()) == 2
        session.rollback()

    with factory() as verify_session:
        assert verify_session.get(EvidenceObject, evidence.id) is None
        assert verify_session.scalar(select(AuditEvent)) is None
    assert len(store.objects) == 1


def test_opaque_octet_stream_is_rejected_at_public_ingress(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(EvidenceError) as failure:
            _ingest(
                session,
                store,
                _actor(organisation_id, actor_id),
                b"opaque binary payload",
                evidence_class="export",
                content_type="application/octet-stream",
            )
        assert failure.value.code == "EVIDENCE_UNSUPPORTED_CONTENT_TYPE"
        assert store.calls == []
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None


@pytest.mark.parametrize(
    ("evidence_class", "content_type", "body", "expected_code"),
    [
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[{"Secrets":[{"Match":"dummy-secret-value"}]}]}',
            "EVIDENCE_SECRET_CONTENT",
        ),
        (
            "export",
            "application/octet-stream",
            b'{"report":{"secrets":[{"match":"dummy-secret-value"}]}}',
            "EVIDENCE_SECRET_CONTENT",
        ),
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[],"Secrets":[{"Match":"dummy"}],"Secrets":[]}',
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[],"Se\\u0063rets":[{"Match":"dummy-secret-value"}]}',
            "EVIDENCE_SECRET_CONTENT",
        ),
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[],"Secrets":0}',
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
        (
            "export",
            "application/octet-stream",
            b"\xff\xfe"
            + '{"Secrets":[{"Match":"dummy-secret-value"}]}'.encode("utf-16-le"),
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
        (
            "export",
            "application/octet-stream",
            '{"Secrets":[{"Match":"dummy-secret-value"}]}'.encode("utf-16-le"),
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[],"Nested":'
            + b"[" * 65
            + b"0"
            + b"]" * 65
            + b"}",
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
        (
            "raw_scan_report",
            "application/json",
            b'{"SchemaVersion":2,"Results":[],"Count":' + b"9" * 5000 + b"}",
            "EVIDENCE_UNSUPPORTED_REPORT",
        ),
    ],
)
def test_secret_or_unsupported_json_is_rejected_before_persistence(
    evidence_db,
    evidence_class,
    content_type,
    body,
    expected_code,
):
    factory, organisation_id, actor_id = evidence_db
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(EvidenceError) as failure:
            _ingest(
                session,
                store,
                _actor(organisation_id, actor_id),
                body,
                evidence_class=evidence_class,
                content_type=content_type,
            )
        assert failure.value.code == expected_code
        assert "dummy-secret-value" not in str(failure.value)
        assert store.calls == []
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None


def test_json_structural_entry_limit_is_enforced_before_persistence(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    body = (
        b'{"SchemaVersion":2,"Results":[],"Items":['
        + b"0," * MAX_JSON_STRUCTURAL_ENTRIES
        + b"0]}"
    )
    store = MemoryEvidenceStore()
    with factory() as session:
        with pytest.raises(EvidenceError) as failure:
            _ingest(
                session,
                store,
                _actor(organisation_id, actor_id),
                body,
                evidence_class="raw_scan_report",
            )
        assert failure.value.code == "EVIDENCE_UNSUPPORTED_REPORT"
        assert store.calls == []
        assert session.scalar(select(EvidenceObject)) is None
        assert session.scalar(select(AuditEvent)) is None


def test_raw_scan_report_keeps_exact_accepted_bytes(evidence_db):
    factory, organisation_id, actor_id = evidence_db
    body = b'{ "SchemaVersion" : 2, "Results" : [ ] }\n'
    store = MemoryEvidenceStore()
    with factory() as session:
        evidence, duplicate = _ingest(
            session,
            store,
            _actor(organisation_id, actor_id),
            body,
            evidence_class="raw_scan_report",
        )
        assert duplicate is False
        assert evidence.sha256 == hash_bytes(body).hexdigest()
        assert store.objects[evidence.object_key] == body
