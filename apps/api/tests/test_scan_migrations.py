from __future__ import annotations

import io
import json
import os
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from typing import IO
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.db import build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Organisation,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
)
from repocheck_api.scans.schemas import parse_envelope
from repocheck_api.scans.service import ScanError, ScanIngestResult, ingest_scan
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.engine import URL, Connection, Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

_hash_bytes = sha256

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL scan tests",
)


def _database_url() -> URL:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    url = make_url(value)
    if url.drivername != "postgresql+psycopg":
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must use postgresql+psycopg",
            pytrace=False,
        )
    if url.host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must point to a local disposable service",
            pytrace=False,
        )
    if not (url.database or "").lower().endswith("_test"):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a database ending in _test",
            pytrace=False,
        )
    return url


def _alembic_config(database_url: URL) -> AlembicConfig:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option(
        "sqlalchemy.url",
        database_url.render_as_string(hide_password=False).replace("%", "%%"),
    )
    return config


@contextmanager
def _migrated_schema() -> Iterator[Engine]:
    base_url = _database_url()
    schema = f"vw_scan_test_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    patcher = pytest.MonkeyPatch()
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        patcher.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        command.upgrade(_alembic_config(schema_url), "head")
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        yield schema_engine
    finally:
        try:
            if schema_engine is not None:
                schema_engine.dispose()
            if schema_created:
                with base_engine.begin() as connection:
                    connection.exec_driver_sql(
                        f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'
                    )
        finally:
            base_engine.dispose()
            patcher.undo()


def _evidence(organisation_id: str, marker: str) -> EvidenceObject:
    digest = sha256(marker.encode()).hexdigest()
    return EvidenceObject(
        id=str(uuid4()),
        organisation_id=organisation_id,
        sha256=digest,
        object_key=f"{organisation_id}/{digest[:2]}/{digest}",
        content_type="application/json",
        size_bytes=12,
        evidence_class="raw_scan_report",
        source_identity="service:migration-test",
        immutable=True,
    )


def _scan(
    *,
    organisation_id: str,
    evidence_id: str,
    scan_id: str | None = None,
    execution_fingerprint: str | None = None,
) -> Scan:
    return Scan(
        id=scan_id or str(uuid4()),
        organisation_id=organisation_id,
        evidence_id=evidence_id,
        source_identity="service:migration-test",
        source_kind="trivy",
        scanner_version="0.57.1",
        adapter_hint="trivy-json",
        report_format="trivy-json",
        report_digest=f"sha256:{'a' * 64}",
        report_size_bytes=12,
        retained_report_digest=f"sha256:{'a' * 64}",
        retained_report_size_bytes=12,
        evidence_transform_version=None,
        secret_manifest=None,
        target_type="repository",
        target_identity=f"git:sha1:{'b' * 40}",
        scope_fingerprint="c" * 64,
        scope_fingerprint_version="scan-scope-v1",
        request_digest="d" * 64,
        request_digest_version="scan-request-v1",
        execution_fingerprint=execution_fingerprint,
        execution_fingerprint_version=(
            "scan-execution-v1" if execution_fingerprint is not None else None
        ),
        status="accepted",
    )


def test_scan_migration_preserves_evidence_and_enforces_tenant_constraints() -> None:
    base_url = _database_url()
    schema = f"vw_scan_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    patcher = pytest.MonkeyPatch()
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        patcher.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        config = _alembic_config(schema_url)
        command.upgrade(config, "20260930_0002")
        schema_engine = create_engine(schema_url, pool_pre_ping=True)

        org_a = str(uuid4())
        org_b = str(uuid4())
        with Session(schema_engine) as session:
            session.add_all(
                [
                    Organisation(
                        id=org_a,
                        slug=f"scan-migration-a-{uuid4().hex}",
                        name="Evidence before scan migration A",
                        mode="real",
                    ),
                    Organisation(
                        id=org_b,
                        slug=f"scan-migration-b-{uuid4().hex}",
                        name="Evidence before scan migration B",
                        mode="real",
                    ),
                ]
            )
            session.flush()
            evidence_a = _evidence(org_a, "preserved evidence A")
            evidence_b = _evidence(org_b, "preserved evidence B")
            evidence_a_id = evidence_a.id
            evidence_b_id = evidence_b.id
            session.add_all([evidence_a, evidence_b])
            session.commit()

        command.upgrade(config, "head")
        inspector = inspect(schema_engine)
        assert {"scans", "scan_ingest_keys", "scan_processing_jobs"}.issubset(
            inspector.get_table_names()
        )
        evidence_unique_sets = {
            tuple(constraint["column_names"])
            for constraint in inspector.get_unique_constraints("evidence_objects")
        }
        assert ("organisation_id", "id") in evidence_unique_sets
        scan_fks = inspector.get_foreign_keys("scans")
        assert any(
            foreign_key["constrained_columns"] == ["organisation_id", "evidence_id"]
            and foreign_key["referred_table"] == "evidence_objects"
            and foreign_key["referred_columns"] == ["organisation_id", "id"]
            for foreign_key in scan_fks
        )
        key_fks = inspector.get_foreign_keys("scan_ingest_keys")
        assert any(
            foreign_key["constrained_columns"] == ["organisation_id", "scan_id"]
            and foreign_key["referred_table"] == "scans"
            and foreign_key["options"].get("deferrable") is True
            for foreign_key in key_fks
        )

        with Session(schema_engine) as session:
            assert session.get(EvidenceObject, evidence_a_id) is not None
            assert session.get(EvidenceObject, evidence_b_id) is not None
            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        _scan(
                            organisation_id=org_a,
                            evidence_id=evidence_b_id,
                        )
                    )
                    session.flush()

            for fingerprint, version in (
                (None, "scan-execution-v1"),
                ("f" * 64, None),
            ):
                invalid_pair = _scan(
                    organisation_id=org_a,
                    evidence_id=evidence_a_id,
                    execution_fingerprint=fingerprint,
                )
                invalid_pair.execution_fingerprint_version = version
                with pytest.raises(IntegrityError):
                    with session.begin_nested():
                        session.add(invalid_pair)
                        session.flush()

            valid_scan = _scan(
                organisation_id=org_a,
                evidence_id=evidence_a_id,
                execution_fingerprint="e" * 64,
            )
            valid_scan_id = valid_scan.id
            session.add(valid_scan)
            session.commit()
            duplicate_execution = _scan(
                organisation_id=org_a,
                evidence_id=evidence_a_id,
                execution_fingerprint="e" * 64,
            )
            with pytest.raises(IntegrityError):
                with session.begin():
                    session.add(duplicate_execution)
                    session.flush()
            session.rollback()

        deferred_key = ScanIngestKey(
            id=str(uuid4()),
            organisation_id=org_b,
            actor_type="service",
            actor_id=str(uuid4()),
            endpoint="POST:/api/v1/scans/ingest",
            key_hash=sha256(b"deferred-key").hexdigest(),
            request_digest="f" * 64,
            request_digest_version="scan-request-v1",
            scan_id=valid_scan_id,
        )
        with Session(schema_engine) as session:
            with pytest.raises(IntegrityError):
                with session.begin():
                    session.add(deferred_key)
                    session.flush()

        command.downgrade(config, "20260930_0002")
        assert not {"scans", "scan_ingest_keys", "scan_processing_jobs"}.intersection(
            inspect(schema_engine).get_table_names()
        )
        with Session(schema_engine) as session:
            assert session.get(EvidenceObject, evidence_a_id) is not None
            assert session.get(EvidenceObject, evidence_b_id) is not None
        command.upgrade(config, "head")
        assert "scans" in inspect(schema_engine).get_table_names()
    finally:
        try:
            if schema_engine is not None:
                schema_engine.dispose()
            if schema_created:
                with base_engine.begin() as connection:
                    connection.exec_driver_sql(
                        f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'
                    )
        finally:
            base_engine.dispose()
            patcher.undo()


def test_concurrent_same_execution_creates_one_scan_and_persists_alias_keys() -> None:
    report = b'{"SchemaVersion":2,"Results":[]}'
    digest = sha256(report).hexdigest()
    envelope = parse_envelope(
        json.dumps(
            {
                "schemaVersion": "1",
                "source": {
                    "kind": "trivy",
                    "version": "0.57.1",
                    "adapterHint": "trivy-json",
                },
                "subject": {"type": "repository", "revision": "a" * 40},
                "execution": {
                    "runId": "parallel-run-7",
                    "environment": "ci",
                    "startedAt": "2026-09-30T10:00:00Z",
                    "completedAt": "2026-09-30T10:01:00Z",
                },
                "report": {
                    "format": "trivy-json",
                    "sha256": digest,
                    "size": len(report),
                },
            }
        ).encode()
    )
    with _migrated_schema() as engine:
        factory = build_session_factory(engine)
        organisation_id = str(uuid4())
        actor = Actor(
            actor_type="service",
            actor_id=str(uuid4()),
            organisation_id=organisation_id,
            scopes=("scans:ingest",),
        )
        with Session(engine) as session:
            session.add(
                Organisation(
                    id=organisation_id,
                    slug=f"scan-race-{uuid4().hex}",
                    name="Concurrent scan test",
                    mode="real",
                )
            )
            session.commit()

        class BarrierStore:
            def __init__(self) -> None:
                self.objects: dict[str, bytes] = {}
                self.calls = 0
                self.lock = threading.Lock()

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
                payload.seek(0)
                body = payload.read()
                payload.seek(0)
                assert len(body) == size_bytes
                assert _hash_bytes(body).hexdigest() == sha256
                with self.lock:
                    self.calls += 1
                    previous = self.objects.setdefault(key, body)
                    assert previous == body

        store = BarrierStore()
        start = threading.Barrier(2)

        def submit(key: str):
            with factory() as session:
                # Uploads now serialize on the tenant mutex before S3 I/O.
                # Rendezvous before ingest, outside that critical section.
                start.wait(timeout=20)
                return ingest_scan(
                    session,
                    store,
                    actor,
                    envelope,
                    io.BytesIO(report),
                    idempotency_key=key,
                    request_id=f"req-{key}",
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            first_future = pool.submit(submit, "parallel-key-a")
            second_future = pool.submit(submit, "parallel-key-b")
            first_result = first_future.result(timeout=30)
            second_result = second_future.result(timeout=30)

        assert first_result.scan.id == second_result.scan.id
        assert first_result.deduplicated != second_result.deduplicated
        # A loser may observe the committed execution at preflight and avoid
        # its S3 call; both paths must still retain both request aliases.
        assert 1 <= store.calls <= 2
        changed_report = b'{"SchemaVersion":2,"Results":[{"Changed":true}]}'
        changed_envelope = parse_envelope(
            json.dumps(
                {
                    "schemaVersion": "1",
                    "source": {
                        "kind": "trivy",
                        "version": "0.57.1",
                        "adapterHint": "trivy-json",
                    },
                    "subject": {"type": "repository", "revision": "a" * 40},
                    "execution": {
                        "runId": "parallel-run-7",
                        "environment": "ci",
                        "startedAt": "2026-09-30T10:00:00Z",
                        "completedAt": "2026-09-30T10:01:00Z",
                    },
                    "report": {
                        "format": "trivy-json",
                        "sha256": sha256(changed_report).hexdigest(),
                        "size": len(changed_report),
                    },
                }
            ).encode()
        )
        with factory() as session:
            with pytest.raises(ScanError) as conflict:
                ingest_scan(
                    session,
                    store,
                    actor,
                    changed_envelope,
                    io.BytesIO(changed_report),
                    idempotency_key="parallel-key-c",
                )
            assert conflict.value.code == "SCAN_EXECUTION_CONFLICT"

        with Session(engine) as session:
            scans = session.scalars(select(Scan)).all()
            keys = session.scalars(select(ScanIngestKey)).all()
            jobs = session.scalars(select(ScanProcessingJob)).all()
            audits = session.scalars(select(AuditEvent)).all()
            assert len(scans) == 1
            assert len(keys) == 2
            assert len(jobs) == 1
            assert [item.action for item in audits].count("evidence.stored") == 1
            assert [item.action for item in audits].count("scan.accepted") == 1


def test_concurrent_changed_request_same_key_conflicts_before_second_store_write() -> (
    None
):
    report = b'{"SchemaVersion":2,"Results":[]}'
    digest = sha256(report).hexdigest()

    def envelope(pipeline: str):
        return parse_envelope(
            json.dumps(
                {
                    "schemaVersion": "1",
                    "source": {
                        "kind": "trivy",
                        "version": "0.57.1",
                        "adapterHint": "trivy-json",
                    },
                    "subject": {"type": "repository", "revision": "a" * 40},
                    "execution": {
                        "runId": "same-key-race-run",
                        "pipeline": pipeline,
                        "environment": "ci",
                        "startedAt": "2026-09-30T10:00:00Z",
                        "completedAt": "2026-09-30T10:01:00Z",
                    },
                    "report": {
                        "format": "trivy-json",
                        "sha256": digest,
                        "size": len(report),
                    },
                }
            ).encode()
        )

    with _migrated_schema() as engine:
        factory = build_session_factory(engine)
        organisation_id = str(uuid4())
        actor = Actor(
            actor_type="service",
            actor_id=str(uuid4()),
            organisation_id=organisation_id,
            scopes=("scans:ingest",),
        )
        with factory() as session:
            session.add(
                Organisation(
                    id=organisation_id,
                    slug=f"scan-key-race-{uuid4().hex}",
                    name="Concurrent idempotency test",
                    mode="real",
                )
            )
            session.commit()

        class BlockingStore:
            def __init__(self) -> None:
                self.objects: dict[str, bytes] = {}
                self.calls = 0
                self.lock = threading.Lock()
                self.first_store_call = threading.Event()
                self.release_store = threading.Event()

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
                with self.lock:
                    self.calls += 1
                self.first_store_call.set()
                if not self.release_store.wait(timeout=20):
                    raise RuntimeError("test store release timed out")
                payload.seek(0)
                body = payload.read()
                payload.seek(0)
                assert len(body) == size_bytes
                assert _hash_bytes(body).hexdigest() == sha256
                with self.lock:
                    old = self.objects.setdefault(key, body)
                    assert old == body

        store = BlockingStore()
        second_organisation_lock = threading.Event()

        def tag_connection(
            session: Session,
            _transaction: object,
            connection: Connection,
        ) -> None:
            label = session.info.get("scan_race_label")
            if isinstance(label, str):
                connection.info["scan_race_label"] = label

        def observe_second_organisation_lock(
            connection: Connection,
            _cursor: object,
            statement: str,
            _parameters: object,
            _context: object,
            _executemany: bool,
        ) -> None:
            # The second ingest waits here before checking the committed key.
            sql = " ".join(statement.lower().split())
            if (
                connection.info.get("scan_race_label") == "second"
                and " from organisations " in sql
                and sql.endswith(" for no key update")
            ):
                second_organisation_lock.set()

        def submit(label: str, pipeline: str) -> ScanIngestResult | ScanError:
            with factory() as session:
                session.info["scan_race_label"] = label
                try:
                    return ingest_scan(
                        session,
                        store,
                        actor,
                        envelope(pipeline),
                        io.BytesIO(report),
                        idempotency_key="one-shared-key",
                        request_id=f"req-{label}",
                    )
                except ScanError as exc:
                    return exc

        event.listen(Session, "after_begin", tag_connection)
        event.listen(engine, "before_cursor_execute", observe_second_organisation_lock)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                winner_future = pool.submit(submit, "first", "pipeline-original")
                assert store.first_store_call.wait(timeout=10)
                loser_future = pool.submit(submit, "second", "pipeline-changed")
                assert second_organisation_lock.wait(timeout=10)
                store.release_store.set()
                winner = winner_future.result(timeout=30)
                loser = loser_future.result(timeout=30)
        finally:
            store.release_store.set()
            event.remove(
                engine, "before_cursor_execute", observe_second_organisation_lock
            )
            event.remove(Session, "after_begin", tag_connection)

        assert isinstance(winner, ScanIngestResult)
        assert isinstance(loser, ScanError)
        assert loser.code == "SCAN_IDEMPOTENCY_CONFLICT"
        assert loser.status_code == 409
        assert store.calls == 1
        assert len(store.objects) == 1

        with factory() as session:
            scans = session.scalars(select(Scan)).all()
            keys = session.scalars(select(ScanIngestKey)).all()
            jobs = session.scalars(select(ScanProcessingJob)).all()
            evidence = session.scalars(select(EvidenceObject)).all()
            audits = session.scalars(select(AuditEvent)).all()
            assert len(scans) == 1
            assert scans[0].id == winner.scan.id
            assert len(keys) == 1
            assert len(jobs) == 1
            assert len(evidence) == 1
            assert [item.action for item in audits].count("evidence.stored") == 1
            assert [item.action for item in audits].count("scan.accepted") == 1
