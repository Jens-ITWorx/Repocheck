from __future__ import annotations

from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
import test_findings_processing as acceptance
from alembic import command
from alembic.config import Config
from repocheck_api.browse.comparison import retained_scan_contents
from repocheck_api.db import Base, build_engine
from repocheck_api.evidence import EvidenceError, EvidenceStoreError
from repocheck_api.evidence import blob_retention as retention
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceBlobRetirement,
    EvidenceObject,
    OrganisationMembership,
    Scan,
    ScanProcessingJob,
    User,
)
from sqlalchemy import and_, delete, event, inspect, select
from test_scan_v2_ingest import MemoryEvidenceStore


class Store(MemoryEvidenceStore):
    def __init__(self):
        super().__init__()
        self.calls = 0
        self.fail_after_delete = False
        self.before_delete = None

    def retire_exact(self, key, *, sha256, size_bytes):
        self.calls += 1
        if self.before_delete:
            self.before_delete()
        payload = self.objects.pop(key, None)
        if self.fail_after_delete:
            self.fail_after_delete = False
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE", "lost acknowledgment", 503
            )
        return payload is not None


def _seed(client, monkeypatch):
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(sessions)
    store = Store()
    scan_id = acceptance._process_fixture(sessions, fixture, store, monkeypatch)
    actor = Actor("user", str(uuid4()), fixture.organisation_id, "administrator")
    with sessions() as session, session.begin():
        session.add(
            User(
                id=actor.actor_id,
                external_subject=actor.actor_id,
                display_name="Retention operator",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=actor.organisation_id,
                user_id=actor.actor_id,
                role="administrator",
            )
        )
        scan = session.get(Scan, scan_id)
        assert scan is not None
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        expected = (evidence.id, str(uuid4()), evidence.sha256, evidence.size_bytes)
    instant = datetime.now(UTC) + timedelta(days=91)
    monkeypatch.setattr(retention, "now", lambda: instant)
    return sessions, actor, store, expected, scan_id


def test_restore_snapshot_requires_completed_exact_retirement(
    client, monkeypatch, tmp_path
):
    from repocheck_api.evidence.snapshot_recovery import (
        SnapshotObjects,
        inspect_snapshot,
    )

    sessions, actor, store, expected, _ = _seed(client, monkeypatch)
    bucket = tmp_path / "restored-evidence"
    key = next(iter(store.objects))
    metadata = bucket / key / "xl.meta"
    metadata.parent.mkdir(parents=True)
    metadata.write_bytes(b"presence fixture")
    snapshot = SnapshotObjects(tmp_path, bucket.name)

    def inspect():
        with sessions() as session:
            return inspect_snapshot(session, snapshot)

    assert inspect() == (1, 1, 0)
    retention.prepare_retirement(sessions, actor, *expected)
    with pytest.raises(ValueError, match="Snapshot reconciliation failed"):
        inspect()
    retention.execute_retirement(sessions, store, actor, *expected)
    with pytest.raises(ValueError, match="Snapshot reconciliation failed"):
        inspect()
    metadata.unlink()
    with pytest.raises(ValueError, match="Snapshot reconciliation failed"):
        inspect()
    metadata.parent.rmdir()
    assert inspect() == (1, 0, 1)


@pytest.mark.parametrize("clock_step", [timedelta(), timedelta(seconds=1)])
def test_restore_reconciliation_requires_completed_exact_retirement(
    client, monkeypatch, clock_step
):
    from repocheck_api.evidence.reconcile import ReconcileIssue, reconcile_evidence

    sessions, actor, store, expected, _ = _seed(client, monkeypatch)
    observed_at = retention.now()
    if clock_step:
        monkeypatch.setattr(retention, "now", lambda: observed_at)
    org = actor.organisation_id
    key = next(iter(store.objects))
    checks: list[tuple[str, str]] = []

    def is_absent(key: str, *, sha256: str) -> bool:
        checks.append((key, sha256))
        return key not in store.objects

    issues: list[ReconcileIssue] = []

    def reconcile():
        issues.clear()
        with sessions() as session:
            return reconcile_evidence(
                session,
                store,
                organisation_id=org,
                on_issue=issues.append,
                verify_absence=is_absent,
            )

    assert reconcile().verified == 1
    assert not checks
    retention.prepare_retirement(sessions, actor, *expected)
    assert reconcile().failed == 1
    assert issues[0].code == "EVIDENCE_RETIREMENT_INCOMPLETE"
    assert not checks

    observed_at -= clock_step
    retention.cancel_retirement(sessions, actor, *expected)
    assert reconcile().verified == 1
    assert not checks
    expected = (expected[0], str(uuid4()), expected[2], expected[3])
    retention.prepare_retirement(sessions, actor, *expected)
    original = store.objects[key]
    observed_at -= clock_step

    def step_back_during_delete():
        nonlocal observed_at
        observed_at -= clock_step

    store.before_delete = step_back_during_delete
    retention.execute_retirement(sessions, store, actor, *expected)
    restored = reconcile()
    assert (
        restored.status,
        restored.checked,
        restored.verified,
        restored.retired,
        restored.failed,
    ) == ("verified", 1, 0, 1, 0)
    assert checks == [(key, expected[2])]
    assert not issues

    store.objects[key] = original
    assert reconcile().failed == 1
    assert issues[0].code == "EVIDENCE_RETIRED_OBJECT_PRESENT"
    del store.objects[key]
    with sessions() as session, session.begin():
        session.execute(
            delete(AuditEvent).where(
                AuditEvent.action == "evidence.blob_retirement_completed"
            )
        )
    checks.clear()
    assert reconcile().failed == 1
    assert issues[0].code == "EVIDENCE_RETIREMENT_PROOF_INVALID"
    assert not checks


def test_referenced_lifecycle_keeps_normalized_history_and_fences_storage_reupload(
    client, monkeypatch
):
    sessions, actor, store, expected, scan_id = _seed(client, monkeypatch)
    original_bytes = next(iter(store.objects.values()))
    with sessions() as session:
        normalized = retained_scan_contents(
            session, organisation_id=actor.organisation_id, scan_id=scan_id
        )
        preview = retention.preview(session, actor)
        assert [item["evidenceId"] for item in preview["candidates"]] == [expected[0]]
        assert not session.scalars(select(EvidenceBlobRetirement)).all()
    prepared = retention.prepare_retirement(sessions, actor, *expected)
    assert (
        prepared["status"] == "prepared" and prepared["physicalBytesDeleted"] is False
    )
    with sessions() as session:
        assert (
            retention.raw_state(session, actor.organisation_id, expected[0])[
                "rawAvailability"
            ]
            == "retiring"
        )
        with pytest.raises(EvidenceError) as error:
            retention.require_raw_admission(session, actor.organisation_id, expected[0])
        assert error.value.status_code == 409

    def check_durable_start():
        assert active_transactions == 0
        with sessions() as session:
            row = session.scalar(select(EvidenceBlobRetirement))
            assert (
                row is not None
                and row.status == "started"
                and row.started_at is not None
            )

    store.before_delete = check_durable_start
    active_transactions = 0
    session_class = sessions.class_

    def begin_tracker(session, transaction, connection):
        nonlocal active_transactions
        active_transactions += 1

    def end_tracker(session, transaction):
        nonlocal active_transactions
        if transaction.parent is None:
            active_transactions -= 1

    event.listen(session_class, "after_begin", begin_tracker)
    event.listen(session_class, "after_transaction_end", end_tracker)
    try:
        final = retention.execute_retirement(sessions, store, actor, *expected)
    finally:
        event.remove(session_class, "after_begin", begin_tracker)
        event.remove(session_class, "after_transaction_end", end_tracker)
    assert final["status"] == "deleted" and final["physicalBytesDeleted"] is True
    assert final["physicalStorageReclaimed"] is None
    assert retention.execute_retirement(sessions, store, actor, *expected) == final
    assert store.calls == 1
    with sessions() as session:
        evidence = session.get(EvidenceObject, expected[0])
        assert evidence is not None and evidence.immutable
        assert (
            retained_scan_contents(
                session, organisation_id=actor.organisation_id, scan_id=scan_id
            )
            == normalized
        )
        state = retention.raw_state(session, actor.organisation_id, expected[0])
        assert state == {
            "schemaVersion": "evidence-raw-availability-v1",
            "organisationId": actor.organisation_id,
            "evidenceId": expected[0],
            "rawAvailability": "retired",
        }
        puts = store.put_calls
        with pytest.raises(EvidenceError) as error:
            ingest_evidence(
                session,
                store,
                actor,
                BytesIO(original_bytes),
                sha256=expected[2],
                content_type="application/json",
                evidence_class="raw_scan_report",
            )
        assert error.value.status_code == 410 and store.put_calls == puts


def test_lost_storage_ack_preserves_started_and_resume_reports_already_missing(
    client, monkeypatch
):
    sessions, actor, store, expected, _ = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    store.fail_after_delete = True
    with pytest.raises(EvidenceStoreError):
        retention.execute_retirement(sessions, store, actor, *expected)
    with sessions() as session:
        assert (
            retention.raw_state(session, actor.organisation_id, expected[0])[
                "rawAvailability"
            ]
            == "retiring"
        )
        with pytest.raises(EvidenceError) as error:
            retention.require_digest_admission(
                session, actor.organisation_id, expected[2]
            )
        assert error.value.status_code == 410
    with pytest.raises(EvidenceError) as error:
        retention.cancel_retirement(sessions, actor, *expected)
    assert error.value.status_code == 409
    final = retention.execute_retirement(sessions, store, actor, *expected)
    assert (
        final["status"] == "already_missing" and final["physicalBytesDeleted"] is None
    )


def test_concurrent_resume_preserves_first_committed_result(client, monkeypatch):
    sessions, actor, store, expected, _ = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    other = Store()
    other.objects = store.objects
    first_result = []

    def concurrent_resume():
        first_result.append(
            retention.execute_retirement(sessions, other, actor, *expected)
        )

    store.before_delete = concurrent_resume
    outer = retention.execute_retirement(sessions, store, actor, *expected)
    assert outer == first_result[0]
    assert outer["status"] == "deleted" and outer["deletionObserved"] is True
    assert store.calls == other.calls == 1


def test_safe_cancel_does_no_storage_io_and_new_request_is_allowed(client, monkeypatch):
    sessions, actor, store, expected, _ = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    cancelled = retention.cancel_retirement(sessions, actor, *expected)
    assert cancelled["status"] == "cancelled" and store.calls == 0
    assert retention.prepare_retirement(sessions, actor, *expected) == cancelled
    with sessions() as session:
        assert (
            retention.raw_state(session, actor.organisation_id, expected[0])[
                "rawAvailability"
            ]
            == "not_checked"
        )
    replacement = (expected[0], str(uuid4()), expected[2], expected[3])
    assert (
        retention.prepare_retirement(sessions, actor, *replacement)["status"]
        == "prepared"
    )


@pytest.mark.parametrize(
    "corruption", ["audit", "metadata", "uuid", "deep_metadata", "oversized_metadata"]
)
def test_corrupt_retirement_proof_never_unfences_or_hides_retained_identity(
    client, monkeypatch, corruption
):
    sessions, actor, _, expected, _ = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    with sessions() as session, session.begin():
        if corruption == "audit":
            session.execute(
                delete(AuditEvent).where(
                    AuditEvent.action == "evidence.blob_retirement_prepared"
                )
            )
        else:
            row = session.scalar(select(EvidenceBlobRetirement))
            assert row is not None
            if corruption == "uuid":
                row.request_id = "invalid-retirement-request"
            elif corruption == "deep_metadata":
                row.metadata_json = "[" * 1100 + "0" + "]" * 1100
            elif corruption == "oversized_metadata":
                row.metadata_json = '"' + "x" * 16385 + '"'
            else:
                row.metadata_json = "{}"
    with sessions() as session, pytest.raises(EvidenceError) as error:
        retention.require_raw_admission(session, actor.organisation_id, expected[0])
    assert error.value.status_code == 503
    assert error.value.code == "EVIDENCE_RAW_RETENTION_INTEGRITY"


def test_current_retention_and_expired_processing_lease_protect_before_start(
    client, monkeypatch
):
    sessions, actor, store, expected, scan_id = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    with sessions() as session, session.begin():
        evidence = session.get(EvidenceObject, expected[0])
        assert evidence is not None
        evidence.retention_until = retention.now() + timedelta(days=1)
    with pytest.raises(EvidenceError) as error:
        retention.execute_retirement(sessions, store, actor, *expected)
    assert error.value.code.endswith("PROTECTED") and store.calls == 0
    with sessions() as session, session.begin():
        evidence = session.get(EvidenceObject, expected[0])
        assert evidence is not None
        evidence.retention_until = None
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        job.status = "processing"
        job.lease_token = str(uuid4())
        job.lease_expires_at = retention.now() - timedelta(days=1)
    with pytest.raises(EvidenceError) as error:
        retention.execute_retirement(sessions, store, actor, *expected)
    assert error.value.code.endswith("PROTECTED") and store.calls == 0


@pytest.mark.parametrize("drift", ["has_inheritance", "condeferrable"])
def test_pg_catalog_refuses_unsupported_incoming_schema(drift):
    session = MagicMock()
    session.get_bind.return_value.dialect.name = "postgresql"
    session.scalar.side_effect = [180000, "public"]
    parent = MagicMock()
    parent.one.return_value = SimpleNamespace(
        relkind="r", relrowsecurity=False, has_inheritance=False
    )
    row = {
        "source_schema": "public",
        "source_table": "scans",
        "relkind": "r",
        "relrowsecurity": False,
        "has_inheritance": False,
        "convalidated": True,
        "conenforced": True,
        "conperiod": False,
        "condeferrable": False,
        "condeferred": False,
        "source_columns": ["organisation_id", "evidence_id"],
        "target_columns": ["organisation_id", "id"],
    }
    row[drift] = True
    catalog = MagicMock()
    catalog.mappings.return_value.all.return_value = [row]
    session.execute.side_effect = [parent, catalog]
    with pytest.raises(EvidenceError) as error:
        retention._schema(session, lock=False)
    assert error.value.code.endswith("SCHEMA_UNAVAILABLE")


def test_0049_migration_retains_source_and_ledger_and_guards_downgrade(
    client, monkeypatch, tmp_path
):
    sessions, actor, _, expected, _ = _seed(client, monkeypatch)
    retention.prepare_retirement(sessions, actor, *expected)
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'blob-retirement.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0048")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        initial = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = initial

    try:
        with sessions() as source, engine.begin() as target:
            for table in Base.metadata.sorted_tables:
                if table.name == "evidence_blob_retirements":
                    continue
                records = [
                    dict(row) for row in source.execute(select(table)).mappings()
                ]
                records = [
                    record
                    for record in records
                    if target.execute(
                        select(table).where(
                            and_(
                                *(
                                    column == record[column.name]
                                    for column in table.primary_key
                                )
                            )
                        )
                    ).first()
                    is None
                ]
                if records:
                    target.execute(table.insert(), records)
        monkeypatch.setattr(
            "sqlalchemy.engine_from_config", lambda *args, **kwargs: engine
        )
        command.upgrade(config, "20261116_0049")
        assert {
            column["name"]
            for column in inspect(engine).get_columns("evidence_blob_retirements")
        } == set(EvidenceBlobRetirement.__table__.columns.keys())
        with sessions() as source, engine.begin() as target:
            table = Base.metadata.tables["evidence_blob_retirements"]
            records = [dict(row) for row in source.execute(select(table)).mappings()]
            target.execute(table.insert(), records)
            assert (
                target.execute(
                    select(EvidenceObject.id).where(EvidenceObject.id == expected[0])
                ).scalar_one()
                == expected[0]
            )
        with pytest.raises(RuntimeError, match="proof must be retained"):
            command.downgrade(config, "20261116_0048")
    finally:
        engine.dispose()
