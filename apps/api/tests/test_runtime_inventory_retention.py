from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import build_engine
from repocheck_api.models import (
    AuditEvent,
    OrganisationMembership,
    RuntimeInventoryHistoryReceipt,
    RuntimeInventoryRetirement,
    RuntimeInventorySnapshot,
)
from repocheck_api.runtime import inventory, inventory_history
from repocheck_api.runtime import inventory_retention as retention
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.service import CollectorError
from sqlalchemy import delete, inspect, select, text
from test_runtime_collectors import admin as admin
from test_runtime_inventory import NOW, body, grant, submit
from test_runtime_inventory_history import _persist_admin


def _setup(client, admin):
    _persist_admin(client, admin)
    result = grant(client, admin)
    sample = body(
        result,
        complete=False,
        gaps=["docker_unavailable"],
        docker=None,
        workloads=[],
        images=[],
    )
    ack = submit(client, result, sample)
    later = body(result, sequence=2, now=NOW + timedelta(seconds=1))
    submit(client, result, later, now=NOW + timedelta(seconds=1))
    with client.app.state.session_factory() as session:
        receipt = session.get(
            RuntimeInventoryHistoryReceipt, (admin.organisation_id, sample.snapshotId)
        )
        assert receipt is not None
        expected = {
            "expected_manifest_digest": receipt.source_manifest_digest,
            "expected_projection_digest": receipt.projection_digest,
            "request_id": str(uuid4()),
            "now": NOW + timedelta(days=31),
        }
    return result, sample, ack, expected


def _apply(client, admin, sample, expected):
    with client.app.state.session_factory() as session, session.begin():
        return retention.retire_snapshot(session, admin, sample.snapshotId, **expected)


def test_atomic_retirement_keeps_history_events_ack_and_exact_replay(
    client, admin, monkeypatch
):
    result, sample, ack, expected = _setup(client, admin)
    with client.app.state.session_factory() as session:
        before = session.get(RuntimeInventorySnapshot, sample.snapshotId)
        assert before is not None
        size = len(before.manifest_json.encode())
        preview = retention.preview(session, admin, now=NOW + timedelta(days=31))
        assert [row["snapshotId"] for row in preview["candidates"]] == [
            sample.snapshotId
        ]
        assert preview["protectedCount"] == 1
        assert not session.scalars(select(RuntimeInventoryRetirement)).all()
    receipt = _apply(client, admin, sample, expected)
    path = f"/api/v1/collectors/{result['collectorId']}/inventory/history/{sample.snapshotId}/retirement"
    read = client.get(path)
    assert read.status_code == 200
    assert read.headers["cache-control"] == "no-store"
    assert read.json() == {
        **receipt,
        "schemaVersion": "collector-inventory-retirement-read-v1",
        "collectorId": result["collectorId"],
    }
    by_id = f"/api/v1/runtime/inventory-retirements/{receipt['retirementId']}"
    exact = client.get(by_id)
    assert exact.status_code == 200
    assert exact.headers["cache-control"] == "no-store"
    assert exact.json() == read.json()
    assert client.get(by_id + "?extra=1").status_code == 400
    assert (
        client.get(f"/api/v1/runtime/inventory-retirements/{uuid4()}").status_code
        == 404
    )
    assert client.get(path.replace(sample.snapshotId, str(uuid4()))).status_code == 404
    with monkeypatch.context() as scoped:
        scoped.setitem(
            client.app.dependency_overrides,
            human_actor,
            lambda: replace(admin, role="security_analyst"),
        )
        assert client.get(path).status_code == 403
        assert client.get(by_id).status_code == 403
    assert receipt["logicalBytesRetired"] == size
    assert receipt["physicalStorageReclaimed"] is None
    assert _apply(client, admin, sample, expected) == receipt
    assert submit(client, result, sample, now=NOW + timedelta(days=400)) == ack
    with client.app.state.session_factory() as session:
        row = session.get(RuntimeInventorySnapshot, sample.snapshotId)
        assert (
            row is not None and row.manifest_json == "" and row.acknowledgement == ack
        )
        assert (
            inventory_history.get_receipt(
                session, admin, result["collectorId"], sample.snapshotId
            )["projection"]["complete"]
            is False
        )
        events = inventory.events(
            session,
            admin,
            result["collectorId"],
            limit=25,
            offset=0,
        )["items"]
        assert events and all(
            item["snapshotId"] != sample.snapshotId for item in events
        )
        with pytest.raises(CollectorError) as error:
            inventory._verified(session, row)
        assert (error.value.status_code, error.value.code) == (
            410,
            "COLLECTOR_INVENTORY_RETIRED",
        )
    changed = sample.model_copy(update={"gaps": ["collection_interrupted"]})
    with pytest.raises(CollectorError) as error:
        submit(client, result, changed)
    assert error.value.status_code == 409


@pytest.mark.parametrize(
    "mutation", ["audit", "receipt", "restore_raw", "missing_ledger"]
)
def test_retirement_proof_corruption_fails_closed(client, admin, mutation):
    _, sample, _, expected = _setup(client, admin)
    _apply(client, admin, sample, expected)
    with client.app.state.session_factory() as session, session.begin():
        if mutation == "audit":
            session.execute(
                delete(AuditEvent).where(AuditEvent.action == retention.ACTION)
            )
        elif mutation == "receipt":
            row = session.get(
                RuntimeInventoryHistoryReceipt,
                (admin.organisation_id, sample.snapshotId),
            )
            assert row is not None
            row.projection_json = "{}"
        elif mutation == "restore_raw":
            source = session.get(RuntimeInventorySnapshot, sample.snapshotId)
            assert source is not None
            source.manifest_json = "{}"
        else:
            session.execute(delete(RuntimeInventoryRetirement))
    with (
        client.app.state.session_factory() as session,
        pytest.raises(CollectorError) as error,
    ):
        snapshot = session.get(RuntimeInventorySnapshot, sample.snapshotId)
        assert snapshot is not None
        inventory._verified(session, snapshot)
    assert error.value.status_code == 503


def test_floor_complete_latest_admin_and_expected_conflicts_leave_source_untouched(
    client, admin
):
    _, sample, _, expected = _setup(client, admin)
    for overrides, code in (
        ({"now": NOW + timedelta(days=29)}, "PROTECTED"),
        ({"expected_projection_digest": "0" * 64}, "CONFLICT"),
    ):
        with pytest.raises(CollectorError) as error:
            _apply(client, admin, sample, {**expected, **overrides})
        assert error.value.code.endswith(code)
    with client.app.state.session_factory() as session, session.begin():
        member = session.get(
            OrganisationMembership, (admin.organisation_id, admin.actor_id)
        )
        assert member is not None
        member.role = "viewer"
    with pytest.raises(CollectorError) as error:
        _apply(client, admin, sample, expected)
    assert error.value.status_code == 403
    with client.app.state.session_factory() as session:
        source = session.get(RuntimeInventorySnapshot, sample.snapshotId)
        assert source is not None and source.manifest_json
        assert not session.scalars(select(RuntimeInventoryRetirement)).all()


def test_unknown_incoming_constraint_blocks_even_without_references(client, admin):
    _, sample, _, expected = _setup(client, admin)
    with client.app.state.session_factory() as session, session.begin():
        session.execute(
            text(
                "CREATE TABLE unknown_raw_consumer (snapshot_id VARCHAR(36) REFERENCES runtime_inventory_snapshots(id))"
            )
        )
    with pytest.raises(CollectorError) as error:
        _apply(client, admin, sample, expected)
    assert error.value.code.endswith("SCHEMA_UNAVAILABLE")


@pytest.mark.parametrize(
    "drift", ["parent_inheritance", "has_inheritance", "condeferrable", "condeferred"]
)
def test_pg_catalog_refuses_inheritance_and_deferred_constraint_drift(drift):
    session = MagicMock()
    session.get_bind.return_value.dialect.name = "postgresql"
    session.scalar.side_effect = [180000, "public"]
    parent = MagicMock()
    parent.one.return_value = SimpleNamespace(
        relkind="r", relrowsecurity=False, has_inheritance=drift == "parent_inheritance"
    )
    catalog = MagicMock()
    row = {
        "source_schema": "public",
        "source_table": "runtime_inventory_events",
        "relkind": "r",
        "relrowsecurity": False,
        "convalidated": True,
        "conenforced": True,
        "conperiod": False,
        "condeferrable": False,
        "condeferred": False,
        "has_inheritance": False,
        "source_columns": ["organisation_id", "snapshot_id"],
        "target_columns": ["organisation_id", "id"],
    }
    if drift != "parent_inheritance":
        row[drift] = True
    catalog.mappings.return_value.all.return_value = [row]
    session.execute.side_effect = [parent, catalog]
    with pytest.raises(CollectorError) as error:
        retention._schema(session, lock=False)
    assert error.value.code.endswith("SCHEMA_UNAVAILABLE")


def test_atomic_transaction_rollback_restores_payload_and_no_receipt(client, admin):
    _, sample, _, expected = _setup(client, admin)
    with (
        pytest.raises(RuntimeError),
        client.app.state.session_factory() as session,
        session.begin(),
    ):
        retention.retire_snapshot(session, admin, sample.snapshotId, **expected)
        raise RuntimeError("caller rollback")
    with client.app.state.session_factory() as session:
        source = session.get(RuntimeInventorySnapshot, sample.snapshotId)
        assert source is not None and source.manifest_json
        assert not session.scalars(select(RuntimeInventoryRetirement)).all()


def test_0046_upgrade_parity_and_retained_receipt_downgrade_guard(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'retirement-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0045")
    command.upgrade(config, "20261116_0046")
    engine = build_engine(url)
    try:
        assert {
            column["name"]
            for column in inspect(engine).get_columns("runtime_inventory_retirements")
        } == set(RuntimeInventoryRetirement.__table__.columns.keys())
        with engine.begin() as connection:
            # Migration guard is independent of application admission; synthetic data remains local.
            connection.execute(
                text(
                    "INSERT INTO runtime_inventory_retirements VALUES (:id,:org,:request,:snapshot,:manifest,:metadata,:projection,1,'incomplete-inventory-v1','2026-11-16',:actor)"
                ),
                {
                    "id": str(uuid4()),
                    "org": str(uuid4()),
                    "request": str(uuid4()),
                    "snapshot": str(uuid4()),
                    "manifest": "a" * 64,
                    "metadata": "b" * 64,
                    "projection": "c" * 64,
                    "actor": str(uuid4()),
                },
            )
        with pytest.raises(RuntimeError, match="proof must be retained"):
            command.downgrade(config, "20261116_0045")
    finally:
        engine.dispose()
