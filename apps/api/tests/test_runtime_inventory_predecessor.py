from __future__ import annotations

import copy
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    RuntimeInventoryHistoryReceipt,
    RuntimeInventoryRetirement,
    RuntimeInventorySnapshot,
)
from repocheck_api.runtime import inventory
from repocheck_api.runtime import inventory_retention as retention
from repocheck_api.runtime.service import CollectorError
from sqlalchemy import delete, event, insert, inspect, select
from test_runtime_collectors import admin as admin
from test_runtime_inventory import NOW, body, grant, projection, submit
from test_runtime_inventory_history import _persist_admin


def _complete_history(client, admin):
    _persist_admin(client, admin)
    result = grant(client, admin)
    first = body(result)
    submit(client, result, first)
    changed = copy.deepcopy(projection())
    changed["workloads"][0]["ports"][0]["hostPort"] = 8081
    changed["images"][0]["repoTags"] = ["example/app:next"]
    second = body(result, sequence=2, now=NOW + timedelta(seconds=1), **changed)
    submit(client, result, second, now=NOW + timedelta(seconds=1))
    third = body(result, sequence=3, now=NOW + timedelta(seconds=2), **changed)
    submit(client, result, third, now=NOW + timedelta(seconds=2))
    return result, first, second, third


def _retire(client, admin, sample, *, include_complete=True):
    with client.app.state.session_factory() as session, session.begin():
        receipt = session.get(
            RuntimeInventoryHistoryReceipt, (admin.organisation_id, sample.snapshotId)
        )
        assert receipt is not None
        return retention.retire_snapshot(
            session,
            admin,
            sample.snapshotId,
            expected_manifest_digest=receipt.source_manifest_digest,
            expected_projection_digest=receipt.projection_digest,
            request_id=str(uuid4()),
            now=NOW + timedelta(days=31),
            include_complete=include_complete,
        )


def test_complete_retirement_optin_preserves_following_raw_drift_with_full_record_hashes(
    client, admin
):
    result, first, second, third = _complete_history(client, admin)
    with client.app.state.session_factory() as session:
        default = retention.preview(session, admin, now=NOW + timedelta(days=31))
        enabled = retention.preview(
            session, admin, now=NOW + timedelta(days=31), include_complete=True
        )
        assert not default["candidates"]
        assert {row["snapshotId"] for row in enabled["candidates"]} == {
            first.snapshotId,
            second.snapshotId,
        }
    with pytest.raises(CollectorError) as error:
        _retire(client, admin, first, include_complete=False)
    assert error.value.code.endswith("PROTECTED")
    receipt = _retire(client, admin, first)
    assert receipt["policyVersion"] == retention.COMPLETE_POLICY_VERSION
    with client.app.state.session_factory() as session:
        old = session.get(RuntimeInventorySnapshot, first.snapshotId)
        current = session.get(RuntimeInventorySnapshot, second.snapshotId)
        assert old is not None and current is not None
        with pytest.raises(CollectorError) as error:
            inventory._verified(session, old)
        assert (error.value.status_code, error.value.code) == (
            410,
            "COLLECTOR_INVENTORY_RETIRED",
        )
        assert inventory._verified(session, current) == second.model_dump(mode="json")
        assert current.acknowledgement["eventCount"] == 2
    # Preserve latest COMPLETE even if a newer incomplete attempt exists.
    partial = body(
        result,
        sequence=4,
        now=NOW + timedelta(seconds=3),
        complete=False,
        gaps=["docker_unavailable"],
        docker=None,
        workloads=[],
        images=[],
    )
    submit(client, result, partial, now=NOW + timedelta(seconds=3))
    with pytest.raises(CollectorError) as error:
        _retire(client, admin, third)
    assert error.value.code.endswith("PROTECTED")


@pytest.mark.parametrize("receipt_present", [True, False])
def test_predecessor_receipt_failclosed_and_legacy_raw_fallback(
    client, admin, receipt_present
):
    _, first, second, _ = _complete_history(client, admin)
    with client.app.state.session_factory() as session, session.begin():
        if receipt_present:
            receipt = session.get(
                RuntimeInventoryHistoryReceipt,
                (admin.organisation_id, first.snapshotId),
            )
            assert receipt is not None
            receipt.projection_json = "{}"
        else:
            session.execute(
                delete(RuntimeInventoryHistoryReceipt).where(
                    RuntimeInventoryHistoryReceipt.snapshot_id == first.snapshotId
                )
            )
    with client.app.state.session_factory() as session:
        current = session.get(RuntimeInventorySnapshot, second.snapshotId)
        assert current is not None
        if receipt_present:
            with pytest.raises(CollectorError) as error:
                inventory._verified(session, current)
            assert error.value.status_code == 503
        else:
            assert inventory._verified(session, current) == second.model_dump(
                mode="json"
            )
    if not receipt_present:
        with client.app.state.session_factory() as session, session.begin():
            previous = session.get(RuntimeInventorySnapshot, first.snapshotId)
            assert previous is not None
            previous.manifest_json = "{}"
        with (
            client.app.state.session_factory() as session,
            pytest.raises(CollectorError) as error,
        ):
            current = session.get(RuntimeInventorySnapshot, second.snapshotId)
            assert current is not None
            inventory._verified(session, current)
        assert error.value.status_code == 503


def test_0048_populated_upgrade_with_foreign_keys_preserves_v1_and_guards_v2(
    client, admin, tmp_path, monkeypatch
):
    result, first, _, _ = _complete_history(client, admin)
    partial = body(
        result,
        sequence=4,
        now=NOW + timedelta(seconds=3),
        complete=False,
        gaps=["docker_unavailable"],
        docker=None,
        workloads=[],
        images=[],
    )
    submit(client, result, partial, now=NOW + timedelta(seconds=3))
    later = body(result, sequence=5, now=NOW + timedelta(seconds=4))
    submit(client, result, later, now=NOW + timedelta(seconds=4))
    v1 = _retire(client, admin, partial, include_complete=False)
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'complete-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0047")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        initial = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = initial

    try:
        with client.app.state.session_factory() as source, engine.begin() as target:
            for name in (
                "organisations",
                "users",
                "organisation_memberships",
                "service_identities",
                "collectors",
                "collector_credentials",
                "runtime_hosts",
                "runtime_inventory_snapshots",
                "runtime_inventory_events",
                "runtime_inventory_history_receipts",
                "runtime_inventory_retirements",
                "audit_events",
            ):
                table = Base.metadata.tables[name]
                records = [
                    dict(row) for row in source.execute(select(table)).mappings()
                ]
                if records:
                    target.execute(table.insert(), records)
        # env.py creates its own engine; give it this FK-enforcing engine.
        monkeypatch.setattr(
            "sqlalchemy.engine_from_config", lambda *args, **kwargs: engine
        )
        command.upgrade(config, "20261116_0048")
        with engine.connect() as connection:
            assert {
                column["name"]
                for column in inspect(connection).get_columns(
                    "runtime_inventory_retirements"
                )
            } == set(RuntimeInventoryRetirement.__table__.columns.keys())
            assert (
                connection.execute(
                    select(RuntimeInventoryRetirement.policy_version)
                ).scalar_one()
                == retention.POLICY_VERSION
            )
            connection.rollback()
        # A real complete receipt is copied after the constraint expansion.
        v2 = _retire(client, admin, first)
        with client.app.state.session_factory() as source, engine.begin() as target:
            row = (
                source.execute(
                    select(RuntimeInventoryRetirement.__table__).where(
                        RuntimeInventoryRetirement.id == v2["retirementId"]
                    )
                )
                .mappings()
                .one()
            )
            target.execute(insert(RuntimeInventoryRetirement), dict(row))
        with pytest.raises(RuntimeError, match="proof must be retained"):
            command.downgrade(config, "20261116_0047")
        assert v1["policyVersion"] == retention.POLICY_VERSION
    finally:
        engine.dispose()
