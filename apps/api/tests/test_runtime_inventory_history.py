from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Organisation,
    OrganisationMembership,
    RuntimeInventoryEvent,
    RuntimeInventoryHistoryReceipt,
    RuntimeInventorySnapshot,
    User,
)
from repocheck_api.runtime import inventory_history
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.service import CollectorError
from sqlalchemy import delete, event, insert, inspect, select
from sqlalchemy.exc import IntegrityError
from test_runtime_collectors import admin as admin
from test_runtime_inventory import NOW, body, grant, projection, submit


def _path(result, snapshot):
    return f"/api/v1/collectors/{result['collectorId']}/inventory/history/{snapshot.snapshotId}"


def _persist_admin(client, actor):
    with client.app.state.session_factory() as session, session.begin():
        session.add(
            User(
                id=actor.actor_id,
                external_subject=f"history-{actor.actor_id}",
                display_name="History administrator",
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


def _remove_receipts(client):
    with client.app.state.session_factory() as session, session.begin():
        session.execute(delete(RuntimeInventoryHistoryReceipt))
        session.execute(
            delete(AuditEvent).where(
                AuditEvent.action == "collector.inventory_history_retained"
            )
        )


def test_new_ingest_retains_reduced_projection_and_replay_preserves_receipt(
    client, admin
):
    result = grant(client, admin)
    sample = body(result)
    ack = submit(client, result, sample)
    response = client.get(_path(result, sample))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["schemaVersion"] == "collector-normalized-history-receipt-v1"
    assert data["minimumRetentionUntil"] == instant_text(NOW + timedelta(days=365))
    frozen = data["projection"]
    assert frozen["schemaVersion"] == inventory_history.VERSION
    assert frozen["scope"]["organisationId"] == admin.organisation_id
    assert frozen["scope"]["collectorId"] == result["collectorId"]
    assert frozen["source"]["manifestDigest"] == ack["manifestDigest"]
    assert frozen["workloads"][0] == {
        "containerId": "c" * 64,
        "imageConfigDigest": "sha256:" + "a" * 64,
        "state": "running",
        "recordDigest": "sha256:"
        + digest(sample.model_dump(mode="json")["workloads"][0]),
    }
    assert frozen["previousCompleteSnapshotId"] is None
    assert frozen["eventCount"] == 2
    for excluded in (
        "ports",
        "networkNames",
        "repoTags",
        "repoDigests",
        "compose",
        "engineVersion",
        '"name"',
    ):
        assert excluded not in json.dumps(frozen)
    assert submit(client, result, sample, now=NOW + timedelta(days=400)) == ack
    assert (
        client.get(_path(result, sample)).json() == data
    )  # Minimum date is not an availability deadline.
    with client.app.state.session_factory() as session:
        assert len(session.scalars(select(RuntimeInventoryHistoryReceipt)).all()) == 1
        assert (
            len(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.action == "collector.inventory_history_retained"
                    )
                ).all()
            )
            == 1
        )
        assert session.get(
            RuntimeInventorySnapshot, sample.snapshotId
        ).manifest_json == inventory_history.canonical_json(
            sample.model_dump(mode="json")
        )


def test_full_record_hash_tracks_port_only_drift_without_retaining_ports_or_previous_receipt(
    client, admin
):
    result = grant(client, admin)
    first = body(result)
    submit(client, result, first)
    changed = projection()
    changed["workloads"][0]["ports"][0]["hostPort"] = 8081
    second = body(result, sequence=2, now=NOW + timedelta(seconds=1), **changed)
    submit(client, result, second, now=NOW + timedelta(seconds=1))
    one = client.get(_path(result, first)).json()["projection"]
    two = client.get(_path(result, second)).json()["projection"]
    assert two["previousCompleteSnapshotId"] == first.snapshotId
    assert one["workloads"][0]["recordDigest"] != two["workloads"][0]["recordDigest"]
    assert one["images"] == two["images"] and two["eventCount"] == 1
    with client.app.state.session_factory() as session, session.begin():
        session.delete(
            session.get(
                RuntimeInventoryHistoryReceipt,
                (admin.organisation_id, first.snapshotId),
            )
        )
        session.get(RuntimeInventorySnapshot, first.snapshotId).manifest_json += " "
    assert (
        client.get(_path(result, second)).status_code == 200
    )  # No recursive predecessor receipt/raw dependency.


def test_normalized_summary_events_survive_raw_corruption_but_detail_does_not(
    client, admin
):
    result = grant(client, admin)
    sample = body(result)
    submit(client, result, sample)
    prefix = f"/api/v1/collectors/{result['collectorId']}/inventory"
    with client.app.state.session_factory() as session, session.begin():
        session.get(RuntimeInventorySnapshot, sample.snapshotId).manifest_json += " "
    assert client.get(_path(result, sample)).status_code == 200
    assert client.get(prefix + "/snapshots").status_code == 200
    assert client.get(prefix + "/events").status_code == 200
    assert client.get(prefix + "/snapshots/" + sample.snapshotId).status_code == 503
    assert client.get(prefix + "/workloads").status_code == 503
    with client.app.state.session_factory() as session, session.begin():
        session.get(
            RuntimeInventoryHistoryReceipt, (admin.organisation_id, sample.snapshotId)
        ).projection_json += " "
    for route in (_path(result, sample), prefix + "/snapshots", prefix + "/events"):
        assert (
            client.get(route).status_code == 503
        )  # Never fall back from a corrupt receipt.


@pytest.mark.parametrize("target", ["ack", "event", "audit", "history_until"])
def test_receipt_read_rechecks_bound_source_events_audit_and_retention(
    client, admin, target
):
    result = grant(client, admin)
    sample = body(result)
    submit(client, result, sample)
    with client.app.state.session_factory() as session, session.begin():
        if target == "ack":
            source = session.get(RuntimeInventorySnapshot, sample.snapshotId)
            source.acknowledgement = {**source.acknowledgement, "eventCount": 0}
        elif target == "event":
            session.scalar(select(RuntimeInventoryEvent)).subject_id = "e" * 64
        elif target == "audit":
            session.scalar(
                select(AuditEvent).where(
                    AuditEvent.action == "collector.inventory_history_retained"
                )
            ).payload = {"forged": True}
        else:
            session.get(
                RuntimeInventoryHistoryReceipt,
                (admin.organisation_id, sample.snapshotId),
            ).history_until += timedelta(days=1)
    assert client.get(_path(result, sample)).status_code == 503


def test_legacy_preview_is_read_only_bounded_apply_is_idempotent_and_duplicate_replay_does_not_backfill(
    client, admin
):
    _persist_admin(client, admin)
    result = grant(client, admin)
    samples = [
        body(result, sequence=index + 1, now=NOW + timedelta(seconds=index))
        for index in range(2)
    ]
    for index, sample in enumerate(samples):
        submit(client, result, sample, now=NOW + timedelta(seconds=index))
    _remove_receipts(client)
    assert submit(client, result, samples[0])
    with client.app.state.session_factory() as session:
        assert not session.scalars(select(RuntimeInventoryHistoryReceipt)).all()
        plan = inventory_history.backfill_history(
            session, admin, limit=1, request_id="preview"
        )
        assert plan["checkedCount"] == 1 and plan["more"] and plan["createdCount"] == 0
        assert not session.new and not session.dirty and not session.deleted
    with client.app.state.session_factory() as session, session.begin():
        first = inventory_history.backfill_history(
            session, admin, limit=1, apply=True, request_id="apply"
        )
    assert first["createdCount"] == 1
    with client.app.state.session_factory() as session, session.begin():
        replay = inventory_history.backfill_history(
            session, admin, limit=1, apply=True, request_id="later"
        )
        assert replay["existingCount"] == 1 and replay["createdCount"] == 0
        second = inventory_history.backfill_history(
            session,
            admin,
            limit=1,
            after_id=first["nextAfterId"],
            apply=True,
            request_id="next",
        )
        assert second["createdCount"] == 1 and not second["more"]
    assert client.get(_path(result, samples[0])).status_code == 200


def test_backfill_rechecks_current_admin_and_rolls_back_whole_page_on_bad_source(
    client, admin
):
    _persist_admin(client, admin)
    result = grant(client, admin)
    first = body(result)
    second = body(result, sequence=2, now=NOW + timedelta(seconds=1))
    submit(client, result, first)
    submit(client, result, second, now=NOW + timedelta(seconds=1))
    _remove_receipts(client)
    with client.app.state.session_factory() as session, session.begin():
        later = session.scalar(
            select(RuntimeInventorySnapshot)
            .order_by(RuntimeInventorySnapshot.id.desc())
            .limit(1)
        )
        later.manifest_json += " "
    with (
        pytest.raises(CollectorError),
        client.app.state.session_factory() as session,
        session.begin(),
    ):
        inventory_history.backfill_history(
            session, admin, apply=True, request_id="atomic"
        )
    with client.app.state.session_factory() as session:
        assert not session.scalars(select(RuntimeInventoryHistoryReceipt)).all()
    with client.app.state.session_factory() as session, session.begin():
        session.get(
            OrganisationMembership, (admin.organisation_id, admin.actor_id)
        ).role = "viewer"
    with (
        pytest.raises(CollectorError) as error,
        client.app.state.session_factory() as session,
        session.begin(),
    ):
        inventory_history.backfill_history(
            session, admin, apply=True, request_id="revoked"
        )
    assert error.value.status_code == 403


def test_normalized_route_reuses_human_host_tenant_scope_and_rejects_query(
    client, admin
):
    result = grant(client, admin)
    sample = body(result)
    submit(client, result, sample)
    assert client.get(_path(result, sample) + "?refresh=true").status_code == 400
    assert client.post(_path(result, sample), json={}).status_code == 405
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        "service", str(uuid4()), admin.organisation_id, scopes=("findings:read",)
    )
    assert client.get(_path(result, sample)).status_code == 403
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        "user", admin.actor_id, str(uuid4()), "administrator"
    )
    assert client.get(_path(result, sample)).status_code == 404


def test_0045_upgrade_preserves_populated_legacy_and_has_composite_fk_and_history_guard(
    client, admin, tmp_path, monkeypatch
):
    _persist_admin(client, admin)
    result = grant(client, admin)
    sample = body(result)
    submit(client, result, sample)
    _remove_receipts(client)
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'history-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0044")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):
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
                "audit_events",
            ):
                table = Base.metadata.tables[name]
                records = [
                    dict(row) for row in source.execute(select(table)).mappings()
                ]
                if records:
                    target.execute(table.insert(), records)
        command.upgrade(config, "20261116_0045")
        assert {
            column["name"]
            for column in inspect(engine).get_columns(
                "runtime_inventory_history_receipts"
            )
        } == set(RuntimeInventoryHistoryReceipt.__table__.columns.keys())
        # The current backfill reads the retirement ledger introduced in 0046.
        command.upgrade(config, "20261116_0046")
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            retained_source = session.get(RuntimeInventorySnapshot, sample.snapshotId)
            assert retained_source is not None
            assert retained_source.manifest_json == inventory_history.canonical_json(
                sample.model_dump(mode="json")
            )
            inventory_history.backfill_history(
                session, admin, apply=True, request_id="migrated"
            )
        other = str(uuid4())
        with sessions() as session, session.begin():
            session.add(Organisation(id=other, slug="history-other", name="Other"))
        with pytest.raises(IntegrityError), engine.begin() as connection:
            original = (
                connection.execute(select(RuntimeInventoryHistoryReceipt.__table__))
                .mappings()
                .one()
            )
            connection.execute(
                insert(RuntimeInventoryHistoryReceipt).values(
                    **{**original, "organisation_id": other}
                )
            )
        command.downgrade(config, "20261116_0045")
        with pytest.raises(RuntimeError, match="history must be retained"):
            command.downgrade(config, "20261116_0044")
    finally:
        engine.dispose()
