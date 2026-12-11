from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    CollectorCredential,
    RuntimeInventoryEvent,
    RuntimeInventorySnapshot,
)
from repocheck_api.runtime import inventory, service
from repocheck_api.runtime.inventory_schemas import InventoryBody
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.schemas import (
    EnrollBody,
    EnrollBodyV2,
    EnrollmentBody,
    EnrollmentBodyV2,
)
from sqlalchemy import CheckConstraint, func, inspect, select, text
from test_runtime_collectors import admin as admin

NOW = datetime.now(UTC).replace(microsecond=0)
DIGEST = "sha256:" + "a" * 64
HOST = "inventory-host"


def grant(client, admin, *, host=HOST, profile=True, now=NOW):
    with client.app.state.session_factory() as session, session.begin():
        invitation = service.create_enrollment(
            session,
            admin,
            (
                EnrollmentBodyV2(
                    schemaVersion="collector-enrollment-request-v2",
                    inventoryProfile="docker-list-v1",
                    hostIdentity=host,
                    displayName="Inventory host",
                )
                if profile
                else EnrollmentBody(
                    schemaVersion="collector-enrollment-request-v1",
                    hostIdentity=host,
                    displayName="Heartbeat host",
                )
            ),
            request_id="test",
            now=now,
        )
    raw = {
        "schemaVersion": "collector-enroll-v2" if profile else "collector-enroll-v1",
        "enrollmentToken": invitation["enrollmentToken"],
        "hostIdentity": host,
        "collectorVersion": "0.1.0.dev0",
        "protocolVersion": 1,
        "capabilities": ["heartbeat"],
    }
    if profile:
        raw["inventoryProfile"] = "docker-list-v1"
    with client.app.state.session_factory() as session, session.begin():
        result = service.enroll(
            session,
            EnrollBodyV2.model_validate(raw)
            if profile
            else EnrollBody.model_validate(raw),
            request_id="test",
            now=now,
        )
    return {**result, "enrollmentId": invitation["enrollmentId"]}


def projection():
    return {
        "docker": {"apiVersion": "1.44", "engineVersion": "27.0.0"},
        "complete": True,
        "gaps": [],
        "workloads": [
            {
                "containerId": "c" * 64,
                "name": "app",
                "imageConfigDigest": DIGEST,
                "state": "running",
                "createdAt": "2026-11-01T00:00:00Z",
                "ports": [
                    {
                        "containerPort": 80,
                        "hostPort": 8080,
                        "hostIp": "127.0.0.1",
                        "protocol": "tcp",
                    }
                ],
                "compose": {"project": "example", "service": "app"},
                "networkNames": ["default"],
            }
        ],
        "images": [
            {
                "configDigest": DIGEST,
                "repoTags": ["registry.test/app:latest"],
                "repoDigests": ["registry.test/app@sha256:" + "d" * 64],
                "createdAt": None,
            }
        ],
    }


def body(result, *, sequence=1, now=NOW, **changes):
    raw = {
        **projection(),
        "schemaVersion": "collector-inventory-v1",
        "snapshotId": str(uuid4()),
        "hostIdentity": HOST,
        "credentialGeneration": result.get("credentialGeneration", str(uuid4())),
        "sequence": sequence,
        "collectionStartedAt": instant_text(now - timedelta(seconds=1)),
        "observedAt": instant_text(now),
        **changes,
    }
    return InventoryBody.model_validate(raw)


def submit(client, result, payload, *, now=NOW):
    with client.app.state.session_factory() as session, session.begin():
        return inventory.submit(
            session,
            result["collectorId"],
            result["credential"],
            payload,
            request_id="test",
            now=now,
        )


def view(client, admin, result, *, snapshot_id=None):
    with client.app.state.session_factory() as session:
        return inventory.view(
            session,
            admin,
            result["collectorId"],
            "workloads",
            limit=25,
            offset=0,
            snapshot_id=snapshot_id,
        )


def test_explicit_profile_and_old_credentials_never_broaden(client, admin):
    old = grant(client, admin, host="heartbeat-host", profile=False)
    new = grant(client, admin)
    assert old["credential"].startswith("vwcc_")
    assert new["credential"].startswith("vwci_")
    path = f"/api/v1/collectors/enrollments/{old['enrollmentId']}/inventory"
    assert client.get(path).json()["state"] == "not_enabled"
    override = client.app.dependency_overrides[human_actor]
    try:
        client.app.dependency_overrides[human_actor] = lambda: Actor(
            admin.actor_type, admin.actor_id, admin.organisation_id, "security_analyst"
        )
        assert client.get(path).status_code == 403
    finally:
        client.app.dependency_overrides[human_actor] = override
    assert (
        client.get(
            "/api/v1/policies", headers={"Authorization": "Bearer " + new["credential"]}
        ).status_code
        == 401
    )
    with pytest.raises(service.CollectorError) as error:
        submit(client, old, body(new))
    assert error.value.status_code == 401
    with client.app.state.session_factory() as session:
        credentials = session.scalars(select(CollectorCredential)).all()
        assert sorted(str(row.inventory_profile) for row in credentials) == [
            "None",
            "docker-list-v1",
        ]
    from test_runtime_collectors import facts

    with client.app.state.session_factory() as session, session.begin():
        assert (
            service.heartbeat(
                session,
                new["collectorId"],
                new["credential"],
                facts(hostIdentity=HOST),
                request_id="test",
                now=NOW,
            )["status"]
            == "healthy"
        )


def test_enrollment_optin_must_match_admin_token_without_consuming(client, admin):
    created = client.post(
        "/api/v1/collectors/enrollments",
        json={
            "schemaVersion": "collector-enrollment-request-v2",
            "hostIdentity": HOST,
            "displayName": "Host",
            "inventoryProfile": "docker-list-v1",
        },
    )
    assert created.status_code == 201, created.text
    raw = {
        "schemaVersion": "collector-enroll-v1",
        "enrollmentToken": created.json()["enrollmentToken"],
        "hostIdentity": HOST,
        "collectorVersion": "0.1.0.dev0",
        "protocolVersion": 1,
        "capabilities": ["heartbeat"],
    }
    assert client.post("/api/v1/collectors/enroll", json=raw).status_code == 403
    enabled = client.post(
        "/api/v1/collectors/enroll",
        json={
            **raw,
            "schemaVersion": "collector-enroll-v2",
            "inventoryProfile": "docker-list-v1",
        },
    )
    assert enabled.status_code == 201, enabled.text
    assert enabled.json()["credential"].startswith("vwci_")


def test_immutable_snapshot_original_ack_after_age_gate_and_no_repeat_events(
    client, admin
):
    result = grant(client, admin)
    payload = body(result)
    ack = submit(client, result, payload)
    assert ack["eventCount"] == 2
    assert submit(client, result, payload, now=NOW + timedelta(days=2)) == ack
    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(RuntimeInventorySnapshot))
            == 1
        )
        assert (
            session.scalar(select(func.count()).select_from(RuntimeInventoryEvent)) == 2
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "collector.inventory_received")
            )
            == 1
        )
        detail = inventory.detail(
            session, admin, result["collectorId"], payload.snapshotId
        )
    assert (
        detail["manifest"]["collectionStartedAt"]
        == detail["snapshot"]["collectionStartedAt"]
    )
    assert detail["manifest"]["observedAt"] == detail["snapshot"]["observedAt"]
    assert detail["manifest"]["workloads"][0]["createdAt"].endswith(".000000Z")


def test_partial_keeps_complete_state_then_complete_detects_disappearance(
    client, admin
):
    result = grant(client, admin)
    first = body(result)
    first_ack = submit(client, result, first)
    partial = body(
        result,
        sequence=2,
        now=NOW + timedelta(seconds=10),
        complete=False,
        gaps=["docker_unavailable"],
        docker=None,
        workloads=[],
        images=[],
    )
    assert (
        submit(client, result, partial, now=NOW + timedelta(seconds=10))["eventCount"]
        == 0
    )
    assert view(client, admin, result)["snapshotId"] == first.snapshotId
    with client.app.state.session_factory() as session:
        status = inventory.status(
            session, admin, result["collectorId"], now=NOW + timedelta(seconds=10)
        )
    assert status["lastAttempt"]["snapshotId"] == partial.snapshotId
    assert status["lastComplete"]["snapshotId"] == first.snapshotId
    assert status["freshness"] == "fresh"
    path = f"/api/v1/collectors/enrollments/{result['enrollmentId']}/inventory"
    observed = client.get(path).json()
    assert observed["lastAttempt"]["snapshotId"] == partial.snapshotId
    assert observed["lastComplete"]["snapshotId"] == first.snapshotId
    empty = body(
        result, sequence=3, now=NOW + timedelta(seconds=20), workloads=[], images=[]
    )
    empty_ack = submit(client, result, empty, now=NOW + timedelta(seconds=20))
    assert empty_ack["eventCount"] == 2
    response = client.get(
        f"/api/v1/collectors/{result['collectorId']}/inventory/events",
        params={"limit": 1},
    )
    assert response.status_code == 200
    page = response.json()
    assert page["nextOffset"] == 1
    event = page["items"][0]
    assert event["snapshotId"] == empty.snapshotId
    assert event["snapshotManifestDigest"] == empty_ack["manifestDigest"]
    assert event["previousSnapshotId"] == first.snapshotId
    assert event["previousSnapshotManifestDigest"] == first_ack["manifestDigest"]
    assert view(client, admin, result)["items"] == []
    assert view(client, admin, result, snapshot_id=first.snapshotId)["items"]
    with pytest.raises(service.CollectorError):
        view(client, admin, result, snapshot_id=partial.snapshotId)


def test_reenrollment_keeps_historical_complete_stale_until_new_generation(
    client, admin
):
    result = grant(client, admin)
    first = body(result)
    submit(client, result, first)
    with client.app.state.session_factory() as session, session.begin():
        assert (
            inventory.status(session, admin, result["collectorId"], now=NOW)[
                "freshness"
            ]
            == "fresh"
        )
        assert (
            inventory.status(
                session, admin, result["collectorId"], now=NOW + timedelta(seconds=900)
            )["freshness"]
            == "stale"
        )
        service.revoke(
            session, admin, result["collectorId"], request_id="test", now=NOW
        )
    replacement = grant(client, admin, now=NOW + timedelta(microseconds=1))
    first_path = f"/api/v1/collectors/enrollments/{result['enrollmentId']}/inventory"
    new_path = f"/api/v1/collectors/enrollments/{replacement['enrollmentId']}/inventory"
    assert client.get(first_path).json()["state"] == "superseded"
    waiting = client.get(new_path)
    assert waiting.status_code == 200
    assert waiting.headers["cache-control"] == "no-store"
    assert waiting.json()["state"] == "current"
    assert waiting.json()["lastAttempt"] is None
    assert waiting.json()["lastComplete"] is None
    with client.app.state.session_factory() as session:
        current = inventory.status(session, admin, replacement["collectorId"], now=NOW)
    assert current["lastComplete"]["snapshotId"] == first.snapshotId
    assert current["freshness"] == "stale"
    submit(
        client,
        replacement,
        body(replacement, now=NOW + timedelta(seconds=1)),
        now=NOW + timedelta(seconds=1),
    )
    enrollment_inventory = client.get(new_path).json()
    assert enrollment_inventory["lastAttempt"] == enrollment_inventory["lastComplete"]
    assert (
        enrollment_inventory["lastComplete"]["credentialGeneration"]
        == replacement["credentialGeneration"]
    )
    with client.app.state.session_factory() as session:
        assert (
            inventory.status(
                session,
                admin,
                replacement["collectorId"],
                now=NOW + timedelta(seconds=1),
            )["freshness"]
            == "fresh"
        )


def test_new_generation_can_recover_a_previous_future_clock_sample(client, admin):
    result = grant(client, admin)
    submit(client, result, body(result, now=NOW + timedelta(minutes=4)))
    with client.app.state.session_factory() as session, session.begin():
        service.revoke(
            session, admin, result["collectorId"], request_id="test", now=NOW
        )
    replacement = grant(client, admin)
    assert submit(client, replacement, body(replacement))["applied"] is True


def test_conflict_out_of_order_clock_and_generation_fail_closed(client, admin):
    result = grant(client, admin)
    first = body(result, sequence=10)
    submit(client, result, first)
    invalid = [
        body(result, sequence=10),
        body(result, sequence=9),
        body(result, sequence=11, now=NOW - timedelta(seconds=10)),
    ]
    for item in invalid:
        with pytest.raises(service.CollectorError) as error:
            submit(client, result, item)
        assert error.value.status_code == 409
    for observed in (NOW - timedelta(hours=25), NOW + timedelta(minutes=6)):
        fresh = grant(client, admin, host=f"clock-{uuid4().hex}")
        with pytest.raises(service.CollectorError) as error:
            submit(
                client,
                fresh,
                body(fresh, hostIdentity=f"clock-{uuid4().hex}", now=observed),
            )
        assert error.value.status_code == 403
    with pytest.raises(service.CollectorError) as error:
        submit(
            client, result, body(result, sequence=11, credentialGeneration=str(uuid4()))
        )
    assert error.value.status_code == 403


@pytest.mark.parametrize("offset", [-86401, 301])
def test_timestamp_gate_accepts_only_24h_past_and_5m_future(client, admin, offset):
    result = grant(client, admin)
    with pytest.raises(service.CollectorError) as error:
        submit(client, result, body(result, now=NOW + timedelta(seconds=offset)))
    assert error.value.code == "COLLECTOR_INVENTORY_TIME_INVALID"


@pytest.mark.parametrize("kind", ["manifest", "ack", "event", "missing_event"])
def test_tamper_and_missing_history_fail_closed(client, admin, kind):
    result = grant(client, admin)
    item = body(result)
    submit(client, result, item)
    with client.app.state.session_factory() as session, session.begin():
        row = session.get(RuntimeInventorySnapshot, item.snapshotId)
        if kind == "manifest":
            row.manifest_json += " "
        elif kind == "ack":
            row.acknowledgement = {
                **row.acknowledgement,
                "receivedAt": "2099-01-01T00:00:00Z",
            }
        else:
            event = session.scalar(
                select(RuntimeInventoryEvent).where(
                    RuntimeInventoryEvent.snapshot_id == item.snapshotId
                )
            )
            if kind == "event":
                event.subject_id = "e" * 64
            else:
                session.delete(event)
    with pytest.raises(service.CollectorError) as error:
        view(client, admin, result)
    assert error.value.code == "COLLECTOR_INVENTORY_INTEGRITY_FAILED"


def test_human_views_are_host_tenant_bound_and_snapshot_pinned(client, admin):
    result, other = grant(client, admin), grant(client, admin, host="other-host")
    first = body(result)
    submit(client, result, first)
    foreign = body(other, hostIdentity="other-host")
    submit(client, other, foreign)
    path = f"/api/v1/collectors/{result['collectorId']}/inventory"
    for suffix in ("", "/snapshots", "/events", "/workloads", "/images"):
        response = client.get(path + suffix)
        assert response.status_code == 200, response.text
        assert response.json()["collectorId"] == result["collectorId"]
        assert response.json()["hostIdentity"] == HOST
    assert (
        client.get(
            path + "/workloads", params={"snapshotId": foreign.snapshotId}
        ).status_code
        == 404
    )
    assert client.get(path + "/snapshots/" + foreign.snapshotId).status_code == 404
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=str(uuid4()),
        role="administrator",
    )
    assert client.get(path).status_code == 404


@pytest.mark.parametrize(
    "mutation",
    [
        "env",
        "duplicate",
        "too_many",
        "bad_config",
        "missing_image",
        "bad_port",
        "bad_ip",
        "incomplete",
        "private_tag",
    ],
)
def test_projection_schema_rejects_untrusted_or_ambiguous_metadata(
    client, admin, mutation
):
    result = grant(client, admin)
    raw = body(result).model_dump(mode="json")
    if mutation == "env":
        raw["workloads"][0]["Env"] = ["SECRET=never-store"]
    elif mutation == "duplicate":
        raw["images"].append(copy.deepcopy(raw["images"][0]))
    elif mutation == "too_many":
        raw["workloads"] = raw["workloads"] * 513
    elif mutation == "bad_config":
        raw["images"][0]["configDigest"] = "latest"
    elif mutation == "missing_image":
        raw["images"] = []
    elif mutation == "bad_port":
        raw["workloads"][0]["ports"][0]["hostPort"] = True
    elif mutation == "bad_ip":
        raw["workloads"][0]["ports"][0]["hostIp"] = "http://private/"
    elif mutation == "incomplete":
        raw["complete"] = False
    else:
        raw["images"][0]["repoTags"] = ["https://user:password@registry.test/app"]
    with pytest.raises(ValidationError):
        InventoryBody.model_validate(raw)


def test_ingest_body_and_pagination_budgets(client, admin):
    result = grant(client, admin)
    path = f"/api/v1/collectors/{result['collectorId']}/inventory"
    headers = {
        "Authorization": "Bearer " + result["credential"],
        "Content-Type": "application/json",
    }
    assert (
        client.post(path, content=b" " * (1024 * 1024 + 1), headers=headers).status_code
        == 400
    )
    assert (
        client.post(
            path, json=body(result).model_dump(mode="json"), headers=headers
        ).status_code
        == 200
    )
    for suffix in ("/snapshots", "/events", "/workloads", "/images"):
        assert client.get(path + suffix + "?limit=101").status_code == 400
        assert client.get(path + suffix + "?offset=100001").status_code == 400
        assert client.get(path + suffix + "?offset=1&offset=2").status_code == 400


@pytest.mark.parametrize(
    "host_ip",
    [
        pytest.param("fe80::1%eth0", id="scoped-interface"),
        pytest.param("fe80::1%1", id="scoped-index"),
        pytest.param("127.0.0.1\n", id="control-newline"),
        pytest.param("\x00127.0.0.1", id="control-nul"),
        pytest.param("::1\x7f", id="control-del"),
        pytest.param("f" * 46, id="overlength"),
    ],
)
def test_inventory_port_rejects_scoped_control_and_overlong_ip(client, admin, host_ip):
    result = grant(client, admin)
    raw = body(result).model_dump(mode="json")
    raw["workloads"][0]["ports"][0]["hostIp"] = host_ip
    response = client.post(
        f"/api/v1/collectors/{result['collectorId']}/inventory",
        json=raw,
        headers={"Authorization": "Bearer " + result["credential"]},
    )
    assert response.status_code == 400, response.text
    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(RuntimeInventorySnapshot))
            == 0
        )
        assert (
            session.scalar(select(func.count()).select_from(RuntimeInventoryEvent)) == 0
        )


def test_0031_populated_upgrade_preserves_v1_and_model_parity_and_history_guard(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'inventory.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0030")
    engine = build_engine(url)
    org, collector, credential = str(uuid4()), str(uuid4()), str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations(id,slug,name,mode) VALUES(:org,'old-host','Old host','real')"
            ),
            {"org": org},
        )
        connection.execute(
            text(
                "INSERT INTO service_identities(id,organisation_id,name,kind) VALUES(:id,:org,'collector-old','collector')"
            ),
            {"id": collector, "org": org},
        )
        connection.execute(
            text(
                "INSERT INTO collectors(id,organisation_id,service_identity_id,stable_identity,display_name,version,protocol_version,capabilities,last_sequence,created_at) VALUES(:id,:org,:id,'old-host','Old','0.1.0',1,:caps,0,CURRENT_TIMESTAMP)"
            ),
            {"id": collector, "org": org, "caps": json.dumps(["heartbeat"])},
        )
        connection.execute(
            text(
                "INSERT INTO collector_credentials(id,organisation_id,collector_id,token_hash,created_at) VALUES(:id,:org,:collector,:hash,CURRENT_TIMESTAMP)"
            ),
            {"id": credential, "org": org, "collector": collector, "hash": "a" * 64},
        )
    engine.dispose()
    command.upgrade(config, "20261107_0031")
    engine = build_engine(url)
    inspector = inspect(engine)
    for name in (
        "runtime_hosts",
        "runtime_inventory_snapshots",
        "runtime_inventory_events",
        "collectors",
        "collector_credentials",
        "collector_enrollments",
    ):
        model = Base.metadata.tables[name]
        assert {c["name"] for c in inspector.get_columns(name)} == set(
            model.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in model.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            tuple(c["constrained_columns"]): (
                c["referred_table"],
                tuple(c["referred_columns"]),
                c["options"].get("ondelete"),
            )
            for c in inspector.get_foreign_keys(name)
        } == {
            tuple(c.parent.name for c in fk.elements): (
                fk.referred_table.name,
                tuple(c.column.name for c in fk.elements),
                fk.ondelete,
            )
            for fk in model.foreign_key_constraints
        }
    with engine.connect() as connection:
        assert (
            connection.execute(
                text(
                    "SELECT inventory_profile FROM collector_credentials WHERE id=:id"
                ),
                {"id": credential},
            ).scalar_one()
            is None
        )
    # Nullable-profile rollback is allowed while no inventory grants exist.
    engine.dispose()
    command.downgrade(config, "20261107_0030")
    command.upgrade(config, "20261107_0031")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE collectors SET inventory_profile='docker-list-v1' WHERE id=:id"
            ),
            {"id": collector},
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="grant history must be retained"):
        command.downgrade(config, "20261107_0030")
