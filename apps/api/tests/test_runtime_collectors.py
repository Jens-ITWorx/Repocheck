from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    ApiToken,
    AuditEvent,
    Collector,
    CollectorCredential,
    CollectorEnrollment,
    Organisation,
    ServiceIdentity,
)
from repocheck_api.runtime import service
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.schemas import EnrollBody, EnrollmentBody, HeartbeatBody
from sqlalchemy import CheckConstraint, delete, inspect, select

NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)
HOST = "host-0199e5a0"


@pytest.fixture
def admin(client):
    with client.app.state.session_factory() as session, session.begin():
        row = Organisation(
            id=str(uuid4()), slug=f"collector-{uuid4().hex}", name="Collector test"
        )
        session.add(row)
        org = row.id
    actor = Actor(
        actor_type="user",
        actor_id=str(uuid4()),
        organisation_id=org,
        role="administrator",
    )
    client.app.dependency_overrides[human_actor] = lambda: actor
    return actor


def enrollment(client, admin, *, host=HOST, now=NOW):
    with client.app.state.session_factory() as session, session.begin():
        return service.create_enrollment(
            session,
            admin,
            EnrollmentBody(
                schemaVersion="collector-enrollment-request-v1",
                displayName="Test host",
                hostIdentity=host,
            ),
            request_id="test",
            now=now,
        )


def enroll(client, admin, *, host=HOST, now=NOW, protocol=1):
    invited = enrollment(client, admin, host=host, now=now)
    body = EnrollBody(
        schemaVersion="collector-enroll-v1",
        enrollmentToken=invited["enrollmentToken"],
        hostIdentity=host,
        collectorVersion="0.1.0.dev0",
        protocolVersion=protocol,
        capabilities=["heartbeat"],
    )
    with client.app.state.session_factory() as session, session.begin():
        result = service.enroll(session, body, request_id="test", now=now)
    return invited, result, body


def facts(sequence=1, **changes):
    value = {
        "schemaVersion": "collector-heartbeat-v1",
        "hostIdentity": HOST,
        "collectorVersion": "0.1.0.dev0",
        "protocolVersion": 1,
        "capabilities": ["heartbeat"],
        "sequence": sequence,
    }
    value.update(changes)
    return HeartbeatBody.model_validate(value)


def beat(client, enrolled, *, sequence=1, now=NOW, **changes):
    with client.app.state.session_factory() as session, session.begin():
        return service.heartbeat(
            session,
            enrolled["collectorId"],
            enrolled["credential"],
            facts(sequence, **changes),
            request_id="test",
            now=now,
        )


def read(client, admin, enrolled, now):
    with client.app.state.session_factory() as session:
        return service.get_collector(session, admin, enrolled["collectorId"], now=now)


def test_enrollment_status_is_exact_admin_metadata_and_never_reveals_token(
    client, admin
):
    now = datetime.now(UTC)
    pending = enrollment(client, admin, now=now)
    expired = enrollment(
        client, admin, host="expired-host", now=now - timedelta(minutes=16)
    )

    def path(invitation):
        return f"/api/v1/collectors/enrollments/{invitation['enrollmentId']}"

    def check(invitation, state):
        response = client.get(path(invitation))
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "schemaVersion": "collector-enrollment-status-v1",
            "enrollmentId": invitation["enrollmentId"],
            "hostIdentity": invitation["hostIdentity"],
            "expiresAt": invitation["expiresAt"],
            "state": state,
        }

    check(pending, "pending")
    check(expired, "expired")
    exchanged, _, _ = enroll(client, admin, now=now + timedelta(seconds=1))
    check(pending, "cancelled")
    check(exchanged, "exchanged")
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=admin.organisation_id,
        role="security_analyst",
    )
    assert client.get(path(exchanged)).status_code == 403
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=str(uuid4()),
        role="administrator",
    )
    assert client.get(path(exchanged)).status_code == 404


def test_enrollment_heartbeat_follows_only_its_generation(client, admin):
    now = datetime.now(UTC)
    invited, first, _ = enroll(client, admin, now=now)
    first_path = f"/api/v1/collectors/enrollments/{invited['enrollmentId']}/heartbeat"
    assert client.get(first_path).json()["collector"]["lastSequence"] == 0
    beat(client, first, sequence=4, now=now)
    response = client.get(first_path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["collector"]["lastSequence"] == 4
    assert first["credential"] not in response.text
    assert client.get(first_path + "?hostIdentity=another").status_code == 400
    with client.app.state.session_factory() as session, session.begin():
        service.revoke(session, admin, first["collectorId"], request_id="test", now=now)
    assert client.get(first_path).json()["collector"]["status"] == "revoked"
    replacement, second, _ = enroll(client, admin, now=now)
    assert first["collectorId"] == second["collectorId"]
    beat(client, second, now=now)
    assert client.get(first_path).json() == {
        "schemaVersion": "collector-enrollment-heartbeat-v1",
        "enrollmentId": invited["enrollmentId"],
        "hostIdentity": HOST,
        "state": "superseded",
        "collector": None,
    }
    second_path = (
        f"/api/v1/collectors/enrollments/{replacement['enrollmentId']}/heartbeat"
    )
    assert client.get(second_path).json()["collector"]["lastSequence"] == 1
    with client.app.state.session_factory() as session, session.begin():
        session.execute(
            delete(AuditEvent).where(
                AuditEvent.organisation_id == admin.organisation_id,
                AuditEvent.action == "collector.enrolled",
            )
        )
    assert client.get(second_path).json()["state"] == "unavailable"
    assert client.get(second_path).json()["collector"] is None
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        "user", admin.actor_id, admin.organisation_id, "security_analyst"
    )
    assert client.get(first_path).status_code == 403
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        "user", admin.actor_id, str(uuid4()), "administrator"
    )
    assert client.get(first_path).status_code == 404


def test_cancel_enrollment_only_invalidates_exact_pending_token(client, admin):
    now = datetime.now(UTC)
    pending = enrollment(client, admin, now=now)
    other_host = enrollment(client, admin, host="other-pending", now=now)
    expired = enrollment(client, admin, host="expired", now=now - timedelta(minutes=16))

    def status_path(invitation):
        return f"/api/v1/collectors/enrollments/{invitation['enrollmentId']}"

    def cancel(invitation):
        return client.post(
            status_path(invitation) + "/cancel",
            json={"schemaVersion": "collector-enrollment-cancel-v1"},
        )

    response = cancel(pending)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        **client.get(status_path(pending)).json(),
        "state": "cancelled",
    }
    assert cancel(pending).json() == response.json()
    assert cancel(expired).json()["state"] == "expired"
    assert client.get(status_path(other_host)).json()["state"] == "pending"
    exchange = client.post(
        "/api/v1/collectors/enroll",
        json={
            "schemaVersion": "collector-enroll-v1",
            "enrollmentToken": pending["enrollmentToken"],
            "hostIdentity": pending["hostIdentity"],
            "collectorVersion": "0.1.0.dev0",
            "protocolVersion": 1,
            "capabilities": ["heartbeat"],
        },
    )
    assert exchange.status_code == 401
    exchanged, collector, _ = enroll(client, admin, now=now)
    assert cancel(exchanged).json()["state"] == "exchanged"
    assert read(client, admin, collector, now)["revokedAt"] is None
    with client.app.state.session_factory() as session:
        audit = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "collector.enrollment_cancelled"
            )
        ).all()
    assert [event.target_id for event in audit] == [pending["enrollmentId"]]
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=admin.organisation_id,
        role="security_analyst",
    )
    assert cancel(other_host).status_code == 403


def test_single_use_host_bound_hash_only_and_token_namespaces(client, admin):
    invitation, result, body = enroll(client, admin)
    with client.app.state.session_factory() as session:
        row = session.scalar(select(CollectorCredential))
        assert row.token_hash == hash_service_token(result["credential"])
        assert (
            session.scalar(
                select(ApiToken.id).where(ApiToken.token_hash == row.token_hash)
            )
            is None
        )
        stored = session.scalar(select(CollectorEnrollment))
        assert stored.token_hash == hash_service_token(invitation["enrollmentToken"])
        audits = session.scalars(
            select(AuditEvent).where(
                AuditEvent.organisation_id == admin.organisation_id
            )
        ).all()
        encoded = json.dumps([item.payload for item in audits])
        assert (
            invitation["enrollmentToken"] not in encoded
            and result["credential"] not in encoded
        )
    with (
        client.app.state.session_factory() as session,
        pytest.raises(service.CollectorError) as error,
    ):
        with session.begin():
            service.enroll(session, body, request_id="replay", now=NOW)
    assert error.value.code == "COLLECTOR_ENROLLMENT_INVALID"
    for url in ("/api/v1/policies", "/api/v1/admin/access", "/api/v1/collectors"):
        client.app.dependency_overrides.pop(human_actor, None)
        response = client.get(
            url, headers={"Authorization": "Bearer " + result["credential"]}
        )
        assert response.status_code == 401, response.text


@pytest.mark.parametrize(
    "seconds,state",
    [
        (0, "healthy"),
        (179, "healthy"),
        (180, "stale"),
        (899, "stale"),
        (900, "offline"),
    ],
)
def test_server_clock_boundaries_and_replay_never_refreshes(
    client, admin, seconds, state
):
    _, result, _ = enroll(client, admin)
    assert read(client, admin, result, NOW)["status"] == "offline"
    first = beat(client, result)
    later = beat(client, result, now=NOW + timedelta(seconds=seconds))
    assert later["lastSeenAt"] == first["lastSeenAt"]
    assert later["status"] == state
    assert later["lastSequence"] == 1


def test_monotonic_jumps_stale_conflicting_body_and_incompatible(client, admin):
    _, result, _ = enroll(client, admin, protocol=2)
    assert read(client, admin, result, NOW)["status"] == "incompatible"
    assert beat(client, result, sequence=42)["status"] == "healthy"
    for sequence, version in ((1, "0.1.0"), (42, "0.2.0")):
        with pytest.raises(service.CollectorError) as error:
            beat(client, result, sequence=sequence, collectorVersion=version)
        assert error.value.code == "COLLECTOR_SEQUENCE_CONFLICT"
    assert (
        beat(client, result, sequence=43, protocolVersion=2)["status"] == "incompatible"
    )


def test_wrong_host_and_collector_never_change_state(client, admin):
    _, result, _ = enroll(client, admin)
    _, other, _ = enroll(client, admin, host="host-other")
    with pytest.raises(service.CollectorError) as error:
        beat(client, result, hostIdentity="host-other")
    assert error.value.status_code == 403
    with (
        client.app.state.session_factory() as session,
        session.begin(),
        pytest.raises(service.CollectorError) as error,
    ):
        service.heartbeat(
            session,
            other["collectorId"],
            result["credential"],
            facts(),
            request_id="test",
            now=NOW,
        )
    assert error.value.status_code == 403
    assert read(client, admin, result, NOW)["lastSequence"] == 0


def test_expiry_wrong_host_and_replaced_enrollment(client, admin):
    first = enrollment(client, admin)
    second = enrollment(client, admin)
    raw = {
        "schemaVersion": "collector-enroll-v1",
        "enrollmentToken": first["enrollmentToken"],
        "hostIdentity": HOST,
        "collectorVersion": "0.1.0",
        "protocolVersion": 1,
        "capabilities": ["heartbeat"],
    }
    for token, host, now, code in (
        (first["enrollmentToken"], HOST, NOW, "COLLECTOR_ENROLLMENT_INVALID"),
        (
            second["enrollmentToken"],
            HOST,
            NOW + timedelta(minutes=15),
            "COLLECTOR_ENROLLMENT_INVALID",
        ),
        (
            second["enrollmentToken"],
            "another-host",
            NOW,
            "COLLECTOR_HOST_SCOPE_MISMATCH",
        ),
    ):
        body = EnrollBody.model_validate(
            {**raw, "enrollmentToken": token, "hostIdentity": host}
        )
        with (
            client.app.state.session_factory() as session,
            pytest.raises(service.CollectorError) as error,
        ):
            with session.begin():
                service.enroll(session, body, request_id="test", now=now)
        assert error.value.code == code


def test_revoke_reenroll_never_resurrects_any_old_credential(client, admin):
    _, result, _ = enroll(client, admin)
    beat(client, result, sequence=99)
    generic_token = "prior-generic-api-token"
    with client.app.state.session_factory() as session, session.begin():
        collector = session.get(Collector, result["collectorId"])
        old_identity_id = collector.service_identity_id
        session.add(
            ApiToken(
                id=str(uuid4()),
                service_identity_id=old_identity_id,
                token_hash=hash_service_token(generic_token),
                scopes=["policy:read"],
            )
        )
        revoked = service.revoke(
            session, admin, collector.id, request_id="test", now=NOW
        )
    assert revoked["status"] == "revoked"
    with pytest.raises(service.CollectorError) as error:
        beat(client, result, sequence=100)
    assert error.value.status_code == 401
    _, replacement, _ = enroll(client, admin)
    assert replacement["collectorId"] == result["collectorId"]
    assert replacement["credential"] != result["credential"]
    with client.app.state.session_factory() as session:
        assert session.get(ServiceIdentity, old_identity_id).disabled_at is not None
        assert (
            session.get(Collector, result["collectorId"]).service_identity_id
            != old_identity_id
        )
    with pytest.raises(service.CollectorError):
        beat(client, result, sequence=101)
    assert beat(client, replacement)["lastSequence"] == 1
    response = client.get(
        "/api/v1/policies", headers={"Authorization": "Bearer " + generic_token}
    )
    assert response.status_code == 401


@pytest.mark.parametrize(
    "role,read_allowed,write_allowed",
    [
        ("viewer", False, False),
        ("developer", False, False),
        ("security_analyst", True, False),
        ("project_owner", True, False),
        ("administrator", True, True),
    ],
)
def test_human_permissions_and_tenant_scope(
    client, admin, role, read_allowed, write_allowed
):
    _, result, _ = enroll(client, admin)
    actor = Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=admin.organisation_id,
        role=role,
    )
    client.app.dependency_overrides[human_actor] = lambda: actor
    response = client.get("/api/v1/collectors")
    assert response.status_code == (200 if read_allowed else 403)
    filtered = client.get("/api/v1/collectors", params={"hostIdentity": HOST})
    assert filtered.status_code == (200 if read_allowed else 403)
    if read_allowed:
        assert [item["collectorId"] for item in filtered.json()["items"]] == [
            result["collectorId"]
        ]
        assert (
            client.get(
                "/api/v1/collectors", params={"hostIdentity": HOST + "-suffix"}
            ).json()["items"]
            == []
        )
    created = client.post(
        "/api/v1/collectors/enrollments",
        json={
            "schemaVersion": "collector-enrollment-request-v1",
            "hostIdentity": "other-host",
            "displayName": "Other host",
        },
    )
    assert created.status_code == (201 if write_allowed else 403)
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        actor_type="user",
        actor_id=admin.actor_id,
        organisation_id=str(uuid4()),
        role="administrator",
    )
    assert client.get("/api/v1/collectors/" + result["collectorId"]).status_code == 404
    assert client.get("/api/v1/collectors").json()["items"] == []
    assert (
        client.get("/api/v1/collectors", params={"hostIdentity": HOST}).json()["items"]
        == []
    )


def test_http_contract_bounds_and_namespace_isolation(client, admin):
    invitation = client.post(
        "/api/v1/collectors/enrollments",
        json={
            "schemaVersion": "collector-enrollment-request-v1",
            "hostIdentity": HOST,
            "displayName": "Host",
        },
    )
    assert invitation.status_code == 201
    response = client.post(
        "/api/v1/collectors/enroll",
        json={
            "schemaVersion": "collector-enroll-v1",
            "enrollmentToken": invitation.json()["enrollmentToken"],
            "hostIdentity": HOST,
            "collectorVersion": "0.1.0.dev0",
            "protocolVersion": 1,
            "capabilities": ["heartbeat"],
        },
    )
    assert response.status_code == 201, response.text
    result = response.json()
    path = f"/api/v1/collectors/{result['collectorId']}/heartbeat"
    headers = {"Authorization": "Bearer " + result["credential"]}
    assert client.post(path, json=facts().model_dump()).status_code == 401
    heartbeat = client.post(path, json=facts().model_dump(), headers=headers)
    assert heartbeat.status_code == 200, heartbeat.text
    assert heartbeat.json()["status"] == "healthy"
    assert heartbeat.headers["cache-control"] == "no-store"
    listed = client.get("/api/v1/collectors").json()
    assert all(item["assessedAt"] == listed["assessedAt"] for item in listed["items"])
    assert "credential" not in json.dumps(listed)
    for query in (
        "hostIdentity=",
        "hostIdentity=host%0A",
        "hostIdentity=one&hostIdentity=two",
    ):
        assert client.get(f"/api/v1/collectors?{query}").status_code == 400
    for changes in (
        {"sequence": True},
        {"sequence": 0},
        {"sequence": 9007199254740992},
        {"capabilities": ["inventory"]},
        {"environment": {"SECRET": "never-export"}},
        {"protocolVersion": True},
    ):
        assert (
            client.post(
                path, json={**facts(2).model_dump(), **changes}, headers=headers
            ).status_code
            == 400
        )
    malformed = client.post(
        path,
        content='{"sequence":1,"sequence":2}',
        headers={**headers, "Content-Type": "application/json"},
    )
    assert malformed.status_code == 400
    oversized = client.post(
        path,
        content=b"x" * 8193,
        headers={**headers, "Content-Type": "application/json"},
    )
    assert oversized.status_code == 400
    for query in (
        "limit=101",
        "offset=100001",
        "offset=-1",
        "limit=1&limit=2",
        "unexpected=yes",
    ):
        assert client.get("/api/v1/collectors?" + query).status_code == 400
    revoked = client.post(
        f"/api/v1/collectors/{result['collectorId']}/revoke",
        json={"schemaVersion": "collector-revoke-v1"},
    )
    assert revoked.status_code == 200
    assert (
        client.post(path, json=facts(2).model_dump(), headers=headers).status_code
        == 401
    )


def test_0030_migration_parity_history_guard_and_empty_downgrade(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'collectors.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0029")
    command.upgrade(config, "head")
    engine = build_engine(url)
    inspector = inspect(engine)
    for name in ("collectors", "collector_enrollments", "collector_credentials"):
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
    from repocheck_api.db import build_session_factory

    sessions = build_session_factory(engine)
    org = str(uuid4())
    actor = Actor(
        actor_type="user",
        actor_id=str(uuid4()),
        organisation_id=org,
        role="administrator",
    )
    with sessions() as session, session.begin():
        session.add(Organisation(id=org, slug="migration-collector", name="Migration"))
        session.flush()
        service.create_enrollment(
            session,
            actor,
            EnrollmentBody(
                schemaVersion="collector-enrollment-request-v1",
                displayName="Host",
                hostIdentity=HOST,
            ),
            request_id="test",
            now=NOW,
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261107_0029")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(delete(CollectorEnrollment))
    engine.dispose()
    command.downgrade(config, "20261107_0029")
    engine = build_engine(url)
    assert "collectors" not in inspect(engine).get_table_names()
    engine.dispose()
