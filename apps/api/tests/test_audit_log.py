from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity import admin_router
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, Organisation
from sqlalchemy import event, func, select
from test_identity import ADMIN_HEADERS

ENDPOINT = "/api/v1/admin/audit-events"
NOW = datetime(2026, 10, 24, 12, tzinfo=UTC)
AS_OF = "2026-10-24T12:00:00.000000Z"
SENTINEL = "dummy_private_payload_must_never_reach_audit_browser"


def uid(number: int) -> str:
    return f"0199e5a0-0000-7000-8000-{number:012d}"


def seed(client: TestClient) -> tuple[str, str]:
    assert isinstance(client.app, FastAPI)
    me = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    org, actor = me["organisation_id"], me["actor_id"]
    with client.app.state.session_factory() as session, session.begin():
        session.add(Organisation(id=uid(900), slug="audit-foreign", name="Other"))
        session.flush()
        for number in range(1, 6):
            session.add(
                AuditEvent(
                    id=uid(number),
                    organisation_id=org,
                    actor_type="user",
                    actor_id=actor if number < 5 else uid(800),
                    action="release.evaluated"
                    if number < 5
                    else "service_identity.rotated",
                    target_type="release_evaluation",
                    target_id=uid(700),
                    request_id=uid(600),
                    payload={"nested": {"token": SENTINEL}, "note": SENTINEL * 100},
                    occurred_at=NOW - timedelta(hours=1 if number >= 3 else 2),
                )
            )
        session.add(
            AuditEvent(
                id=uid(100),
                organisation_id=uid(900),
                actor_type="user",
                actor_id=actor,
                action="release.evaluated",
                target_type="release_evaluation",
                target_id=uid(700),
                request_id=uid(600),
                payload={"token": SENTINEL},
                occurred_at=NOW,
            )
        )
    return org, actor


def read(client: TestClient, **params: str):
    return client.get(ENDPOINT, headers=ADMIN_HEADERS, params={"asOf": AS_OF, **params})


def test_projection_is_metadata_only_and_query_never_loads_payload(client: TestClient):
    seed(client)
    assert isinstance(client.app, FastAPI)
    sql: list[str] = []

    def capture(
        _connection: Any,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _many: bool,
    ):
        if "from audit_events" in statement.lower():
            sql.append(statement.lower())

    engine = client.app.state.engine
    event.listen(engine, "before_cursor_execute", capture)
    try:
        response = read(client)
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schemaVersion"] == "audit-log-v1" and body["assessedAt"] == AS_OF
    assert len(body["items"]) == 5 and body["nextCursor"] is None
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"]
    assert SENTINEL not in response.text and '"payload"' not in response.text
    assert set(body["items"][0]) == {
        "eventId",
        "occurredAt",
        "actorType",
        "actorId",
        "action",
        "targetType",
        "targetId",
        "requestId",
    }
    assert sql and all("audit_events.payload" not in statement for statement in sql)
    assert uid(100) not in {item["eventId"] for item in body["items"]}


def test_cursor_orders_ties_and_binds_tenant_filters_limit_and_assessment(
    client: TestClient,
):
    org, actor_id = seed(client)
    first = read(client, limit="2").json()
    assert [item["eventId"] for item in first["items"]] == [uid(5), uid(4)]
    cursor = first["nextCursor"]
    second = read(client, limit="2", cursor=cursor).json()
    assert [item["eventId"] for item in second["items"]] == [uid(3), uid(2)]
    third = read(client, limit="2", cursor=second["nextCursor"]).json()
    assert [item["eventId"] for item in third["items"]] == [uid(1)]
    assert third["nextCursor"] is None
    for change in [
        {"limit": "3"},
        {"action": "release.evaluated"},
        {"actorId": actor_id},
        {"targetId": uid(700)},
        {"requestId": uid(600)},
        {"since": "2026-10-24T00:00:00Z"},
        {"asOf": "2026-10-24T11:59:59Z"},
    ]:
        response = read(client, **{"limit": "2", "cursor": cursor, **change})
        assert response.status_code == 400, change
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[admin_router.admin_actor] = lambda: Actor(
        "user", actor_id, uid(900), "administrator"
    )
    try:
        assert read(client, limit="2", cursor=cursor).status_code == 400
        own = read(client).json()
        assert [item["eventId"] for item in own["items"]] == [uid(100)]
    finally:
        client.app.dependency_overrides.clear()
    assert org != uid(900)


def test_filters_are_exact_conjunctive_and_timezone_normalised(client: TestClient):
    _, actor_id = seed(client)
    response = read(
        client,
        action="release.evaluated",
        actorId=actor_id,
        targetId=uid(700),
        requestId=uid(600),
        since="2026-10-24T12:00:00+01:00",
    )
    assert response.status_code == 200
    body = response.json()
    assert body["filters"]["since"] == "2026-10-24T11:00:00.000000Z"
    assert [item["eventId"] for item in body["items"]] == [uid(4), uid(3)]
    assert (
        read(client, actorId=uid(800), action="release.evaluated").json()["items"] == []
    )


def test_microsecond_cursor_positions_do_not_skip_or_repeat_rows(client: TestClient):
    assert isinstance(client.app, FastAPI)
    me = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    base = NOW - timedelta(hours=3)
    with client.app.state.session_factory() as session, session.begin():
        for number, microseconds in ((71, 0), (72, 1), (73, 999999)):
            session.add(
                AuditEvent(
                    id=uid(number),
                    organisation_id=me["organisation_id"],
                    actor_type="system",
                    action="audit.precision_probe",
                    target_type="test",
                    payload={},
                    occurred_at=base + timedelta(microseconds=microseconds),
                )
            )
    params = {"limit": "1", "action": "audit.precision_probe"}
    seen: list[str] = []
    times: list[str] = []
    for _ in range(3):
        response = read(client, **params)
        assert response.status_code == 200, response.text
        body = response.json()
        [item] = body["items"]
        seen.append(item["eventId"])
        times.append(item["occurredAt"])
        if body["nextCursor"] is not None:
            params["cursor"] = body["nextCursor"]
    assert seen == [uid(73), uid(72), uid(71)]
    assert times == [
        "2026-10-24T09:00:00.999999Z",
        "2026-10-24T09:00:00.000001Z",
        "2026-10-24T09:00:00.000000Z",
    ]
    assert body["nextCursor"] is None


def test_snapshot_boundary_excludes_newer_occurrences_and_reads_do_not_write(
    client: TestClient,
):
    org, _ = seed(client)
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session, session.begin():
        session.add(
            AuditEvent(
                id=uid(50),
                organisation_id=org,
                actor_type="system",
                action="exception.expired",
                target_type="exception",
                target_id=uid(700),
                payload={},
                occurred_at=NOW + timedelta(seconds=1),
            )
        )
    with client.app.state.session_factory() as session:
        before = session.scalar(select(func.count()).select_from(AuditEvent))
    assert uid(50) not in [item["eventId"] for item in read(client).json()["items"]]
    later = read(client, asOf="2026-10-24T12:00:01Z").json()
    assert later["items"][0]["eventId"] == uid(50)
    with client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(AuditEvent)) == before


@pytest.mark.parametrize(
    "query",
    [
        "limit=0",
        "limit=101",
        "limit=01",
        "limit=1.0",
        "limit=-1",
        "limit=",
        "extra=1",
        "actorId=not-a-uuid",
        "targetId=not-a-uuid",
        "requestId=not-a-uuid",
        "action=",
        "action=Bad%20label",
        "action=" + "a" * 121,
        "cursor=bad",
        "cursor=",
        "asOf=9999-01-01T00:00:00Z",
        "since=2026-10-25T00:00:00Z",
        "since=2026-02-30T00:00:00Z",
        "since=2026-10-24",
        "since=2026-10-24T00:00:00",
        "asOf=2026-10-24T00:00:00Z&asOf=2026-10-24T00:00:00Z",
        "action=a&action=b",
    ],
)
def test_invalid_queries_fail_closed_without_reflecting_input(
    client: TestClient, query: str
):
    response = client.get(
        f"{ENDPOINT}?asOf={AS_OF}&{query}"
        if not query.startswith("asOf=")
        else f"{ENDPOINT}?{query}",
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 400, response.text
    body = response.json()
    assert body["error"]["code"] == "ACCESS_INVALID_REQUEST"
    assert body["error"]["details"] == {}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("kind", "role"),
    [
        ("user", "viewer"),
        ("user", "developer"),
        ("user", "security_analyst"),
        ("user", "project_owner"),
        ("service", "administrator"),
        ("agent", "administrator"),
    ],
)
def test_non_admins_are_denied_even_past_the_dependency(
    client: TestClient, kind: str, role: str
):
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[admin_router.admin_actor] = lambda: Actor(
        kind,
        uid(800),
        uid(900),
        role,
        scopes=("findings:read", "policy:read", "agent:read"),
    )
    try:
        response = client.get(ENDPOINT)
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "ACCESS_DENIED"
    finally:
        client.app.dependency_overrides.clear()


def test_real_authentication_method_guards_and_openapi(client: TestClient):
    assert client.get(ENDPOINT).status_code == 401
    created = client.post(
        "/api/v1/admin/access/identities",
        headers=ADMIN_HEADERS,
        json={
            "schemaVersion": "service-identity-create-v1",
            "name": "audit-denied",
            "kind": "integration",
            "scopes": ["findings:read", "policy:read"],
            "lifetimeDays": 1,
        },
    )
    token = created.json()["token"]
    response = client.get(ENDPOINT, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403 and token not in response.text
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = client.request(method, ENDPOINT, headers=ADMIN_HEADERS)
        assert response.status_code == 405
        assert response.json()["error"]["code"] == "ACCESS_METHOD_NOT_ALLOWED"
    schema = client.get("/openapi.json").json()["paths"][ENDPOINT]["get"]
    assert {item["name"] for item in schema["parameters"] if item["in"] == "query"} == {
        "action",
        "actorId",
        "targetId",
        "requestId",
        "since",
        "asOf",
        "limit",
        "cursor",
    }
    assert schema["responses"]["200"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("AuditPageResponse")


def test_legacy_metadata_is_safely_projected_without_arbitrary_text(client: TestClient):
    org, _ = seed(client)
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session, session.begin():
        session.add(
            AuditEvent(
                id=uid(60),
                organisation_id=org,
                actor_type="Bad secret",
                actor_id="legacy-private-reference",
                action="Bad private action",
                target_type="<script>",
                target_id="legacy-private-target",
                request_id=SENTINEL,
                payload={},
                occurred_at=NOW,
            )
        )
    response = read(client)
    assert response.status_code == 200
    first = response.json()["items"][0]
    assert first["actorType"] == first["action"] == first["targetType"] == "unknown"
    assert first["actorId"] is first["targetId"] is first["requestId"] is None
    for hidden in ("legacy-private", "Bad private", "<script>", SENTINEL):
        assert hidden not in response.text
