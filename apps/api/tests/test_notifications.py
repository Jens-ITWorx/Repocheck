from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    AuditEvent,
    CommitStatusDelivery,
    ExceptionExpiryNotice,
    FindingException,
    FindingWorkEvent,
    FindingWorkItem,
    NotificationOutbox,
    Organisation,
    OrganisationMembership,
    Scan,
    User,
    new_id,
)
from repocheck_api.notifications import service
from repocheck_api.notifications.service import (
    MAX_ATTEMPTS,
    Draft,
    build_request,
    deliver_notifications,
    enqueue,
    produce_assignments,
    produce_exception_expiry,
    produce_exception_reviews,
    produce_failed_scans,
    produce_failed_status_deliveries,
    produce_overdue_work,
)
from repocheck_api.settings import Settings
from sqlalchemy import CheckConstraint, func, inspect, select, update
from sqlalchemy.orm import Session, sessionmaker
from test_finding_work import _member
from test_identity import ADMIN_HEADERS
from test_risk_service import _create_finding

URL = "https://hooks.example/notify/secret-path-1234"
NTFY = "https://ntfy.example/repocheck-alerts-7f3a"
TOKEN = "notify-token-for-tests-only-0001"
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def _configured(base: Settings, **changes: object) -> Settings:
    values: dict[str, object] = {
        "notify_url": URL,
        "notify_token": SecretStr(TOKEN),
        "public_origin": "https://repocheck.example",
    }
    values.update(changes)
    return replace(base, **values)  # type: ignore[arg-type]


@pytest.fixture
def sessions(client: TestClient) -> sessionmaker[Session]:
    assert isinstance(client.app, FastAPI)
    return client.app.state.session_factory


def _count(sessions: sessionmaker[Session]) -> int:
    with sessions() as session:
        return session.scalar(select(func.count()).select_from(NotificationOutbox)) or 0


def _rows(sessions: sessionmaker[Session]) -> list[NotificationOutbox]:
    with sessions() as session:
        return list(
            session.scalars(
                select(NotificationOutbox).order_by(NotificationOutbox.created_at)
            )
        )


# --- Settings ---------------------------------------------------------------


def test_settings_accept_one_channel_and_refuse_unsafe_urls() -> None:
    assert not Settings().notifications_configured
    assert Settings(notify_url=URL).notifications_configured
    assert Settings(notify_url=NTFY, notify_format="ntfy").notify_format == "ntfy"
    # http is a development or loopback convenience only.
    assert Settings(notify_url="http://ntfy.lan/topic", notify_format="ntfy")
    assert Settings(environment="production", notify_url="http://127.0.0.1:8080/x")
    for environment, url, notify_format in (
        ("production", "http://ntfy.lan/topic", "ntfy"),
        ("development", "ftp://hooks.example/x", "json"),
        ("development", "https://user:pass@hooks.example/x", "json"),
        ("development", "https://hooks.example/x?token=1", "json"),
        ("development", "https://hooks.example/x#frag", "json"),
        ("development", "https:///nohost", "json"),
        ("development", "https://ntfy.example/", "ntfy"),
        ("development", "https://ntfy.example/a/b", "ntfy"),
        ("development", "https://ntfy.example/bad topic", "ntfy"),
    ):
        with pytest.raises(ValueError) as caught:
            Settings(
                environment=environment, notify_url=url, notify_format=notify_format
            )
        assert url not in str(caught.value)
    with pytest.raises(ValueError):
        Settings(notify_format="slack")
    configured = Settings(notify_url=URL, notify_token=SecretStr(TOKEN))
    assert URL not in repr(configured) and TOKEN not in repr(configured)


def test_settings_read_channel_from_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    token_file = tmp_path / "notify-token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    monkeypatch.setenv("REPOCHECK_NOTIFY_URL", NTFY)
    monkeypatch.setenv("REPOCHECK_NOTIFY_FORMAT", "ntfy")
    monkeypatch.setenv("REPOCHECK_NOTIFY_TOKEN_FILE", str(token_file))
    settings = Settings.from_env()
    assert settings.notify_url == NTFY and settings.notify_format == "ntfy"
    assert settings.notify_token is not None
    assert settings.notify_token.get_secret_value() == TOKEN
    monkeypatch.setenv("REPOCHECK_NOTIFY_TOKEN_FILE", "relative/token")
    with pytest.raises(ValueError, match="REPOCHECK_NOTIFY_TOKEN_FILE"):
        Settings.from_env()
    monkeypatch.delenv("REPOCHECK_NOTIFY_TOKEN_FILE")
    monkeypatch.setenv("REPOCHECK_NOTIFY_FORMAT", "teams")
    with pytest.raises(ValueError):
        Settings.from_env()
    for name in (
        "REPOCHECK_NOTIFY_URL",
        "REPOCHECK_NOTIFY_FORMAT",
        "REPOCHECK_NOTIFY_TOKEN_FILE",
    ):
        monkeypatch.setenv(name, "")
    unset = Settings.from_env()
    assert unset.notify_url is None and unset.notify_format == "json"
    assert unset.notify_token is None


# --- Outbox and producers ---------------------------------------------------


def test_enqueue_is_idempotent_per_organisation_and_key(sessions) -> None:
    with sessions() as session, session.begin():
        org, _ = _create_finding(session)
        other, _ = _create_finding(session)
        draft = Draft(org, "test", "test:key", "Title", "Body\x00 with\ncontrol", None)
        first = enqueue(session, draft, now=NOW)
        assert first is not None and first.body == "Body with control"
        assert enqueue(session, draft, now=NOW) is None
        assert enqueue(session, replace(draft, organisation_id=other), now=NOW)
    assert _count(sessions) == 2


def _work_item(session: Session, org: str, finding: str, **changes: object) -> None:
    values: dict[str, object] = {
        "organisation_id": org,
        "finding_id": finding,
        "status": "triaged",
        "assignee_user_id": None,
        "due_on": NOW.date() - timedelta(days=1),
        "version": 1,
        "updated_at": NOW,
    }
    values.update(changes)
    session.add(FindingWorkItem(**values))


def test_overdue_work_is_announced_once_per_due_date(sessions) -> None:
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        _work_item(session, org, finding)
        _, old = _create_finding(session, organisation_id=org)
        _work_item(session, org, old, due_on=date(2026, 11, 1))
        _, closed = _create_finding(session, organisation_id=org)
        _work_item(session, org, closed, status="closed")
        _, future = _create_finding(session, organisation_id=org)
        _work_item(session, org, future, due_on=NOW.date())
        demo, demo_finding = _create_finding(session, mode="demo")
        _work_item(session, demo, demo_finding)
    for expected in (1, 0):
        with sessions() as session, session.begin():
            assert produce_overdue_work(session, now=NOW) == expected
    [row] = _rows(sessions)
    assert row.kind == "work_overdue" and row.organisation_id == org
    assert row.dedupe_key == f"work_overdue:{finding}:2026-12-08"
    assert row.target_path == f"/findings/{finding}"
    assert (
        row.body
        == f"Finding {finding[:8]} (CRITICAL) was due on 2026-12-08 and is still open."
    )
    # A new plan date is a new event.
    with sessions() as session, session.begin():
        session.execute(
            update(FindingWorkItem)
            .where(FindingWorkItem.finding_id == finding)
            .values(due_on=date(2026, 12, 7))
        )
    with sessions() as session, session.begin():
        assert produce_overdue_work(session, now=NOW) == 1


def test_producers_are_capped_per_pass(sessions) -> None:
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        _work_item(session, org, finding)
        for _ in range(3):
            _, extra = _create_finding(session, organisation_id=org)
            _work_item(session, org, extra)
    with sessions() as session, session.begin():
        assert produce_overdue_work(session, now=NOW, limit=2) == 2
    with sessions() as session, session.begin():
        assert produce_overdue_work(session, now=NOW, limit=2) == 2
    with sessions() as session, session.begin():
        assert produce_overdue_work(session, now=NOW, limit=2) == 0


def _assignment(
    session: Session,
    org: str,
    finding: str,
    assignee: str | None,
    at: datetime,
    sequence: int,
) -> str:
    event_id = new_id()
    session.add(
        FindingWorkEvent(
            id=event_id,
            organisation_id=org,
            finding_id=finding,
            sequence=sequence,
            kind="assigned",
            actor_type="user",
            actor_id=new_id(),
            previous={"status": "untriaged", "assigneeUserId": None, "dueOn": None},
            current={"status": "triaged", "assigneeUserId": assignee, "dueOn": None},
            audit_event_id=new_id(),
            occurred_at=at,
        )
    )
    return event_id


def test_assignments_name_the_new_owner_once_per_event(sessions) -> None:
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        owner = _member(session, org, "developer")
        session.execute(
            update(User).where(User.id == owner).values(display_name="Ada\nLovelace")
        )
        event = _assignment(session, org, finding, owner, NOW - timedelta(hours=1), 1)
        _assignment(session, org, finding, owner, NOW - timedelta(days=3), 2)
        _assignment(session, org, finding, None, NOW, 3)
    for expected in (1, 0):
        with sessions() as session, session.begin():
            assert produce_assignments(session, now=NOW) == expected
    [row] = _rows(sessions)
    assert row.dedupe_key == f"work_assigned:{event}"
    assert row.body == f"Finding {finding[:8]} (CRITICAL) was assigned to Ada Lovelace."


def _exception(session: Session, org: str, finding: str, **changes: object) -> str:
    user = new_id()
    values: dict[str, object] = {
        "id": new_id(),
        "organisation_id": org,
        "finding_id": finding,
        "kind": "accepted_risk",
        "status": "requested",
        "justification": "Private justification text that must not be sent",
        "compensating_controls": "Private controls",
        "evidence_ids": [],
        "owner_user_id": user,
        "requested_by_user_id": user,
        "requested_at": NOW - timedelta(hours=2),
        "expires_at": NOW + timedelta(days=30),
        "version": 1,
    }
    values.update(changes)
    session.add(FindingException(**values))
    return str(values["id"])


def test_exception_reviews_and_expiry_are_keyed_per_state(sessions) -> None:
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        waiting = _exception(session, org, finding)
        _exception(session, org, finding, requested_at=NOW - timedelta(days=5))
        active = _exception(
            session,
            org,
            finding,
            status="active",
            decided_by_user_id=new_id(),
            decided_at=NOW - timedelta(days=20),
            expires_at=NOW + timedelta(days=3),
        )
        for kind in ("expiring", "expired"):
            session.add(
                ExceptionExpiryNotice(
                    organisation_id=org,
                    exception_id=active,
                    kind=kind,
                    expires_at=NOW + timedelta(days=3),
                    audit_event_id=new_id(),
                    recorded_at=NOW - timedelta(minutes=5),
                )
            )
    for expected in (1, 0):
        with sessions() as session, session.begin():
            assert produce_exception_reviews(session, now=NOW) == expected
    for expected in (2, 0):
        with sessions() as session, session.begin():
            assert produce_exception_expiry(session, now=NOW) == expected
    rows = {row.dedupe_key: row for row in _rows(sessions)}
    assert set(rows) == {
        f"exception_review:{waiting}",
        f"exception_expiring:{active}",
        f"exception_expired:{active}",
    }
    assert rows[f"exception_expiring:{active}"].body.endswith("expires on 2026-12-12.")
    assert rows[f"exception_review:{waiting}"].target_path == (
        f"/findings/{finding}/exceptions/{waiting}"
    )
    assert all("Private" not in row.body for row in rows.values())


def _scan(session: Session, org: str, **changes: object) -> str:
    values: dict[str, object] = {
        "id": new_id(),
        "organisation_id": org,
        "evidence_id": new_id(),
        "source_identity": "ci:untrusted <script>",
        "source_kind": "ci",
        "scanner_version": "trivy 0.0.0",
        "report_format": "trivy-json",
        "report_digest": "sha256:" + "a" * 64,
        "report_size_bytes": 10,
        "retained_report_digest": "sha256:" + "a" * 64,
        "retained_report_size_bytes": 10,
        "target_type": "repository",
        "target_identity": "https://user:pw@git.example/private",
        "scope_fingerprint": "b" * 64,
        "scope_fingerprint_version": "v1",
        "request_digest": "c" * 64,
        "request_digest_version": "v1",
        "status": "failed",
        "error_code": "SCAN_ADAPTER_MALFORMED_REPORT",
        "safe_error_summary": "The scanner report is malformed.",
        "completed_at": NOW - timedelta(hours=1),
        "created_at": NOW - timedelta(hours=1),
    }
    values.update(changes)
    session.add(Scan(**values))
    return str(values["id"])


def test_failed_scans_and_status_deliveries_are_announced_once(sessions) -> None:
    with sessions() as session, session.begin():
        org, _ = _create_finding(session)
        failed = _scan(session, org)
        _scan(session, org, status="completed", error_code=None)
        _scan(session, org, completed_at=NOW - timedelta(days=4))
        _scan(session, org, error_code="weird text; rm -rf")
        check = new_id()
        delivery = new_id()
        session.add(
            CommitStatusDelivery(
                id=delivery,
                organisation_id=org,
                check_id=check,
                commit_sha="a" * 40,
                state="failure",
                description="Blocked",
                target_path=f"/checks/{check}",
                status="failed",
                attempts=8,
                next_attempt_at=NOW,
                last_error="http_401",
                created_at=NOW - timedelta(hours=3),
            )
        )
    for expected in (2, 0):
        with sessions() as session, session.begin():
            assert produce_failed_scans(session, now=NOW) == expected
    for expected in (1, 0):
        with sessions() as session, session.begin():
            assert produce_failed_status_deliveries(session, now=NOW) == expected
    rows = {row.dedupe_key: row for row in _rows(sessions)}
    scan_row = rows[f"scan_failed:{failed}"]
    assert scan_row.body == f"Scan {failed[:8]} failed (SCAN_ADAPTER_MALFORMED_REPORT)."
    assert scan_row.target_path == f"/scans/{failed}"
    assert rows[f"status_delivery_failed:{delivery}"].body.endswith(
        "could not be delivered to Gitea (http_401)."
    )
    text = json.dumps([row.body for row in rows.values()])
    assert "rm -rf" not in text and "git.example" not in text and "script" not in text


# --- Sender -----------------------------------------------------------------


def _queue(sessions: sessionmaker[Session], key: str = "test:1") -> str:
    with sessions() as session, session.begin():
        org = session.scalar(select(Organisation.id).limit(1))
        assert org is not None
        row = enqueue(
            session,
            Draft(org, "test", key, "Title", "Body", "/findings/x"),
            now=NOW,
        )
        assert row is not None
        return row.id


def test_sender_posts_json_with_bearer_token_and_marks_delivered(
    client: TestClient, sessions
) -> None:
    row_id = _queue(sessions)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    settings = _configured(client.app.state.settings)  # type: ignore[attr-defined]
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        assert (
            deliver_notifications(sessions, settings=settings, now=NOW, client=http)
            == 1
        )
        assert (
            deliver_notifications(sessions, settings=settings, now=NOW, client=http)
            == 0
        )
    [request] = seen
    assert str(request.url) == URL
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    body = json.loads(request.content)
    assert body["schemaVersion"] == "repocheck-notification-v1"
    assert (
        body["id"] == row_id and body["link"] == "https://repocheck.example/findings/x"
    )
    assert TOKEN not in request.content.decode()
    [row] = _rows(sessions)
    assert (row.status, row.attempts, row.last_status_code) == ("delivered", 1, 204)
    assert row.delivered_at is not None


def test_ntfy_publishes_to_the_server_root_with_the_topic(client: TestClient) -> None:
    settings = _configured(
        client.app.state.settings,  # type: ignore[attr-defined]
        notify_url=NTFY,
        notify_format="ntfy",
    )
    row = NotificationOutbox(
        id=new_id(),
        organisation_id=new_id(),
        kind="scan_failed",
        dedupe_key="k",
        title="Scan processing failed",
        body="Scan 1234 failed.",
        target_path="/scans/1234",
        status="queued",
        attempts=0,
        next_attempt_at=NOW,
        created_at=NOW,
    )
    url, body = build_request(settings, row)
    assert url == "https://ntfy.example/"
    assert body == {
        "topic": "repocheck-alerts-7f3a",
        "title": "Scan processing failed",
        "message": "Scan 1234 failed.",
        "priority": 4,
        "tags": ["x"],
        "click": "https://repocheck.example/scans/1234",
    }
    no_origin = replace(settings, public_origin=None)
    assert "click" not in build_request(no_origin, row)[1]


def test_sender_retries_with_backoff_then_fails_closed(
    client: TestClient, sessions
) -> None:
    _queue(sessions)
    settings = _configured(client.app.state.settings)  # type: ignore[attr-defined]
    responses = iter([503, 0, *([500] * MAX_ATTEMPTS)])

    def handler(request: httpx.Request) -> httpx.Response:
        code = next(responses)
        if code == 0:
            raise httpx.ConnectError(
                "connection refused to secret host", request=request
            )
        return httpx.Response(code)

    now = NOW
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        assert (
            deliver_notifications(sessions, settings=settings, now=now, client=http)
            == 1
        )
        [row] = _rows(sessions)
        assert (row.status, row.attempts, row.last_status_code) == ("queued", 1, 503)
        assert service._utc(row.next_attempt_at) == now + timedelta(seconds=30)
        # Not due yet: nothing is sent.
        assert (
            deliver_notifications(sessions, settings=settings, now=now, client=http)
            == 0
        )
        for attempt in range(2, MAX_ATTEMPTS + 1):
            now += timedelta(hours=2)
            assert (
                deliver_notifications(sessions, settings=settings, now=now, client=http)
                == 1
            )
            [row] = _rows(sessions)
            if attempt == 2:
                assert row.last_status_code is None and row.status == "queued"
    [row] = _rows(sessions)
    assert (row.status, row.attempts) == ("failed", MAX_ATTEMPTS)


def test_sender_stops_on_client_errors_and_when_unconfigured(
    client: TestClient, sessions
) -> None:
    _queue(sessions)
    base = client.app.state.settings  # type: ignore[attr-defined]

    def refuse(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with httpx.Client(transport=httpx.MockTransport(refuse)) as http:
        assert deliver_notifications(sessions, settings=base, now=NOW, client=http) == 0
        assert (
            deliver_notifications(
                sessions, settings=_configured(base), now=NOW, client=http
            )
            == 1
        )
    [row] = _rows(sessions)
    assert (row.status, row.attempts, row.last_status_code) == ("failed", 1, 401)


def test_worker_pass_queues_and_sends_only_when_configured(
    client: TestClient, sessions, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from repocheck_worker import main as worker

    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        _work_item(session, org, finding, due_on=date.today() - timedelta(days=1))
    sent: list[str] = []

    def fake_deliver(sessions_, *, settings, now):
        sent.append(settings.notify_url)
        return 0

    monkeypatch.setattr(worker, "deliver_notifications", fake_deliver)
    base = client.app.state.settings  # type: ignore[attr-defined]
    worker.run_notifications(base, sessions)
    assert _count(sessions) == 0 and sent == []

    def broken(session, *, now):
        raise RuntimeError(URL)

    monkeypatch.setattr(
        worker,
        "NOTIFICATION_PRODUCERS",
        (("broken", broken), *worker.NOTIFICATION_PRODUCERS),
    )
    worker.run_notifications(_configured(base), sessions)
    assert _count(sessions) == 1 and sent == [URL]
    err = capsys.readouterr().err
    assert "broken notifications unavailable" in err and URL not in err


# --- API --------------------------------------------------------------------

PATH = "/api/v1/notifications"
ADMIN = ADMIN_HEADERS
TEST_BODY = {"schemaVersion": "notification-test-request-v1"}


def _as_role(sessions: sessionmaker[Session], role: str) -> None:
    with sessions() as session, session.begin():
        admin = session.scalar(
            select(User.id).where(User.external_subject == "local-admin")
        )
        session.execute(
            update(OrganisationMembership)
            .where(OrganisationMembership.user_id == admin)
            .values(role=role)
        )


def test_api_is_admin_only(client: TestClient, sessions) -> None:
    assert client.get(PATH).status_code == 401
    assert client.post(f"{PATH}/test", json=TEST_BODY).status_code == 401
    _as_role(sessions, "developer")
    for response in (
        client.get(PATH, headers=ADMIN),
        client.post(f"{PATH}/test", headers=ADMIN, json=TEST_BODY),
    ):
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "ACCESS_DENIED"
    assert _count(sessions) == 0


def test_api_lists_recent_rows_and_never_exposes_the_channel(
    client: TestClient, sessions
) -> None:
    assert isinstance(client.app, FastAPI)
    unconfigured = client.get(PATH, headers=ADMIN)
    assert unconfigured.status_code == 200, unconfigured.text
    assert unconfigured.json()["configured"] is False
    refused = client.post(f"{PATH}/test", headers=ADMIN, json=TEST_BODY)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "NOTIFICATIONS_NOT_CONFIGURED"

    client.app.state.settings = _configured(client.app.state.settings)
    created = client.post(f"{PATH}/test", headers=ADMIN, json=TEST_BODY)
    assert created.status_code == 202, created.text
    assert created.headers["cache-control"] == "no-store"
    assert created.json()["created"] is True
    assert created.json()["item"]["kind"] == "test"
    again = client.post(f"{PATH}/test", headers=ADMIN, json=TEST_BODY)
    assert again.json()["created"] is False
    assert (
        again.json()["item"]["notificationId"]
        == created.json()["item"]["notificationId"]
    )
    with sessions() as session:
        audits = session.scalars(
            select(AuditEvent).where(AuditEvent.action == "notification.test_queued")
        ).all()
    assert len(audits) == 1

    for bad in ({}, {**TEST_BODY, "url": URL}):
        response = client.post(f"{PATH}/test", headers=ADMIN, json=bad)
        assert response.status_code == 400
    assert client.get(f"{PATH}?limit=0", headers=ADMIN).status_code == 400
    assert client.get(f"{PATH}?other=1", headers=ADMIN).status_code == 400
    assert client.delete(PATH, headers=ADMIN).status_code == 405

    _queue(sessions, "test:older")
    first = client.get(f"{PATH}?limit=1", headers=ADMIN)
    assert first.status_code == 200, first.text
    page = first.json()
    assert page["configured"] is True and len(page["items"]) == 1
    assert page["nextCursor"]
    second = client.get(
        PATH, headers=ADMIN, params={"limit": 1, "cursor": page["nextCursor"]}
    ).json()
    assert len(second["items"]) == 1 and second["nextCursor"] is None
    assert second["items"][0]["notificationId"] != page["items"][0]["notificationId"]
    for response in (first, created, again):
        assert URL not in response.text and TOKEN not in response.text
        assert "hooks.example" not in response.text
    bad_cursor = client.get(
        PATH, headers=ADMIN, params={"limit": 2, "cursor": page["nextCursor"]}
    )
    assert bad_cursor.status_code == 400


def test_api_scopes_rows_to_the_callers_organisation(
    client: TestClient, sessions
) -> None:
    with sessions() as session, session.begin():
        other = Organisation(
            id=new_id(), slug=f"other-{uuid4().hex[:8]}", name="Other", mode="real"
        )
        session.add(other)
        session.flush()
        enqueue(session, Draft(other.id, "test", "test:other", "T", "B", None), now=NOW)
    listed = client.get(PATH, headers=ADMIN)
    assert listed.status_code == 200 and listed.json()["items"] == []


def _normalise(sql: object) -> str:
    return " ".join(str(sql).replace('"', "").split())


def test_0053_migration_matches_the_model_and_downgrades_cleanly(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'notifications.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    # Head: 0054 widens the kind check for repository-watch assessment failures.
    command.upgrade(config, "head")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["notification_outbox"]
        assert {c["name"] for c in inspector.get_columns(table.name)} == set(
            table.columns.keys()
        )
        assert {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints(table.name)
        } == {
            c.name: _normalise(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {i["name"] for i in inspector.get_indexes(table.name)} >= {
            "ix_notification_outbox_due",
            "ix_notification_outbox_recent",
        }
        assert [
            c["column_names"] for c in inspector.get_unique_constraints(table.name)
        ] == [["organisation_id", "dedupe_key"]]
        command.downgrade(config, "20261208_0052")
        assert table.name not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
