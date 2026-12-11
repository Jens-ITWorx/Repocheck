from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.governance import exceptions as exception_service
from repocheck_api.governance.exceptions import (
    ExceptionRequest,
    FindingExceptionError,
    decide_finding_exception,
    list_finding_exceptions,
    request_finding_exception,
    revoke_finding_exception,
)
from repocheck_api.governance.router import exception_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Finding,
    FindingException,
    FindingExceptionEvent,
    RiskEvaluation,
)
from sqlalchemy import CheckConstraint, inspect, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_evidence_api import ADMIN_HEADERS, create_service
from test_finding_work import _admin_finding, _member
from test_risk_service import _create_finding

NOW = datetime(2026, 10, 24, 12, 0, tzinfo=UTC)
EXPIRES = NOW + timedelta(days=30)


def _error(call) -> FindingExceptionError:
    with pytest.raises(FindingExceptionError) as caught:
        call()
    return caught.value


@pytest.fixture
def subject(client: TestClient):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        org, finding = _create_finding(session)
        requester = _member(session, org, "security_analyst")
        approver = _member(session, org, "administrator")
    return sessions, org, finding, requester, approver


def _request(session: Session, org: str, finding: str, actor: str, **kwargs: Any):
    role = kwargs.pop("role", "security_analyst")
    now = kwargs.pop("now", NOW)
    fields: dict[str, Any] = {
        "kind": "accepted_risk",
        "justification": "Internal-only service; upgrade scheduled.",
        "compensating_controls": "WAF rule 1042 blocks the vector.",
        "expires_at": EXPIRES,
    }
    fields.update(kwargs)
    return request_finding_exception(
        session,
        organisation_id=org,
        finding_id=finding,
        actor_type="user",
        actor_id=actor,
        actor_role=role,
        request=ExceptionRequest(**fields),
        request_id="req-test",
        now=now,
    )


def _decide(
    session,
    org,
    exception_id,
    actor,
    version,
    *,
    approve=True,
    now=NOW,
    role="administrator",
    note=None,
):
    return decide_finding_exception(
        session,
        organisation_id=org,
        exception_id=exception_id,
        actor_type="user",
        actor_id=actor,
        actor_role=role,
        expected_version=version,
        approve=approve,
        note=note,
        request_id="req-test",
        now=now,
    )


def _revoke(
    session,
    org,
    exception_id,
    actor,
    version,
    *,
    note=None,
    now=NOW,
    role="administrator",
):
    return revoke_finding_exception(
        session,
        organisation_id=org,
        exception_id=exception_id,
        actor_type="user",
        actor_id=actor,
        actor_role=role,
        expected_version=version,
        note=note,
        request_id="req-test",
        now=now,
    )


def test_request_then_separate_approval_makes_one_effective_exception(subject):
    sessions, org, finding, requester, approver = subject
    with sessions() as session, session.begin():
        requested = _request(session, org, finding, requester)
        exception_id = cast(str, requested["exceptionId"])
        assert requested["effectiveStatus"] == "requested"
        assert requested["owner"]["userId"] == requester
        # The requester can never decide their own exception, whatever the role.
        for approve in (True, False):
            denied = _error(
                lambda approve=approve: _decide(
                    session,
                    org,
                    exception_id,
                    requester,
                    1,
                    approve=approve,
                    role="security_analyst",
                )
            )
            assert (denied.status_code, denied.code) == (403, "EXCEPTION_SELF_APPROVAL")
        approved = _decide(session, org, exception_id, approver, 1, note="Agreed")
        assert approved["effectiveStatus"] == "active" and approved["version"] == 2
        listed = list_finding_exceptions(
            session, organisation_id=org, finding_id=finding, now=NOW
        )
        assert cast(dict[str, Any], listed["effective"])["exceptionId"] == exception_id
    with sessions() as session:
        events = session.scalars(
            select(FindingExceptionEvent).order_by(FindingExceptionEvent.sequence)
        ).all()
        assert [(e.kind, e.actor_id) for e in events] == [
            ("requested", requester),
            ("approved", approver),
        ]
        audits = {
            a.id: a
            for a in session.scalars(
                select(AuditEvent).where(AuditEvent.target_type == "finding_exception")
            )
        }
        assert [audits[e.audit_event_id].action for e in events] == [
            "exception.requested",
            "exception.approved",
        ]
        # Free text never enters the audit payload.
        assert all(
            "WAF" not in str(a.payload) and "Agreed" not in str(a.payload)
            for a in audits.values()
        )


def test_effective_exception_remains_actionable_outside_the_history_page(
    client: TestClient, subject, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, org, finding, requester, approver = subject
    later = NOW + timedelta(days=1)
    monkeypatch.setattr(exception_service, "LIST_LIMIT", 2)
    monkeypatch.setattr(exception_service, "_now", lambda: later)
    with sessions() as session, session.begin():
        active = _request(session, org, finding, requester)["exceptionId"]
        _decide(session, org, active, approver, 1)
        rejected = []
        for _ in range(3):
            identifier = _request(session, org, finding, requester, now=later)[
                "exceptionId"
            ]
            _decide(session, org, identifier, approver, 1, approve=False, now=later)
            rejected.append(identifier)
        other_org, _ = _create_finding(session)
    first, anchor, third = sorted(rejected, reverse=True)
    read = f"/api/v1/findings/{finding}/exceptions"
    assert isinstance(client.app, FastAPI)
    overrides = client.app.dependency_overrides
    try:
        overrides[exception_actor] = lambda: Actor(
            "user", approver, org, "administrator"
        )
        latest = client.get(read)
        assert latest.status_code == 200, latest.text
        assert latest.headers["cache-control"] == "no-store"
        body = latest.json()
        assert body["effective"]["exceptionId"] == active
        assert body["truncated"] is True
        assert [row["exceptionId"] for row in body["items"]] == [first, anchor]
        older = client.get(read, params={"before": anchor})
        assert older.status_code == 200, older.text
        assert older.json()["effective"]["exceptionId"] == active
        assert older.json()["truncated"] is False
        assert [row["exceptionId"] for row in older.json()["items"]] == [third, active]
        assert client.get(read, params={"before": str(uuid4())}).status_code == 404
        assert client.get(read, params={"before": "-"}).status_code == 400
        assert (
            client.get(read, params=[("before", anchor), ("before", third)]).status_code
            == 400
        )
        overrides[exception_actor] = lambda: Actor(
            "user", approver, other_org, "administrator"
        )
        assert client.get(read, params={"before": anchor}).status_code == 404
        overrides[exception_actor] = lambda: Actor(
            "user", approver, org, "administrator"
        )
        revoked = client.post(
            f"/api/v1/exceptions/{active}/revoke",
            json={
                "schemaVersion": "finding-exception-revoke-v1",
                "expectedVersion": 2,
                "note": "Early closure",
            },
        )
        assert revoked.status_code == 200, revoked.text
        assert revoked.json()["effectiveStatus"] == "revoked"
        assert client.get(read).json()["effective"] is None
    finally:
        overrides.pop(exception_actor, None)


def test_separation_of_duties_is_also_a_storage_invariant(subject):
    sessions, org, finding, requester, _ = subject
    with sessions() as session, session.begin():
        exception_id = cast(
            str, _request(session, org, finding, requester)["exceptionId"]
        )
    with sessions() as session:
        with pytest.raises(IntegrityError):
            with session.begin():
                session.execute(
                    update(FindingException)
                    .where(FindingException.id == exception_id)
                    .values(
                        status="active", decided_by_user_id=requester, decided_at=NOW
                    )
                )


def test_expiry_is_computed_on_read_and_never_reverses(subject):
    sessions, org, finding, requester, approver = subject
    with sessions() as session, session.begin():
        exception_id = cast(
            str, _request(session, org, finding, requester)["exceptionId"]
        )
        _decide(session, org, exception_id, approver, 1)
    later = EXPIRES + timedelta(seconds=1)
    with sessions() as session, session.begin():
        listed = list_finding_exceptions(
            session, organisation_id=org, finding_id=finding, now=later
        )
        assert listed["effective"] is None
        assert (
            cast(list[dict[str, Any]], listed["items"])[0]["status"] == "active"
        )  # stored, no worker ran
        assert (
            cast(list[dict[str, Any]], listed["items"])[0]["effectiveStatus"]
            == "expired"
        )
        for call in (
            lambda: _revoke(
                session, org, exception_id, approver, 2, note="x", now=later
            ),
            lambda: _decide(session, org, exception_id, approver, 2, now=later),
        ):
            assert _error(call).code == "EXCEPTION_EXPIRED"
        # Exactly at the boundary the exception is already ineffective.
        at_boundary = list_finding_exceptions(
            session, organisation_id=org, finding_id=finding, now=EXPIRES
        )
        assert at_boundary["effective"] is None
        # A lapsed request cannot be approved either.
        pending = cast(
            str,
            _request(
                session,
                org,
                finding,
                requester,
                now=later,
                expires_at=later + timedelta(days=1),
            )["exceptionId"],
        )
        lapsed = _error(
            lambda: _decide(
                session, org, pending, approver, 1, now=later + timedelta(days=2)
            )
        )
        assert lapsed.code == "EXCEPTION_EXPIRED"


def test_requests_validate_kind_evidence_expiry_owner_and_roles(subject):
    sessions, org, finding, requester, approver = subject
    with sessions() as session, session.begin():
        other_org, _ = _create_finding(session)
        outsider = _member(session, other_org, "administrator")
        evidence = EvidenceObject(
            organisation_id=org,
            sha256=hashlib.sha256(b"e").hexdigest(),
            object_key=f"evidence/{uuid4()}",
            content_type="application/json",
            size_bytes=1,
            evidence_class="export",
            source_identity="test",
        )
        foreign = EvidenceObject(
            organisation_id=other_org,
            sha256=hashlib.sha256(b"f").hexdigest(),
            object_key=f"evidence/{uuid4()}",
            content_type="application/json",
            size_bytes=1,
            evidence_class="export",
            source_identity="test",
        )
        session.add_all([evidence, foreign])
        session.flush()
        evidence_id, foreign_id = evidence.id, foreign.id

    cases: list[tuple[dict[str, Any], str]] = [
        (
            {"kind": "not_affected", "compensating_controls": None},
            "EXCEPTION_INVALID_REQUEST",
        ),
        (
            {"kind": "false_positive", "vex_justification": "component_not_present"},
            "EXCEPTION_INVALID_REQUEST",
        ),
        ({"compensating_controls": None}, "EXCEPTION_INVALID_REQUEST"),
        ({"compensating_controls": "   "}, "EXCEPTION_INVALID_REQUEST"),
        ({"justification": " "}, "EXCEPTION_INVALID_REQUEST"),
        ({"kind": "wildcard"}, "EXCEPTION_INVALID_REQUEST"),
        ({"expires_at": NOW}, "EXCEPTION_EXPIRY_INVALID"),
        ({"expires_at": NOW + timedelta(days=366)}, "EXCEPTION_EXPIRY_INVALID"),
        ({"review_on": date(2026, 10, 23)}, "EXCEPTION_EXPIRY_INVALID"),
        (
            {"review_on": (EXPIRES + timedelta(days=1)).date()},
            "EXCEPTION_EXPIRY_INVALID",
        ),
        ({"evidence_ids": (foreign_id,)}, "EXCEPTION_EVIDENCE_INVALID"),
        ({"evidence_ids": (str(uuid4()),)}, "EXCEPTION_EVIDENCE_INVALID"),
        ({"evidence_ids": (evidence_id, evidence_id)}, "EXCEPTION_INVALID_REQUEST"),
        ({"owner_user_id": outsider}, "EXCEPTION_OWNER_INVALID"),
    ]
    with sessions() as session, session.begin():
        for kwargs, code in cases:
            error = _error(
                lambda kwargs=kwargs: _request(
                    session, org, finding, requester, **kwargs
                )
            )
            assert error.code == code, kwargs
        for role in ("viewer", "developer", "project_owner", None):
            assert (
                _error(
                    lambda role=role: _request(
                        session, org, finding, requester, role=role
                    )
                ).status_code
                == 403
            )
        assert (
            _error(lambda: _request(session, other_org, finding, requester)).status_code
            == 404
        )
        made = _request(
            session,
            org,
            finding,
            requester,
            kind="not_affected",
            compensating_controls=None,
            vex_justification="vulnerable_code_not_in_execute_path",
            evidence_ids=(evidence_id,),
            owner_user_id=approver,
            review_on=date(2026, 11, 1),
        )
        assert made["evidenceIds"] == [evidence_id]
        assert made["owner"]["userId"] == approver
        # One pending request per Finding.
        assert (
            _error(lambda: _request(session, org, finding, requester)).code
            == "EXCEPTION_PENDING"
        )


def test_renewal_supersedes_and_exceptions_never_touch_finding_or_risk(subject):
    sessions, org, finding, requester, approver = subject
    with sessions() as session:
        row = session.get(Finding, finding)
        assert row is not None
        before = (
            row.state,
            row.operational_state,
            row.metadata_digest,
            row.last_event_sequence,
        )
        risk_before = len(session.scalars(select(RiskEvaluation.id)).all())
    with sessions() as session, session.begin():
        first = cast(str, _request(session, org, finding, requester)["exceptionId"])
        _decide(session, org, first, approver, 1)
        renewal = _request(
            session, org, finding, requester, expires_at=NOW + timedelta(days=90)
        )
        assert renewal["renewsExceptionId"] == first
        _decide(session, org, cast(str, renewal["exceptionId"]), approver, 1)
        listed = list_finding_exceptions(
            session, organisation_id=org, finding_id=finding, now=NOW
        )
        statuses = {
            item["exceptionId"]: item["effectiveStatus"]
            for item in cast(list[dict[str, Any]], listed["items"])
        }
        assert statuses == {first: "revoked", renewal["exceptionId"]: "active"}
        superseded = next(
            i
            for i in cast(list[dict[str, Any]], listed["items"])
            if i["exceptionId"] == first
        )
        assert superseded["history"][-1]["note"].startswith("Superseded by renewal")
    with sessions() as session:
        row = session.get(Finding, finding)
        assert row is not None
        assert (
            row.state,
            row.operational_state,
            row.metadata_digest,
            row.last_event_sequence,
        ) == before
        assert len(session.scalars(select(RiskEvaluation.id)).all()) == risk_before


def test_reject_withdraw_revoke_and_versions(subject):
    sessions, org, finding, requester, approver = subject
    with sessions() as session, session.begin():
        first = cast(str, _request(session, org, finding, requester)["exceptionId"])
        assert (
            _error(lambda: _decide(session, org, first, approver, 2)).code
            == "EXCEPTION_VERSION_CONFLICT"
        )
        rejected = _decide(session, org, first, approver, 1, approve=False)
        assert rejected["effectiveStatus"] == "rejected"
        assert (
            _error(lambda: _revoke(session, org, first, approver, 2, note="x")).code
            == "EXCEPTION_NOT_REVOCABLE"
        )
        # The requester may withdraw their own pending request without a note.
        second = cast(str, _request(session, org, finding, requester)["exceptionId"])
        withdrawn = _revoke(session, org, second, requester, 1, role="security_analyst")
        assert withdrawn["effectiveStatus"] == "revoked"
        third = cast(str, _request(session, org, finding, requester)["exceptionId"])
        _decide(session, org, third, approver, 1)
        # Ending an effective exception early needs a reason.
        assert (
            _error(lambda: _revoke(session, org, third, approver, 2)).code
            == "EXCEPTION_INVALID_REQUEST"
        )
        revoked = _revoke(session, org, third, approver, 2, note="Fix shipped")
        assert revoked["effectiveStatus"] == "revoked"
        assert revoked["revokedBy"]["userId"] == approver
        assert (
            list_finding_exceptions(
                session, organisation_id=org, finding_id=finding, now=NOW
            )["effective"]
            is None
        )


# --- HTTP surface -----------------------------------------------------------


def _request_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schemaVersion": "finding-exception-request-v1",
        "kind": "false_positive",
        "justification": "Test fixture key, never deployed.",
        "expiresAt": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
    }
    body.update(overrides)
    return {key: value for key, value in body.items() if value is not ...}


def test_http_flow_with_two_people_and_pause_switch(client: TestClient) -> None:
    assert isinstance(client.app, FastAPI)
    org, finding = _admin_finding(client)
    with client.app.state.session_factory() as session, session.begin():
        analyst = _member(session, org, "security_analyst")
    path = f"/api/v1/findings/{finding}/exceptions"
    created = client.post(path, json=_request_body(), headers=ADMIN_HEADERS)
    assert created.status_code == 201, created.text
    exception_id = created.json()["exceptionId"]
    self_decision = client.post(
        f"/api/v1/exceptions/{exception_id}/decision",
        json={
            "schemaVersion": "finding-exception-decision-v1",
            "expectedVersion": 1,
            "decision": "approve",
        },
        headers=ADMIN_HEADERS,
    )
    assert self_decision.status_code == 403
    assert self_decision.json()["error"]["code"] == "EXCEPTION_SELF_APPROVAL"

    client.app.dependency_overrides[exception_actor] = lambda: Actor(
        "user", analyst, org, "security_analyst"
    )
    try:
        approved = client.post(
            f"/api/v1/exceptions/{exception_id}/decision",
            json={
                "schemaVersion": "finding-exception-decision-v1",
                "expectedVersion": 1,
                "decision": "approve",
                "note": "OK",
            },
        )
        assert approved.status_code == 200, approved.text
        assert approved.headers["cache-control"] == "no-store"
    finally:
        client.app.dependency_overrides.clear()

    listed = client.get(path, headers=ADMIN_HEADERS).json()
    assert cast(dict[str, Any], listed["effective"])["exceptionId"] == exception_id
    revoke_path = f"/api/v1/exceptions/{exception_id}/revoke"
    assert (
        client.post(
            revoke_path,
            json={"schemaVersion": "finding-exception-revoke-v1", "expectedVersion": 2},
            headers=ADMIN_HEADERS,
        ).json()["error"]["code"]
        == "EXCEPTION_INVALID_REQUEST"
    )
    revoked = client.post(
        revoke_path,
        json={
            "schemaVersion": "finding-exception-revoke-v1",
            "expectedVersion": 2,
            "note": "Fixed",
        },
        headers=ADMIN_HEADERS,
    )
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"

    settings = client.app.state.settings
    client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "exception_requests_enabled": False,
        }
    )
    try:
        paused = client.post(path, json=_request_body(), headers=ADMIN_HEADERS)
        assert paused.status_code == 503
        assert paused.json()["error"]["code"] == "EXCEPTION_REQUESTS_PAUSED"
        assert client.get(path, headers=ADMIN_HEADERS).status_code == 200
    finally:
        client.app.state.settings = settings


@pytest.mark.parametrize(
    "body",
    [
        _request_body(kind="wildcard"),
        _request_body(scope="project"),
        _request_body(expiresAt="2026-12-01T00:00:00"),  # naive time is ambiguous
        _request_body(expiresAt=...),
        _request_body(justification=""),
        _request_body(justification="x" * 2001),
        _request_body(vexJustification="because"),
        _request_body(evidenceIds=[str(uuid4()) for _ in range(11)]),
        _request_body(schemaVersion="finding-exception-request-v2"),
    ],
)
def test_http_request_bodies_are_strict(client: TestClient, body) -> None:
    _, finding = _admin_finding(client)
    response = client.post(
        f"/api/v1/findings/{finding}/exceptions", json=body, headers=ADMIN_HEADERS
    )
    assert response.status_code == 400, body
    assert response.json()["error"]["code"] == "EXCEPTION_INVALID_REQUEST"


def test_http_roles_services_tenants_and_methods(client: TestClient) -> None:
    assert isinstance(client.app, FastAPI)
    org, finding = _admin_finding(client)
    path = f"/api/v1/findings/{finding}/exceptions"
    assert client.get(path).status_code == 401
    reader = create_service(client, "exception-reader", ["findings:read"])
    service = {"Authorization": f"Bearer {reader['token']}"}
    assert client.get(path, headers=service).status_code == 200
    assert client.post(path, json=_request_body(), headers=service).status_code == 403
    for role in ("viewer", "developer", "project_owner"):
        client.app.dependency_overrides[exception_actor] = lambda role=role: Actor(
            "user", str(uuid4()), org, role
        )
        try:
            assert client.get(path).status_code == 200
            assert client.post(path, json=_request_body()).status_code == 403
        finally:
            client.app.dependency_overrides.clear()
    missing = client.get(
        f"/api/v1/findings/{uuid4()}/exceptions", headers=ADMIN_HEADERS
    )
    assert missing.status_code == 404
    assert (
        client.post(
            f"/api/v1/exceptions/{uuid4()}/revoke",
            json={
                "schemaVersion": "finding-exception-revoke-v1",
                "expectedVersion": 1,
                "note": "x",
            },
            headers=ADMIN_HEADERS,
        ).status_code
        == 404
    )
    assert (
        client.put(path, json=_request_body(), headers=ADMIN_HEADERS).status_code == 405
    )
    assert client.get(f"{path}?all=1", headers=ADMIN_HEADERS).status_code == 400
    paths = client.get("/openapi.json").json()["paths"]
    assert set(paths["/api/v1/findings/{finding_id}/exceptions"]) == {"get", "post"}
    assert set(paths["/api/v1/exceptions/{exception_id}/decision"]) == {"post"}
    assert set(paths["/api/v1/exceptions/{exception_id}/revoke"]) == {"post"}


def test_exact_exception_read_is_scoped_and_assesses_current_status(
    client: TestClient, subject, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions, org, finding, requester, approver = subject
    with sessions() as session, session.begin():
        _, other_finding = _create_finding(session, organisation_id=org)
        other_org, _ = _create_finding(session)
        requested = _request(session, org, finding, requester)
        exception_id = requested["exceptionId"]
        _decide(session, org, exception_id, approver, 1)
        renewal = _request(
            session, org, finding, requester, now=NOW + timedelta(days=1)
        )

    path = f"/api/v1/findings/{finding}/exceptions/{exception_id}"
    assert client.get(path).status_code == 401
    client.app.dependency_overrides[exception_actor] = lambda: Actor(
        "user", requester, org, "viewer"
    )
    monkeypatch.setattr(exception_service, "_now", lambda: EXPIRES)
    response = client.get(path)
    assert (
        response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
    )
    body = response.json()
    assert (body["findingId"], body["exceptionId"], body["effectiveStatus"]) == (
        finding,
        exception_id,
        "expired",
    )
    assert [event["kind"] for event in body["history"]] == ["requested", "approved"]
    assert renewal["exceptionId"] not in response.text
    assert client.post(path).status_code == 405
    assert client.get(path + "?before=" + str(exception_id)).status_code == 400
    wrong = client.get(f"/api/v1/findings/{other_finding}/exceptions/{exception_id}")
    missing = client.get(f"/api/v1/findings/{finding}/exceptions/{uuid4()}")
    client.app.dependency_overrides[exception_actor] = lambda: Actor(
        "user", str(uuid4()), other_org, "viewer"
    )
    foreign = client.get(path)
    for refusal in (wrong, missing, foreign):
        assert refusal.status_code == 404
        assert refusal.json()["error"]["code"] == "EXCEPTION_NOT_FOUND"


# --- Migration --------------------------------------------------------------


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0014_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'exceptions.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0014")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        for name in ("finding_exceptions", "finding_exception_events"):
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            migrated = {
                c["name"]: _normalise(c["sqltext"])
                for c in inspector.get_check_constraints(name)
            }
            modelled = {
                cast(str, c.name): _normalise(str(c.sqltext))
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
            assert migrated == modelled
        command.downgrade(config, "20261024_0013")
        assert not {"finding_exceptions", "finding_exception_events"} & set(
            inspect(engine).get_table_names()
        )
    finally:
        engine.dispose()
