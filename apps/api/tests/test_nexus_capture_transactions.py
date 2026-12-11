"""Scripted PostgreSQL error handling, not native concurrency qualification."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
from repocheck_api.nexus import capture_router
from repocheck_api.nexus.history_core import CaptureError
from sqlalchemy.exc import IntegrityError, OperationalError


class DriverError(Exception):
    def __init__(self, state, constraint=None):
        super().__init__("PRIVATE_DATABASE_DIAGNOSTIC_NOT_PUBLIC")
        self.sqlstate = state
        self.diag = SimpleNamespace(constraint_name=constraint)


def database_error(state, constraint=None):
    error = IntegrityError if state == "23505" else OperationalError
    return error("controlled SQL", {}, DriverError(state, constraint))


class ScriptedSession:
    def __init__(self, factory, script, index):
        self.factory, self.script, self.index = factory, script, index

    def __enter__(self):
        self.factory.live += 1
        assert self.factory.live == 1  # No second connection/session held over retry.
        self.factory.events.append(("open", self.index))
        return self

    def __exit__(self, *_args):
        self.factory.live -= 1
        self.factory.events.append(("close", self.index))

    def get_bind(self):
        return SimpleNamespace(dialect=SimpleNamespace(name=self.factory.dialect))

    def connection(self, *, execution_options):
        self.factory.events.append(
            ("isolation", self.index, execution_options["isolation_level"])
        )

    @contextmanager
    def begin(self):
        self.factory.events.append(("begin", self.index))
        try:
            yield
            if self.script.get("commit_error") is not None:
                raise self.script["commit_error"]
        except BaseException:
            self.factory.events.append(("rollback", self.index))
            raise
        else:
            self.factory.events.append(("commit", self.index))


class ScriptedFactory:
    def __init__(self, scripts, *, dialect="postgresql"):
        self.scripts, self.dialect = scripts, dialect
        self.sessions: list[ScriptedSession] = []
        self.events: list[tuple] = []
        self.live = 0

    def __call__(self):
        index = len(self.sessions)
        session = ScriptedSession(self, self.scripts[index], index)
        self.sessions.append(session)
        return session


def setup(monkeypatch, scripts, *, dialect="postgresql"):
    factory = ScriptedFactory(scripts, dialect=dialect)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(session_factory=factory))
    )
    actor = SimpleNamespace(organisation_id=str(uuid4()))
    monkeypatch.setattr(
        capture_router,
        "_lock_org",
        lambda session, org: factory.events.append(("lock", session.index, org)),
    )
    return factory, request, actor


def operation(session, _store):
    session.factory.events.append(("operation", session.index))
    if session.script.get("operation_error") is not None:
        raise session.script["operation_error"]
    return {"attempt": session.index, "snapshot": session.script.get("snapshot")}


@pytest.mark.parametrize("state", ["40001", "40P01"])
def test_scripted_abort_restarts_entire_serializable_transaction_in_fresh_session(
    monkeypatch, state
):
    factory, request, actor = setup(
        monkeypatch,
        [
            {"operation_error": database_error(state), "snapshot": "old"},
            {"snapshot": "new"},
        ],
    )
    result = capture_router._run(request, actor, operation, write=True)
    assert result == {"attempt": 1, "snapshot": "new"}
    assert factory.live == 0 and len(factory.sessions) == 2
    assert (
        factory.events.index(("rollback", 0))
        < factory.events.index(("close", 0))
        < factory.events.index(("open", 1))
    )
    for index in (0, 1):
        assert (
            factory.events.index(("isolation", index, "SERIALIZABLE"))
            < factory.events.index(("lock", index, actor.organisation_id))
            < factory.events.index(("operation", index))
        )
    assert ("commit", 0) not in factory.events and ("commit", 1) in factory.events


def test_commit_failure_never_exposes_the_uncommitted_ack(monkeypatch):
    factory, request, actor = setup(
        monkeypatch, [{"commit_error": database_error("40001")}, {}]
    )
    result = capture_router._run(request, actor, operation, write=True)
    factory.events.append(("returned", result["attempt"]))
    assert result["attempt"] == 1
    assert factory.events[-3:] == [("commit", 1), ("close", 1), ("returned", 1)]


def test_same_request_unique_collision_retries_and_observes_retained_ack(monkeypatch):
    factory, request, actor = setup(
        monkeypatch,
        [
            {"operation_error": database_error("23505", "uq_nexus_captures_request")},
            {"snapshot": "retained_ack"},
        ],
    )
    request_uuid = str(uuid4())
    seen = []

    def create(session, store):
        seen.append(request_uuid)
        return operation(session, store)

    result = capture_router._run(
        request, actor, create, write=True, request_uuid=request_uuid
    )
    assert result["snapshot"] == "retained_ack"
    assert seen == [request_uuid, request_uuid] and len(factory.sessions) == 2


def test_fresh_snapshot_rechecks_quota_instead_of_reusing_old_count(monkeypatch):
    factory, request, actor = setup(
        monkeypatch,
        [{"commit_error": database_error("40001"), "count": 31}, {"count": 32}],
    )
    observed = []

    def create(session, _store):
        observed.append(session.script["count"])
        if session.script["count"] >= 32:
            raise CaptureError(429, "NEXUS_CAPTURE_QUOTA_EXCEEDED")
        return {"ack": "not committed"}

    with pytest.raises(CaptureError) as caught:
        capture_router._run(request, actor, create, write=True)
    assert (
        caught.value.status_code == 429
        and caught.value.code == "NEXUS_CAPTURE_QUOTA_EXCEEDED"
    )
    assert observed == [31, 32] and factory.live == 0
    assert not any(event[0] == "commit" for event in factory.events)


@pytest.mark.parametrize(
    "state,constraint,known_request",
    [
        ("23505", "other_unique", True),
        ("23505", "nexus_captures_pkey", True),
        ("23505", "uq_nexus_captures_request", False),
        ("23505", None, True),
        ("23503", "fk_nexus_captures_payload", True),
        ("08006", None, True),
        ("40003", None, True),
        ("55P03", None, True),
    ],
)
def test_unclassified_or_unrelated_database_errors_are_not_retried(
    monkeypatch, state, constraint, known_request
):
    factory, request, actor = setup(
        monkeypatch, [{"operation_error": database_error(state, constraint)}]
    )
    with pytest.raises(CaptureError) as caught:
        capture_router._run(
            request,
            actor,
            operation,
            write=True,
            request_uuid=str(uuid4()) if known_request else None,
        )
    assert caught.value.code == "NEXUS_CAPTURE_INTEGRITY_ERROR"
    assert len(factory.sessions) == 1 and factory.live == 0
    assert "PRIVATE_DATABASE" not in str(caught.value)


@pytest.mark.parametrize("write,dialect", [(False, "postgresql"), (True, "sqlite")])
def test_read_and_non_postgresql_errors_never_enter_write_retry(
    monkeypatch, write, dialect
):
    factory, request, actor = setup(
        monkeypatch, [{"operation_error": database_error("40001")}], dialect=dialect
    )
    with pytest.raises(CaptureError):
        capture_router._run(request, actor, operation, write=write)
    assert len(factory.sessions) == 1 and factory.live == 0


@pytest.mark.parametrize(
    "state,constraint",
    [("40001", None), ("40P01", None), ("23505", "uq_nexus_captures_request")],
)
def test_retry_exhaustion_is_fixed_busy_after_three_closed_transactions(
    monkeypatch, state, constraint
):
    factory, request, actor = setup(
        monkeypatch,
        [{"commit_error": database_error(state, constraint)} for _ in range(3)],
    )
    with pytest.raises(CaptureError) as caught:
        capture_router._run(
            request, actor, operation, write=True, request_uuid=str(uuid4())
        )
    assert caught.value.status_code == 409 and caught.value.code == "NEXUS_CAPTURE_BUSY"
    assert len(factory.sessions) == 3 and factory.live == 0
    assert [event for event in factory.events if event[0] == "rollback"] == [
        ("rollback", i) for i in range(3)
    ]
