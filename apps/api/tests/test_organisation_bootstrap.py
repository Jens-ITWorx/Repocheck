from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from repocheck_api.db import Base, build_engine
from repocheck_api.identity import organisation_bootstrap as bootstrap
from repocheck_api.models import (
    ApiToken,
    AuditEvent,
    FederatedIdentity,
    Organisation,
    OrganisationMembership,
    ServiceIdentity,
    User,
    new_id,
)
from sqlalchemy import event, func, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

DSN = "postgresql+psycopg://bootstrap:private-password@postgres/vulnweave"
NO_ACCESS_TABLES = (
    User,
    OrganisationMembership,
    FederatedIdentity,
    ServiceIdentity,
    ApiToken,
)


@pytest.fixture
def engine(tmp_path):
    database = build_engine(f"sqlite+pysqlite:///{tmp_path / 'bootstrap.db'}")

    @event.listens_for(database, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    Base.metadata.create_all(database)
    yield database
    database.dispose()


def count(session, model):
    return session.scalar(select(func.count()).select_from(model))


def test_service_creates_only_real_organisation_and_system_audit_without_grants(engine):
    with Session(engine) as session, session.begin():
        row = bootstrap.bootstrap_organisation(
            session, slug="operator-org", name="Operator Organisation"
        )
        identifier = row.id
        assert str(UUID(identifier)) == identifier and UUID(identifier).version == 7
        assert (
            row.slug == "operator-org"
            and row.name == "Operator Organisation"
            and row.mode == "real"
        )
    with Session(engine) as session:
        assert count(session, Organisation) == 1 and count(session, AuditEvent) == 1
        audit = session.scalar(select(AuditEvent))
        assert audit is not None
        assert audit.actor_type == "system" and audit.actor_id is None
        assert audit.organisation_id == audit.target_id == identifier
        assert (
            audit.target_type == "organisation"
            and audit.action == "organisation.bootstrap"
        )
        assert audit.payload == {
            "schemaVersion": "organisation-bootstrap-v1",
            "mode": "real",
        }
        assert all(count(session, model) == 0 for model in NO_ACCESS_TABLES)


def test_exact_assignment_replay_reuses_identity_and_has_no_update_delete_or_extra_audit(
    engine,
):
    statements = []

    @event.listens_for(engine, "before_cursor_execute")
    def observed(_connection, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    with Session(engine) as session, session.begin():
        first = bootstrap.bootstrap_organisation(
            session, slug="operator-org", name="Exact Name"
        )
        identifier, created = first.id, first.created_at
        assert (
            bootstrap.bootstrap_organisation(
                session, slug="operator-org", name="Exact Name"
            ).id
            == identifier
        )
    with Session(engine) as session, session.begin():
        same = bootstrap.bootstrap_organisation(
            session, slug="operator-org", name="Exact Name"
        )
        assert same.id == identifier and same.created_at == created
        assert count(session, Organisation) == count(session, AuditEvent) == 1
    assert not any(
        query.lstrip().upper().startswith(("UPDATE ", "DELETE "))
        for query in statements
    )


@pytest.mark.parametrize(
    "mode,name",
    [("real", "Different Name"), ("demo", "Exact Name"), ("unknown", "Exact Name")],
)
def test_conflicting_assignment_or_nonreal_row_is_refused_without_mutation(
    engine, mode, name
):
    identifier = new_id()
    with Session(engine) as session, session.begin():
        session.add(
            Organisation(id=identifier, slug="operator-org", name=name, mode=mode)
        )
    with Session(engine) as session, session.begin():
        with pytest.raises(bootstrap.OrganisationBootstrapError) as error:
            bootstrap.bootstrap_organisation(
                session, slug="operator-org", name="Exact Name"
            )
        assert str(error.value) == "Organisation bootstrap failed."
        retained = session.get(Organisation, identifier)
        assert retained is not None
        assert retained.name == name and retained.mode == mode
        assert count(session, Organisation) == 1 and count(session, AuditEvent) == 0


@pytest.mark.parametrize(
    "values",
    [
        {"slug": ""},
        {"slug": "Upper"},
        {"slug": "x" * 81},
        {"slug": "-leading"},
        {"slug": "trailing-"},
        {"slug": "spaces are invalid"},
        {"slug": "../path"},
        {"slug": "x\nprivate"},
        {"slug": None},
        {"slug": True},
        {"name": ""},
        {"name": "x" * 201},
        {"name": " leading"},
        {"name": "trailing "},
        {"name": "\t"},
        {"name": "bad\x00name"},
        {"name": "bad\u202ename"},
        {"name": None},
        {"name": 123},
    ],
)
def test_invalid_input_is_rejected_before_database_work(engine, values):
    with Session(engine) as session:

        def unexpected_query(_execution):
            pytest.fail("invalid bootstrap input reached database")

        event.listen(session, "do_orm_execute", unexpected_query)
        arguments = {"slug": "operator-org", "name": "Exact Name", **values}
        try:
            with pytest.raises(bootstrap.OrganisationBootstrapError):
                bootstrap.bootstrap_organisation(session, **arguments)
        finally:
            event.remove(session, "do_orm_execute", unexpected_query)
        assert count(session, Organisation) == 0


def test_boundary_values_and_unicode_name_are_exact_and_retained(engine):
    with Session(engine) as session, session.begin():
        first = bootstrap.bootstrap_organisation(session, slug="x", name="Équipe")
        second = bootstrap.bootstrap_organisation(
            session, slug="x" * 80, name="N" * 200
        )
        assert (
            first.name == "Équipe"
            and len(second.slug) == 80
            and len(second.name) == 200
        )


def test_outer_transaction_rollback_removes_organisation_and_audit(engine):
    with Session(engine) as session:
        bootstrap.bootstrap_organisation(
            session, slug="operator-org", name="Exact Name"
        )
        assert count(session, Organisation) == count(session, AuditEvent) == 1
        session.rollback()
        assert count(session, Organisation) == count(session, AuditEvent) == 0


def test_audit_failure_rolls_back_new_organisation_but_preserves_caller_transaction(
    engine,
):
    with Session(engine) as session, session.begin():
        preserved = Organisation(
            id=new_id(), slug="preserved", name="Preserved", mode="real"
        )
        session.add(preserved)
        session.flush()

        def fail_audit(db_session, _context, _instances):
            if any(isinstance(row, AuditEvent) for row in db_session.new):
                raise RuntimeError("private-database-error-and-password")

        event.listen(session, "before_flush", fail_audit)
        try:
            with pytest.raises(bootstrap.OrganisationBootstrapError) as error:
                bootstrap.bootstrap_organisation(
                    session, slug="operator-org", name="Exact Name"
                )
            assert "private" not in str(error.value)
        finally:
            event.remove(session, "before_flush", fail_audit)
        assert (
            count(session, Organisation) == 1
            and session.get(Organisation, preserved.id) is preserved
        )
        assert count(session, AuditEvent) == 0


@pytest.mark.parametrize("same_assignment", [True, False])
def test_unique_slug_race_accepts_only_exact_winner(
    engine, monkeypatch, same_assignment
):
    identifier = new_id()
    with Session(engine) as session, session.begin():
        session.add(
            Organisation(
                id=identifier,
                slug="operator-org",
                name="Exact Name" if same_assignment else "Other",
                mode="real",
            )
        )
    original = bootstrap._retained
    calls = 0

    def hidden_once(session, slug):
        nonlocal calls
        calls += 1
        return None if calls == 1 else original(session, slug)

    monkeypatch.setattr(bootstrap, "_retained", hidden_once)
    with Session(engine) as session, session.begin():
        if same_assignment:
            assert (
                bootstrap.bootstrap_organisation(
                    session, slug="operator-org", name="Exact Name"
                ).id
                == identifier
            )
        else:
            with pytest.raises(bootstrap.OrganisationBootstrapError):
                bootstrap.bootstrap_organisation(
                    session, slug="operator-org", name="Exact Name"
                )
        assert (
            count(session, Organisation) == 1
            and count(session, AuditEvent) == 0
            and calls == 2
        )


def test_unrelated_integrity_collision_does_not_create_or_repair_an_assignment(
    engine, monkeypatch
):
    identifier = new_id()
    with Session(engine) as session, session.begin():
        session.add(
            Organisation(id=identifier, slug="preserved", name="Preserved", mode="real")
        )
    monkeypatch.setattr(bootstrap, "new_id", lambda: identifier)
    with Session(engine) as session, session.begin():
        with pytest.raises(bootstrap.OrganisationBootstrapError):
            bootstrap.bootstrap_organisation(
                session, slug="operator-org", name="Exact Name"
            )
        assert count(session, Organisation) == 1 and count(session, AuditEvent) == 0


@pytest.mark.parametrize(
    "environment,url",
    [
        (None, DSN),
        ("development", DSN),
        ("Production", DSN),
        ("demo", DSN),
        ("production", None),
        ("production", "sqlite+pysqlite:///private.db"),
        ("production", "postgresql://u:private-password@localhost/db"),
        ("production", "postgresql+psycopg://"),
        ("production", "private-not-a-url"),
    ],
)
def test_cli_fails_closed_before_connect_for_invalid_environment_or_database(
    monkeypatch, capsys, environment, url
):
    if environment is None:
        monkeypatch.delenv("REPOCHECK_ENV", raising=False)
    else:
        monkeypatch.setenv("REPOCHECK_ENV", environment)
    if url is None:
        monkeypatch.delenv("REPOCHECK_DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)

    def unexpected_engine(_url):
        pytest.fail(
            "bootstrap attempted a connection before validating production configuration"
        )

    monkeypatch.setattr(bootstrap, "build_engine", unexpected_engine)
    assert (
        bootstrap.main(["--slug", "operator-org", "--name", "Private Operator Name"])
        == 2
    )
    captured = capsys.readouterr()
    assert captured.out == "" and json.loads(captured.err) == {
        "status": "error",
        "code": "ORGANISATION_BOOTSTRAP_FAILED",
    }
    assert "private" not in captured.err.lower()


@pytest.mark.parametrize(
    "arguments",
    [
        ["--client-secret", "private-secret"],
        ["--slug", "operator-org"],
        ["--slug", "operator-org", "--name", "Private Name", "--mode", "demo"],
        ["--sl", "operator-org", "--name", "Private Name"],
        ["@private-config-file"],
    ],
)
def test_cli_parser_errors_never_echo_arguments_or_accept_extra_capabilities(
    capsys, arguments
):
    assert bootstrap.main(arguments) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and json.loads(captured.err) == {
        "status": "error",
        "code": "ORGANISATION_BOOTSTRAP_ARGUMENTS_INVALID",
    }
    assert "private" not in captured.err.lower()


def test_cli_success_is_committed_before_output_and_uses_fixed_timeouts_without_oidc(
    engine, monkeypatch, capsys
):
    monkeypatch.setenv("REPOCHECK_ENV", "production")
    monkeypatch.setenv(
        "REPOCHECK_DATABASE_URL",
        DSN + "?connect_timeout=0&options=-c%20statement_timeout%3D0",
    )
    monkeypatch.setenv("REPOCHECK_OIDC_ENABLED", "true")
    monkeypatch.setenv("REPOCHECK_OIDC_CLIENT_SECRET_FILE", "/must/not/be/opened")
    urls = []

    def captured_engine(url):
        urls.append(make_url(url))
        return engine

    monkeypatch.setattr(bootstrap, "build_engine", captured_engine)
    assert (
        bootstrap.main(["--slug", "operator-org", "--name", "Private Operator Name"])
        == 0
    )
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert (
        captured.err == ""
        and set(result) == {"status", "organisationId"}
        and result["status"] == "bootstrapped"
    )
    assert str(UUID(result["organisationId"])) == result["organisationId"]
    assert "private" not in captured.out.lower()
    assert urls[0].query["connect_timeout"] == "5"
    assert (
        urls[0].query["options"]
        == "-c statement_timeout=30000 -c lock_timeout=5000 -c idle_in_transaction_session_timeout=30000"
    )
    with Session(engine) as session:
        row = session.get(Organisation, result["organisationId"])
        assert row is not None and row.name == "Private Operator Name"
    assert (
        bootstrap.main(["--slug", "operator-org", "--name", "Private Operator Name"])
        == 0
    )
    assert json.loads(capsys.readouterr().out) == result


def test_cli_connection_failure_redacts_credentials_and_operator_arguments(
    monkeypatch, capsys
):
    monkeypatch.setenv("REPOCHECK_ENV", "production")
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", DSN)

    def failed_engine(_url):
        raise RuntimeError(DSN + " private-provider-token")

    monkeypatch.setattr(bootstrap, "build_engine", failed_engine)
    assert (
        bootstrap.main(["--slug", "operator-org", "--name", "Private Operator Name"])
        == 2
    )
    captured = capsys.readouterr()
    assert captured.out == "" and json.loads(captured.err) == {
        "status": "error",
        "code": "ORGANISATION_BOOTSTRAP_FAILED",
    }
    assert (
        "private" not in captured.err.lower()
        and "postgresql" not in captured.err.lower()
    )


def test_cli_commit_failure_never_reports_success_and_disposal_error_does_not_leak(
    engine, monkeypatch, capsys
):
    monkeypatch.setenv("REPOCHECK_ENV", "production")
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", DSN)
    monkeypatch.setattr(bootstrap, "build_engine", lambda _url: engine)

    class FailingCommitSession(Session):
        pass

    @event.listens_for(FailingCommitSession, "before_commit")
    def fail_commit(session):
        if not session.in_nested_transaction():
            raise RuntimeError("private-commit-failure")

    monkeypatch.setattr(
        bootstrap,
        "build_session_factory",
        lambda database: sessionmaker(bind=database, class_=FailingCommitSession),
    )
    original_dispose = engine.dispose

    def failed_dispose():
        raise RuntimeError("private-cleanup-error")

    monkeypatch.setattr(engine, "dispose", failed_dispose)
    try:
        assert bootstrap.main(["--slug", "operator-org", "--name", "Private Name"]) == 2
        captured = capsys.readouterr()
        assert captured.out == "" and json.loads(captured.err) == {
            "status": "error",
            "code": "ORGANISATION_BOOTSTRAP_FAILED",
        }
        assert "private" not in captured.err.lower()
        with Session(engine) as session:
            assert count(session, Organisation) == count(session, AuditEvent) == 0
    finally:
        monkeypatch.setattr(engine, "dispose", original_dispose)


def test_retained_assignment_uses_read_lock_and_bound_slug_parameter(engine):
    with Session(engine) as session, session.begin():
        bootstrap.bootstrap_organisation(
            session, slug="operator-org", name="Exact Name"
        )
        queries = []

        def observed(execution):
            compiled = execution.statement.compile(dialect=postgresql.dialect())
            queries.append((str(compiled), compiled.params))

        event.listen(session, "do_orm_execute", observed)
        try:
            bootstrap.bootstrap_organisation(
                session, slug="operator-org", name="Exact Name"
            )
        finally:
            event.remove(session, "do_orm_execute", observed)
        assert "FOR SHARE" in queries[0][0] and "operator-org" not in queries[0][0]
        assert "operator-org" in queries[0][1].values()


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="managed PostgreSQL bootstrap concurrency gate",
)
def test_actual_services_concurrent_bootstrap_has_one_real_org_and_no_access_grants():
    from scan_test_support import isolated_scan_services

    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        slug = "bootstrap-" + uuid4().hex
        barrier = Barrier(2)

        def create():
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL statement_timeout = '15s'"))
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                barrier.wait(timeout=10)
                return bootstrap.bootstrap_organisation(
                    session, slug=slug, name="Explicit Operator Org"
                ).id

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(create) for _ in range(2)]
            identifiers = [future.result(timeout=20) for future in futures]
        assert identifiers[0] == identifiers[1]
        with services.sessions() as session:
            row = session.get(Organisation, identifiers[0])
            assert (
                row is not None
                and row.mode == "real"
                and count(session, Organisation) == 1
            )
            assert count(session, AuditEvent) == 1
            assert all(count(session, model) == 0 for model in NO_ACCESS_TABLES)
