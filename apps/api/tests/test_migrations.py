from __future__ import annotations

import runpy
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import Mock

import alembic
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text


def test_postgres_migrations_hold_the_schema_lock_before_reading_the_version(
    monkeypatch,
):
    migration_context = Mock()
    migration_context.config = Config()
    migration_context.config.set_main_option("sqlalchemy.url", "sqlite://")
    migration_context.is_offline_mode.return_value = True
    migration_context.begin_transaction.return_value = nullcontext()
    monkeypatch.setattr(alembic, "context", migration_context)
    module = runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "migrations/env.py")
    )
    run = module["run_migrations_online"]
    migration_context.reset_mock()
    events = []

    @contextmanager
    def transaction():
        events.append("begin")
        try:
            yield
        finally:
            events.append("closed")

    connection = Mock()
    connection.dialect.name = "postgresql"
    connection.begin.side_effect = transaction
    acquired = False

    def acquire(statement, values):
        assert "pg_try_advisory_xact_lock" in str(statement)
        assert "current_schema()" in str(statement)
        assert isinstance(values["class_id"], int)
        events.append("lock")
        return Mock(scalar_one=lambda: acquired)

    connection.execute.side_effect = acquire
    engine = Mock()
    engine.connect.return_value = nullcontext(connection)
    monkeypatch.setitem(
        run.__globals__, "engine_from_config", Mock(return_value=engine)
    )
    migration_context.configure.side_effect = lambda **_kwargs: events.append(
        "configure"
    )
    migration_context.run_migrations.side_effect = lambda: events.append("migrations")

    with pytest.raises(RuntimeError, match="Another Repocheck migration is running"):
        run()
    assert events == ["begin", "lock", "closed"]

    acquired = True
    events.clear()
    run()
    assert events == ["begin", "lock", "configure", "migrations", "closed"]


def test_initial_alembic_migration(tmp_path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'migration.db'}"
    config = Config("apps/api/alembic.ini")
    config.set_main_option("script_location", "apps/api/migrations")
    config.set_main_option("prepend_sys_path", "apps/api/src")
    config.set_main_option("sqlalchemy.url", database_url)

    command.upgrade(config, "head")

    inspector = inspect(create_engine(database_url))
    tables = set(inspector.get_table_names())
    assert {
        "organisations",
        "users",
        "organisation_memberships",
        "service_identities",
        "api_tokens",
        "audit_events",
    } <= tables


def test_scan_migration_preserves_existing_evidence_and_index(tmp_path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'evidence-preserved.db'}"
    config = Config("apps/api/alembic.ini")
    config.set_main_option("script_location", "apps/api/migrations")
    config.set_main_option("prepend_sys_path", "apps/api/src")
    config.set_main_option("sqlalchemy.url", database_url)
    organisation_id = "00000000-0000-4000-8000-000000000001"
    evidence_id = "00000000-0000-4000-8000-000000000002"
    digest = "a" * 64
    object_key = f"{organisation_id}/{digest[:2]}/{digest}"

    command.upgrade(config, "20260930_0002")
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO organisations (id, slug, name, mode) "
                    "VALUES (:id, 'migration-preserved', 'Preserved evidence', 'real')"
                ),
                {"id": organisation_id},
            )
            connection.execute(
                text(
                    "INSERT INTO evidence_objects "
                    "(id, organisation_id, sha256, object_key, content_type, "
                    "size_bytes, evidence_class, source_identity) "
                    "VALUES (:id, :organisation_id, :sha256, :object_key, "
                    "'application/json', 32, 'raw_scan_report', 'service:migration-test')"
                ),
                {
                    "id": evidence_id,
                    "organisation_id": organisation_id,
                    "sha256": digest,
                    "object_key": object_key,
                },
            )

        command.upgrade(config, "head")
        inspector = inspect(engine)
        evidence_uniques = {
            tuple(constraint["column_names"])
            for constraint in inspector.get_unique_constraints("evidence_objects")
        }
        evidence_indexes = {
            index["name"] for index in inspector.get_indexes("evidence_objects")
        }
        assert {
            ("organisation_id", "id"),
            ("organisation_id", "sha256"),
            ("object_key",),
        } <= evidence_uniques
        assert "ix_evidence_objects_organisation_id" in evidence_indexes
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT organisation_id, sha256, object_key, content_type, "
                    "size_bytes, evidence_class, source_identity, immutable "
                    "FROM evidence_objects WHERE id = :id"
                ),
                {"id": evidence_id},
            ).one()
        assert row == (
            organisation_id,
            digest,
            object_key,
            "application/json",
            32,
            "raw_scan_report",
            "service:migration-test",
            True,
        )

        command.downgrade(config, "20260930_0002")
        downgraded_inspector = inspect(engine)
        downgraded_uniques = {
            tuple(constraint["column_names"])
            for constraint in downgraded_inspector.get_unique_constraints(
                "evidence_objects"
            )
        }
        downgraded_indexes = {
            index["name"]
            for index in downgraded_inspector.get_indexes("evidence_objects")
        }
        assert ("organisation_id", "id") not in downgraded_uniques
        assert ("organisation_id", "sha256") in downgraded_uniques
        assert ("object_key",) in downgraded_uniques
        assert "ix_evidence_objects_organisation_id" in downgraded_indexes
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT id FROM evidence_objects WHERE id = :id"),
                    {"id": evidence_id},
                ).scalar_one()
                == evidence_id
            )
    finally:
        engine.dispose()
