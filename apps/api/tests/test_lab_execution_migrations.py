from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
import repocheck_api.models  # noqa:F401
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    UniqueConstraint,
    inspect,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

TABLES = (
    "lab_execution_profiles",
    "lab_execution_qualifications",
    "lab_execution_qualification_pins",
    "lab_execution_runs",
    "lab_execution_attempts",
    "lab_execution_results",
)


def database(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'lab-execution.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261108_0039")
    return config, url


def test_0040_populated_upgrade_parity_named_postgresql_ddl_and_empty_downgrade(
    tmp_path, monkeypatch
):
    config, url = database(tmp_path, monkeypatch)
    engine = build_engine(url)
    identifier = str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id,slug,name,mode) "
                "VALUES (:id,:slug,:name,'real')"
            ),
            dict(
                id=identifier,
                slug="lab-old-" + uuid4().hex,
                name="Retained pre-Lab tenant",
            ),
        )
        before = dict(
            connection.execute(
                text("SELECT * FROM organisations WHERE id=:id"), {"id": identifier}
            )
            .mappings()
            .one()
        )
    engine.dispose()
    command.upgrade(config, "20261108_0040")
    engine = build_engine(url)
    inspector = inspect(engine)
    with engine.connect() as connection:
        assert (
            dict(
                connection.execute(
                    text("SELECT * FROM organisations WHERE id=:id"), {"id": identifier}
                )
                .mappings()
                .one()
            )
            == before
        )
    for name in TABLES:
        table = Base.metadata.tables[name]
        assert {c["name"]: c["nullable"] for c in inspector.get_columns(name)} == {
            c.name: c.nullable for c in table.columns
        }
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            (c["name"], tuple(c["column_names"]))
            for c in inspector.get_unique_constraints(name)
        } == {
            (c.name, tuple(x.name for x in c.columns))
            for c in table.constraints
            if isinstance(c, UniqueConstraint)
        }
        assert {
            (
                c["name"],
                tuple(c["constrained_columns"]),
                c["referred_table"],
                tuple(c["referred_columns"]),
                c["options"].get("ondelete"),
            )
            for c in inspector.get_foreign_keys(name)
        } == {
            (
                c.name,
                tuple(x.name for x in c.columns),
                c.referred_table.name,
                tuple(e.column.name for e in c.elements),
                c.ondelete,
            )
            for c in table.constraints
            if isinstance(c, ForeignKeyConstraint)
        }
        assert {
            (i["name"], tuple(i["column_names"])) for i in inspector.get_indexes(name)
        } == {(i.name, tuple(c.name for c in i.columns)) for i in table.indexes}
        names = [c.name for c in table.constraints if c.name]
        assert len(names) == len(set(names))
        ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
        for constraint in names:
            assert ddl.count(f"CONSTRAINT {constraint} ") == 1
    engine.dispose()
    command.downgrade(config, "20261108_0039")
    engine = build_engine(url)
    assert not set(TABLES) & set(inspect(engine).get_table_names())
    with engine.connect() as connection:
        assert (
            dict(
                connection.execute(
                    text("SELECT * FROM organisations WHERE id=:id"), {"id": identifier}
                )
                .mappings()
                .one()
            )
            == before
        )
    engine.dispose()


def test_0040_history_refuses_downgrade_before_any_drop(tmp_path, monkeypatch):
    config, url = database(tmp_path, monkeypatch)
    command.upgrade(config, "20261108_0040")
    engine = build_engine(url)
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text(
                "INSERT INTO lab_execution_profiles (id,organisation_id,manifest,manifest_digest,created_at,created_by_user_id) VALUES (:id,:org,'{}',:digest,:at,:actor)"
            ),
            dict(
                id=str(uuid4()),
                org=str(uuid4()),
                digest="a" * 64,
                at="2026-11-08 00:00:00",
                actor=str(uuid4()),
            ),
        )
        connection.commit()
    engine.dispose()
    with pytest.raises(RuntimeError, match="Lab execution history must be retained"):
        command.downgrade(config, "20261108_0039")
    engine = build_engine(url)
    assert set(TABLES) <= set(inspect(engine).get_table_names())
    engine.dispose()


def test_0040_standalone_historical_schema_and_settings_off(monkeypatch):
    source = (
        Path(__file__).resolve().parents[1]
        / "migrations/versions/20261108_0040_lab_execution.py"
    ).read_text()
    assert "repocheck_api.models" not in source and "Base.metadata" not in source
    assert 'down_revision = "20261108_0039"' in source
    from repocheck_api.settings import Settings

    monkeypatch.delenv("REPOCHECK_LAB_EXECUTION", raising=False)
    monkeypatch.delenv("REPOCHECK_LAB_QUALIFICATION_KEYS", raising=False)
    assert Settings().lab_execution_enabled is False
    assert Settings.from_env().lab_execution_enabled is False
    assert Settings.from_env().lab_qualification_keys_path is None
