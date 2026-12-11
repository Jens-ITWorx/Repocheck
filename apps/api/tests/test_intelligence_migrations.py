from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import record_failure, store_feed
from repocheck_api.models import Organisation, ThreatIntelSnapshot
from sqlalchemy import UniqueConstraint, event, inspect, select, text
from sqlalchemy.orm import Session

TABLES = {
    "threat_intel_snapshots",
    "threat_intel_records",
    "threat_intel_provider_states",
}


@pytest.fixture
def migrated(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'intelligence.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261009_0009")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        prior = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = prior

    org = str(uuid4())
    with Session(engine) as session:
        session.add(
            Organisation(
                id=org, slug="migration", name="Preserved organisation", mode="real"
            )
        )
        session.commit()
    yield config, engine, org
    engine.dispose()


def test_actual_migration_upgrade_schema_matches_models_and_clean_downgrade(migrated):
    config, engine, org = migrated
    command.upgrade(config, "20261014_0010")
    inspector = inspect(engine)
    assert TABLES <= set(inspector.get_table_names())
    for name in TABLES:
        model = Base.metadata.tables[name]
        assert {column["name"] for column in inspector.get_columns(name)} == set(
            model.columns.keys()
        )
        assert {
            constraint["name"] for constraint in inspector.get_check_constraints(name)
        } == {
            constraint.name
            for constraint in model.constraints
            if constraint.__class__.__name__ == "CheckConstraint"
        }
        assert {index["name"] for index in inspector.get_indexes(name)} == {
            index.name for index in model.indexes
        }
        assert {
            (constraint["name"], tuple(constraint["column_names"]))
            for constraint in inspector.get_unique_constraints(name)
        } == {
            (constraint.name, tuple(constraint.columns.keys()))
            for constraint in model.constraints
            if isinstance(constraint, UniqueConstraint)
        }
        model_fks = {
            (
                tuple(fk.parent.name for fk in constraint.elements),
                tuple(fk.target_fullname for fk in constraint.elements),
            )
            for constraint in model.foreign_key_constraints
        }
        actual_fks = {
            (
                tuple(constraint["constrained_columns"]),
                tuple(
                    f"{constraint['referred_table']}.{column}"
                    for column in constraint["referred_columns"]
                ),
            )
            for constraint in inspector.get_foreign_keys(name)
        }
        assert actual_fks == model_fks
    command.downgrade(config, "20261009_0009")
    assert not TABLES.intersection(inspect(engine).get_table_names())
    with Session(engine) as session:
        preserved = session.get(Organisation, org)
        assert preserved is not None and preserved.name == "Preserved organisation"
    command.upgrade(config, "20261014_0010")


@pytest.mark.parametrize("failure_only", [False, True])
def test_actual_migration_refuses_history_downgrade_without_schema_changes(
    migrated, failure_only
):
    config, engine, org = migrated
    command.upgrade(config, "20261014_0010")
    now = datetime(2026, 10, 10, tzinfo=UTC)
    with Session(engine) as session:
        if failure_only:
            record_failure(
                session, organisation_id=org, provider="cisa-kev", attempted_at=now
            )
        else:
            feed = IntelFeed(
                "cisa-kev", now, "v1", "a" * 64, (IntelRecord("CVE-2026-1234", True),)
            )
            snapshot = store_feed(
                session, organisation_id=org, feed=feed, fetched_at=now
            )
            snapshot_id = snapshot.id
        session.commit()
    with pytest.raises(RuntimeError, match="intelligence history"):
        command.downgrade(config, "20261009_0009")
    assert TABLES <= set(inspect(engine).get_table_names())
    with Session(engine) as session:
        assert (
            session.scalar(text("SELECT version_num FROM alembic_version"))
            == "20261014_0010"
        )
        assert session.get(Organisation, org) is not None
        if not failure_only:
            assert session.scalar(select(ThreatIntelSnapshot.id)) == snapshot_id
