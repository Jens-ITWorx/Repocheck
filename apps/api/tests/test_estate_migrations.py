from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from sqlalchemy import CheckConstraint, inspect, text


def test_0033_populated_upgrade_parity_history_guard_and_empty_downgrade(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'estate.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0032")
    engine = build_engine(url)
    legacy = '{"kind":"release","legacy":"exact prior bytes"}'
    identifier = str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO policy_versions (id,organisation_id,kind,version,title,definition,definition_digest,origin,created_by_user_id,created_at) VALUES (:id,NULL,'release','legacy-release','Legacy',:definition,:digest,'builtin',NULL,CURRENT_TIMESTAMP)"
            ),
            {"id": identifier, "definition": legacy, "digest": "a" * 64},
        )
    engine.dispose()
    command.upgrade(config, "20261107_0033")
    engine = build_engine(url)
    inspector = inspect(engine)
    # estate_evaluations is reshaped by 0037; its model parity is asserted
    # there. At 0033 only the tables unchanged since can match the models.
    assert "estate_evaluations" in inspector.get_table_names()
    for name in ("policy_versions", "policy_activations"):
        table = Base.metadata.tables[name]
        assert {c["name"] for c in inspector.get_columns(name)} == set(
            table.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            (
                fk["name"],
                tuple(fk["constrained_columns"]),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk["options"].get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(name)
        } == {
            (
                fk.name,
                tuple(e.parent.name for e in fk.elements),
                fk.elements[0].column.table.name,
                tuple(e.column.name for e in fk.elements),
                fk.ondelete,
            )
            for fk in table.foreign_key_constraints
        }
    with engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT definition FROM policy_versions WHERE id=:id"),
                {"id": identifier},
            )
            == legacy
        )
    engine.dispose()
    command.downgrade(config, "20261107_0032")
    command.upgrade(config, "20261107_0033")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE policy_versions SET kind='estate', definition=:definition WHERE id=:id"
            ),
            {"id": identifier, "definition": '{"kind":"estate"}'},
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="Estate policy history must be retained"):
        command.downgrade(config, "20261107_0032")
