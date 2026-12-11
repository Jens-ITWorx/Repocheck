from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.agent_lab import challenges, schemas
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Organisation
from sqlalchemy import CheckConstraint, UniqueConstraint, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_agent_lab_core import registration
from test_scan_v2_ingest import MemoryEvidenceStore


def test_0035_populated_upgrade_parity_source_pin_scope_and_downgrade_guard(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'lab.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0034")
    engine = build_engine(url)
    org, other_org = str(uuid4()), str(uuid4())
    with Session(engine) as session, session.begin():
        session.add_all(
            [
                Organisation(id=org, slug="lab-test", name="Existing tenant"),
                Organisation(id=other_org, slug="other-test", name="Other tenant"),
            ]
        )
    engine.dispose()
    command.upgrade(config, "head")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    inspector = inspect(engine)
    table = Base.metadata.tables["lab_challenge_versions"]
    assert {
        column["name"]: column["nullable"]
        for column in inspector.get_columns(table.name)
    } == {column.name: column.nullable for column in table.columns}
    assert {
        c["name"]: c["sqltext"] for c in inspector.get_check_constraints(table.name)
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
        for fk in inspector.get_foreign_keys(table.name)
    } == {
        (
            fk.name,
            tuple(element.parent.name for element in fk.elements),
            fk.elements[0].column.table.name,
            tuple(element.column.name for element in fk.elements),
            fk.ondelete,
        )
        for fk in table.foreign_key_constraints
    }
    assert {
        (item["name"], tuple(item["column_names"]))
        for item in inspector.get_unique_constraints(table.name)
    } == {
        (c.name, tuple(column.name for column in c.columns))
        for c in table.constraints
        if isinstance(c, UniqueConstraint)
    }
    assert {
        (item["name"], tuple(item["column_names"]))
        for item in inspector.get_indexes(table.name)
    } == {
        (index.name, tuple(column.name for column in index.columns))
        for index in table.indexes
    }
    actor = Actor(
        actor_type="user",
        actor_id=str(uuid4()),
        organisation_id=org,
        role="administrator",
    )
    store = MemoryEvidenceStore()
    with Session(engine) as session, session.begin():
        result = challenges.register(
            session,
            actor,
            schemas.Registration.model_validate(registration()),
            lambda: store,
            "migration",
        )
        retained_org = session.get(Organisation, org)
        assert retained_org is not None and retained_org.name == "Existing tenant"
    identifier = result["challengeVersionId"]
    source = result["manifest"]["sourceEvidenceRef"]["evidenceId"]
    # The source pin prevents deletion, and cannot be rebound to another tenant.
    for statement, params in (
        ("DELETE FROM evidence_objects WHERE id=:id", {"id": source}),
        (
            "UPDATE lab_challenge_versions SET organisation_id=:org WHERE id=:id",
            {"org": other_org, "id": identifier},
        ),
        (
            "UPDATE lab_challenge_versions SET version=0 WHERE id=:id",
            {"id": identifier},
        ),
        (
            "UPDATE lab_challenge_versions SET manifest_digest=:digest WHERE id=:id",
            {"id": identifier, "digest": "g" * 64},
        ),
        (
            "UPDATE lab_challenge_versions SET withdrawn_at=CURRENT_TIMESTAMP WHERE id=:id",
            {"id": identifier},
        ),
    ):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(text(statement), params)
    with Session(engine) as session, session.begin():
        challenges.withdraw(session, actor, identifier, lambda: store, "withdraw")
    engine.dispose()
    with pytest.raises(RuntimeError, match="challenge history must be retained"):
        command.downgrade(config, "20261107_0034")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text("DELETE FROM lab_challenge_versions WHERE id=:id"), {"id": identifier}
        )
    engine.dispose()
    command.downgrade(config, "20261107_0034")
    engine = build_engine(url)
    assert "lab_challenge_versions" not in inspect(engine).get_table_names()
    with engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM evidence_objects WHERE id=:id"),
                {"id": source},
            )
            == 1
        )
        assert (
            connection.scalar(
                text("SELECT name FROM organisations WHERE id=:id"), {"id": org}
            )
            == "Existing tenant"
        )
    engine.dispose()
