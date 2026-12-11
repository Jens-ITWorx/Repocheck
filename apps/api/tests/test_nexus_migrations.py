from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Organisation
from repocheck_api.nexus import capture_schemas, captures
from sqlalchemy import CheckConstraint, UniqueConstraint, event, inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable
from test_scan_v2_ingest import MemoryEvidenceStore


def test_postgresql_capture_ddl_has_unique_constraint_names_and_one_0023_key():
    names = (
        "nexus_captures",
        "nexus_capture_source_pins",
        "nexus_capture_prune_events",
        "agent_task_outcomes",
        "finding_remediation_verifications",
    )
    for name in names:
        table = Base.metadata.tables[name]
        constraint_names = [c.name for c in table.constraints if c.name is not None]
        assert len(constraint_names) == len(set(constraint_names)), name
        ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
        for constraint_name in constraint_names:
            assert ddl.count(f"CONSTRAINT {constraint_name} ") == 1
    outcome = Base.metadata.tables["agent_task_outcomes"]
    ddl = str(CreateTable(outcome).compile(dialect=postgresql.dialect()))
    assert ddl.count("CONSTRAINT uq_agent_task_outcomes_org_id UNIQUE") == 1


def test_0036_populated_upgrade_typed_pins_parity_and_history_guard(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'captures.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0035")
    engine = build_engine(url)
    org, other = str(uuid4()), str(uuid4())
    with Session(engine) as session, session.begin():
        session.add_all(
            [
                Organisation(id=org, slug="captures-test", name="Existing tenant"),
                Organisation(id=other, slug="other-test", name="Other tenant"),
            ]
        )
    assert [
        c["name"] for c in inspect(engine).get_unique_constraints("agent_task_outcomes")
    ].count("uq_agent_task_outcomes_org_id") == 1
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
    names = (
        "nexus_captures",
        "nexus_capture_source_pins",
        "nexus_capture_prune_events",
        "agent_task_outcomes",
        "finding_remediation_verifications",
    )
    for name in names:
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
            (c.name, tuple(col.name for col in c.columns))
            for c in table.constraints
            if isinstance(c, UniqueConstraint)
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
        assert {
            (i["name"], tuple(i["column_names"])) for i in inspector.get_indexes(name)
        } == {(i.name, tuple(c.name for c in i.columns)) for i in table.indexes}
    actor = Actor("user", str(uuid4()), org, role="administrator")
    store = MemoryEvidenceStore()
    body = capture_schemas.CaptureRequest.model_validate(
        {
            "schemaVersion": "nexus-capture-request-v1",
            "requestId": str(uuid4()),
            "sceneType": "security_universe",
            "selector": {"kind": "universe"},
        }
    )
    with Session(engine) as session, session.begin():
        created = captures.create(session, actor, body, lambda: store, "migration")
    with engine.connect() as connection:
        evidence_id = connection.scalar(
            text("SELECT payload_evidence_id FROM nexus_captures WHERE id=:id"),
            {"id": created["captureId"]},
        )
        assert (
            connection.scalar(
                text("SELECT name FROM organisations WHERE id=:id"), {"id": org}
            )
            == "Existing tenant"
        )
    # Real DB enforcement: the capture payload cannot be deleted or rebound.
    for query, values in (
        ("DELETE FROM evidence_objects WHERE id=:id", {"id": evidence_id}),
        (
            "UPDATE nexus_captures SET organisation_id=:org WHERE id=:id",
            {"org": other, "id": created["captureId"]},
        ),
        (
            "UPDATE nexus_captures SET manifest_digest=:digest WHERE id=:id",
            {"digest": "g" * 64, "id": created["captureId"]},
        ),
    ):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(text(query), values)
    pin_values = {
        "id": str(uuid4()),
        "org": org,
        "capture": created["captureId"],
        "source": evidence_id,
        "until": created["historyAvailableUntil"],
    }
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO nexus_capture_source_pins (id,organisation_id,capture_id,source_kind,source_id,evidence_id,pin_until) VALUES (:id,:org,:capture,'evidence',:source,:source,:until)"
            ),
            pin_values,
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("UPDATE nexus_capture_source_pins SET scan_id=:source WHERE id=:id"),
            pin_values,
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="capture history must be retained"):
        command.downgrade(config, "20261107_0035")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM nexus_capture_source_pins"))
        connection.execute(text("DELETE FROM nexus_captures"))
    engine.dispose()
    command.downgrade(config, "20261107_0035")
    engine = build_engine(url)
    assert "nexus_captures" not in inspect(engine).get_table_names()
    # 0036 may not drop the already deployed 0023 key during rollback.
    assert [
        c["name"] for c in inspect(engine).get_unique_constraints("agent_task_outcomes")
    ].count("uq_agent_task_outcomes_org_id") == 1
    with engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM evidence_objects WHERE id=:id"),
                {"id": evidence_id},
            )
            == 1
        )
    engine.dispose()
