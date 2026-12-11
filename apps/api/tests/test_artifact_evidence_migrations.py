from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from sqlalchemy import CheckConstraint, UniqueConstraint, inspect, text


def test_0043_additive_upgrade_model_parity_and_guarded_history(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'artifact-evidence.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261108_0042")
    engine = build_engine(url)
    org = str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id,slug,name,mode) VALUES (:id,'retained-org','Retained','real')"
            ),
            {"id": org},
        )
    command.upgrade(config, "20261116_0043")
    inspector = inspect(engine)
    tables = (
        "artifact_evidence_records",
        "security_passport_supplements",
        "security_passport_supplement_evidence_pins",
    )
    for name in tables:
        model = Base.metadata.tables[name]
        assert {c["name"] for c in inspector.get_columns(name)} == set(
            model.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in model.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            tuple(c["column_names"]) for c in inspector.get_unique_constraints(name)
        } == {
            tuple(c.name for c in constraint.columns)
            for constraint in model.constraints
            if isinstance(constraint, UniqueConstraint)
        }
        assert {
            tuple(fk["constrained_columns"]): (
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk["options"].get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(name)
        } == {
            tuple(e.parent.name for e in fk.elements): (
                fk.referred_table.name,
                tuple(e.column.name for e in fk.elements),
                fk.ondelete,
            )
            for fk in model.foreign_key_constraints
        }
    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT name FROM organisations WHERE id=:id"), {"id": org}
            ).scalar_one()
            == "Retained"
        )
    # Isolate the downgrade's guard with an otherwise deliberately unlinked row.
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO artifact_evidence_records (id,organisation_id,request_id,evidence_id,provenance_id,repository_id,repository_revision_id,created_by_actor_id,artifact_digest,statement_json,statement_digest,metadata_digest,created_by_actor_type,created_at) VALUES (:id,:org,:request,:evidence,:provenance,:repo,:revision,:actor,:artifact,'{}',:hash,:hash,'user',CURRENT_TIMESTAMP)"
            ),
            {
                "id": str(uuid4()),
                "org": org,
                "request": str(uuid4()),
                "evidence": str(uuid4()),
                "provenance": str(uuid4()),
                "repo": str(uuid4()),
                "revision": str(uuid4()),
                "actor": str(uuid4()),
                "artifact": "sha256:" + "a" * 64,
                "hash": "b" * 64,
            },
        )
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261108_0042")
    assert all(inspect(engine).has_table(name) for name in tables)
    engine.dispose()


def test_0044_preserves_previous_schema_and_guards_disposal_history(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'disposal.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0043")
    engine = build_engine(url)
    before = set(inspect(engine).get_table_names())
    command.upgrade(config, "20261116_0044")
    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == before | {"evidence_disposals"}
    model = Base.metadata.tables["evidence_disposals"]
    assert {c["name"] for c in inspector.get_columns(model.name)} == set(
        model.columns.keys()
    )
    assert {
        c["name"]: c["sqltext"] for c in inspector.get_check_constraints(model.name)
    } == {
        c.name: str(c.sqltext)
        for c in model.constraints
        if isinstance(c, CheckConstraint)
    }
    assert {
        tuple(c["column_names"]) for c in inspector.get_unique_constraints(model.name)
    } == {
        tuple(c.name for c in constraint.columns)
        for constraint in model.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    # Guard only: the domain validator additionally requires a canonical metadata
    # snapshot and matching audits; neither is fabricated as runtime evidence.
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO evidence_disposals (id,organisation_id,request_id,evidence_id,actor_id,sha256,size_bytes,object_key,metadata_json,metadata_digest,policy_version,status,created_at) VALUES (:id,:org,:request,:evidence,:actor,:digest,1,'unused','{}',:digest,'orphan-raw-report-v1','pending',CURRENT_TIMESTAMP)"
            ),
            {
                "id": str(uuid4()),
                "org": str(uuid4()),
                "request": str(uuid4()),
                "evidence": str(uuid4()),
                "actor": str(uuid4()),
                "digest": "a" * 64,
            },
        )
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261116_0043")
    assert inspect(engine).has_table("evidence_disposals")
    engine.dispose()
