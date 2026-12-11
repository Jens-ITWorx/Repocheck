from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
import repocheck_api.models  # noqa: F401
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
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable

TABLES = (
    "estate_schedules",
    "estate_jobs",
    "estate_job_attempts",
    "estate_evaluations",
)


def database(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'estate-scheduler.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0036")
    return config, url


def seed_human(url):
    # Opaque referenced IDs isolate migration row/check preservation from domain
    # fixture setup. This connection alone disables FK enforcement for seeding.
    engine = build_engine(url)
    row_id, org, collector = (str(uuid4()) for _ in range(3))
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text("""
            INSERT INTO estate_evaluations
            (id,organisation_id,collector_id,policy_version_id,definition_digest,
             input,input_digest,evidence_digest,result,evaluation_digest,
             pre_exception_decision,decision,actor_type,actor_id,audit_event_id,evaluated_at)
            VALUES (:id,:org,:collector,:policy,:digest,:input,:digest,:digest,
                    :result,:digest,'pass','pass','user',:actor,:audit,:at)
        """),
            dict(
                id=row_id,
                org=org,
                collector=collector,
                policy=str(uuid4()),
                digest="a" * 64,
                input='{"schemaVersion":"retained-human-input","value":1}',
                result='{"retained":true}',
                actor=str(uuid4()),
                audit=str(uuid4()),
                at="2026-11-08 00:00:00.000000",
            ),
        )
        connection.commit()
        before = dict(
            connection.execute(
                text("SELECT * FROM estate_evaluations WHERE id=:id"), {"id": row_id}
            )
            .mappings()
            .one()
        )
    engine.dispose()
    return row_id, org, collector, before


def test_0037_populated_human_upgrade_and_empty_scheduler_downgrade(
    tmp_path, monkeypatch
):
    config, url = database(tmp_path, monkeypatch)
    identifier, _, _, before = seed_human(url)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)
    with engine.connect() as connection:
        after = dict(
            connection.execute(
                text("SELECT * FROM estate_evaluations WHERE id=:id"),
                {"id": identifier},
            )
            .mappings()
            .one()
        )
    assert {key: after[key] for key in before} == before
    assert after["scheduled_job_id"] is None and after["scheduled_attempt_id"] is None
    engine.dispose()
    command.downgrade(config, "20261107_0036")
    engine = build_engine(url)
    with engine.connect() as connection:
        restored = dict(
            connection.execute(
                text("SELECT * FROM estate_evaluations WHERE id=:id"),
                {"id": identifier},
            )
            .mappings()
            .one()
        )
    assert restored == before
    assert "estate_jobs" not in inspect(engine).get_table_names()
    assert inspect(engine).get_check_constraints("estate_evaluations")
    engine.dispose()


def test_0037_schema_parity_and_postgresql_constraint_names(tmp_path, monkeypatch):
    config, url = database(tmp_path, monkeypatch)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)
    inspector = inspect(engine)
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
            (c.name, tuple(col.name for col in c.columns))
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
                tuple(col.name for col in c.columns),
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
        for constraint in table.constraints:
            if constraint.name and not getattr(constraint, "use_alter", False):
                assert ddl.count(f"CONSTRAINT {constraint.name} ") == 1
    engine.dispose()


def test_0037_refuses_downgrade_with_schedule_history(tmp_path, monkeypatch):
    config, url = database(tmp_path, monkeypatch)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text("""INSERT INTO estate_schedules
          (id,organisation_id,collector_id,revision,enabled,interval_seconds,next_due_at,updated_at,updated_by_user_id)
          VALUES (:id,:org,:collector,1,0,3600,NULL,:at,:actor)"""),
            dict(
                id=str(uuid4()),
                org=str(uuid4()),
                collector=str(uuid4()),
                at="2026-11-08 00:00:00",
                actor=str(uuid4()),
            ),
        )
        connection.commit()
    engine.dispose()
    with pytest.raises(RuntimeError, match="scheduler history must be retained"):
        command.downgrade(config, "20261107_0036")
    engine = build_engine(url)
    assert "estate_job_attempts" in inspect(engine).get_table_names()
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM estate_schedules")) == 1
    engine.dispose()


def test_0037_system_actor_requires_exact_job_and_attempt_binding(
    tmp_path, monkeypatch
):
    config, url = database(tmp_path, monkeypatch)
    identifier, _, _, _ = seed_human(url)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)
    for assignment in (
        "actor_type='system'",
        "scheduled_job_id='foreign-job'",
        "scheduled_attempt_id='foreign-attempt'",
        "actor_type='system',scheduled_job_id='foreign-job',scheduled_attempt_id='foreign-attempt'",
    ):
        with engine.connect() as connection:
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(f"UPDATE estate_evaluations SET {assignment} WHERE id=:id"),
                    {"id": identifier},
                )
            connection.rollback()
    engine.dispose()


def test_0037_migration_is_standalone_and_keeps_historical_parent():
    source = (
        Path(__file__).resolve().parents[1]
        / "migrations/versions/20261108_0037_estate_scheduler.py"
    ).read_text(encoding="utf-8")
    assert 'down_revision = "20261107_0036"' in source
    assert "repocheck_api.models" not in source
    assert "Base.metadata" not in source
    assert "uq_agent_task_outcomes_org_id" not in source


def test_0037_composite_attempt_fk_rejects_cross_job_and_cross_org(
    tmp_path, monkeypatch
):
    config, url = database(tmp_path, monkeypatch)
    identifier, org, collector, _ = seed_human(url)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)
    schedule, job_a, job_b, attempt_a, attempt_b = (str(uuid4()) for _ in range(5))
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text("""INSERT INTO estate_schedules
          (id,organisation_id,collector_id,revision,enabled,interval_seconds,next_due_at,updated_at,updated_by_user_id)
          VALUES (:id,:org,:collector,1,0,3600,NULL,:at,:actor)"""),
            dict(
                id=schedule,
                org=org,
                collector=collector,
                at="2026-11-08 00:00:00",
                actor=str(uuid4()),
            ),
        )
        for job, attempt in ((job_a, attempt_a), (job_b, attempt_b)):
            connection.execute(
                text("""INSERT INTO estate_jobs
              (id,organisation_id,collector_id,schedule_id,schedule_revision,scheduled_for,enqueued_at,
               policy_version_id,definition_digest,activation_sequence,request,request_digest,status,active_slot,attempt_count,finished_at,error_code)
              VALUES (:id,:org,:collector,:schedule,1,:at,:at,:policy,:digest,0,'{}',:digest,'cancelled',NULL,1,:at,'ESTATE_JOB_CANCELLED')"""),
                dict(
                    id=job,
                    org=org,
                    collector=collector,
                    schedule=schedule,
                    at="2026-11-08 00:00:00",
                    policy=str(uuid4()),
                    digest="a" * 64,
                ),
            )
            connection.execute(
                text("""INSERT INTO estate_job_attempts
              (id,organisation_id,job_id,number,worker_id,lease_hash,claim_digest,started_at,lease_until,status,closed_at)
              VALUES (:id,:org,:job,1,:worker,:digest,:digest,:at,:until,'cancelled',:at)"""),
                dict(
                    id=attempt,
                    org=org,
                    job=job,
                    worker=str(uuid4()),
                    digest="a" * 64,
                    at="2026-11-08 00:00:00",
                    until="2026-11-08 00:05:00",
                ),
            )
        connection.commit()
        # SQLite ignores this pragma inside a transaction, and the driver opens
        # one implicitly; switch it on the raw connection in autocommit mode.
        raw = connection.connection.dbapi_connection
        prior = raw.autocommit  # type: ignore[union-attr]
        raw.autocommit = True  # type: ignore[union-attr]
        raw.execute("PRAGMA foreign_keys=ON")  # type: ignore[union-attr]
        raw.autocommit = prior  # type: ignore[union-attr]
        assert connection.scalar(text("PRAGMA foreign_keys")) == 1
        for selected_org, attempt in ((org, attempt_b), (str(uuid4()), attempt_a)):
            with pytest.raises(IntegrityError):
                connection.execute(
                    text("""UPDATE estate_evaluations SET actor_type='system',actor_id=:job,
                  organisation_id=:org,scheduled_job_id=:job,scheduled_attempt_id=:attempt WHERE id=:id"""),
                    dict(id=identifier, org=selected_org, job=job_a, attempt=attempt),
                )
            connection.rollback()
        connection.execute(
            text("""UPDATE estate_evaluations SET actor_type='system',actor_id=:job,
          scheduled_job_id=:job,scheduled_attempt_id=:attempt WHERE id=:id"""),
            dict(id=identifier, job=job_a, attempt=attempt_a),
        )
        connection.commit()
    engine.dispose()
