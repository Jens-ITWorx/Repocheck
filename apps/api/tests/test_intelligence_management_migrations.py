"""Actual local migration round-trips preserve immutable intelligence/risk history."""

from __future__ import annotations

import copy
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.models import Organisation, User
from repocheck_api.risk.service import evaluate_findings
from sqlalchemy import CheckConstraint, event, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_risk_intelligence_context import NOW, apply, feed, subject

CONFIG_TABLE = "threat_intel_provider_configurations"
CURSOR_TABLE = "intelligence_risk_cursors"
HISTORY_TABLES = (
    "threat_intel_snapshots",
    "threat_intel_records",
    "threat_intel_provider_states",
    "risk_context_versions",
    "risk_context_intel_sources",
    "risk_evaluations",
    "finding_risk_contexts",
    "finding_risk_cursors",
)


@pytest.fixture
def migrated(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'intelligence-management-migrations.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261108_0037")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        prior = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = prior

    with Session(engine) as session, session.begin():
        org, finding = subject(session)
        evaluate_findings(session, organisation_id=org, finding_ids=[finding])
        feed(session, org)
        applied = apply(session, org, finding)
        assert applied is not None
        user = str(uuid4())
        session.add(
            User(
                id=user,
                external_subject="migration-intel:" + uuid4().hex,
                display_name="Migration administrator",
            )
        )
        session.flush()
        # Raw SQL: this schema predates the membership revision added in 0042.
        session.execute(
            text(
                "INSERT INTO organisation_memberships (organisation_id, user_id, role) "
                "VALUES (:org, :user, 'administrator')"
            ),
            {"org": org, "user": user},
        )
    try:
        yield config, engine, org, user
    finally:
        engine.dispose()


def history(engine):
    with engine.connect() as connection:
        return {
            name: copy.deepcopy(
                [
                    dict(row)
                    for row in connection.execute(
                        select(Base.metadata.tables[name])
                    ).mappings()
                ]
            )
            for name in HISTORY_TABLES
        }


def insert_config(connection, org, user, *, revision=1, provider="first-epss"):
    connection.execute(
        text(
            "INSERT INTO threat_intel_provider_configurations (organisation_id,provider,revision,enabled,requested_cves,updated_at,updated_by_user_id) VALUES (:org,:provider,:revision,:enabled,:cves,:at,:user)"
        ),
        {
            "org": org,
            "provider": provider,
            "revision": revision,
            "enabled": True,
            "cves": '["CVE-2026-1234"]',
            "at": NOW,
            "user": user,
        },
    )


def assert_model_parity(engine, name):
    inspector = inspect(engine)
    table = Base.metadata.tables[name]
    assert {
        column["name"]: column["nullable"] for column in inspector.get_columns(name)
    } == {column.name: column.nullable for column in table.columns}
    assert {
        constraint["name"] for constraint in inspector.get_check_constraints(name)
    } == {
        constraint.name
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }
    assert {index["name"] for index in inspector.get_indexes(name)} == {
        index.name for index in table.indexes
    }
    actual = {
        (
            fk["name"],
            tuple(fk["constrained_columns"]),
            fk["referred_table"],
            tuple(fk["referred_columns"]),
            fk.get("options", {}).get("ondelete"),
        )
        for fk in inspector.get_foreign_keys(name)
    }
    expected = {
        (
            fk.name,
            tuple(element.parent.name for element in fk.elements),
            next(iter(fk.elements)).column.table.name,
            tuple(element.column.name for element in fk.elements),
            fk.ondelete,
        )
        for fk in table.foreign_key_constraints
    }
    assert actual == expected


def test_0038_populated_upgrade_literal_constraints_and_member_scope(migrated):
    config, engine, org, user = migrated
    original = history(engine)
    command.upgrade(config, "20261108_0038")
    assert_model_parity(engine, CONFIG_TABLE)
    assert history(engine) == original
    inspector = inspect(engine)
    assert inspector.get_pk_constraint(CONFIG_TABLE)["constrained_columns"] == [
        "organisation_id",
        "provider",
    ]
    fks = inspector.get_foreign_keys(CONFIG_TABLE)
    assert any(
        fk["constrained_columns"] == ["organisation_id", "updated_by_user_id"]
        and fk["referred_table"] == "organisation_memberships"
        for fk in fks
    )
    for revision in [0, -1, 9007199254740992]:
        with pytest.raises(IntegrityError), engine.begin() as connection:
            insert_config(connection, org, user, revision=revision)
    with pytest.raises(IntegrityError), engine.begin() as connection:
        insert_config(connection, org, user, provider="arbitrary-feed")
    other_org, other_user = str(uuid4()), str(uuid4())
    with Session(engine) as session, session.begin():
        session.add(
            Organisation(
                id=other_org,
                slug="other-" + uuid4().hex,
                name="Other tenant",
                mode="real",
            )
        )
        session.add(
            User(
                id=other_user,
                external_subject="migration-other:" + uuid4().hex,
                display_name="Other administrator",
            )
        )
        session.flush()
        # Raw SQL: this schema predates the membership revision added in 0042.
        session.execute(
            text(
                "INSERT INTO organisation_memberships "
                "(organisation_id, user_id, role) VALUES (:org, :user, 'administrator')"
            ),
            {"org": other_org, "user": other_user},
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        insert_config(connection, org, other_user)
    with engine.begin() as connection:
        insert_config(connection, org, user)
    with pytest.raises(RuntimeError, match="configuration must be retained"):
        command.downgrade(config, "20261108_0037")
    assert CONFIG_TABLE in inspect(engine).get_table_names()
    assert history(engine) == original


def test_0038_empty_configuration_downgrade_preserves_existing_feed_context_and_risk(
    migrated,
):
    config, engine, _org, _user = migrated
    original = history(engine)
    command.upgrade(config, "20261108_0038")
    command.downgrade(config, "20261108_0037")
    assert CONFIG_TABLE not in inspect(engine).get_table_names()
    assert history(engine) == original


def test_0039_cursor_is_rebuildable_progress_without_finding_fk_or_history_deletion(
    migrated,
):
    config, engine, org, user = migrated
    original = history(engine)
    command.upgrade(config, "20261108_0039")
    assert_model_parity(engine, CURSOR_TABLE)
    assert inspect(engine).get_pk_constraint(CURSOR_TABLE)["constrained_columns"] == [
        "organisation_id"
    ]
    assert all(
        fk["referred_table"] != "findings"
        for fk in inspect(engine).get_foreign_keys(CURSOR_TABLE)
    )
    with engine.begin() as connection:
        insert_config(connection, org, user)
        # A deleted/nonexistent Finding position is valid: this is optimisation,
        # not retained evidence or a reference authorising another Finding.
        connection.execute(
            text(
                "INSERT INTO intelligence_risk_cursors (organisation_id,after_finding_id,last_pass_at) VALUES (:org,:after,:at)"
            ),
            {"org": org, "after": str(uuid4()), "at": NOW},
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE intelligence_risk_cursors SET after_finding_id='not-a-uuid-length' WHERE organisation_id=:org"
            ),
            {"org": org},
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO intelligence_risk_cursors (organisation_id,after_finding_id,last_pass_at) VALUES (:org,NULL,:at)"
            ),
            {"org": str(uuid4()), "at": NOW},
        )
    command.downgrade(config, "20261108_0038")
    assert CURSOR_TABLE not in inspect(engine).get_table_names()
    assert history(engine) == original
    with engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT revision,enabled FROM threat_intel_provider_configurations WHERE organisation_id=:org"
            ),
            {"org": org},
        ).one() == (1, 1)
    command.upgrade(config, "20261108_0039")
    with engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT count(*) FROM intelligence_risk_cursors"))
            == 0
        )
    assert history(engine) == original
