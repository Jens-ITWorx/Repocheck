from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    AuditEvent,
    ProjectSlaPolicyActivation,
    ProjectSlaPolicySelection,
    ProjectSlaPolicyVersion,
    RiskEvaluation,
)
from repocheck_api.risk.service import get_finding_risk
from repocheck_api.sla.service import get_project_sla
from sqlalchemy import CheckConstraint, UniqueConstraint, event, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_risk_intelligence_context import apply, feed
from test_sla_core import NOW, policy
from test_sla_service import ACTOR, configure, deactivate, project_subject

TABLES = {
    "project_sla_policy_versions",
    "project_sla_policy_activations",
    "project_sla_policy_selections",
}


@pytest.fixture
def migrated(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'sla.db'}"
    # Temporary in-process test setting isolates Alembic's existing env override.
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261014_0011")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    with Session(engine) as session:
        org, project_id, _, finding = project_subject(session)
        feed(session, org)
        apply(session, org, finding)
        session.commit()
        proof = get_finding_risk(session, organisation_id=org, finding_id=finding)
    yield config, engine, org, project_id, finding, proof
    engine.dispose()


def test_actual_populated_0011_upgrade_parity_and_clean_downgrade_preserve_exact_risk(
    migrated,
):
    config, engine, org, project_id, finding, proof = migrated
    command.upgrade(config, "20261014_0012")
    inspector = inspect(engine)
    assert TABLES <= set(inspector.get_table_names())
    queue_index = next(
        index
        for index in inspector.get_indexes("findings")
        if index["name"] == "ix_findings_action_queue"
    )
    assert queue_index["column_names"] == [
        "organisation_id",
        "operational_state",
        "first_seen_at",
        "id",
    ]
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
            if isinstance(constraint, CheckConstraint)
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
        actual = {
            (
                tuple(constraint["constrained_columns"]),
                tuple(
                    f"{constraint['referred_table']}.{column}"
                    for column in constraint["referred_columns"]
                ),
                constraint["options"].get("ondelete"),
            )
            for constraint in inspector.get_foreign_keys(name)
        }
        expected = {
            (
                tuple(fk.parent.name for fk in constraint.elements),
                tuple(fk.target_fullname for fk in constraint.elements),
                constraint.ondelete,
            )
            for constraint in model.foreign_key_constraints
        }
        assert actual == expected
    with Session(engine) as session:
        assert (
            get_finding_risk(session, organisation_id=org, finding_id=finding) == proof
        )
        assert (
            get_project_sla(session, organisation_id=org, project_id=project_id)[
                "status"
            ]
            == "not_configured"
        )
        assert session.scalar(select(ProjectSlaPolicyVersion.id)) is None
    command.downgrade(config, "20261014_0011")
    assert not TABLES.intersection(inspect(engine).get_table_names())
    assert "ix_findings_action_queue" not in {
        index["name"] for index in inspect(engine).get_indexes("findings")
    }
    command.upgrade(config, "20261014_0012")


@pytest.mark.parametrize("retained", ["definition_only", "active", "deactivated"])
def test_downgrade_refuses_any_retained_config_or_history_before_ddl(
    migrated, retained
):
    config, engine, org, project_id, finding, proof = migrated
    command.upgrade(config, "20261014_0012")
    with Session(engine) as session:
        if retained == "definition_only":
            definition = policy()
            session.add(
                ProjectSlaPolicyVersion(
                    id=str(uuid4()),
                    organisation_id=org,
                    project_id=project_id,
                    version=definition.version,
                    content_digest=definition.content_digest,
                    definition=definition.as_dict(),
                    created_by_actor_type="user",
                    created_by_actor_id=ACTOR,
                    created_at=NOW,
                )
            )
        else:
            configure(session, org, project_id)
            if retained == "deactivated":
                deactivate(session, org, project_id)
        session.commit()
    with pytest.raises(RuntimeError, match="SLA policy history"):
        command.downgrade(config, "20261014_0011")
    assert TABLES <= set(inspect(engine).get_table_names())
    assert "ix_findings_action_queue" in {
        index["name"] for index in inspect(engine).get_indexes("findings")
    }
    with Session(engine) as session:
        assert (
            session.scalar(text("SELECT version_num FROM alembic_version"))
            == "20261014_0012"
        )
        assert (
            get_finding_risk(session, organisation_id=org, finding_id=finding) == proof
        )


def test_actual_database_rejects_foreign_project_selection_or_digest_and_history_pruning(
    migrated,
):
    config, engine, org, project_id, _, _ = migrated
    command.upgrade(config, "20261014_0012")
    with Session(engine) as session:
        configure(session, org, project_id)
        other_org, other_project, _, _ = project_subject(session)
        configure(session, other_org, other_project)
        session.commit()
        selection = session.get(ProjectSlaPolicySelection, (org, project_id))
        assert selection is not None
        activation = session.get(ProjectSlaPolicyActivation, selection.activation_id)
        assert activation is not None
        other = session.get(ProjectSlaPolicySelection, (other_org, other_project))
        assert other is not None
        for attribute, selection_value in (
            ("activation_id", other.activation_id),
            ("sequence", 2),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                setattr(selection, attribute, selection_value)
                session.flush()
        for attribute, activation_value in (
            ("content_digest", "a" * 64),
            ("actor_type", "service"),
            ("audit_event_id", str(uuid4())),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                setattr(activation, attribute, activation_value)
                session.flush()
        version = session.get(ProjectSlaPolicyVersion, activation.policy_version_id)
        assert version is not None
        for attribute, version_value in (
            ("definition", None),
            ("definition", {"prose": "x" * 2048}),
            ("content_digest", "g" * 64),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                setattr(version, attribute, version_value)
                session.flush()
        for row in (
            version,
            activation,
            session.get(AuditEvent, activation.audit_event_id),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                session.delete(row)
                session.flush()


def test_fresh_upgrade_to_head_does_not_create_policy_risk_or_selection(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'empty-sla.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261014_0012")
    engine = build_engine(url)
    try:
        with Session(engine) as session:
            assert session.scalar(select(ProjectSlaPolicyVersion.id)) is None
            assert session.scalar(select(ProjectSlaPolicyActivation.id)) is None
            assert session.scalar(select(ProjectSlaPolicySelection.project_id)) is None
            assert session.scalar(select(RiskEvaluation.id)) is None
        command.downgrade(config, "20261014_0011")
    finally:
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="managed PostgreSQL migration gate",
)
def test_actual_services_populated_0011_upgrade_keeps_risk_proof_and_new_index(
    monkeypatch,
):
    from scan_test_support import _alembic_config, isolated_scan_services

    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        # This URL contains only the helper's UUID-scoped disposable schema.
        monkeypatch.delenv("REPOCHECK_DATABASE_URL", raising=False)
        config = _alembic_config(services.engine.url)
        command.downgrade(config, "20261014_0011")
        with services.sessions() as session, session.begin():
            org, project_id, _, finding = project_subject(session)
            feed(session, org)
            apply(session, org, finding)
        with services.sessions() as session:
            original = get_finding_risk(
                session, organisation_id=org, finding_id=finding
            )
        command.upgrade(config, "20261014_0012")
        assert "ix_findings_action_queue" in {
            index["name"] for index in inspect(services.engine).get_indexes("findings")
        }
        with services.sessions() as session:
            assert (
                get_finding_risk(session, organisation_id=org, finding_id=finding)
                == original
            )
            assert (
                get_project_sla(session, organisation_id=org, project_id=project_id)[
                    "status"
                ]
                == "not_configured"
            )
