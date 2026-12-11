from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    Finding,
    RiskContextIntelSource,
    RiskContextVersion,
    ThreatIntelSnapshot,
)
from repocheck_api.risk.service import evaluate_findings
from sqlalchemy import CheckConstraint, UniqueConstraint, event, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_risk_intelligence_context import apply, feed, risk, subject

TABLES = {"risk_context_versions", "risk_context_intel_sources"}


@pytest.fixture(params=["20261009_0009", "20261014_0010"])
def migrated(request, tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'risk-context.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, request.param)
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    with Session(engine) as session:
        org, finding = subject(session)
        baseline = evaluate_findings(
            session, organisation_id=org, finding_ids=[finding]
        )[0]
        snapshot_id = None
        if request.param == "20261014_0010":
            snapshot_id = feed(session, org).id
        session.commit()
    yield config, engine, org, finding, baseline, snapshot_id
    engine.dispose()


def test_actual_upgrade_preserves_populated_0009_0010_and_schema_parity(migrated):
    config, engine, org, finding, baseline, snapshot_id = migrated
    command.upgrade(config, "20261014_0011")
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
        model_fks = {
            (
                tuple(fk.parent.name for fk in constraint.elements),
                tuple(fk.target_fullname for fk in constraint.elements),
                constraint.ondelete,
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
                constraint["options"].get("ondelete"),
            )
            for constraint in inspector.get_foreign_keys(name)
        }
        assert actual_fks == model_fks
    with Session(engine) as session:
        retained_finding = session.get(Finding, finding)
        assert retained_finding is not None and retained_finding.organisation_id == org
        assert risk(session, org, finding)["evaluationId"] == baseline
        if snapshot_id is not None:
            assert session.get(ThreatIntelSnapshot, snapshot_id) is not None
    command.downgrade(config, "20261014_0010")
    assert not TABLES.intersection(inspect(engine).get_table_names())
    command.upgrade(config, "20261014_0011")


@pytest.mark.parametrize("remove_sources", [False, True])
def test_downgrade_refuses_retained_version_or_sources_before_any_ddl(
    migrated, remove_sources
):
    config, engine, org, finding, _baseline, _snapshot_id = migrated
    command.upgrade(config, "20261014_0011")
    with Session(engine) as session:
        feed(session, org)
        row = apply(session, org, finding)
        context_id = row.input_snapshot["context"]["intelligenceContextId"]
        if remove_sources:
            for source in session.scalars(select(RiskContextIntelSource)):
                session.delete(source)
        session.commit()
    with pytest.raises(RuntimeError, match="risk context history"):
        command.downgrade(config, "20261014_0010")
    assert TABLES <= set(inspect(engine).get_table_names())
    with Session(engine) as session:
        assert (
            session.scalar(text("SELECT version_num FROM alembic_version"))
            == "20261014_0011"
        )
        assert session.get(RiskContextVersion, context_id) is not None


def test_database_enforces_context_tenant_finding_cve_and_source_provider_bindings(
    migrated,
):
    config, engine, org, finding, _baseline, _snapshot_id = migrated
    command.upgrade(config, "20261014_0011")
    with Session(engine) as session:
        feed(session, org)
        row = apply(session, org, finding)
        other_org, other_finding = subject(session)
        session.commit()
        source = session.scalar(select(RiskContextIntelSource))
        assert source is not None
        for attribute, invalid in (
            ("organisation_id", other_org),
            ("finding_id", other_finding),
            ("cve_id", "CVE-2026-5678"),
            ("provider", "cisa-kev"),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                setattr(source, attribute, invalid)
                session.flush()
        assert risk(session, org, finding)["evaluationId"] == row.id
        version = session.get(RiskContextVersion, source.context_id)
        for attribute, invalid in (
            ("payload", None),
            ("payload", {"text": "x" * 8192}),
            ("content_digest", "g" * 64),
            ("cve_id", "CVE-X"),
        ):
            with pytest.raises(IntegrityError), session.begin_nested():
                setattr(version, attribute, invalid)
                session.flush()
        assert risk(session, org, finding)["score"] == 41


def test_empty_database_upgrades_through_head_without_fabricating_contexts(
    tmp_path, monkeypatch
):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'empty-context.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261014_0011")
    engine = build_engine(url)
    try:
        with Session(engine) as session:
            assert session.scalar(select(RiskContextVersion.id)) is None
            assert session.scalar(select(RiskContextIntelSource.context_id)) is None
        command.downgrade(config, "20261014_0010")
    finally:
        engine.dispose()
