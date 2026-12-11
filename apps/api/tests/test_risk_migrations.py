from __future__ import annotations

import ast
import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.models import (
    Finding,
    FindingRiskContext,
    FindingRiskCursor,
    Organisation,
    RiskEvaluation,
    RiskModelVersion,
)
from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

_DEFAULT_ID = "da10cfa1-7178-5291-a14f-bc4dca9ba4af"
_DEFAULT_DIGEST = "cb5aaa0dfc864a064de932efb861ee81525b405184e651f14727e3366e992dd5"
_RISK_TABLES = {
    "risk_model_versions",
    "finding_risk_contexts",
    "risk_model_activations",
    "organisation_risk_model_selections",
    "risk_evaluations",
    "finding_risk_cursors",
}


def test_risk_migration_constraint_names_fit_postgresql() -> None:
    migration = (
        Path(__file__).resolve().parents[1]
        / "migrations/versions/20261001_0008_risk_v1.py"
    )
    names = [
        keyword.value.value
        for node in ast.walk(ast.parse(migration.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        for keyword in node.keywords
        if keyword.arg == "name"
        and isinstance(keyword.value, ast.Constant)
        and isinstance(keyword.value.value, str)
    ]
    assert names
    for name in names:
        postgresql.dialect().validate_identifier(name)


def _config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[AlembicConfig, str]:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    database_url = f"sqlite+pysqlite:///{tmp_path / 'risk-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option("sqlalchemy.url", database_url)
    return config, database_url


def _foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection: Any, _record: Any) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _seed_0007_finding(engine: Engine) -> tuple[str, str]:
    organisation_id = str(uuid4())
    finding_id = str(uuid4())
    now = datetime.now(UTC)
    with Session(engine) as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"risk-migration-{uuid4().hex}",
                name="Preserved risk migration finding",
                mode="real",
            )
        )
        session.flush()
        session.add(
            Finding(
                id=finding_id,
                organisation_id=organisation_id,
                finding_type="vulnerability",
                fingerprint_version="canonical-vulnerability-v1",
                fingerprint="1" * 64,
                identity_snapshot={"schemaVersion": "finding-identity-v1"},
                lineage_kind="immutable",
                repository_id=None,
                subject_type="image",
                subject_identity=f"sha256:{'a' * 64}",
                state="active",
                operational_state="historical",
                metadata_snapshot={"schemaVersion": "finding-metadata-v1"},
                metadata_digest="2" * 64,
                first_seen_at=now,
                last_seen_at=now,
            )
        )
        session.commit()
    return organisation_id, finding_id


def test_risk_migration_preserves_findings_seeds_default_and_guards_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, database_url = _config(tmp_path, monkeypatch)
    command.upgrade(config, "20261001_0007")
    engine = create_engine(database_url)
    _foreign_keys(engine)
    organisation_id, finding_id = _seed_0007_finding(engine)
    try:
        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert _RISK_TABLES <= set(inspector.get_table_names())

        with Session(engine) as session:
            finding = session.get(Finding, finding_id)
            assert finding is not None
            assert finding.organisation_id == organisation_id
            model = session.get(RiskModelVersion, _DEFAULT_ID)
            assert model is not None
            assert model.version == "risk-v1"
            assert model.definition_digest == _DEFAULT_DIGEST
            assert model.definition["schemaVersion"] == "risk-model-definition-v1"
            canonical_definition = json.dumps(
                model.definition,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
            assert hashlib.sha256(canonical_definition).hexdigest() == _DEFAULT_DIGEST

            context = FindingRiskContext(
                id=str(uuid4()),
                organisation_id=organisation_id,
                finding_id=finding_id,
                snapshot={"schemaVersion": "risk-context-v1", "dataMode": "unknown"},
                context_digest="3" * 64,
            )
            session.add(context)
            session.commit()
            context_id = context.id

        with pytest.raises(RuntimeError, match="risk records"):
            command.downgrade(config, "20261001_0007")
        assert _RISK_TABLES <= set(inspect(engine).get_table_names())
        with Session(engine) as session:
            context_row = session.get(FindingRiskContext, context_id)
            assert context_row is not None
            model = session.get(RiskModelVersion, _DEFAULT_ID)
            assert model is not None
            original_definition = model.definition
            session.delete(context_row)
            session.commit()

        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE risk_model_versions SET definition=:definition WHERE id=:id"
                ),
                {
                    "id": _DEFAULT_ID,
                    "definition": json.dumps({"schemaVersion": "tampered"}),
                },
            )
        with pytest.raises(RuntimeError, match="default risk model"):
            command.downgrade(config, "20261001_0007")
        assert _RISK_TABLES <= set(inspect(engine).get_table_names())

        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE risk_model_versions SET definition=:definition WHERE id=:id"
                ),
                {"id": _DEFAULT_ID, "definition": json.dumps(original_definition)},
            )
        command.downgrade(config, "20261001_0007")
        assert not (_RISK_TABLES & set(inspect(engine).get_table_names()))
        with Session(engine) as session:
            assert session.get(Finding, finding_id) is not None
    finally:
        engine.dispose()


@contextmanager
def _postgres_migrated_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[Engine, AlembicConfig]]:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    base_url = make_url(value)
    if (
        base_url.drivername != "postgresql+psycopg"
        or base_url.host not in {"127.0.0.1", "localhost", "::1", "postgres"}
        or not (base_url.database or "").lower().endswith("_test")
    ):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a local disposable _test database",
            pytrace=False,
        )

    schema = f"vw_risk_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        rendered_url = schema_url.render_as_string(hide_password=False)
        monkeypatch.setenv("REPOCHECK_DATABASE_URL", rendered_url)
        api_root = Path(__file__).resolve().parents[1]
        config = AlembicConfig(str(api_root / "alembic.ini"))
        config.set_main_option("script_location", str(api_root / "migrations"))
        config.set_main_option("prepend_sys_path", str(api_root / "src"))
        config.set_main_option("sqlalchemy.url", rendered_url.replace("%", "%%"))
        command.upgrade(config, "20261001_0007")
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        yield schema_engine, config
    finally:
        if schema_engine is not None:
            schema_engine.dispose()
        if schema_created:
            with base_engine.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        base_engine.dispose()


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="requires the opt-in disposable PostgreSQL service",
)
def test_postgresql_risk_migration_preserves_0007_and_enforces_tenant_foreign_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _postgres_migrated_schema(monkeypatch) as (engine, config):
        organisation_a, finding_id = _seed_0007_finding(engine)
        organisation_b = str(uuid4())
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO organisations (id, slug, name, mode) "
                    "VALUES (:id, :slug, 'risk', 'real')"
                ),
                {"id": organisation_b, "slug": f"risk-pg-{uuid4().hex}"},
            )
        command.upgrade(config, "head")
        with Session(engine) as session:
            finding = session.get(Finding, finding_id)
            assert finding is not None
            assert finding.organisation_id == organisation_a
            second_finding = Finding(
                id=str(uuid4()),
                organisation_id=organisation_a,
                finding_type="vulnerability",
                fingerprint_version="canonical-vulnerability-v1",
                fingerprint="6" * 64,
                identity_snapshot={"schemaVersion": "finding-identity-v1"},
                lineage_kind="immutable",
                repository_id=None,
                subject_type="image",
                subject_identity=f"sha256:{'b' * 64}",
                state="active",
                operational_state="historical",
                metadata_snapshot={"schemaVersion": "finding-metadata-v1"},
                metadata_digest="7" * 64,
                first_seen_at=datetime.now(UTC),
                last_seen_at=datetime.now(UTC),
            )
            session.add(second_finding)
            session.flush()
            model = session.get(RiskModelVersion, _DEFAULT_ID)
            assert model is not None and model.definition_digest == _DEFAULT_DIGEST
            context = FindingRiskContext(
                id=str(uuid4()),
                organisation_id=organisation_a,
                finding_id=finding_id,
                snapshot={"schemaVersion": "risk-context-v1", "dataMode": "unknown"},
                context_digest="4" * 64,
            )
            evaluation = RiskEvaluation(
                id=str(uuid4()),
                organisation_id=organisation_a,
                finding_id=finding_id,
                model_version_id=model.id,
                model_definition_digest=model.definition_digest,
                input_digest="5" * 64,
                evaluation_digest="8" * 64,
                input_snapshot={"schemaVersion": "risk-input-v1"},
                contributions=[],
                score=50,
                band="high",
            )
            session.add_all((context, evaluation))
            session.flush()
            session.add(
                FindingRiskCursor(
                    id=str(uuid4()),
                    organisation_id=organisation_a,
                    finding_id=finding_id,
                    evaluation_id=evaluation.id,
                )
            )
            session.commit()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        FindingRiskContext(
                            id=str(uuid4()),
                            organisation_id=organisation_b,
                            finding_id=finding_id,
                            snapshot={"schemaVersion": "risk-context-v1"},
                            context_digest="9" * 64,
                        )
                    )
                    session.flush()
            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        RiskEvaluation(
                            id=str(uuid4()),
                            organisation_id=organisation_a,
                            finding_id=finding_id,
                            model_version_id=model.id,
                            model_definition_digest="0" * 64,
                            input_digest="a" * 64,
                            evaluation_digest="b" * 64,
                            input_snapshot={},
                            contributions=[],
                            score=50,
                            band="high",
                        )
                    )
                    session.flush()
            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        FindingRiskCursor(
                            id=str(uuid4()),
                            organisation_id=organisation_a,
                            finding_id=second_finding.id,
                            evaluation_id=evaluation.id,
                        )
                    )
                    session.flush()

        with pytest.raises(RuntimeError, match="risk records"):
            command.downgrade(config, "20261001_0007")
        with engine.connect() as connection:
            assert (
                connection.execute(
                    select(Finding.id).where(Finding.id == finding_id)
                ).scalar_one()
                == finding_id
            )
            assert (
                connection.execute(
                    text("SELECT count(*) FROM finding_risk_contexts")
                ).scalar_one()
                == 1
            )
