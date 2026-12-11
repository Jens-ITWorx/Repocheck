from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.models import (
    ApiToken,
    AuditEvent,
    EvidenceObject,
    Organisation,
    ServiceIdentity,
    User,
)
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL migration tests",
)


def _database_url() -> URL:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    url = make_url(value)
    if url.drivername != "postgresql+psycopg":
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must use postgresql+psycopg",
            pytrace=False,
        )
    if url.host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must point to a local disposable service",
            pytrace=False,
        )
    if not (url.database or "").lower().endswith("_test"):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a database ending in _test",
            pytrace=False,
        )
    return url


def _alembic_config(database_url: URL) -> AlembicConfig:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option(
        "sqlalchemy.url",
        database_url.render_as_string(hide_password=False).replace("%", "%%"),
    )
    return config


def _migration_row(
    *,
    organisation_id: str,
    digest: str,
    object_key: str,
) -> EvidenceObject:
    return EvidenceObject(
        id=str(uuid4()),
        organisation_id=organisation_id,
        sha256=digest,
        object_key=object_key,
        content_type="application/json",
        size_bytes=12,
        evidence_class="sbom",
        source_identity="user:migration-test",
        immutable=True,
    )


def test_evidence_migration_upgrades_populated_identity_and_downgrades_safely() -> None:
    base_url = _database_url()
    schema = f"vw_evidence_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine = None
    patcher = pytest.MonkeyPatch()
    schema_created = False
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True

        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        patcher.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        config = _alembic_config(schema_url)
        command.upgrade(config, "20260930_0001")

        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        organisation_id = str(uuid4())
        user_id = str(uuid4())
        service_id = str(uuid4())
        audit_id = str(uuid4())
        with Session(schema_engine) as session:
            session.add_all(
                [
                    Organisation(
                        id=organisation_id,
                        slug=f"migration-{uuid4().hex}",
                        name="Populated identity before evidence migration",
                        mode="real",
                    ),
                    User(
                        id=user_id,
                        external_subject=f"migration-{uuid4().hex}",
                        display_name="Migration Test User",
                    ),
                ]
            )
            session.flush()
            # Raw SQL: this schema predates the membership revision added in 0042.
            session.execute(
                text(
                    "INSERT INTO organisation_memberships "
                    "(organisation_id, user_id, role) "
                    "VALUES (:org, :user, 'administrator')"
                ),
                {"org": organisation_id, "user": user_id},
            )
            session.add_all(
                [
                    ServiceIdentity(
                        id=service_id,
                        organisation_id=organisation_id,
                        name="migration-test-service",
                        kind="ci",
                    ),
                ]
            )
            session.flush()
            session.add_all(
                [
                    ApiToken(
                        id=str(uuid4()),
                        service_identity_id=service_id,
                        token_hash="a" * 64,
                        scopes=["evidence:read"],
                    ),
                    AuditEvent(
                        id=audit_id,
                        organisation_id=organisation_id,
                        actor_type="user",
                        actor_id=user_id,
                        action="migration.fixture.created",
                        target_type="organisation",
                        target_id=organisation_id,
                        payload={"preserve": True},
                    ),
                ]
            )
            session.commit()

        assert "evidence_objects" not in inspect(schema_engine).get_table_names()
        command.upgrade(config, "head")

        inspector = inspect(schema_engine)
        assert "evidence_objects" in inspector.get_table_names()
        unique_sets = {
            tuple(constraint["column_names"])
            for constraint in inspector.get_unique_constraints("evidence_objects")
        }
        assert ("organisation_id", "sha256") in unique_sets
        assert ("object_key",) in unique_sets
        foreign_keys = inspector.get_foreign_keys("evidence_objects")
        assert any(
            foreign_key["referred_table"] == "organisations"
            and foreign_key["constrained_columns"] == ["organisation_id"]
            for foreign_key in foreign_keys
        )

        with Session(schema_engine) as session:
            organisation = session.get(Organisation, organisation_id)
            user = session.get(User, user_id)
            service = session.get(ServiceIdentity, service_id)
            audit = session.get(AuditEvent, audit_id)
            assert organisation is not None
            assert user is not None
            assert service is not None
            assert audit is not None
            assert audit.payload == {"preserve": True}

            original_digest = "a" * 64
            session.add(
                _migration_row(
                    organisation_id=organisation_id,
                    digest=original_digest,
                    object_key=f"{organisation_id}/aa/{original_digest}",
                )
            )
            session.commit()

            with pytest.raises(IntegrityError):
                with session.begin():
                    session.add(
                        _migration_row(
                            organisation_id=organisation_id,
                            digest=original_digest,
                            object_key=f"{organisation_id}/aa/{original_digest}-duplicate",
                        )
                    )
                    session.flush()
            session.rollback()

            second_organisation_id = str(uuid4())
            session.add(
                Organisation(
                    id=second_organisation_id,
                    slug=f"migration-secondary-{uuid4().hex}",
                    name="Secondary migration test organisation",
                    mode="real",
                )
            )
            session.commit()
            with pytest.raises(IntegrityError):
                with session.begin():
                    session.add(
                        _migration_row(
                            organisation_id=second_organisation_id,
                            digest="b" * 64,
                            object_key=f"{organisation_id}/aa/{original_digest}",
                        )
                    )
                    session.flush()
            session.rollback()

            with pytest.raises(IntegrityError):
                with session.begin():
                    session.add(
                        _migration_row(
                            organisation_id=str(uuid4()),
                            digest="c" * 64,
                            object_key=f"{organisation_id}/cc/{'c' * 64}",
                        )
                    )
                    session.flush()
            session.rollback()

        command.downgrade(config, "20260930_0001")
        assert "evidence_objects" not in inspect(schema_engine).get_table_names()
        with Session(schema_engine) as session:
            assert session.get(Organisation, organisation_id) is not None
            assert session.get(User, user_id) is not None
            assert session.get(ServiceIdentity, service_id) is not None
            assert (
                session.scalar(select(AuditEvent).where(AuditEvent.id == audit_id))
                is not None
            )

        command.upgrade(config, "head")
        assert "evidence_objects" in inspect(schema_engine).get_table_names()
    finally:
        try:
            if schema_engine is not None:
                schema_engine.dispose()
            if schema_created:
                with base_engine.begin() as connection:
                    connection.exec_driver_sql(
                        f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'
                    )
        finally:
            base_engine.dispose()
            patcher.undo()
