from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.models import (
    BrowserSession,
    FederatedIdentity,
    OidcLoginTransaction,
    Organisation,
    OrganisationMembership,
    User,
)
from sqlalchemy import create_engine, delete, event, inspect, select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

_BASE_REVISION = "20261001_0008"
_IDENTITY_TABLES = {
    "federated_identities",
    "browser_sessions",
    "oidc_login_transactions",
}


@dataclass(frozen=True, slots=True)
class _ExistingRows:
    organisation_id: str
    user_id: str
    external_subject: str


def _repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _alembic_config(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> AlembicConfig:
    api_root = _repository_root() / "apps" / "api"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection: Any, _record: Any) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _seed_preexisting_rows(engine: Engine) -> _ExistingRows:
    organisation_id = str(uuid4())
    user_id = str(uuid4())
    external_subject = "local-development-subject"
    with Session(engine) as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"identity-migration-{uuid4().hex}",
                name="Existing organisation",
                mode="real",
            )
        )
        session.add(
            User(
                id=user_id,
                external_subject=external_subject,
                display_name="Existing development user",
                email=None,
            )
        )
        session.flush()
        # Raw SQL: this schema predates the membership revision added in 0042.
        session.execute(
            text(
                "INSERT INTO organisation_memberships "
                "(organisation_id, user_id, role) VALUES (:org, :user, 'administrator')"
            ),
            {"org": organisation_id, "user": user_id},
        )
        session.commit()
    return _ExistingRows(organisation_id, user_id, external_subject)


def _assert_integrity_error(session: Session, row: object) -> None:
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            session.add(row)
            session.flush()


def _exercise_schema(engine: Engine, config: AlembicConfig) -> None:
    existing = _seed_preexisting_rows(engine)
    command.upgrade(config, "head")

    inspector = inspect(engine)
    assert _IDENTITY_TABLES <= set(inspector.get_table_names())
    assert {"issuer", "subject", "user_id", "id", "created_at"} <= {
        column["name"] for column in inspector.get_columns("federated_identities")
    }
    assert {"secret_hash", "user_id", "federated_identity_id", "organisation_id"} <= {
        column["name"] for column in inspector.get_columns("browser_sessions")
    }
    assert {"state_hash", "binding_hash", "nonce", "pkce_verifier"} <= {
        column["name"] for column in inspector.get_columns("oidc_login_transactions")
    }
    assert not (
        {"secret", "cookie", "access_token", "refresh_token", "id_token"}
        & {
            column["name"]
            for table in _IDENTITY_TABLES
            for column in inspector.get_columns(table)
        }
    )

    with Session(engine) as session:
        existing_user = session.get(User, existing.user_id)
        assert existing_user is not None
        assert existing_user.external_subject == existing.external_subject
        assert existing_user.email is None
        assert session.get(Organisation, existing.organisation_id) is not None
        # Raw SQL: this schema predates the membership revision added in 0042.
        assert (
            session.execute(
                text(
                    "SELECT 1 FROM organisation_memberships "
                    "WHERE organisation_id = :org AND user_id = :user"
                ),
                {"org": existing.organisation_id, "user": existing.user_id},
            ).first()
            is not None
        )
        assert session.scalar(select(FederatedIdentity.id)) is None

        second_organisation = Organisation(
            id=str(uuid4()),
            slug=f"identity-migration-foreign-{uuid4().hex}",
            name="Second organisation",
            mode="real",
        )
        second_user = User(
            id=str(uuid4()),
            external_subject="another-development-subject",
            display_name="Second user",
            email="shared@example.invalid",
        )
        existing_user.email = "shared@example.invalid"
        session.add_all((second_organisation, second_user))
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=second_organisation.id,
                user_id=second_user.id,
                role="viewer",
            )
        )
        session.flush()

        identity = FederatedIdentity(
            user_id=existing.user_id,
            issuer="https://identity.example.invalid/application/",
            subject="CaseSensitiveSubject",
        )
        session.add(identity)
        session.flush()
        assert len(identity.id) == 36
        assert identity.created_at is not None

        _assert_integrity_error(
            session,
            FederatedIdentity(
                user_id=second_user.id,
                issuer=identity.issuer,
                subject=identity.subject,
            ),
        )

        now = datetime.now(UTC).replace(microsecond=0)
        browser_session = BrowserSession(
            secret_hash="a" * 64,
            user_id=existing.user_id,
            federated_identity_id=identity.id,
            organisation_id=existing.organisation_id,
            provider_role="ReadOnly",
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(browser_session)
        session.flush()
        assert len(browser_session.id) == 36

        _assert_integrity_error(
            session,
            BrowserSession(
                secret_hash="a" * 64,
                user_id=existing.user_id,
                federated_identity_id=identity.id,
                organisation_id=existing.organisation_id,
                provider_role="ReadOnly",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            ),
        )
        _assert_integrity_error(
            session,
            BrowserSession(
                secret_hash="G" * 64,
                user_id=existing.user_id,
                federated_identity_id=identity.id,
                organisation_id=existing.organisation_id,
                provider_role="ReadOnly",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            ),
        )
        _assert_integrity_error(
            session,
            BrowserSession(
                secret_hash="b" * 64,
                user_id=existing.user_id,
                federated_identity_id=identity.id,
                organisation_id=existing.organisation_id,
                provider_role="Administrator",
                created_at=now,
                expires_at=now,
            ),
        )
        _assert_integrity_error(
            session,
            BrowserSession(
                secret_hash="c" * 64,
                user_id=second_user.id,
                federated_identity_id=identity.id,
                organisation_id=second_organisation.id,
                provider_role="ReadOnly",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            ),
        )

        transaction = OidcLoginTransaction(
            state_hash="d" * 64,
            binding_hash="e" * 64,
            nonce="n" * 43,
            pkce_verifier="v" * 43,
            requested_organisation_id=str(uuid4()),
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
        session.add(transaction)
        session.flush()

        _assert_integrity_error(
            session,
            OidcLoginTransaction(
                state_hash="F" * 64,
                binding_hash="e" * 64,
                nonce="n" * 43,
                pkce_verifier="v" * 43,
                created_at=now,
                expires_at=now + timedelta(minutes=10),
            ),
        )
        _assert_integrity_error(
            session,
            OidcLoginTransaction(
                state_hash="f" * 64,
                binding_hash="G" * 64,
                nonce="n" * 43,
                pkce_verifier="v" * 43,
                created_at=now,
                expires_at=now + timedelta(minutes=10),
            ),
        )
        _assert_integrity_error(
            session,
            OidcLoginTransaction(
                state_hash="1" * 64,
                binding_hash="2" * 64,
                nonce="n" * 43,
                pkce_verifier="v" * 43,
                created_at=now,
                expires_at=now,
            ),
        )
        session.commit()

    indexes = {
        index["name"]
        for table in ("browser_sessions", "oidc_login_transactions")
        for index in inspect(engine).get_indexes(table)
    }
    assert {
        "ix_browser_sessions_user_id",
        "ix_browser_sessions_expires_at",
        "ix_oidc_login_transactions_expires_at",
    } <= indexes

    with pytest.raises(RuntimeError, match="federated identity"):
        command.downgrade(config, _BASE_REVISION)
    assert _IDENTITY_TABLES <= set(inspect(engine).get_table_names())

    with Session(engine) as session:
        session.execute(delete(OidcLoginTransaction))
        session.execute(delete(BrowserSession))
        session.execute(delete(FederatedIdentity))
        session.commit()

    command.downgrade(config, _BASE_REVISION)
    assert not (_IDENTITY_TABLES & set(inspect(engine).get_table_names()))
    with Session(engine) as session:
        preserved_user = session.get(User, existing.user_id)
        assert preserved_user is not None
        assert preserved_user.external_subject == existing.external_subject
        assert preserved_user.email == "shared@example.invalid"
        assert session.get(Organisation, existing.organisation_id) is not None
        # Raw SQL: this schema predates the membership revision added in 0042.
        assert (
            session.execute(
                text(
                    "SELECT 1 FROM organisation_memberships "
                    "WHERE organisation_id = :org AND user_id = :user"
                ),
                {"org": existing.organisation_id, "user": existing.user_id},
            ).first()
            is not None
        )


def test_sqlite_browser_identity_migration_constraints_and_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'browser-identity.db'}"
    config = _alembic_config(database_url, monkeypatch)
    command.upgrade(config, _BASE_REVISION)
    engine = create_engine(database_url)
    _enable_sqlite_foreign_keys(engine)
    try:
        _exercise_schema(engine, config)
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

    schema = f"vw_browser_identity_{uuid4().hex}"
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
        config = _alembic_config(rendered_url, monkeypatch)
        command.upgrade(config, _BASE_REVISION)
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
def test_postgresql_browser_identity_migration_constraints_and_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _postgres_migrated_schema(monkeypatch) as (engine, config):
        _exercise_schema(engine, config)
