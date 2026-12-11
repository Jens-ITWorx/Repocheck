from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from repocheck_api import models  # noqa: F401
from repocheck_api.db import Base
from sqlalchemy import engine_from_config, pool, text
from sqlalchemy.engine import Connection

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

environment_url = os.getenv("REPOCHECK_DATABASE_URL")
configured_url = config.get_main_option("sqlalchemy.url")
if environment_url:
    config.set_main_option(
        "sqlalchemy.url",
        environment_url.replace("%", "%%"),
    )
elif not configured_url:
    raise RuntimeError(
        "Database URL is required via REPOCHECK_DATABASE_URL or sqlalchemy.url"
    )

target_metadata = Base.metadata
_MIGRATION_LOCK_CLASS = 0x56574D47


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_online(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        if connection.dialect.name != "postgresql":
            _run_online(connection)
            return
        # Acquire the lock before Alembic observes the current version. The
        # outer transaction owns the lock and releases it on commit or failure.
        with connection.begin():
            acquired = connection.execute(
                text(
                    "SELECT pg_try_advisory_xact_lock(:class_id, hashtext(CAST(current_schema() AS text)))"
                ),
                {"class_id": _MIGRATION_LOCK_CLASS},
            ).scalar_one()
            if acquired is not True:
                raise RuntimeError(
                    "Another Repocheck migration is running for this schema."
                )
            _run_online(connection)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
