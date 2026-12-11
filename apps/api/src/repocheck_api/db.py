from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import datetime

from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import URL, Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


def postgres_transaction_aborted(error: BaseException) -> bool:
    if not isinstance(error, DBAPIError):
        return False
    state = getattr(error.orig, "sqlstate", None) or getattr(error.orig, "pgcode", None)
    return state in {"40001", "40P01"}


def build_engine(database_url: str) -> Engine:
    kwargs: dict[str, object] = {"pool_pre_ping": True}

    if database_url.startswith("sqlite"):
        # Python's legacy sqlite3 mode does not BEGIN for SELECT/SAVEPOINT,
        # which can make releasing a nested transaction commit caller work.
        # Use modern transaction control so caller-owned rollback stays atomic.
        kwargs["connect_args"] = {"autocommit": False}

    if database_url.startswith("sqlite") and ":memory:" in database_url:
        kwargs.update(
            connect_args={"check_same_thread": False, "autocommit": False},
            poolclass=StaticPool,
        )

    return create_engine(database_url, **kwargs)


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(
        bind=engine,
        class_=Session,
        expire_on_commit=False,
        autoflush=False,
    )


@contextmanager
def postgres_monitor_session(url: URL) -> Iterator[tuple[Session, datetime]]:
    if url.drivername != "postgresql+psycopg":
        raise ValueError("Monitoring requires PostgreSQL")
    timed_url = url.update_query_dict({"connect_timeout": "5"})
    engine = build_engine(timed_url.render_as_string(hide_password=False))
    try:
        with build_session_factory(engine)() as session, session.begin():
            session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            )
            session.execute(text("SET LOCAL statement_timeout = '2s'"))
            session.execute(text("SET LOCAL lock_timeout = '1s'"))
            now: datetime = session.execute(
                select(func.transaction_timestamp())
            ).scalar_one()
            yield session, now
    finally:
        with suppress(Exception):
            engine.dispose()
