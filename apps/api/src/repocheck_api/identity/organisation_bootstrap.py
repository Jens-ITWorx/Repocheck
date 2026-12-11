"""Explicit offline, create-only bootstrap for a real organisation.

This operation grants no identity, membership or role. Identity provisioning
remains a separate operator action using the returned organisation UUID.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from contextlib import suppress
from typing import NoReturn
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.models import AuditEvent, Organisation, new_id

_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?\Z")
_CONNECT_TIMEOUT = "5"
_SESSION_OPTIONS = (
    "-c statement_timeout=30000 -c lock_timeout=5000 "
    "-c idle_in_transaction_session_timeout=30000"
)


class OrganisationBootstrapError(Exception):
    """Fixed safe failure for invalid, conflicting or unavailable bootstrap."""

    def __init__(self) -> None:
        super().__init__("Organisation bootstrap failed.")


def _validate(*, slug: str, name: str) -> None:
    if (
        type(slug) is not str
        or _SLUG.fullmatch(slug) is None
        or type(name) is not str
        or not 1 <= len(name) <= 200
        or name != name.strip()
        or not name.isprintable()
    ):
        raise OrganisationBootstrapError()


def _same_assignment(row: Organisation | None, *, slug: str, name: str) -> Organisation:
    if row is None or row.slug != slug or row.name != name or row.mode != "real":
        raise OrganisationBootstrapError()
    try:
        if type(row.id) is not str or str(UUID(row.id)) != row.id:
            raise ValueError
    except ValueError, TypeError, AttributeError:
        raise OrganisationBootstrapError() from None
    return row


def _retained(session: Session, slug: str) -> Organisation | None:
    return session.scalar(
        select(Organisation)
        .where(Organisation.slug == slug)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )


def bootstrap_organisation(session: Session, *, slug: str, name: str) -> Organisation:
    """Create one real organisation or reuse exactly the same assignment.

    The caller owns the transaction. A savepoint keeps organisation creation
    and its offline/system audit atomic; this never updates an existing row.
    A concurrent unique-slug winner is accepted only after exact revalidation.
    The CLI restricts execution to production PostgreSQL. SQLite remains useful
    for isolated service tests and is not an alternative CLI deployment mode.
    """
    _validate(slug=slug, name=name)
    try:
        with session.begin_nested():
            current = _retained(session, slug)
            if current is not None:
                return _same_assignment(current, slug=slug, name=name)
            organisation = Organisation(id=new_id(), slug=slug, name=name, mode="real")
            session.add(organisation)
            session.flush()
            session.add(
                AuditEvent(
                    organisation_id=organisation.id,
                    actor_type="system",
                    actor_id=None,
                    action="organisation.bootstrap",
                    target_type="organisation",
                    target_id=organisation.id,
                    payload={
                        "schemaVersion": "organisation-bootstrap-v1",
                        "mode": "real",
                    },
                )
            )
            session.flush()
            return organisation
    except OrganisationBootstrapError:
        raise
    except IntegrityError:
        # One bounded retry handles a concurrent same-slug insertion without
        # manufacturing a new assignment or repairing an unrelated conflict.
        try:
            with session.begin_nested():
                return _same_assignment(_retained(session, slug), slug=slug, name=name)
        except Exception:
            raise OrganisationBootstrapError() from None
    except Exception:
        raise OrganisationBootstrapError() from None


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        del message
        _emit_error("ORGANISATION_BOOTSTRAP_ARGUMENTS_INVALID")
        raise SystemExit(2)


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = _SafeArgumentParser(
        description="Explicitly create one real Repocheck organisation without granting access",
        allow_abbrev=False,
    )
    parser.add_argument("--slug", required=True)
    parser.add_argument("--name", required=True)
    return parser.parse_args(argv)


def _database_url() -> URL:
    # This bootstrap needs neither OIDC nor application secrets. In particular,
    # avoid Settings.from_env(), which may open an OIDC secret-file path.
    configured = os.environ.get("REPOCHECK_DATABASE_URL")
    if os.environ.get("REPOCHECK_ENV") != "production" or not configured:
        raise OrganisationBootstrapError()
    database_url = make_url(configured)
    if (
        database_url.drivername != "postgresql+psycopg"
        or not database_url.host
        or not database_url.database
        or not database_url.username
    ):
        raise OrganisationBootstrapError()
    # URL-supplied timeout/options must not disable the command's fixed bounds.
    # These settings apply from connection startup, including the first query.
    return database_url.update_query_dict(
        {"connect_timeout": _CONNECT_TIMEOUT, "options": _SESSION_OPTIONS}
    )


def _emit_error(code: str) -> None:
    print(
        json.dumps({"status": "error", "code": code}, separators=(",", ":")),
        file=sys.stderr,
    )


def main(argv: list[str] | None = None) -> int:
    engine: Engine | None = None
    try:
        arguments = _arguments(argv)
        _validate(slug=arguments.slug, name=arguments.name)
        database_url = _database_url()
        engine = build_engine(database_url.render_as_string(hide_password=False))
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            organisation = bootstrap_organisation(
                session, slug=arguments.slug, name=arguments.name
            )
            organisation_id = organisation.id
        # Emit only after commit, and never echo names, slugs, URLs or credentials.
        print(
            json.dumps(
                {"status": "bootstrapped", "organisationId": organisation_id},
                separators=(",", ":"),
            )
        )
        return 0
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception:
        _emit_error("ORGANISATION_BOOTSTRAP_FAILED")
        return 2
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
