from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import NoReturn
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.identity.oidc_config import https_url
from repocheck_api.models import (
    FederatedIdentity,
    Organisation,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings

_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class IdentityProvisioningError(Exception):
    """Fixed-message error for explicit offline identity provisioning."""

    def __init__(self) -> None:
        super().__init__("Federated identity provisioning failed.")


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        del message
        print(
            json.dumps(
                {
                    "status": "error",
                    "code": "IDENTITY_PROVISIONING_ARGUMENTS_INVALID",
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        raise SystemExit(2)


def _canonical_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _validate(
    *, issuer: str, subject: str, organisation_id: str, role: str, display_name: str
) -> None:
    try:
        https_url(issuer)
    except ValueError:
        raise IdentityProvisioningError from None
    if (
        len(issuer) > 512
        or not isinstance(subject, str)
        or not subject
        or len(subject) > 255
        or not subject.strip()
        or _CONTROL.search(subject)
        or not _canonical_uuid(organisation_id)
        or not isinstance(role, str)
        or role not in _ROLES
        or not isinstance(display_name, str)
        or not display_name.strip()
        or len(display_name) > 200
        or _CONTROL.search(display_name)
    ):
        raise IdentityProvisioningError


def _existing_or_create(
    session: Session,
    *,
    issuer: str,
    subject: str,
    organisation_id: str,
    role: str,
    display_name: str,
) -> User:
    organisation = session.get(Organisation, organisation_id)
    if organisation is None:
        raise IdentityProvisioningError

    identity = session.scalar(
        select(FederatedIdentity)
        .where(FederatedIdentity.issuer == issuer, FederatedIdentity.subject == subject)
        .with_for_update()
    )
    if identity is not None:
        user = session.get(User, identity.user_id)
        if user is None or user.disabled_at is not None:
            raise IdentityProvisioningError
        membership = session.get(OrganisationMembership, (organisation_id, user.id))
        if membership is not None:
            if membership.role != role:
                raise IdentityProvisioningError
            return user
        session.add(
            OrganisationMembership(
                organisation_id=organisation_id,
                user_id=user.id,
                role=role,
            )
        )
        session.flush()
        return user

    user = User(
        external_subject=f"federated:{uuid4()}",
        display_name=display_name,
    )
    session.add(user)
    session.flush()
    identity = FederatedIdentity(
        user_id=user.id,
        issuer=issuer,
        subject=subject,
    )
    session.add(identity)
    session.add(
        OrganisationMembership(
            organisation_id=organisation_id,
            user_id=user.id,
            role=role,
        )
    )
    session.flush()
    return user


def provision_identity(
    session: Session,
    issuer: str,
    subject: str,
    organisation_id: str,
    role: str,
    display_name: str = "SSO user",
) -> User:
    """Explicitly provision an exact issuer/subject and one DB membership.

    The caller owns the outer transaction. The operation uses a savepoint so
    user, federated identity, and membership are rolled back together on error.
    """
    _validate(
        issuer=issuer,
        subject=subject,
        organisation_id=organisation_id,
        role=role,
        display_name=display_name,
    )
    try:
        with session.begin_nested():
            return _existing_or_create(
                session,
                issuer=issuer,
                subject=subject,
                organisation_id=organisation_id,
                role=role,
                display_name=display_name,
            )
    except IdentityProvisioningError:
        raise
    except IntegrityError:
        # A concurrent provisioning operation may have won the unique identity
        # constraint. Re-read it and accept only the same enabled, same-role
        # result; all other integrity conflicts remain fixed failures.
        session.expire_all()
        try:
            with session.begin_nested():
                identity = session.scalar(
                    select(FederatedIdentity)
                    .where(
                        FederatedIdentity.issuer == issuer,
                        FederatedIdentity.subject == subject,
                    )
                    .with_for_update()
                )
                if identity is None:
                    raise IdentityProvisioningError
                user = session.get(User, identity.user_id)
                membership = (
                    session.get(OrganisationMembership, (organisation_id, user.id))
                    if user is not None
                    else None
                )
                if (
                    user is None
                    or user.disabled_at is not None
                    or membership is None
                    or membership.role != role
                ):
                    raise IdentityProvisioningError
                return user
        except IdentityProvisioningError:
            raise
        except Exception:
            raise IdentityProvisioningError from None
    except Exception:
        raise IdentityProvisioningError from None


def _parser() -> argparse.ArgumentParser:
    return _SafeArgumentParser(
        description="Explicitly provision one federated Repocheck identity"
    )


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = _parser()
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--organisation-id", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--display-name", default="SSO user")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    engine = None
    try:
        arguments = _arguments(argv)
        settings = Settings.from_env()
        configured_issuer = os.environ.get("REPOCHECK_OIDC_ISSUER")
        if (
            settings.environment != "production"
            or not configured_issuer
            or arguments.issuer != configured_issuer
            or make_url(settings.database_url).drivername != "postgresql+psycopg"
        ):
            raise IdentityProvisioningError
        engine = build_engine(settings.database_url)
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            provision_identity(
                session,
                issuer=arguments.issuer,
                subject=arguments.subject,
                organisation_id=arguments.organisation_id,
                role=arguments.role,
                display_name=arguments.display_name,
            )
        print(json.dumps({"status": "provisioned"}, separators=(",", ":")))
        return 0
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception:
        print(
            json.dumps(
                {"status": "error", "code": "IDENTITY_PROVISIONING_FAILED"},
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
