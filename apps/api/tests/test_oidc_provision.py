from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from repocheck_api.identity.provision import (
    IdentityProvisioningError,
    main,
    provision_identity,
)
from repocheck_api.models import (
    FederatedIdentity,
    Organisation,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings
from sqlalchemy import func, select

ISSUER = "https://auth.example.test/application/o/vulnweave/"


def _sessions(client: TestClient) -> Any:
    return cast(Any, client.app).state.session_factory


def _organisation(client: TestClient) -> str:
    with _sessions(client)() as session:
        organisation = session.scalar(
            select(Organisation).where(Organisation.slug == "local")
        )
        assert organisation is not None
        return organisation.id


def test_provision_is_atomic_idempotent_and_does_not_link_by_email(
    client: TestClient,
) -> None:
    organisation_id = _organisation(client)
    subject = f"operator-subject-{uuid.uuid4()}"
    with _sessions(client)() as session, session.begin():
        unrelated = User(
            external_subject=f"existing-{uuid.uuid4()}",
            display_name="Existing account",
            email="same@example.invalid",
        )
        session.add(unrelated)
        session.flush()
        user = provision_identity(
            session,
            issuer=ISSUER,
            subject=subject,
            organisation_id=organisation_id,
            role="administrator",
            display_name="Explicit SSO administrator",
        )
        user_id = user.id
        assert user.id != unrelated.id
        assert user.email is None

    with _sessions(client)() as session, session.begin():
        same_user = provision_identity(
            session,
            issuer=ISSUER,
            subject=subject,
            organisation_id=organisation_id,
            role="administrator",
            display_name="Ignored on idempotent replay",
        )
        assert same_user.id == user_id
        with pytest.raises(IdentityProvisioningError):
            provision_identity(
                session,
                issuer=ISSUER,
                subject=subject,
                organisation_id=organisation_id,
                role="viewer",
            )

    with _sessions(client)() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FederatedIdentity)
                .where(
                    FederatedIdentity.issuer == ISSUER,
                    FederatedIdentity.subject == subject,
                )
            )
            == 1
        )
        membership = session.get(OrganisationMembership, (organisation_id, user_id))
        assert membership is not None and membership.role == "administrator"


def test_provision_rejects_unknown_org_and_disabled_identity_without_partial_rows(
    client: TestClient,
) -> None:
    organisation_id = _organisation(client)
    with _sessions(client)() as session, session.begin():
        with pytest.raises(IdentityProvisioningError):
            provision_identity(
                session,
                issuer=ISSUER,
                subject="unprovisioned-subject",
                organisation_id=str(uuid.uuid4()),
                role="administrator",
            )
        assert session.scalar(select(func.count()).select_from(User)) == 1

    with _sessions(client)() as session, session.begin():
        disabled_user = User(
            external_subject=f"disabled-{uuid.uuid4()}",
            display_name="Disabled account",
            disabled_at=datetime.now(UTC),
        )
        session.add(disabled_user)
        session.flush()
        disabled_user_id = disabled_user.id
        session.add(
            FederatedIdentity(
                user_id=disabled_user.id,
                issuer=ISSUER,
                subject="disabled-subject",
            )
        )

    with _sessions(client)() as session, session.begin():
        with pytest.raises(IdentityProvisioningError):
            provision_identity(
                session,
                issuer=ISSUER,
                subject="disabled-subject",
                organisation_id=organisation_id,
                role="administrator",
            )
        assert (
            session.scalar(
                select(func.count())
                .select_from(OrganisationMembership)
                .where(OrganisationMembership.user_id == disabled_user_id)
            )
            == 0
        )


def test_provision_validates_exact_identity_role_and_display_name(
    client: TestClient,
) -> None:
    organisation_id = _organisation(client)
    invalid = [
        {"issuer": "http://auth.example.test"},
        {"subject": ""},
        {"subject": "bad\nsubject"},
        {"role": "Administrator"},
        {"role": "superuser"},
        {"display_name": "\x00bad"},
        {"display_name": "x" * 201},
        {"organisation_id": "not-a-uuid"},
    ]
    for override in invalid:
        values = {
            "issuer": ISSUER,
            "subject": f"candidate-{uuid.uuid4()}",
            "organisation_id": organisation_id,
            "role": "viewer",
            "display_name": "SSO user",
        }
        values.update(override)
        with _sessions(client)() as session, session.begin():
            with pytest.raises(IdentityProvisioningError):
                provision_identity(session, **values)


def test_cli_requires_exact_issuer_production_and_postgresql(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("REPOCHECK_OIDC_ISSUER", ISSUER)
    monkeypatch.setattr(
        "repocheck_api.identity.provision.Settings.from_env",
        lambda: Settings(
            environment="production", database_url="sqlite+pysqlite:///unused.db"
        ),
    )
    result = main(
        [
            "--issuer",
            "https://different.example/",
            "--subject",
            "private-subject-value",
            "--organisation-id",
            str(uuid.uuid4()),
            "--role",
            "administrator",
        ]
    )
    captured = capsys.readouterr()
    assert result == 2
    assert json.loads(captured.err) == {
        "status": "error",
        "code": "IDENTITY_PROVISIONING_FAILED",
    }
    assert "private-subject-value" not in captured.out + captured.err


def test_cli_parser_does_not_echo_unrecognized_secret_arguments(
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = main(["--client-secret", "private-client-secret"])
    captured = capsys.readouterr()
    assert result == 2
    assert json.loads(captured.err) == {
        "status": "error",
        "code": "IDENTITY_PROVISIONING_ARGUMENTS_INVALID",
    }
    assert "private-client-secret" not in captured.out + captured.err
