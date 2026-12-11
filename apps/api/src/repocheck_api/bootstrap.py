from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.models import (
    Organisation,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings


def bootstrap_local_identity(session: Session, settings: Settings) -> None:
    if not settings.development:
        return

    organisation = session.scalar(
        select(Organisation).where(Organisation.slug == settings.local_org_slug)
    )
    if organisation is None:
        organisation = Organisation(
            slug=settings.local_org_slug,
            name=settings.local_org_name,
            mode="real",
        )
        session.add(organisation)
        session.flush()

    user = session.scalar(
        select(User).where(User.external_subject == settings.local_admin_subject)
    )
    if user is None:
        user = User(
            external_subject=settings.local_admin_subject,
            display_name=settings.local_admin_display_name,
        )
        session.add(user)
        session.flush()

    membership = session.get(
        OrganisationMembership,
        (organisation.id, user.id),
    )
    if membership is None:
        session.add(
            OrganisationMembership(
                organisation_id=organisation.id,
                user_id=user.id,
                role="administrator",
            )
        )

    session.commit()
