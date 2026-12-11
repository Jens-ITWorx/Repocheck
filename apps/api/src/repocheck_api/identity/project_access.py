"""Current local human roles plus explicit tenant-owned Finding project scope."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    Organisation,
    OrganisationMembership,
    ProjectMembership,
    Repository,
    User,
)

PERMISSIONS = (
    "canTriage",
    "canAssign",
    "canRequestException",
    "canDecideException",
    "canCreateRemediation",
    "canRecordFix",
    "canVerifyRemediation",
    "canCancelRemediation",
)


class AccessError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code, self.code = status_code, code
        super().__init__(code)


def lock_organisation(session: Session, organisation_id: str) -> Organisation:
    # SQLAlchemy key_share=True, read=False is PostgreSQL FOR NO KEY UPDATE:
    # serializes our writers without conflicting with unrelated FK KEY SHARE.
    # Sessions run with autoflush off; flush first so the forced reloads in
    # this module never discard changes pending earlier in the transaction.
    session.flush()
    organisation = session.scalar(
        select(Organisation)
        .where(Organisation.id == organisation_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    if organisation is None:
        raise AccessError(404, "ACCESS_NOT_FOUND")
    return organisation


def current_membership(session: Session, actor: Actor) -> OrganisationMembership | None:
    if actor.actor_type != "user":
        return None
    row = session.execute(
        select(User, OrganisationMembership)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            User.id == actor.actor_id,
            User.disabled_at.is_(None),
            OrganisationMembership.organisation_id == actor.organisation_id,
        )
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None or row[1].role != actor.role:
        return None
    return row[1]


def finding_permissions(
    session: Session, actor: Actor, finding_id: str, *, lock: bool = False
) -> dict[str, bool]:
    permissions = dict.fromkeys(PERMISSIONS, False)
    session.flush()
    if lock:
        lock_organisation(session, actor.organisation_id)
    query = select(Finding).where(
        Finding.organisation_id == actor.organisation_id, Finding.id == finding_id
    )
    if lock:
        query = query.with_for_update()
    finding = session.scalar(query.execution_options(populate_existing=True))
    if finding is None:
        raise AccessError(404, "ACCESS_NOT_FOUND")
    membership = current_membership(session, actor)
    if membership is None:
        return permissions
    if membership.role in {"security_analyst", "administrator"}:
        return dict.fromkeys(PERMISSIONS, True)
    if (
        membership.role not in {"developer", "project_owner"}
        or finding.lineage_kind != "repository"
        or finding.repository_id is None
    ):
        return permissions
    repository = session.scalar(
        select(Repository)
        .where(
            Repository.organisation_id == actor.organisation_id,
            Repository.id == finding.repository_id,
        )
        .execution_options(populate_existing=True)
    )
    if repository is None:
        return permissions
    grant = session.get(
        ProjectMembership,
        (actor.organisation_id, actor.actor_id, repository.project_id),
        populate_existing=True,
    )
    if grant is None:
        return permissions
    for key in (
        "canTriage",
        "canAssign",
        "canRequestException",
        "canCreateRemediation",
        "canRecordFix",
        "canCancelRemediation",
    ):
        permissions[key] = True
    if membership.role == "project_owner":
        permissions["canDecideException"] = permissions["canVerifyRemediation"] = True
    return permissions
