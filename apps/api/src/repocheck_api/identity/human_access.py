"""Atomic administration of existing local memberships; no SSO provisioning."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from sqlalchemy import and_, delete, func, select
from sqlalchemy.orm import Session

from repocheck_api.browse.visibility import project_is_visible
from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import (
    AccessError,
    current_membership,
    lock_organisation,
)
from repocheck_api.models import (
    AuditEvent,
    OrganisationMembership,
    Project,
    ProjectMembership,
    User,
    new_id,
)

ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
MAX_REVISION = 9007199254740991
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class HumanAccessError(AccessError):
    pass


def _admin(session: Session, actor: Actor) -> None:
    membership = current_membership(session, actor)
    if membership is None or membership.role != "administrator":
        raise HumanAccessError(403, "ACCESS_DENIED")


def _pagination(limit: int, offset: int) -> None:
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or type(offset) is not int
        or not 0 <= offset <= 100000
    ):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")


def _member(
    session: Session,
    organisation_id: str,
    user: User,
    membership: OrganisationMembership,
    *,
    project_ids: list[str] | None = None,
) -> dict:
    projects = (
        project_ids
        if project_ids is not None
        else list(
            session.scalars(
                select(ProjectMembership.project_id)
                .where(
                    ProjectMembership.organisation_id == organisation_id,
                    ProjectMembership.user_id == user.id,
                )
                .order_by(ProjectMembership.project_id)
                .limit(65)
            )
        )
    )
    if len(projects) > 64:
        raise HumanAccessError(500, "ACCESS_INTERNAL_ERROR")
    disabled = user.disabled_at
    if disabled is not None and disabled.tzinfo is None:
        disabled = disabled.replace(tzinfo=UTC)
    return {
        "userId": user.id,
        "displayName": user.display_name,
        "role": membership.role,
        "disabledAt": None
        if disabled is None
        else disabled.astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z"),
        "revision": membership.revision,
        "projectIds": projects,
    }


def _validate_search(search: str) -> None:
    if (
        not isinstance(search, str)
        or not 1 <= len(search) <= 80
        or search != search.strip()
        or re.search(r"[\x00-\x1f\x7f-\x9f\ufffd]", search)
    ):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")


def list_members(
    session: Session,
    *,
    actor: Actor,
    limit: int = 25,
    offset: int = 0,
    search: str | None = None,
    project_id: str | None = None,
) -> dict:
    _admin(session, actor)
    _pagination(limit, offset)
    statement = (
        select(User, OrganisationMembership)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(OrganisationMembership.organisation_id == actor.organisation_id)
    )
    if project_id is not None:
        if not isinstance(project_id, str) or UUID.fullmatch(project_id) is None:
            raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
        if (
            session.scalar(
                select(Project.id).where(
                    Project.id == project_id,
                    Project.organisation_id == actor.organisation_id,
                )
            )
            is None
        ):
            raise HumanAccessError(404, "ACCESS_NOT_FOUND")
        statement = statement.join(
            ProjectMembership,
            and_(
                ProjectMembership.organisation_id
                == OrganisationMembership.organisation_id,
                ProjectMembership.user_id == OrganisationMembership.user_id,
                ProjectMembership.project_id == project_id,
            ),
        )
    if search is not None:
        _validate_search(search)
        statement = statement.where(
            User.display_name.icontains(search, autoescape=True)
        )
    rows = session.execute(
        statement.order_by(User.display_name, User.id)
        .offset(offset)
        .limit(limit + 1)
        .execution_options(populate_existing=True)
    ).all()
    visible = rows[:limit]
    grants: dict[str, list[str]] = {user.id: [] for user, _ in visible}
    if grants:
        grant_rows = session.execute(
            select(ProjectMembership.user_id, ProjectMembership.project_id)
            .where(
                ProjectMembership.organisation_id == actor.organisation_id,
                ProjectMembership.user_id.in_(grants),
            )
            .order_by(ProjectMembership.user_id, ProjectMembership.project_id)
            .limit(len(grants) * 64 + 1)
        ).all()
        if len(grant_rows) > len(grants) * 64:
            raise HumanAccessError(500, "ACCESS_INTERNAL_ERROR")
        for user_id, granted_project_id in grant_rows:
            grants[user_id].append(granted_project_id)
    if project_id is not None and any(project_id not in ids for ids in grants.values()):
        raise HumanAccessError(409, "ACCESS_REVISION_CONFLICT")
    return {
        "schemaVersion": "human-access-overview-v1",
        "organisationId": actor.organisation_id,
        **({"search": search} if search is not None else {}),
        **({"projectId": project_id} if project_id is not None else {}),
        "items": [
            _member(
                session,
                actor.organisation_id,
                user,
                membership,
                project_ids=grants[user.id],
            )
            for user, membership in visible
        ],
        "nextOffset": offset + limit
        if len(rows) > limit and offset + limit <= 100000
        else None,
    }


def get_member(session: Session, *, actor: Actor, user_id: str) -> dict:
    _admin(session, actor)
    if not isinstance(user_id, str) or UUID.fullmatch(user_id) is None:
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    # Keep the current revision and its assignments in the same SQL snapshot.
    rows = session.execute(
        select(User, OrganisationMembership, ProjectMembership.project_id)
        .select_from(User)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .outerjoin(
            ProjectMembership,
            and_(
                ProjectMembership.organisation_id
                == OrganisationMembership.organisation_id,
                ProjectMembership.user_id == OrganisationMembership.user_id,
            ),
        )
        .where(
            OrganisationMembership.organisation_id == actor.organisation_id,
            OrganisationMembership.user_id == user_id,
        )
        .order_by(ProjectMembership.project_id)
        .limit(65)
        .execution_options(populate_existing=True)
    ).all()
    if not rows:
        raise HumanAccessError(404, "ACCESS_NOT_FOUND")
    user, membership, _ = rows[0]
    project_ids = [project_id for _, _, project_id in rows if project_id is not None]
    return {
        "schemaVersion": "human-access-member-v1",
        "organisationId": actor.organisation_id,
        "member": _member(
            session, actor.organisation_id, user, membership, project_ids=project_ids
        ),
    }


def list_projects(
    session: Session,
    *,
    actor: Actor,
    limit: int = 25,
    offset: int = 0,
    search: str | None = None,
) -> dict:
    _admin(session, actor)
    _pagination(limit, offset)
    statement = select(Project).where(
        Project.organisation_id == actor.organisation_id, project_is_visible()
    )
    if search is not None:
        _validate_search(search)
        statement = statement.where(Project.name.icontains(search, autoescape=True))
    rows = list(
        session.scalars(
            statement.order_by(Project.name, Project.id).offset(offset).limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "human-access-project-list-v1",
        "organisationId": actor.organisation_id,
        **({"search": search} if search is not None else {}),
        "items": [{"projectId": row.id, "name": row.name} for row in rows[:limit]],
        "nextOffset": offset + limit
        if len(rows) > limit and offset + limit <= 100000
        else None,
    }


def change_member(
    session: Session,
    *,
    actor: Actor,
    user_id: str,
    expected_revision: int,
    role: str,
    project_ids: list[str],
    request_id: str,
    now: datetime | None = None,
) -> dict:
    if (
        not isinstance(user_id, str)
        or UUID.fullmatch(user_id) is None
        or type(expected_revision) is not int
        or not 1 <= expected_revision <= MAX_REVISION
        or not isinstance(role, str)
        or role not in ROLES
        or type(project_ids) is not list
        or len(project_ids) > 64
        or any(
            not isinstance(item, str) or UUID.fullmatch(item) is None
            for item in project_ids
        )
        or len(set(project_ids)) != len(project_ids)
    ):
        raise HumanAccessError(400, "ACCESS_INVALID_REQUEST")
    try:
        organisation = lock_organisation(session, actor.organisation_id)
    except AccessError as exc:
        raise HumanAccessError(exc.status_code, exc.code) from None
    _admin(session, actor)
    if organisation.mode == "demo":
        raise HumanAccessError(403, "ACCESS_READ_ONLY")
    row = session.execute(
        select(User, OrganisationMembership)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            User.id == user_id,
            OrganisationMembership.organisation_id == actor.organisation_id,
        )
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        raise HumanAccessError(404, "ACCESS_NOT_FOUND")
    user, membership = row
    if membership.revision != expected_revision or membership.revision >= MAX_REVISION:
        raise HumanAccessError(409, "ACCESS_REVISION_CONFLICT")
    chosen = sorted(project_ids)
    projects = set(
        session.scalars(
            select(Project.id).where(
                Project.organisation_id == actor.organisation_id, Project.id.in_(chosen)
            )
        )
    )
    if projects != set(chosen):
        raise HumanAccessError(404, "ACCESS_NOT_FOUND")
    before = _member(session, actor.organisation_id, user, membership)
    if role == membership.role and chosen == before["projectIds"]:
        raise HumanAccessError(409, "ACCESS_REVISION_CONFLICT")
    if (
        membership.role == "administrator"
        and role != "administrator"
        and user.disabled_at is None
    ):
        count = session.scalar(
            select(func.count())
            .select_from(OrganisationMembership)
            .join(User, User.id == OrganisationMembership.user_id)
            .where(
                OrganisationMembership.organisation_id == actor.organisation_id,
                OrganisationMembership.role == "administrator",
                User.disabled_at.is_(None),
            )
        )
        if count is None or count <= 1:
            raise HumanAccessError(409, "ACCESS_LAST_ADMIN")
    session.execute(
        delete(ProjectMembership).where(
            ProjectMembership.organisation_id == actor.organisation_id,
            ProjectMembership.user_id == user_id,
        )
    )
    for project_id in chosen:
        session.add(
            ProjectMembership(
                organisation_id=actor.organisation_id,
                user_id=user_id,
                project_id=project_id,
            )
        )
    membership.role = role
    membership.revision += 1
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="human_access.membership_changed",
            target_type="organisation_membership",
            target_id=user_id,
            request_id=request_id,
            occurred_at=now or datetime.now(UTC),
            payload={
                "oldRole": before["role"],
                "newRole": role,
                "oldProjectIds": before["projectIds"],
                "newProjectIds": chosen,
                "revision": membership.revision,
            },
        )
    )
    session.flush()
    return {
        "schemaVersion": "human-access-member-v1",
        "organisationId": actor.organisation_id,
        "member": _member(session, actor.organisation_id, user, membership),
    }
