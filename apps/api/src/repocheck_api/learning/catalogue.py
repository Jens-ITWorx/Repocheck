"""Additive bounded catalogue; legacy lesson lists and retrieval stay unchanged."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    utc_text,
)
from repocheck_api.models import LESSON_STATUSES, Lesson, LessonVersion, Project

from .service import _KEY, LessonError, _verify


def _invalid() -> LessonError:
    return LessonError(400, "LESSON_INVALID_REQUEST")


def _identity(value: object) -> bool:
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError, TypeError, AttributeError:
        return False


def _summary(session: Session, lesson: Lesson) -> dict[str, object]:
    try:
        if not _identity(lesson.id) or not _KEY.fullmatch(lesson.key):
            raise ValueError
        utc_text(lesson.created_at)
        if lesson.project_id is not None and (
            not _identity(lesson.project_id)
            or session.scalar(
                select(Project.id).where(
                    Project.organisation_id == lesson.organisation_id,
                    Project.id == lesson.project_id,
                )
            )
            is None
        ):
            raise ValueError
        versions = select(LessonVersion).where(
            LessonVersion.organisation_id == lesson.organisation_id,
            LessonVersion.lesson_id == lesson.id,
        )
        latest = session.scalar(
            versions.order_by(LessonVersion.version.desc()).limit(1)
        )
        active = list(
            session.scalars(
                versions.where(LessonVersion.status == "active").limit(2)
            ).all()
        )
        if latest is None or type(latest.version) is not int or latest.version < 1:
            raise ValueError
        if len(active) > 1:
            raise ValueError
        for row in [latest, *active]:
            if row.status not in LESSON_STATUSES:
                raise ValueError
            _verify(row)
        displayed = active[0] if active else latest
        return {
            "lessonId": lesson.id,
            "key": lesson.key,
            "scope": "organisation" if lesson.project_id is None else "project",
            "projectId": lesson.project_id,
            "title": displayed.title,
            "appliesTo": list(displayed.applies_to),
            "activeVersion": active[0].version if active else None,
            "latestVersion": latest.version,
            "latestStatus": latest.status,
            "pendingReview": latest.status == "proposed",
        }
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        RecursionError,
        BrowseError,
    ):
        raise LessonError(500, "LESSON_INTEGRITY_ERROR") from None


def list_catalogue(
    session: Session,
    *,
    organisation_id: str,
    scope: str = "all",
    project_id: str | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    if (
        not _identity(organisation_id)
        or scope not in {"all", "organisation", "project"}
        or (scope == "project") != (project_id is not None)
        or project_id is not None
        and not _identity(project_id)
        or type(limit) is not int
        or not 1 <= limit <= 100
    ):
        raise _invalid()
    if (
        project_id is not None
        and session.scalar(
            select(Project.id).where(
                Project.organisation_id == organisation_id, Project.id == project_id
            )
        )
        is None
    ):
        raise LessonError(404, "LESSON_NOT_FOUND")
    try:
        page = PageRequest(limit=limit, cursor=cursor)
        filters = {"scope": scope, "projectId": project_id}
        position = decode_cursor(
            page,
            organisation_id=organisation_id,
            resource="lesson_catalogue",
            filters=filters,
        )
        predicates = [Lesson.organisation_id == organisation_id]
        if scope == "organisation":
            predicates.append(Lesson.project_id.is_(None))
        elif scope == "project":
            predicates.append(
                or_(Lesson.project_id.is_(None), Lesson.project_id == project_id)
            )
        dialect = session.get_bind().dialect.name
        if dialect not in {"postgresql", "sqlite"}:
            raise LessonError(500, "LESSON_INTEGRITY_ERROR")
        key_order = Lesson.key.collate("C" if dialect == "postgresql" else "BINARY")
        id_order = Lesson.id.collate("C" if dialect == "postgresql" else "BINARY")
        query = select(Lesson).where(*predicates)
        if position is not None:
            # The shared codec stores timestamp/id positions. Lesson key and
            # creation identity are immutable; resolve its exact filtered anchor
            # before applying catalogue key/id order. This cursor grants no access.
            anchor = session.scalar(query.where(Lesson.id == position[1]))
            if anchor is None or utc_text(anchor.created_at) != position[0]:
                raise _invalid()
            if not _KEY.fullmatch(anchor.key):
                raise LessonError(500, "LESSON_INTEGRITY_ERROR")
            query = query.where(
                or_(
                    key_order > anchor.key,
                    and_(key_order == anchor.key, id_order > anchor.id),
                )
            )
        rows = session.scalars(
            query.order_by(key_order, id_order).limit(limit + 1)
        ).all()
        items = [_summary(session, row) for row in rows[:limit]]
        next_cursor = None
        if len(rows) > limit:
            anchor = rows[limit - 1]
            next_cursor = encode_cursor(
                page,
                organisation_id=organisation_id,
                resource="lesson_catalogue",
                filters=filters,
                sort_value=utc_text(anchor.created_at),
                item_id=anchor.id,
            )
        return {
            "schemaVersion": "lesson-catalogue-page-v1",
            "organisationId": organisation_id,
            "scope": scope,
            "projectId": project_id,
            "items": items,
            "nextCursor": next_cursor,
        }
    except BrowseError:
        raise _invalid() from None
