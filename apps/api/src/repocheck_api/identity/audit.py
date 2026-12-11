"""Bounded tenant-scoped audit metadata reads; payload columns are never selected."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.identity.access import AccessError
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_LABEL = re.compile(r"[a-z][a-z0-9_.-]{0,119}\Z")
_INSTANT = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_PARAMETERS = frozenset(
    {"action", "actorId", "targetId", "requestId", "since", "asOf", "limit", "cursor"}
)


def _invalid() -> AccessError:
    return AccessError(400, "ACCESS_INVALID_REQUEST")


def _instant(value: str) -> datetime:
    if len(value) > 64 or not _INSTANT.fullmatch(value):
        raise _invalid()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError, OverflowError:
        raise _invalid() from None


def _optional_uuid(value: str | None) -> str | None:
    if value is not None and not _UUID.fullmatch(value):
        raise _invalid()
    return value


def _safe_uuid(value: object) -> str | None:
    return value if isinstance(value, str) and _UUID.fullmatch(value) else None


def _safe_label(value: str, maximum: int = 120) -> str:
    return value if len(value) <= maximum and _LABEL.fullmatch(value) else "unknown"


@dataclass(frozen=True, slots=True)
class AuditQuery:
    page: PageRequest
    as_of: datetime
    since: datetime | None
    action: str | None
    actor_id: str | None
    target_id: str | None
    request_id: str | None

    def filters(self) -> dict[str, str | None]:
        return {
            "action": self.action,
            "actorId": self.actor_id,
            "targetId": self.target_id,
            "requestId": self.request_id,
            "since": None if self.since is None else utc_text(self.since),
        }


def parse_audit_query(values: Mapping[str, str], *, now: datetime) -> AuditQuery:
    if not set(values) <= _PARAMETERS or any(not value for value in values.values()):
        raise _invalid()
    limit = values.get("limit", "50")
    if not re.fullmatch(r"[1-9][0-9]{0,2}", limit) or int(limit) > 100:
        raise _invalid()
    action = values.get("action")
    if action is not None and not _LABEL.fullmatch(action):
        raise _invalid()
    current = now.astimezone(UTC)
    as_of = _instant(values["asOf"]) if "asOf" in values else current
    since = _instant(values["since"]) if "since" in values else None
    if as_of > current or (since is not None and since > as_of):
        raise _invalid()
    try:
        page = PageRequest(limit=int(limit), cursor=values.get("cursor"))
    except BrowseError:
        raise _invalid() from None
    return AuditQuery(
        page=page,
        as_of=as_of,
        since=since,
        action=action,
        actor_id=_optional_uuid(values.get("actorId")),
        target_id=_optional_uuid(values.get("targetId")),
        request_id=_optional_uuid(values.get("requestId")),
    )


def list_audit_events(
    session: Session, *, actor: Actor, values: Mapping[str, str], now: datetime
) -> dict[str, object]:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise AccessError(403, "ACCESS_DENIED")
    query = parse_audit_query(values, now=now)
    filters = query.filters()
    cursor_filters = {**filters, "asOf": utc_text(query.as_of)}
    try:
        position = decode_cursor(
            query.page,
            organisation_id=actor.organisation_id,
            resource="audit-log",
            filters=cursor_filters,
        )
    except BrowseError:
        raise _invalid() from None

    time_key = timestamp_order_key(session, AuditEvent.occurred_at)
    # Intentionally no ORM entity or payload column in this SELECT.
    statement = select(
        AuditEvent.id,
        AuditEvent.occurred_at,
        AuditEvent.actor_type,
        AuditEvent.actor_id,
        AuditEvent.action,
        AuditEvent.target_type,
        AuditEvent.target_id,
        AuditEvent.request_id,
    ).where(
        AuditEvent.organisation_id == actor.organisation_id, time_key <= query.as_of
    )
    for column, value in (
        (AuditEvent.action, query.action),
        (AuditEvent.actor_id, query.actor_id),
        (AuditEvent.target_id, query.target_id),
        (AuditEvent.request_id, query.request_id),
    ):
        if value is not None:
            statement = statement.where(column == value)
    if query.since is not None:
        statement = statement.where(time_key >= query.since)
    if position is not None:
        cursor_time = _instant(position[0])
        statement = statement.where(
            or_(
                time_key < cursor_time,
                and_(time_key == cursor_time, AuditEvent.id < position[1]),
            )
        )
    rows = (
        session.execute(
            statement.order_by(time_key.desc(), AuditEvent.id.desc()).limit(
                query.page.limit + 1
            )
        )
        .mappings()
        .all()
    )
    selected = rows[: query.page.limit]
    items: list[dict[str, object]] = []
    for row in selected:
        if _safe_uuid(row.id) is None:
            raise AccessError(500, "ACCESS_INTERNAL_ERROR")
        items.append(
            {
                "eventId": row.id,
                "occurredAt": utc_text(row.occurred_at),
                "actorType": _safe_label(row.actor_type, 30),
                "actorId": _safe_uuid(row.actor_id),
                "action": _safe_label(row.action),
                "targetType": _safe_label(row.target_type, 80),
                "targetId": _safe_uuid(row.target_id),
                "requestId": _safe_uuid(row.request_id),
            }
        )
    cursor = None
    if len(rows) > query.page.limit and selected:
        last = selected[-1]
        cursor = encode_cursor(
            query.page,
            organisation_id=actor.organisation_id,
            resource="audit-log",
            filters=cursor_filters,
            sort_value=utc_text(last.occurred_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "audit-log-v1",
        "assessedAt": utc_text(query.as_of),
        "filters": filters,
        "items": items,
        "nextCursor": cursor,
    }
