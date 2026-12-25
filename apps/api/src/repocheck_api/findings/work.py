"""Operational Finding work status, assignment and planning (T01).

Work state is advisory workflow on top of the canonical scan lifecycle. It never
resolves or regresses a Finding: ``closed`` and reopening are written only by
``sync_work_with_lifecycle`` from the retained operational state.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Literal

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import (
    AccessError,
    finding_permissions,
    lock_organisation,
)
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingWorkEvent,
    FindingWorkItem,
    OrganisationMembership,
    User,
    new_id,
)

type WorkStatus = Literal[
    "untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"
]
type WorkAction = Literal["set_status", "assign", "plan"]

TRIAGE_ROLES = frozenset(
    {"developer", "project_owner", "security_analyst", "administrator"}
)
TIMELINE_LIMIT = 100
ASSIGNEE_PAGE_SIZE = 25
NOTE_LIMIT = 500

# Manual forward progress plus explicit steps back. "untriaged" and "closed"
# are never manual targets; they belong to the default and lifecycle hook.
_TRANSITIONS: dict[str, frozenset[str]] = {
    "untriaged": frozenset({"triaged"}),
    "triaged": frozenset({"fix_planned"}),
    "fix_planned": frozenset({"triaged", "remediating"}),
    "remediating": frozenset({"triaged", "verifying"}),
    "verifying": frozenset({"triaged", "remediating"}),
    "closed": frozenset(),
}
_AUDIT_ACTIONS = {
    "status_changed": "finding.work_status_changed",
    "assigned": "finding.assignment_changed",
    "planned": "finding.due_date_changed",
}


class FindingWorkError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class WorkChange:
    action: WorkAction
    expected_version: int
    status: str | None = None
    assignee_user_id: str | None = None
    due_on: date | None = None
    note: str | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def _effective_status(item: FindingWorkItem | None, finding: Finding) -> str:
    if item is not None:
        return item.status
    return "closed" if finding.operational_state == "resolved" else "untriaged"


def _snapshot(
    status: str, assignee_user_id: str | None, due_on: date | None
) -> dict[str, object]:
    return {
        "status": status,
        "assigneeUserId": assignee_user_id,
        "dueOn": due_on.isoformat() if due_on is not None else None,
    }


def _finding(
    session: Session, organisation_id: str, finding_id: str, *, lock: bool = False
) -> Finding:
    statement = select(Finding).where(
        Finding.organisation_id == organisation_id, Finding.id == finding_id
    )
    if lock:
        # Autoflush is off: persist pending changes before a forced reload.
        session.flush()
        statement = statement.with_for_update().execution_options(
            populate_existing=True
        )
    finding = session.scalar(statement)
    if finding is None:
        raise FindingWorkError(404, "WORK_NOT_FOUND")
    return finding


def _item(
    session: Session, organisation_id: str, finding_id: str, *, lock: bool = False
) -> FindingWorkItem | None:
    statement = select(FindingWorkItem).where(
        FindingWorkItem.organisation_id == organisation_id,
        FindingWorkItem.finding_id == finding_id,
    )
    if lock:
        # Autoflush is off: persist pending changes before a forced reload.
        session.flush()
        statement = statement.with_for_update().execution_options(
            populate_existing=True
        )
    return session.scalar(statement)


def _assignee(session: Session, organisation_id: str, user_id: str | None) -> object:
    if user_id is None:
        return None
    row = session.execute(
        select(User.id, User.display_name, User.disabled_at)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            OrganisationMembership.organisation_id == organisation_id,
            User.id == user_id,
        )
    ).first()
    if row is None:
        # A former member keeps the retained id; only the display name is withheld.
        return {"userId": user_id, "displayName": None, "member": False}
    return {"userId": row.id, "displayName": row.display_name, "member": True}


def get_finding_work(
    session: Session, *, organisation_id: str, finding_id: str
) -> dict[str, object]:
    finding = _finding(session, organisation_id, finding_id)
    item = _item(session, organisation_id, finding_id)
    return {
        "findingId": finding.id,
        "status": _effective_status(item, finding),
        "assignee": _assignee(
            session, organisation_id, item.assignee_user_id if item else None
        ),
        "dueOn": item.due_on.isoformat() if item and item.due_on else None,
        "version": item.version if item else 0,
        "lifecycleState": finding.operational_state,
        "updatedAt": item.updated_at.isoformat() if item else None,
    }


def _active_assignees(organisation_id: str):
    return (
        select(User.id, User.display_name)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            OrganisationMembership.organisation_id == organisation_id,
            User.disabled_at.is_(None),
        )
    )


def list_work_assignees(
    session: Session, *, actor: Actor, finding_id: str, search: str, after: str | None
) -> dict[str, object]:
    if actor.actor_type != "user" or actor.role not in TRIAGE_ROLES:
        raise FindingWorkError(403, "WORK_ACCESS_DENIED")
    try:
        permissions = finding_permissions(session, actor, finding_id)
    except AccessError as exc:
        raise FindingWorkError(
            exc.status_code,
            "WORK_NOT_FOUND" if exc.status_code == 404 else "WORK_ACCESS_DENIED",
        ) from None
    if not permissions["canAssign"]:
        raise FindingWorkError(403, "WORK_ACCESS_DENIED")
    statement = _active_assignees(actor.organisation_id)
    if search:
        statement = statement.where(
            User.display_name.icontains(search, autoescape=True)
        )
    if after is not None:
        statement = statement.where(User.id > after)
    rows = session.execute(
        statement.order_by(User.id).limit(ASSIGNEE_PAGE_SIZE + 1)
    ).all()
    items = rows[:ASSIGNEE_PAGE_SIZE]
    return {
        "organisationId": actor.organisation_id,
        "findingId": finding_id,
        "search": search,
        "after": after,
        "items": [{"userId": row.id, "displayName": row.display_name} for row in items],
        "nextAfter": items[-1].id if len(rows) > ASSIGNEE_PAGE_SIZE else None,
    }


def finding_work_timeline(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    before: int | None = None,
) -> dict[str, object]:
    _finding(session, organisation_id, finding_id)
    history = select(FindingWorkEvent).where(
        FindingWorkEvent.organisation_id == organisation_id,
        FindingWorkEvent.finding_id == finding_id,
    )
    if before is not None:
        history = history.where(FindingWorkEvent.sequence < before)
    events = session.scalars(
        history.order_by(FindingWorkEvent.sequence.desc()).limit(TIMELINE_LIMIT + 1)
    ).all()
    return {
        "findingId": finding_id,
        "items": [
            {
                "sequence": event.sequence,
                "kind": event.kind,
                "actorType": event.actor_type,
                "actorId": event.actor_id,
                "previous": event.previous,
                "current": event.current,
                "note": event.note,
                "occurredAt": event.occurred_at.isoformat(),
            }
            for event in events[:TIMELINE_LIMIT]
        ],
        "truncated": len(events) > TIMELINE_LIMIT,
    }


def apply_finding_work_change(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    change: WorkChange,
    request_id: str,
    today: date | None = None,
) -> dict[str, object]:
    """Apply one versioned, audited human change inside the caller's transaction."""
    if actor_type != "user" or actor_role not in TRIAGE_ROLES:
        raise FindingWorkError(403, "WORK_ACCESS_DENIED")
    try:
        lock_organisation(session, organisation_id)
        permissions = finding_permissions(
            session,
            Actor(actor_type, actor_id, organisation_id, actor_role),
            finding_id,
            lock=True,
        )
    except AccessError as exc:
        raise FindingWorkError(
            exc.status_code,
            "WORK_NOT_FOUND" if exc.status_code == 404 else "WORK_ACCESS_DENIED",
        ) from None
    if not permissions["canAssign" if change.action == "assign" else "canTriage"]:
        raise FindingWorkError(403, "WORK_ACCESS_DENIED")
    if change.note is not None and not 1 <= len(change.note) <= NOTE_LIMIT:
        raise FindingWorkError(400, "WORK_INVALID_REQUEST")
    finding = _finding(session, organisation_id, finding_id, lock=True)
    item = _item(session, organisation_id, finding_id, lock=True)
    version = item.version if item is not None else 0
    if change.expected_version != version:
        raise FindingWorkError(409, "WORK_VERSION_CONFLICT")

    status = _effective_status(item, finding)
    assignee = item.assignee_user_id if item is not None else None
    due_on = item.due_on if item is not None else None
    previous = _snapshot(status, assignee, due_on)

    if change.action == "set_status":
        if change.status not in _TRANSITIONS.get(status, frozenset()):
            raise FindingWorkError(409, "WORK_TRANSITION_REFUSED")
        status, kind = change.status, "status_changed"
    elif change.action == "assign":
        target = change.assignee_user_id
        if target is not None:
            member = session.execute(
                _active_assignees(organisation_id).where(User.id == target)
            ).first()
            if member is None:
                raise FindingWorkError(400, "WORK_ASSIGNEE_INVALID")
        if target == assignee:
            raise FindingWorkError(409, "WORK_NO_CHANGE")
        assignee, kind = target, "assigned"
    else:
        current_day = today or _now().date()
        if change.due_on is not None and change.due_on < current_day:
            raise FindingWorkError(400, "WORK_DUE_DATE_INVALID")
        if change.due_on == due_on:
            raise FindingWorkError(409, "WORK_NO_CHANGE")
        due_on, kind = change.due_on, "planned"

    now = _now()
    current = _snapshot(status, assignee, due_on)
    if item is None:
        item = FindingWorkItem(
            organisation_id=organisation_id, finding_id=finding_id, version=0
        )
        session.add(item)
    item.status, item.assignee_user_id, item.due_on = status, assignee, due_on
    item.version = version + 1
    item.updated_at = now
    audit = AuditEvent(
        id=new_id(),
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=_AUDIT_ACTIONS[kind],
        target_type="finding",
        target_id=finding_id,
        request_id=request_id,
        payload={
            "version": item.version,
            "previous": previous,
            "current": current,
            "notePresent": change.note is not None,
        },
        occurred_at=now,
    )
    session.add(audit)
    session.flush()
    session.add(
        FindingWorkEvent(
            id=new_id(),
            organisation_id=organisation_id,
            finding_id=finding_id,
            sequence=item.version,
            kind=kind,
            actor_type=actor_type,
            actor_id=actor_id,
            previous=previous,
            current=current,
            note=change.note,
            audit_event_id=audit.id,
            request_id=request_id,
            occurred_at=now,
        )
    )
    try:
        session.flush()
    except IntegrityError:
        # A concurrent first write for the same Finding won the primary key.
        raise FindingWorkError(409, "WORK_VERSION_CONFLICT") from None
    return get_finding_work(
        session, organisation_id=organisation_id, finding_id=finding_id
    )


BULK_LIMIT = 100
BULK_ACTIONS = frozenset({"assign", "plan"})


def apply_bulk_work_change(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    action: WorkAction,
    items: list[tuple[str, int]],
    assignee_user_id: str | None = None,
    due_on: date | None = None,
    note: str | None = None,
    request_id: str,
    today: date | None = None,
) -> dict[str, object]:
    """Apply one assign/plan change to many Findings, each independently.

    Every item carries the version the client saw, so a stale selection is
    refused per item instead of overwriting newer work. Each item runs in its
    own savepoint with its own audit row; one refusal never undoes another
    item. Status changes are deliberately not bulk actions.
    """
    if actor_type != "user" or actor_role not in TRIAGE_ROLES:
        raise FindingWorkError(403, "WORK_ACCESS_DENIED")
    try:
        lock_organisation(session, organisation_id)
    except AccessError as exc:
        raise FindingWorkError(
            exc.status_code,
            "WORK_NOT_FOUND" if exc.status_code == 404 else "WORK_ACCESS_DENIED",
        ) from None
    finding_ids = [finding_id for finding_id, _ in items]
    if (
        action not in BULK_ACTIONS
        or not 1 <= len(items) <= BULK_LIMIT
        or len(set(finding_ids)) != len(finding_ids)
    ):
        raise FindingWorkError(400, "WORK_INVALID_REQUEST")
    results: list[dict[str, object]] = []
    for finding_id, expected_version in items:
        try:
            with session.begin_nested():
                applied = apply_finding_work_change(
                    session,
                    organisation_id=organisation_id,
                    finding_id=finding_id,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    change=WorkChange(
                        action=action,
                        expected_version=expected_version,
                        assignee_user_id=assignee_user_id,
                        due_on=due_on,
                        note=note,
                    ),
                    request_id=request_id,
                    today=today,
                )
            results.append(
                {
                    "findingId": finding_id,
                    "outcome": "applied",
                    "code": None,
                    "version": applied["version"],
                }
            )
        except FindingWorkError as exc:
            results.append(
                {
                    "findingId": finding_id,
                    "outcome": "refused",
                    "code": exc.code,
                    "version": None,
                }
            )
    applied_count = sum(1 for item in results if item["outcome"] == "applied")
    return {
        "action": action,
        "applied": applied_count,
        "refused": len(results) - applied_count,
        "results": results,
    }


_LIFECYCLE_PREFETCH_KEY = "repocheck.lifecycle_work_items"


@contextmanager
def lifecycle_work_items_prefetched(
    session: Session, organisation_id: str, finding_ids: Sequence[str]
) -> Iterator[None]:
    """Lock and load the work items of many Findings in one query.

    Inside the block, ``sync_work_with_lifecycle`` answers each listed Finding
    from this prefetch instead of its own flush plus locked forced reload. The
    prefetch performs the same flush, row lock and ``populate_existing`` reload
    once for the whole batch; an absent row is remembered as absent. It is
    discarded when the block ends so no stale row can outlive the batch.
    """
    ids = sorted(set(finding_ids))
    prefetched: dict[tuple[str, str], FindingWorkItem | None] = {
        (organisation_id, finding_id): None for finding_id in ids
    }
    if ids:
        session.flush()
        for row in session.scalars(
            select(FindingWorkItem)
            .where(
                FindingWorkItem.organisation_id == organisation_id,
                FindingWorkItem.finding_id.in_(ids),
            )
            .order_by(FindingWorkItem.finding_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            prefetched[(organisation_id, row.finding_id)] = row
    session.info[_LIFECYCLE_PREFETCH_KEY] = prefetched
    try:
        yield
    finally:
        session.info.pop(_LIFECYCLE_PREFETCH_KEY, None)


def sync_work_with_lifecycle(session: Session, finding: Finding) -> None:
    """Close work when scan evidence resolves the Finding; reopen on regression.

    Called from the canonical lifecycle writers after ``operational_state`` is
    recomputed. A Finding without a work item needs no row: its effective
    status is derived from the lifecycle on read.
    """
    prefetched = session.info.get(_LIFECYCLE_PREFETCH_KEY)
    key = (finding.organisation_id, finding.id)
    if type(prefetched) is dict and key in prefetched:
        # Locked and reloaded by ``lifecycle_work_items_prefetched``; each
        # prefetched row answers exactly one lifecycle sync.
        item = prefetched.pop(key)
    else:
        item = _item(session, finding.organisation_id, finding.id, lock=True)
    if item is None:
        return
    if finding.operational_state == "resolved" and item.status != "closed":
        target, kind = "closed", "lifecycle_closed"
    elif finding.operational_state == "active" and item.status == "closed":
        target, kind = "untriaged", "lifecycle_reopened"
    else:
        return
    previous = _snapshot(item.status, item.assignee_user_id, item.due_on)
    now = _now()
    item.status = target
    item.version += 1
    item.updated_at = now
    session.add(
        FindingWorkEvent(
            id=new_id(),
            organisation_id=finding.organisation_id,
            finding_id=finding.id,
            sequence=item.version,
            kind=kind,
            actor_type="system",
            actor_id=None,
            previous=previous,
            current=_snapshot(target, item.assignee_user_id, item.due_on),
            note=None,
            audit_event_id=None,
            request_id=None,
            occurred_at=now,
        )
    )


__all__ = [
    "BULK_LIMIT",
    "TRIAGE_ROLES",
    "FindingWorkError",
    "WorkChange",
    "apply_bulk_work_change",
    "apply_finding_work_change",
    "finding_work_timeline",
    "get_finding_work",
    "lifecycle_work_items_prefetched",
    "sync_work_with_lifecycle",
]
