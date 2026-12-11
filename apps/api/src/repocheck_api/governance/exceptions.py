"""Expiring, separately approved exceptions for exactly one Finding (T02).

An exception is a visible, time-boxed decision about a Finding. It never
changes the Finding, its evidence, its lifecycle or its Risk evaluation. Expiry
is computed on every read from the immutable ``expires_at``: an exception that
has expired is ineffective even when no worker ever runs, and nothing can make
it effective again (renewal is a new request).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import (
    AccessError,
    finding_permissions,
    lock_organisation,
)
from repocheck_api.models import (
    VEX_JUSTIFICATIONS,
    AuditEvent,
    EvidenceObject,
    Finding,
    FindingException,
    FindingExceptionEvent,
    OrganisationMembership,
    User,
    new_id,
)

EXCEPTION_ROLES = frozenset(
    {"developer", "project_owner", "security_analyst", "administrator"}
)
MAX_LIFETIME = timedelta(days=365)
MAX_EVIDENCE_IDS = 10
LIST_LIMIT = 50
TEXT_LIMIT = 2000
NOTE_LIMIT = 500


class FindingExceptionError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ExceptionRequest:
    kind: str
    justification: str
    expires_at: datetime
    vex_justification: str | None = None
    compensating_controls: str | None = None
    evidence_ids: tuple[str, ...] = ()
    owner_user_id: str | None = None
    review_on: date | None = None


def _utc(value: datetime) -> datetime:
    # SQLite returns naive values for timezone-aware columns; they are UTC.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def effective_status(exception: FindingException, now: datetime) -> str:
    """Stored status plus read-time expiry; ``expired`` is never stored."""
    if (
        exception.status in {"requested", "active"}
        and _utc(exception.expires_at) <= now
    ):
        return "expired"
    return exception.status


def _require_role(actor_type: str, actor_role: str | None) -> None:
    if actor_type != "user" or actor_role not in EXCEPTION_ROLES:
        raise FindingExceptionError(403, "EXCEPTION_ACCESS_DENIED")


def _org_lock(session, organisation_id):
    try:
        lock_organisation(session, organisation_id)
    except AccessError as exc:
        raise FindingExceptionError(
            exc.status_code,
            "EXCEPTION_NOT_FOUND"
            if exc.status_code == 404
            else "EXCEPTION_ACCESS_DENIED",
        ) from None


def _scope(
    session, organisation_id, finding_id, actor_type, actor_id, actor_role, permission
):
    try:
        permissions = finding_permissions(
            session,
            Actor(actor_type, actor_id, organisation_id, actor_role),
            finding_id,
            lock=True,
        )
    except AccessError as exc:
        raise FindingExceptionError(
            exc.status_code,
            "EXCEPTION_NOT_FOUND"
            if exc.status_code == 404
            else "EXCEPTION_ACCESS_DENIED",
        ) from None
    if not permissions[permission]:
        raise FindingExceptionError(403, "EXCEPTION_ACCESS_DENIED")


def _text(value: str | None, *, limit: int, required: bool) -> str | None:
    if value is None:
        if required:
            raise FindingExceptionError(400, "EXCEPTION_INVALID_REQUEST")
        return None
    stripped = value.strip()
    if not 1 <= len(stripped) <= limit:
        raise FindingExceptionError(400, "EXCEPTION_INVALID_REQUEST")
    return stripped


def _active_member(session: Session, organisation_id: str, user_id: str) -> bool:
    return (
        session.execute(
            select(User.id)
            .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
            .where(
                OrganisationMembership.organisation_id == organisation_id,
                User.id == user_id,
                User.disabled_at.is_(None),
            )
        ).first()
        is not None
    )


def _person(session: Session, organisation_id: str, user_id: str | None) -> object:
    if user_id is None:
        return None
    row = session.execute(
        select(User.display_name)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            OrganisationMembership.organisation_id == organisation_id,
            User.id == user_id,
        )
    ).first()
    return {
        "userId": user_id,
        "displayName": row.display_name if row is not None else None,
        "member": row is not None,
    }


def _finding(session: Session, organisation_id: str, finding_id: str) -> Finding:
    finding = session.scalar(
        select(Finding)
        .where(Finding.organisation_id == organisation_id, Finding.id == finding_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if finding is None:
        raise FindingExceptionError(404, "EXCEPTION_NOT_FOUND")
    return finding


def _exceptions_for(
    session: Session, organisation_id: str, finding_id: str, *, lock: bool = False
) -> list[FindingException]:
    statement = (
        select(FindingException)
        .where(
            FindingException.organisation_id == organisation_id,
            FindingException.finding_id == finding_id,
        )
        .order_by(FindingException.requested_at.desc(), FindingException.id.desc())
    )
    if lock:
        statement = statement.with_for_update().execution_options(
            populate_existing=True
        )
    return list(session.scalars(statement))


def _dto(
    session: Session, exception: FindingException, now: datetime
) -> dict[str, object]:
    org = exception.organisation_id
    events = session.scalars(
        select(FindingExceptionEvent)
        .where(
            FindingExceptionEvent.organisation_id == org,
            FindingExceptionEvent.exception_id == exception.id,
        )
        .order_by(FindingExceptionEvent.sequence)
    ).all()
    return {
        "exceptionId": exception.id,
        "findingId": exception.finding_id,
        "kind": exception.kind,
        "status": exception.status,
        "effectiveStatus": effective_status(exception, now),
        "justification": exception.justification,
        "vexJustification": exception.vex_justification,
        "compensatingControls": exception.compensating_controls,
        "evidenceIds": list(exception.evidence_ids),
        "owner": _person(session, org, exception.owner_user_id),
        "requestedBy": _person(session, org, exception.requested_by_user_id),
        "requestedAt": _utc(exception.requested_at).isoformat(),
        "reviewOn": exception.review_on.isoformat() if exception.review_on else None,
        "expiresAt": _utc(exception.expires_at).isoformat(),
        "decidedBy": _person(session, org, exception.decided_by_user_id),
        "decidedAt": _utc(exception.decided_at).isoformat()
        if exception.decided_at
        else None,
        "revokedBy": _person(session, org, exception.revoked_by_user_id),
        "revokedAt": _utc(exception.revoked_at).isoformat()
        if exception.revoked_at
        else None,
        "renewsExceptionId": exception.renews_exception_id,
        "version": exception.version,
        "history": [
            {
                "sequence": event.sequence,
                "kind": event.kind,
                "actorId": event.actor_id,
                "note": event.note,
                "occurredAt": _utc(event.occurred_at).isoformat(),
            }
            for event in events
        ],
    }


def get_finding_exception(
    session: Session, *, organisation_id: str, finding_id: str, exception_id: str
) -> dict[str, object]:
    exception = session.scalar(
        select(FindingException).where(
            FindingException.organisation_id == organisation_id,
            FindingException.finding_id == finding_id,
            FindingException.id == exception_id,
        )
    )
    if exception is None:
        raise FindingExceptionError(404, "EXCEPTION_NOT_FOUND")
    return _dto(session, exception, _now())


def list_finding_exceptions(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    now: datetime | None = None,
    before: str | None = None,
) -> dict[str, object]:
    current = _utc(now or _now())
    if (
        session.scalar(
            select(Finding.id).where(
                Finding.organisation_id == organisation_id, Finding.id == finding_id
            )
        )
        is None
    ):
        raise FindingExceptionError(404, "EXCEPTION_NOT_FOUND")
    scope = (
        FindingException.organisation_id == organisation_id,
        FindingException.finding_id == finding_id,
    )
    order = (FindingException.requested_at.desc(), FindingException.id.desc())
    scoped_ids = select(FindingException.id).where(*scope)
    history = scoped_ids
    if before is not None:
        anchor = session.execute(
            select(FindingException.requested_at, FindingException.id).where(
                *scope, FindingException.id == before
            )
        ).one_or_none()
        if anchor is None:
            raise FindingExceptionError(404, "EXCEPTION_NOT_FOUND")
        history = history.where(
            or_(
                FindingException.requested_at < anchor.requested_at,
                and_(
                    FindingException.requested_at == anchor.requested_at,
                    FindingException.id < anchor.id,
                ),
            )
        )
    page = history.order_by(*order).limit(LIST_LIMIT + 1).subquery()
    effective_id = (
        scoped_ids.where(
            FindingException.status == "active", FindingException.expires_at > current
        )
        .order_by(*order)
        .limit(1)
        .correlate(None)
        .scalar_subquery()
    )
    # Use one statement for the page and the effective row so a concurrent
    # renewal cannot make the two projections disagree about the active record.
    in_page = page.c.id.is_not(None)
    is_effective = FindingException.id == effective_id
    rows = session.execute(
        select(FindingException, in_page, is_effective)
        .outerjoin(page, page.c.id == FindingException.id)
        .where(*scope, or_(in_page, is_effective))
        .order_by(*order)
    ).all()
    history_rows = [row for row, on_page, _ in rows if on_page]
    items = [_dto(session, row, current) for row in history_rows[:LIST_LIMIT]]
    effective = None
    for row, _, active in rows:
        if active:
            effective = next(
                (item for item in items if item["exceptionId"] == row.id), None
            )
            if effective is None:
                effective = _dto(session, row, current)
            break
    return {
        "findingId": finding_id,
        "assessedAt": current.isoformat(),
        "effective": effective,
        "items": items,
        "truncated": len(history_rows) > LIST_LIMIT,
    }


def _record(
    session: Session,
    exception: FindingException,
    *,
    kind: str,
    actor_id: str,
    note: str | None,
    request_id: str,
    now: datetime,
) -> None:
    audit = AuditEvent(
        id=new_id(),
        organisation_id=exception.organisation_id,
        actor_type="user",
        actor_id=actor_id,
        action=f"exception.{kind}",
        target_type="finding_exception",
        target_id=exception.id,
        request_id=request_id,
        # Free text (justification, controls, notes) stays out of the audit row.
        payload={
            "findingId": exception.finding_id,
            "kind": exception.kind,
            "status": exception.status,
            "version": exception.version,
            "expiresAt": _utc(exception.expires_at).isoformat(),
            "notePresent": note is not None,
        },
        occurred_at=now,
    )
    session.add(audit)
    session.flush()
    session.add(
        FindingExceptionEvent(
            id=new_id(),
            organisation_id=exception.organisation_id,
            exception_id=exception.id,
            sequence=exception.version,
            kind=kind,
            actor_id=actor_id,
            audit_event_id=audit.id,
            note=note,
            occurred_at=now,
        )
    )
    session.flush()


def request_finding_exception(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    request: ExceptionRequest,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    _scope(
        session,
        organisation_id,
        finding_id,
        actor_type,
        actor_id,
        actor_role,
        "canRequestException",
    )
    current = now or _now()
    _finding(session, organisation_id, finding_id)
    justification = _text(request.justification, limit=TEXT_LIMIT, required=True)
    controls = _text(
        request.compensating_controls,
        limit=TEXT_LIMIT,
        required=request.kind == "accepted_risk",
    )
    if request.kind == "not_affected":
        if request.vex_justification not in VEX_JUSTIFICATIONS:
            raise FindingExceptionError(400, "EXCEPTION_INVALID_REQUEST")
    elif request.kind not in {"accepted_risk", "false_positive", "suppression"} or (
        request.vex_justification is not None
    ):
        raise FindingExceptionError(400, "EXCEPTION_INVALID_REQUEST")

    expires_at = _utc(request.expires_at)
    if not current < expires_at <= current + MAX_LIFETIME:
        raise FindingExceptionError(400, "EXCEPTION_EXPIRY_INVALID")
    if request.review_on is not None and not (
        current.date() <= request.review_on <= expires_at.date()
    ):
        raise FindingExceptionError(400, "EXCEPTION_EXPIRY_INVALID")

    evidence_ids = tuple(request.evidence_ids)
    if len(evidence_ids) > MAX_EVIDENCE_IDS or len(set(evidence_ids)) != len(
        evidence_ids
    ):
        raise FindingExceptionError(400, "EXCEPTION_INVALID_REQUEST")
    if evidence_ids:
        found = set(
            session.scalars(
                select(EvidenceObject.id).where(
                    EvidenceObject.organisation_id == organisation_id,
                    EvidenceObject.id.in_(evidence_ids),
                )
            )
        )
        if found != set(evidence_ids):
            raise FindingExceptionError(400, "EXCEPTION_EVIDENCE_INVALID")

    owner = request.owner_user_id or actor_id
    if not _active_member(session, organisation_id, owner):
        raise FindingExceptionError(400, "EXCEPTION_OWNER_INVALID")

    existing = _exceptions_for(session, organisation_id, finding_id, lock=True)
    if any(effective_status(row, current) == "requested" for row in existing):
        raise FindingExceptionError(409, "EXCEPTION_PENDING")
    renewing = next(
        (row for row in existing if effective_status(row, current) == "active"), None
    )

    exception = FindingException(
        id=new_id(),
        organisation_id=organisation_id,
        finding_id=finding_id,
        kind=request.kind,
        status="requested",
        justification=justification,
        vex_justification=request.vex_justification,
        compensating_controls=controls,
        evidence_ids=list(evidence_ids),
        owner_user_id=owner,
        requested_by_user_id=actor_id,
        requested_at=current,
        review_on=request.review_on,
        expires_at=expires_at,
        renews_exception_id=renewing.id if renewing else None,
        version=1,
    )
    session.add(exception)
    session.flush()
    _record(
        session,
        exception,
        kind="requested",
        actor_id=actor_id,
        note=None,
        request_id=request_id,
        now=current,
    )
    return _dto(session, exception, current)


def _locked_exception(
    session: Session, organisation_id: str, exception_id: str, expected_version: int
) -> FindingException:
    exception = session.scalar(
        select(FindingException)
        .where(
            FindingException.organisation_id == organisation_id,
            FindingException.id == exception_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if exception is None:
        raise FindingExceptionError(404, "EXCEPTION_NOT_FOUND")
    if exception.version != expected_version:
        raise FindingExceptionError(409, "EXCEPTION_VERSION_CONFLICT")
    return exception


def decide_finding_exception(
    session: Session,
    *,
    organisation_id: str,
    exception_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    expected_version: int,
    approve: bool,
    note: str | None,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    note = _text(note, limit=NOTE_LIMIT, required=False)
    exception = _locked_exception(
        session, organisation_id, exception_id, expected_version
    )
    _scope(
        session,
        organisation_id,
        exception.finding_id,
        actor_type,
        actor_id,
        actor_role,
        "canDecideException",
    )
    current = now or _now()
    status = effective_status(exception, current)
    if status == "expired":
        raise FindingExceptionError(409, "EXCEPTION_EXPIRED")
    if status != "requested":
        raise FindingExceptionError(409, "EXCEPTION_NOT_PENDING")
    if exception.requested_by_user_id == actor_id:
        raise FindingExceptionError(403, "EXCEPTION_SELF_APPROVAL")

    if approve:
        # Exactly one effective exception per Finding: a renewal supersedes.
        for other in _exceptions_for(
            session, organisation_id, exception.finding_id, lock=True
        ):
            if (
                other.id != exception.id
                and effective_status(other, current) == "active"
            ):
                other.status = "revoked"
                other.revoked_by_user_id = actor_id
                other.revoked_at = current
                other.version += 1
                _record(
                    session,
                    other,
                    kind="revoked",
                    actor_id=actor_id,
                    note=f"Superseded by renewal {exception.id}",
                    request_id=request_id,
                    now=current,
                )
    exception.status = "active" if approve else "rejected"
    exception.decided_by_user_id = actor_id
    exception.decided_at = current
    exception.version += 1
    _record(
        session,
        exception,
        kind="approved" if approve else "rejected",
        actor_id=actor_id,
        note=note,
        request_id=request_id,
        now=current,
    )
    return _dto(session, exception, current)


def revoke_finding_exception(
    session: Session,
    *,
    organisation_id: str,
    exception_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    expected_version: int,
    note: str | None,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    """Withdraw a pending request or end an effective exception early."""
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    exception = _locked_exception(
        session, organisation_id, exception_id, expected_version
    )
    permission = (
        "canRequestException"
        if exception.status == "requested"
        and exception.requested_by_user_id == actor_id
        else "canDecideException"
    )
    _scope(
        session,
        organisation_id,
        exception.finding_id,
        actor_type,
        actor_id,
        actor_role,
        permission,
    )
    current = now or _now()
    status = effective_status(exception, current)
    if status == "expired":
        raise FindingExceptionError(409, "EXCEPTION_EXPIRED")
    if status not in {"requested", "active"}:
        raise FindingExceptionError(409, "EXCEPTION_NOT_REVOCABLE")
    # Ending an effective decision must say why; withdrawing a request need not.
    note = _text(note, limit=NOTE_LIMIT, required=status == "active")
    exception.status = "revoked"
    exception.revoked_by_user_id = actor_id
    exception.revoked_at = current
    exception.version += 1
    _record(
        session,
        exception,
        kind="revoked",
        actor_id=actor_id,
        note=note,
        request_id=request_id,
        now=current,
    )
    return _dto(session, exception, current)


__all__ = [
    "EXCEPTION_ROLES",
    "ExceptionRequest",
    "FindingExceptionError",
    "decide_finding_exception",
    "effective_status",
    "list_finding_exceptions",
    "request_finding_exception",
    "revoke_finding_exception",
]
