"""Outbound notifications through one operator-configured channel (X06).

Flow: worker producers turn recent, already-recorded facts (overdue work,
assignments, exceptions waiting for a reviewer or expiring, failed scans,
failed commit-status deliveries and failed repository-watch assessments) into rows of a transactional outbox. A row is
unique per organisation and dedupe key, so every pass is idempotent. The sender
then delivers a bounded batch, one transaction per attempt, with bounded
retries and backoff.

Guarantees:
- titles and bodies carry identifiers, fixed labels, severities and display
  names only; no scanner text, URL, token or justification is copied;
- producers only look at a recent window, so a fresh install does not announce
  history;
- the channel URL and token live in settings only and are never stored,
  returned or logged; delivery errors are recorded as a status code.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.models import (
    AuditEvent,
    CommitStatusDelivery,
    ExceptionExpiryNotice,
    ExternalAssessmentJob,
    Finding,
    FindingException,
    FindingWorkEvent,
    FindingWorkItem,
    NotificationOutbox,
    Organisation,
    RepositoryWatch,
    Scan,
    User,
    new_id,
)
from repocheck_api.settings import Settings

MAX_ATTEMPTS = 6
PRODUCER_LIMIT = 25
SEND_LIMIT = 10
RECENT_WINDOW = timedelta(hours=24)
OVERDUE_DAYS = 2
LIST_PAGE_SIZE = 25
_CANDIDATE_LIMIT = 500
_TIMEOUT = httpx.Timeout(10.0, connect=5.0, pool=5.0)
_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"})
_CODE = re.compile(r"[A-Za-z0-9_]{1,80}\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_PRIORITY = {
    "work_overdue": 4,
    "work_assigned": 3,
    "exception_review": 3,
    "exception_expiring": 3,
    "exception_expired": 4,
    "scan_failed": 4,
    "status_delivery_failed": 4,
    "assessment_failed": 4,
    "test": 2,
}
_TAG = {
    "work_overdue": "hourglass",
    "work_assigned": "bust_in_silhouette",
    "exception_review": "scales",
    "exception_expiring": "warning",
    "exception_expired": "warning",
    "scan_failed": "x",
    "status_delivery_failed": "x",
    "assessment_failed": "x",
    "test": "white_check_mark",
}


class NotificationError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Draft:
    organisation_id: str
    kind: str
    dedupe_key: str
    title: str
    body: str
    target_path: str | None


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _plain(value: str, limit: int) -> str:
    """Single-line plain text without control characters, bounded in length."""
    text = " ".join(_CONTROL.sub(" ", value).split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _short(identifier: str) -> str:
    return identifier[:8]


def _severity(finding: Finding) -> str | None:
    metadata = finding.metadata_snapshot
    value = metadata.get("scannerSeverity") if isinstance(metadata, dict) else None
    return value if isinstance(value, str) and value in _SEVERITIES else None


def _finding_label(finding: Finding) -> str:
    severity = _severity(finding)
    label = f"Finding {_short(finding.id)}"
    return f"{label} ({severity})" if severity else label


def _code(value: str | None) -> str | None:
    return value if value is not None and _CODE.fullmatch(value) else None


def enqueue(
    session: Session, draft: Draft, *, now: datetime
) -> NotificationOutbox | None:
    """Queue one notification once; return ``None`` when the key already exists."""
    exists = session.scalar(
        select(NotificationOutbox.id).where(
            NotificationOutbox.organisation_id == draft.organisation_id,
            NotificationOutbox.dedupe_key == draft.dedupe_key,
        )
    )
    if exists is not None:
        return None
    row = NotificationOutbox(
        id=new_id(),
        organisation_id=draft.organisation_id,
        kind=draft.kind,
        dedupe_key=draft.dedupe_key[:160],
        title=_plain(draft.title, 120),
        body=_plain(draft.body, 500),
        target_path=draft.target_path,
        status="queued",
        attempts=0,
        next_attempt_at=now,
        last_status_code=None,
        created_at=now,
        delivered_at=None,
    )
    try:
        # A concurrent worker may insert the same key; only this row is undone.
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        return None
    return row


def _enqueue_all(
    session: Session, drafts: Iterable[Draft], *, now: datetime, limit: int
) -> int:
    created = 0
    for draft in drafts:
        if created >= limit:
            break
        if enqueue(session, draft, now=now) is not None:
            created += 1
    return created


def _real(column: Any) -> Any:
    return (
        select(Organisation.id)
        .where(Organisation.id == column, Organisation.mode == "real")
        .exists()
    )


# --- Producers --------------------------------------------------------------


def produce_overdue_work(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """Open work items whose planned due date has just passed."""
    today = _utc(now).date()
    rows = session.execute(
        select(FindingWorkItem, Finding)
        .join(
            Finding,
            and_(
                Finding.organisation_id == FindingWorkItem.organisation_id,
                Finding.id == FindingWorkItem.finding_id,
            ),
        )
        .where(
            _real(FindingWorkItem.organisation_id),
            FindingWorkItem.due_on.is_not(None),
            FindingWorkItem.due_on < today,
            FindingWorkItem.due_on >= today - timedelta(days=OVERDUE_DAYS),
            FindingWorkItem.status != "closed",
            Finding.operational_state == "active",
        )
        .order_by(FindingWorkItem.due_on, FindingWorkItem.finding_id)
        .limit(_CANDIDATE_LIMIT)
    ).all()
    drafts = (
        Draft(
            organisation_id=item.organisation_id,
            kind="work_overdue",
            dedupe_key=f"work_overdue:{item.finding_id}:{item.due_on.isoformat()}",
            title="Finding work is overdue",
            body=f"{_finding_label(finding)} was due on {item.due_on.isoformat()} "
            "and is still open.",
            target_path=f"/findings/{item.finding_id}",
        )
        for item, finding in rows
        if item.due_on is not None
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


def produce_assignments(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """Recent work assignments, naming the new owner (no per-user routing yet)."""
    rows = session.execute(
        select(FindingWorkEvent, Finding)
        .join(
            Finding,
            and_(
                Finding.organisation_id == FindingWorkEvent.organisation_id,
                Finding.id == FindingWorkEvent.finding_id,
            ),
        )
        .where(
            _real(FindingWorkEvent.organisation_id),
            FindingWorkEvent.kind == "assigned",
            FindingWorkEvent.occurred_at >= _utc(now) - RECENT_WINDOW,
        )
        .order_by(FindingWorkEvent.occurred_at, FindingWorkEvent.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()

    def drafts() -> Iterable[Draft]:
        for event, finding in rows:
            current = event.current if isinstance(event.current, dict) else {}
            assignee = current.get("assigneeUserId")
            if not isinstance(assignee, str):
                continue
            name = session.scalar(select(User.display_name).where(User.id == assignee))
            owner = _plain(name, 80) if name else f"user {_short(assignee)}"
            yield Draft(
                organisation_id=event.organisation_id,
                kind="work_assigned",
                dedupe_key=f"work_assigned:{event.id}",
                title="Finding work assigned",
                body=f"{_finding_label(finding)} was assigned to {owner}.",
                target_path=f"/findings/{event.finding_id}",
            )

    return _enqueue_all(session, drafts(), now=now, limit=limit)


def produce_exception_reviews(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """New exception requests that wait for a second reviewer's decision."""
    rows = session.scalars(
        select(FindingException)
        .where(
            _real(FindingException.organisation_id),
            FindingException.status == "requested",
            FindingException.requested_at >= _utc(now) - RECENT_WINDOW,
        )
        .order_by(FindingException.requested_at, FindingException.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()
    drafts = (
        Draft(
            organisation_id=row.organisation_id,
            kind="exception_review",
            dedupe_key=f"exception_review:{row.id}",
            title="Exception awaiting review",
            body=f"A {row.kind.replace('_', ' ')} exception for finding "
            f"{_short(row.finding_id)} needs a second reviewer's decision.",
            target_path=f"/findings/{row.finding_id}/exceptions/{row.id}",
        )
        for row in rows
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


def produce_exception_expiry(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """Exceptions the expiry sweep just announced as expiring (7 days) or expired."""
    rows = session.execute(
        select(ExceptionExpiryNotice, FindingException)
        .join(
            FindingException,
            and_(
                FindingException.organisation_id
                == ExceptionExpiryNotice.organisation_id,
                FindingException.id == ExceptionExpiryNotice.exception_id,
            ),
        )
        .where(
            _real(ExceptionExpiryNotice.organisation_id),
            ExceptionExpiryNotice.recorded_at >= _utc(now) - RECENT_WINDOW,
        )
        .order_by(ExceptionExpiryNotice.recorded_at, ExceptionExpiryNotice.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()
    drafts = (
        Draft(
            organisation_id=notice.organisation_id,
            kind=f"exception_{notice.kind}",
            dedupe_key=f"exception_{notice.kind}:{notice.exception_id}",
            title="Exception expired"
            if notice.kind == "expired"
            else "Exception expiring soon",
            body=f"The exception for finding {_short(exception.finding_id)} "
            + (
                "has expired; the finding counts again."
                if notice.kind == "expired"
                else f"expires on {_utc(notice.expires_at).date().isoformat()}."
            ),
            target_path=f"/findings/{exception.finding_id}/exceptions/{exception.id}",
        )
        for notice, exception in rows
        if notice.kind in ("expiring", "expired")
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


def produce_failed_scans(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """Scans whose processing ended failed (a failed processing job fails its scan)."""
    rows = session.scalars(
        select(Scan)
        .where(
            _real(Scan.organisation_id),
            Scan.status == "failed",
            Scan.completed_at >= _utc(now) - RECENT_WINDOW,
        )
        .order_by(Scan.completed_at, Scan.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()

    def body(scan: Scan) -> str:
        code = _code(scan.error_code)
        suffix = f" ({code})" if code else ""
        return f"Scan {_short(scan.id)} failed{suffix}."

    drafts = (
        Draft(
            organisation_id=scan.organisation_id,
            kind="scan_failed",
            dedupe_key=f"scan_failed:{scan.id}",
            title="Scan processing failed",
            body=body(scan),
            target_path=f"/scans/{scan.id}",
        )
        for scan in rows
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


def produce_failed_status_deliveries(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """Gitea commit statuses that could not be delivered after their retries."""
    rows = session.scalars(
        select(CommitStatusDelivery)
        .where(
            _real(CommitStatusDelivery.organisation_id),
            CommitStatusDelivery.status == "failed",
            CommitStatusDelivery.created_at >= _utc(now) - RECENT_WINDOW,
        )
        .order_by(CommitStatusDelivery.created_at, CommitStatusDelivery.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()

    def body(delivery: CommitStatusDelivery) -> str:
        code = _code(delivery.last_error)
        suffix = f" ({code})" if code else ""
        return (
            f"The commit status for check {_short(delivery.check_id)} could not "
            f"be delivered to Gitea{suffix}."
        )

    drafts = (
        Draft(
            organisation_id=delivery.organisation_id,
            kind="status_delivery_failed",
            dedupe_key=f"status_delivery_failed:{delivery.id}",
            title="Gitea status delivery failed",
            body=body(delivery),
            target_path=f"/checks/{delivery.check_id}",
        )
        for delivery in rows
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


def produce_failed_watch_assessments(
    session: Session, *, now: datetime, limit: int = PRODUCER_LIMIT
) -> int:
    """The latest assessment of a repository watch failed or expired unclaimed.

    Accepted scans that fail processing are already announced as failed scans.
    """
    since = _utc(now) - RECENT_WINDOW
    rows = session.execute(
        select(RepositoryWatch, ExternalAssessmentJob)
        .join(
            ExternalAssessmentJob,
            and_(
                ExternalAssessmentJob.organisation_id
                == RepositoryWatch.organisation_id,
                ExternalAssessmentJob.id == RepositoryWatch.last_assessment_id,
            ),
        )
        .where(
            _real(RepositoryWatch.organisation_id),
            ExternalAssessmentJob.scan_id.is_(None),
            or_(
                and_(
                    ExternalAssessmentJob.status == "failed",
                    ExternalAssessmentJob.updated_at >= since,
                ),
                and_(
                    ExternalAssessmentJob.status.in_(["queued", "leased"]),
                    ExternalAssessmentJob.expires_at <= _utc(now),
                    ExternalAssessmentJob.expires_at >= since,
                ),
            ),
        )
        .order_by(ExternalAssessmentJob.updated_at, ExternalAssessmentJob.id)
        .limit(_CANDIDATE_LIMIT)
    ).all()

    def body(watch: RepositoryWatch, job: ExternalAssessmentJob) -> str:
        outcome = "failed" if job.status == "failed" else "expired before it ran"
        code = _code(job.error_code) if job.status == "failed" else None
        suffix = f" ({code})" if code else ""
        return (
            f"Assessment {_short(job.id)} for repository watch {_short(watch.id)} "
            f"{outcome}{suffix}."
        )

    drafts = (
        Draft(
            organisation_id=watch.organisation_id,
            kind="assessment_failed",
            dedupe_key=f"assessment_failed:{job.id}",
            title="Repository watch assessment failed",
            body=body(watch, job),
            target_path=f"/assessments/{job.id}",
        )
        for watch, job in rows
    )
    return _enqueue_all(session, drafts, now=now, limit=limit)


PRODUCERS: tuple[tuple[str, Callable[..., int]], ...] = (
    ("overdue work", produce_overdue_work),
    ("assignment", produce_assignments),
    ("exception review", produce_exception_reviews),
    ("exception expiry", produce_exception_expiry),
    ("failed scan", produce_failed_scans),
    ("failed status delivery", produce_failed_status_deliveries),
    ("failed watch assessment", produce_failed_watch_assessments),
)


# --- Sender -----------------------------------------------------------------


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(30 * 2 ** max(attempts - 1, 0), 3600))


def build_request(
    settings: Settings, row: NotificationOutbox
) -> tuple[str, dict[str, object]]:
    """Return the target URL and JSON body for one notification."""
    if settings.notify_url is None:
        raise NotificationError(409, "NOTIFICATIONS_NOT_CONFIGURED")
    link = (
        settings.public_origin.rstrip("/") + row.target_path
        if settings.public_origin and row.target_path
        else None
    )
    if settings.notify_format == "ntfy":
        parts = urlsplit(settings.notify_url)
        body: dict[str, object] = {
            "topic": parts.path.strip("/"),
            "title": row.title,
            "message": row.body,
            "priority": _PRIORITY.get(row.kind, 3),
            "tags": [_TAG.get(row.kind, "bell")],
        }
        if link:
            body["click"] = link
        return urlunsplit((parts.scheme, parts.netloc, "/", "", "")), body
    return settings.notify_url, {
        "schemaVersion": "repocheck-notification-v1",
        "id": row.id,
        "organisationId": row.organisation_id,
        "kind": row.kind,
        "title": row.title,
        "message": row.body,
        "link": link,
        "createdAt": utc_text(row.created_at),
    }


def _post(client: httpx.Client, settings: Settings, row: NotificationOutbox) -> int:
    url, body = build_request(settings, row)
    headers = {"Accept": "application/json", "User-Agent": "Repocheck-Notifier"}
    if settings.notify_token is not None:
        headers["Authorization"] = f"Bearer {settings.notify_token.get_secret_value()}"
    response = client.post(
        url, json=body, headers=headers, follow_redirects=False, timeout=_TIMEOUT
    )
    response.close()
    return response.status_code


def deliver_notifications(
    sessions: sessionmaker[Session],
    *,
    settings: Settings,
    now: datetime,
    client: httpx.Client | None = None,
    limit: int = SEND_LIMIT,
) -> int:
    """Deliver a bounded batch with one transaction per attempt."""
    if not settings.notifications_configured:
        return 0
    owned = client is None
    if client is None:
        client = httpx.Client(trust_env=False, verify=True, follow_redirects=False)
    processed = 0
    try:
        for _ in range(limit):
            with sessions() as session, session.begin():
                if not _deliver_one(session, settings, now, client):
                    break
            processed += 1
    finally:
        if owned:
            client.close()
    return processed


def _deliver_one(
    session: Session, settings: Settings, now: datetime, client: httpx.Client
) -> bool:
    row = session.scalars(
        select(NotificationOutbox)
        .where(
            NotificationOutbox.status == "queued",
            NotificationOutbox.next_attempt_at <= now,
        )
        .order_by(NotificationOutbox.next_attempt_at, NotificationOutbox.id)
        .limit(1)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        return False
    row.attempts += 1
    try:
        code = _post(client, settings, row)
    except httpx.HTTPError:
        code = 0
    row.last_status_code = code or None
    if 200 <= code < 300:
        row.status, row.delivered_at = "delivered", now
    elif code in (0, 408, 429) or code >= 500:
        if row.attempts >= MAX_ATTEMPTS:
            row.status = "failed"
        else:
            row.next_attempt_at = now + _backoff(row.attempts)
    else:
        # Credential, topic or request problems need an operator.
        row.status = "failed"
    return True


# --- API --------------------------------------------------------------------


def _dto(row: NotificationOutbox) -> dict[str, object]:
    return {
        "notificationId": row.id,
        "kind": row.kind,
        "title": row.title,
        "body": row.body,
        "targetPath": row.target_path,
        "status": row.status,
        "attempts": row.attempts,
        "lastStatusCode": row.last_status_code,
        "createdAt": utc_text(row.created_at),
        "deliveredAt": utc_text(row.delivered_at) if row.delivered_at else None,
        "nextAttemptAt": utc_text(row.next_attempt_at)
        if row.status == "queued"
        else None,
    }


def list_notifications(
    session: Session,
    *,
    organisation_id: str,
    settings: Settings,
    page: PageRequest,
) -> dict[str, object]:
    """Recent outbox rows for one organisation, newest first, cursor paged."""
    try:
        position = decode_cursor(
            page,
            organisation_id=organisation_id,
            resource="notification-outbox",
            filters={},
        )
    except BrowseError:
        raise NotificationError(400, "NOTIFICATIONS_INVALID_REQUEST") from None
    time_key = timestamp_order_key(session, NotificationOutbox.created_at)
    statement = select(NotificationOutbox).where(
        NotificationOutbox.organisation_id == organisation_id
    )
    if position is not None:
        try:
            cursor_time = datetime.fromisoformat(position[0].replace("Z", "+00:00"))
        except ValueError:
            raise NotificationError(400, "NOTIFICATIONS_INVALID_REQUEST") from None
        statement = statement.where(
            or_(
                time_key < cursor_time,
                and_(time_key == cursor_time, NotificationOutbox.id < position[1]),
            )
        )
    rows = session.scalars(
        statement.order_by(time_key.desc(), NotificationOutbox.id.desc()).limit(
            page.limit + 1
        )
    ).all()
    selected = rows[: page.limit]
    cursor = None
    if len(rows) > page.limit and selected:
        last = selected[-1]
        cursor = encode_cursor(
            page,
            organisation_id=organisation_id,
            resource="notification-outbox",
            filters={},
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "notification-outbox-v1",
        "organisationId": organisation_id,
        "configured": settings.notifications_configured,
        "items": [_dto(row) for row in selected],
        "nextCursor": cursor,
    }


def enqueue_test(
    session: Session,
    *,
    organisation_id: str,
    actor_id: str,
    request_id: str,
    settings: Settings,
    now: datetime,
) -> dict[str, object]:
    """Queue one test notification per organisation and minute."""
    if not settings.notifications_configured:
        raise NotificationError(409, "NOTIFICATIONS_NOT_CONFIGURED")
    instant = _utc(now)
    key = f"test:{instant:%Y-%m-%dT%H:%M}"
    row = enqueue(
        session,
        Draft(
            organisation_id=organisation_id,
            kind="test",
            dedupe_key=key,
            title="Repocheck test notification",
            body="Notifications from Repocheck reach this channel.",
            target_path="/settings?section=notifications",
        ),
        now=instant,
    )
    created = row is not None
    if row is None:
        row = session.scalars(
            select(NotificationOutbox).where(
                NotificationOutbox.organisation_id == organisation_id,
                NotificationOutbox.dedupe_key == key,
            )
        ).one()
    else:
        session.add(
            AuditEvent(
                id=new_id(),
                organisation_id=organisation_id,
                actor_type="user",
                actor_id=actor_id,
                action="notification.test_queued",
                target_type="notification",
                target_id=row.id,
                request_id=request_id,
                payload={"kind": "test"},
                occurred_at=instant,
            )
        )
        session.flush()
    return {
        "schemaVersion": "notification-test-v1",
        "organisationId": organisation_id,
        "created": created,
        "item": _dto(row),
    }
