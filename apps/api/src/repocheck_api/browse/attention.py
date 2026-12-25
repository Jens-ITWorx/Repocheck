"""Overview attention counts: expired exceptions, failed gates and scans, verified fixes.

Every count is one bounded SQL aggregate over canonical tenant rows, and each
section reports a small, newest-first sample of the rows it counted so the
number can be checked. A section whose data source never produced anything is
``unknown`` with a null count, never a reassuring zero; a section whose newest
source record is older than ``STALE_AFTER`` keeps its count but says ``stale``.
Archived projects are excluded the same way the posture and scan lists do.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from repocheck_api.browse.common import BrowseError, timestamp_order_key, utc_text
from repocheck_api.browse.posture import STALE_AFTER, WINDOW_DAYS
from repocheck_api.browse.visibility import repository_is_visible
from repocheck_api.models import (
    Finding,
    FindingException,
    FindingRemediation,
    GiteaPullRequest,
    GiteaRepositoryBinding,
    IssuedScanRun,
    PolicyCheck,
    Repository,
    Scan,
)

SCHEMA_VERSION = "overview-attention-v1"
MAX_ITEMS = 5
_DECIDED_CHECK_STATUSES = ("evaluated", "evidence_missing")


def get_overview_attention(
    session: Session,
    *,
    organisation_id: str,
    window_days: int,
    now: datetime | None = None,
) -> dict[str, object]:
    org = _uuid(organisation_id)
    if type(window_days) is not int or window_days not in WINDOW_DAYS:
        raise _invalid_query()
    assessed = _instant(now)
    first_day = assessed.date() - timedelta(days=window_days - 1)
    window_start = datetime.combine(first_day, time.min, tzinfo=UTC)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "organisationId": org,
        "assessedAt": utc_text(assessed),
        "windowDays": window_days,
        "windowStart": utc_text(window_start),
        "staleAfterDays": STALE_AFTER.days,
        "expiredExceptions": _expired_exceptions(session, org, assessed),
        "failedGates": _failed_gates(session, org, assessed),
        "failedScans": _failed_scans(session, org, window_start, assessed),
        "verifiedFixes": _verified_fixes(session, org, window_start, assessed),
    }


def _expired_exceptions(
    session: Session, org: str, assessed: datetime
) -> dict[str, object]:
    """Active Findings whose newest approved exception has passed its expiry.

    Stored ``active`` never means effective: expiry is derived at read time.
    A Finding counts once, and only when no other approved exception of it
    expires later, so an effective renewal or newer approval hides it.
    Computed from canonical rows on every read, so it is never stale.
    """
    later = aliased(FindingException)
    newer_approval = (
        select(later.id)
        .where(
            later.organisation_id == FindingException.organisation_id,
            later.finding_id == FindingException.finding_id,
            later.status == "active",
            or_(
                later.expires_at > FindingException.expires_at,
                and_(
                    later.expires_at == FindingException.expires_at,
                    later.id > FindingException.id,
                ),
            ),
        )
        .correlate(FindingException)
        .exists()
    )
    conditions = (
        FindingException.organisation_id == org,
        FindingException.status == "active",
        FindingException.expires_at <= assessed,
        Finding.state == "active",
        repository_is_visible(),
        ~newer_approval,
    )

    def scoped(statement: Any) -> Any:
        return (
            statement.join(
                Finding,
                and_(
                    Finding.organisation_id == FindingException.organisation_id,
                    Finding.id == FindingException.finding_id,
                ),
            )
            .outerjoin(
                Repository,
                and_(
                    Repository.organisation_id == org,
                    Repository.id == Finding.repository_id,
                ),
            )
            .where(*conditions)
        )

    count = session.scalar(
        scoped(
            select(func.count(func.distinct(FindingException.finding_id))).select_from(
                FindingException
            )
        )
    )
    rows = session.execute(
        scoped(
            select(
                FindingException.id,
                FindingException.finding_id,
                FindingException.kind,
                FindingException.expires_at,
            )
        )
        .order_by(FindingException.expires_at.desc(), FindingException.id.desc())
        .limit(MAX_ITEMS)
    ).all()
    return _section(
        count=int(count or 0),
        freshness="current",
        source_at=assessed,
        items=[
            {
                "exceptionId": exception_id,
                "findingId": finding_id,
                "kind": kind,
                "expiresAt": utc_text(expires_at),
            }
            for exception_id, finding_id, kind, expires_at in rows
        ],
    )


def _failed_gates(session: Session, org: str, assessed: datetime) -> dict[str, object]:
    """Open pull requests whose check for the current head decided ``block``.

    The source is pull request state received from enabled Gitea bindings:
    no pull request ever received is ``unknown``; no webhook for longer than
    ``STALE_AFTER`` is ``stale`` because Gitea may have moved on unseen.
    """
    bound = (
        GiteaRepositoryBinding.organisation_id == org,
        GiteaRepositoryBinding.disabled_at.is_(None),
        repository_is_visible(),
    )

    def bound_pulls(statement: Any) -> Any:
        return (
            statement.join(
                GiteaRepositoryBinding,
                and_(
                    GiteaRepositoryBinding.organisation_id
                    == GiteaPullRequest.organisation_id,
                    GiteaRepositoryBinding.id == GiteaPullRequest.binding_id,
                ),
            )
            .join(
                Repository,
                and_(
                    Repository.organisation_id == org,
                    Repository.id == GiteaRepositoryBinding.repository_id,
                ),
            )
            .where(GiteaPullRequest.organisation_id == org, *bound)
        )

    latest = session.scalar(
        bound_pulls(
            select(func.max(GiteaPullRequest.updated_at)).select_from(GiteaPullRequest)
        )
    )
    if latest is None:
        return _unknown()

    def blocked(statement: Any) -> Any:
        return bound_pulls(
            statement.join(
                PolicyCheck,
                and_(
                    PolicyCheck.organisation_id == GiteaPullRequest.organisation_id,
                    PolicyCheck.pull_request_id == GiteaPullRequest.id,
                    PolicyCheck.head_sha == GiteaPullRequest.head_sha,
                    PolicyCheck.baseline_sha == GiteaPullRequest.baseline_sha,
                ),
            )
        ).where(
            GiteaPullRequest.state == "open",
            PolicyCheck.status.in_(_DECIDED_CHECK_STATUSES),
            PolicyCheck.decision == "block",
        )

    count = session.scalar(
        blocked(
            select(func.count(func.distinct(GiteaPullRequest.id))).select_from(
                GiteaPullRequest
            )
        )
    )
    rows = session.execute(
        blocked(
            select(
                PolicyCheck.id,
                GiteaPullRequest.id,
                GiteaRepositoryBinding.full_name,
                GiteaPullRequest.number,
                PolicyCheck.status,
                PolicyCheck.decided_at,
            ).select_from(GiteaPullRequest)
        )
        .order_by(GiteaPullRequest.updated_at.desc(), GiteaPullRequest.id.desc())
        .limit(MAX_ITEMS)
    ).all()
    return _section(
        count=int(count or 0),
        freshness=_freshness(latest, assessed),
        source_at=latest,
        items=[
            {
                "checkId": check_id,
                "pullRequestId": pull_id,
                "repositoryFullName": full_name,
                "number": number,
                "status": check_status,
                "decidedAt": None if decided_at is None else utc_text(decided_at),
            }
            for check_id, pull_id, full_name, number, check_status, decided_at in rows
        ],
    )


def _failed_scans(
    session: Session, org: str, window_start: datetime, assessed: datetime
) -> dict[str, object]:
    """Failed scans created inside the window; the source is any scan record."""
    created = timestamp_order_key(session, Scan.created_at)

    def visible(statement: Any) -> Any:
        return (
            statement.outerjoin(
                IssuedScanRun,
                and_(
                    IssuedScanRun.organisation_id == Scan.organisation_id,
                    IssuedScanRun.id == Scan.issued_run_id,
                ),
            )
            .outerjoin(
                Repository,
                and_(
                    Repository.organisation_id == IssuedScanRun.organisation_id,
                    Repository.id == IssuedScanRun.repository_id,
                ),
            )
            .where(Scan.organisation_id == org, repository_is_visible())
        )

    latest = session.scalar(
        visible(select(func.max(created)).select_from(Scan)).where(created <= assessed)
    )
    if latest is None:
        return _unknown()
    in_window = (
        Scan.status == "failed",
        created >= window_start,
        created <= assessed,
    )
    count = session.scalar(
        visible(select(func.count()).select_from(Scan)).where(*in_window)
    )
    rows = session.execute(
        visible(
            select(
                Scan.id,
                Repository.project_id,
                Repository.id,
                Scan.error_stage,
                Scan.created_at,
            ).select_from(Scan)
        )
        .where(*in_window)
        .order_by(created.desc(), Scan.id.desc())
        .limit(MAX_ITEMS)
    ).all()
    return _section(
        count=int(count or 0),
        freshness=_freshness(latest, assessed),
        source_at=latest,
        items=[
            {
                "scanId": scan_id,
                "projectId": project_id,
                "repositoryId": repository_id,
                "stage": stage,
                "createdAt": utc_text(created_at),
            }
            for scan_id, project_id, repository_id, stage, created_at in rows
        ],
    )


def _verified_fixes(
    session: Session, org: str, window_start: datetime, assessed: datetime
) -> dict[str, object]:
    """Remediations verified by scan evidence inside the window, one per attempt.

    Only an independent completed repository scan can verify a fix, so the
    source is the newest completed repository scan: none is ``unknown`` and
    one older than ``STALE_AFTER`` is ``stale`` (posture's freshness rule).
    """
    latest = session.scalar(
        select(func.max(Scan.completed_at))
        .join(
            IssuedScanRun,
            and_(
                IssuedScanRun.organisation_id == Scan.organisation_id,
                IssuedScanRun.id == Scan.issued_run_id,
            ),
        )
        .join(
            Repository,
            and_(
                Repository.organisation_id == IssuedScanRun.organisation_id,
                Repository.id == IssuedScanRun.repository_id,
            ),
        )
        .where(
            Scan.organisation_id == org,
            repository_is_visible(),
            Scan.status == "completed",
            Scan.completed_at.is_not(None),
            Scan.completed_at <= assessed,
        )
    )
    if latest is None:
        return _unknown()

    def verified(statement: Any) -> Any:
        return (
            statement.join(
                Finding,
                and_(
                    Finding.organisation_id == FindingRemediation.organisation_id,
                    Finding.id == FindingRemediation.finding_id,
                ),
            )
            .outerjoin(
                Repository,
                and_(
                    Repository.organisation_id == org,
                    Repository.id == Finding.repository_id,
                ),
            )
            .where(
                FindingRemediation.organisation_id == org,
                FindingRemediation.status == "verified",
                FindingRemediation.closed_at >= window_start,
                FindingRemediation.closed_at <= assessed,
                repository_is_visible(),
            )
        )

    count = session.scalar(
        verified(select(func.count()).select_from(FindingRemediation))
    )
    rows = session.execute(
        verified(
            select(
                FindingRemediation.id,
                FindingRemediation.finding_id,
                FindingRemediation.closed_at,
            )
        )
        .order_by(FindingRemediation.closed_at.desc(), FindingRemediation.id.desc())
        .limit(MAX_ITEMS)
    ).all()
    return _section(
        count=int(count or 0),
        freshness=_freshness(latest, assessed),
        source_at=latest,
        items=[
            {
                "remediationId": remediation_id,
                "findingId": finding_id,
                "verifiedAt": utc_text(closed_at),
            }
            for remediation_id, finding_id, closed_at in rows
        ],
    )


def _section(
    *, count: int, freshness: str, source_at: datetime, items: list[dict[str, object]]
) -> dict[str, object]:
    return {
        "count": count,
        "freshness": freshness,
        "sourceAt": utc_text(source_at),
        "items": items,
    }


def _unknown() -> dict[str, object]:
    return {"count": None, "freshness": "unknown", "sourceAt": None, "items": []}


def _freshness(latest: datetime, assessed: datetime) -> str:
    return "stale" if assessed - _instant(latest) > STALE_AFTER else "current"


def _instant(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if not isinstance(value, datetime):
        raise _invalid_query()
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _uuid(value: object) -> str:
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise _invalid_query() from None
    return value


def _invalid_query() -> BrowseError:
    return BrowseError(
        status_code=400,
        code="BROWSE_INVALID_QUERY",
        message="The browse query is invalid.",
    )
