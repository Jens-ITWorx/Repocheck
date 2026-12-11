"""Portfolio and project security posture from canonical tenant data.

Aggregates are read-only projections. Every active Finding counts once, its SLA
status comes from the action queue's own projection, and lifecycle changes count
distinct Findings per transition kind. Unknown or stale inputs stay visible.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from typing import cast
from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import BrowseError, timestamp_order_key, utc_text
from repocheck_api.browse.visibility import project_is_visible, repository_is_visible
from repocheck_api.models import (
    Finding,
    FindingEvent,
    IssuedScanRun,
    Project,
    Repository,
    Scan,
)
from repocheck_api.sla.core import SlaError
from repocheck_api.sla.service import MAX_CANDIDATES, assess_active_findings

WINDOW_DAYS = (7, 30, 90)
STALE_AFTER = timedelta(days=7)
MAX_PROJECTS = 200
MAX_ACTIVE_FINDINGS = MAX_CANDIDATES

_RISK_BANDS = ("low", "moderate", "high", "severe", "immediate", "not_evaluated")
_SLA_STATUSES = (
    "overdue",
    "due",
    "on_track",
    "not_configured",
    "not_evaluated",
    "unscoped",
)
_CHANGE_KINDS = ("new", "resolved", "regressed")


def get_portfolio_posture(
    session: Session,
    *,
    organisation_id: str,
    window_days: int,
    now: datetime | None = None,
) -> dict[str, object]:
    org = _uuid(organisation_id)
    rows = list(
        session.scalars(
            select(Project)
            .where(Project.organisation_id == org, project_is_visible())
            .order_by(
                timestamp_order_key(session, Project.created_at).desc(),
                Project.id.desc(),
            )
            .limit(MAX_PROJECTS)
        )
    )
    total = session.scalar(
        select(func.count())
        .select_from(Project)
        .where(Project.organisation_id == org, project_is_visible())
    )
    return _posture(
        session,
        org=org,
        projects=rows[:MAX_PROJECTS],
        project_total=int(total or 0),
        project_id=None,
        window_days=window_days,
        now=now,
    )


def get_project_posture(
    session: Session,
    *,
    organisation_id: str,
    project_id: str,
    window_days: int,
    now: datetime | None = None,
) -> dict[str, object] | None:
    org = _uuid(organisation_id)
    selected = _uuid(project_id)
    project = session.scalar(
        select(Project).where(
            Project.organisation_id == org,
            Project.id == selected,
            project_is_visible(),
        )
    )
    if project is None:
        return None
    return _posture(
        session,
        org=org,
        projects=[project],
        project_total=1,
        project_id=selected,
        window_days=window_days,
        now=now,
    )


def _posture(
    session: Session,
    *,
    org: str,
    projects: list[Project],
    project_total: int,
    project_id: str | None,
    window_days: int,
    now: datetime | None,
) -> dict[str, object]:
    if type(window_days) is not int or window_days not in WINDOW_DAYS:
        raise _invalid_query()
    assessed = _instant(now)
    first_day = assessed.date() - timedelta(days=window_days - 1)
    window_start = datetime.combine(first_day, time.min, tzinfo=UTC)

    try:
        assessments = assess_active_findings(
            session,
            organisation_id=org,
            assessed_at=assessed,
            project_id=project_id,
            maximum=MAX_ACTIVE_FINDINGS,
        )
    except SlaError as exc:
        if exc.code == "SLA_NOT_FOUND":
            raise BrowseError(
                status_code=404,
                code="BROWSE_NOT_FOUND",
                message="The requested resource was not found.",
            ) from None
        raise _integrity_error() from None

    complete = assessments is not None
    active: dict[str | None, int] = defaultdict(int)
    bands: dict[str | None, dict[str, int]] = defaultdict(_band_counts)
    sla: dict[str | None, dict[str, int]] = defaultdict(_sla_counts)
    for item in assessments or []:
        owner = cast(str | None, item["projectId"])
        risk = cast(dict[str, object], item["risk"])
        band = cast(str | None, risk["band"]) or "not_evaluated"
        status = cast(str, item["status"])
        if band not in _RISK_BANDS or status not in _SLA_STATUSES:
            raise _integrity_error()
        active[owner] += 1
        bands[owner][band] += 1
        sla[owner][status] += 1

    changes, trend = _changes(
        session,
        org=org,
        project_id=project_id,
        window_start=window_start,
        assessed=assessed,
        first_day=first_day,
        window_days=window_days,
    )
    latest_scans = _latest_completed_scans(session, org=org, project_id=project_id)

    project_items = []
    for project in projects:
        latest = latest_scans.get(project.id)
        project_items.append(
            {
                "projectId": project.id,
                "slug": project.slug,
                "name": project.name,
                "activeFindings": active[project.id] if complete else None,
                "byRiskBand": dict(bands[project.id]) if complete else None,
                "slaStatus": dict(sla[project.id]) if complete else None,
                "changes": _change_counts(changes, project.id),
                "latestCompletedScanAt": None if latest is None else utc_text(latest),
                "freshness": _freshness(latest, assessed),
            }
        )

    owners = {project.id for project in projects} if project_id else None
    return {
        "schemaVersion": "security-posture-v1",
        "organisationId": org,
        "projectId": project_id,
        "assessedAt": utc_text(assessed),
        "windowDays": window_days,
        "windowStart": utc_text(window_start),
        "staleAfterDays": STALE_AFTER.days,
        "status": "complete" if complete else "too_large",
        "totals": {
            "projects": project_total,
            "activeFindings": sum(active.values()) if complete else None,
            "unassignedActiveFindings": (
                (0 if project_id else active[None]) if complete else None
            ),
            "byRiskBand": _sum_counts(bands, _RISK_BANDS) if complete else None,
            "slaStatus": _sum_counts(sla, _SLA_STATUSES) if complete else None,
            "changes": _total_changes(changes, owners),
        },
        "projects": project_items,
        "projectsTruncated": project_total > len(projects),
        "trend": trend,
    }


def _changes(
    session: Session,
    *,
    org: str,
    project_id: str | None,
    window_start: datetime,
    assessed: datetime,
    first_day: date,
    window_days: int,
) -> tuple[dict[str, dict[str | None, set[str]]], list[dict[str, object]]]:
    created = timestamp_order_key(session, FindingEvent.created_at)
    query = (
        select(
            Repository.project_id,
            FindingEvent.event_kind,
            FindingEvent.finding_id,
            FindingEvent.created_at,
        )
        .join(
            Finding,
            and_(
                Finding.organisation_id == FindingEvent.organisation_id,
                Finding.id == FindingEvent.finding_id,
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
            FindingEvent.organisation_id == org,
            repository_is_visible(),
            FindingEvent.event_kind.in_(_CHANGE_KINDS),
            created >= window_start,
            created <= assessed,
        )
    )
    if project_id is not None:
        query = query.where(Repository.project_id == project_id)
    by_owner: dict[str, dict[str | None, set[str]]] = {
        kind: defaultdict(set) for kind in _CHANGE_KINDS
    }
    by_day: dict[tuple[date, str], set[str]] = defaultdict(set)
    for owner, kind, finding_id, created_at in session.execute(
        query.execution_options(yield_per=500)
    ):
        day = _instant(created_at).date()
        by_owner[kind][owner].add(finding_id)
        by_day[(day, kind)].add(finding_id)
    trend: list[dict[str, object]] = []
    for offset in range(window_days):
        day = first_day + timedelta(days=offset)
        trend.append(
            {"date": day.isoformat()}
            | {kind: len(by_day.get((day, kind), ())) for kind in _CHANGE_KINDS}
        )
    return by_owner, trend


def _latest_completed_scans(
    session: Session, *, org: str, project_id: str | None
) -> dict[str, datetime]:
    query = (
        select(Repository.project_id, func.max(Scan.completed_at))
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
        )
        .group_by(Repository.project_id)
    )
    if project_id is not None:
        query = query.where(Repository.project_id == project_id)
    return {
        owner: _instant(latest)
        for owner, latest in session.execute(query)
        if latest is not None
    }


def _freshness(latest: datetime | None, assessed: datetime) -> str:
    if latest is None:
        return "unknown"
    return "stale" if assessed - latest > STALE_AFTER else "current"


def _change_counts(
    changes: dict[str, dict[str | None, set[str]]], owner: str
) -> dict[str, int]:
    return {kind: len(changes[kind].get(owner, ())) for kind in _CHANGE_KINDS}


def _total_changes(
    changes: dict[str, dict[str | None, set[str]]], owners: set[str] | None
) -> dict[str, int]:
    totals = {}
    for kind in _CHANGE_KINDS:
        findings: set[str] = set()
        for owner, ids in changes[kind].items():
            if owners is None or owner in owners:
                findings |= ids
        totals[kind] = len(findings)
    return totals


def _sum_counts(
    counts: dict[str | None, dict[str, int]], keys: tuple[str, ...]
) -> dict[str, int]:
    return {key: sum(row[key] for row in counts.values()) for key in keys}


def _band_counts() -> dict[str, int]:
    return dict.fromkeys(_RISK_BANDS, 0)


def _sla_counts() -> dict[str, int]:
    return dict.fromkeys(_SLA_STATUSES, 0)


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


def _integrity_error() -> BrowseError:
    return BrowseError(
        status_code=500,
        code="BROWSE_INTEGRITY_ERROR",
        message="Browse data could not be verified.",
    )
