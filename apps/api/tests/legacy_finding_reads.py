"""Frozen pre-batching Finding read path, kept only as a test oracle.

This is the per-row implementation ``repocheck_api.browse.findings`` used
before list, detail, export and project summary were batched and their filters
moved into SQL. Equivalence tests compare the current reads against it on
mixed fixtures; application code never imports it.
"""

from __future__ import annotations

import json
from bisect import insort
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from typing import cast

from repocheck_api.browse import findings as current
from repocheck_api.browse.common import (
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.browse.findings import (
    _MEANINGFUL_EVENT_KINDS,
    _RISK_BANDS_ORDER,
    _SEVERITIES_ORDER,
    _STATES_ORDER,
    _TYPES_ORDER,
    _checked_filters,
    _cursor_datetime,
    _integrity_error,
    _lineage,
    _optional_canonical_uuid,
    _project_exists,
    _query_uuid,
    _safe_identity,
    _safe_metadata,
    _transition_window,
)
from repocheck_api.browse.visibility import repository_is_visible
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingException,
    FindingObservation,
    FindingWorkItem,
    Observation,
    Repository,
    Scan,
)
from repocheck_api.risk.core import RiskIntegrityError
from repocheck_api.risk.service import RiskNotEvaluatedError, get_finding_risk
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

_PROJECT_ACTIONABLE_LIMIT = 10


def list_findings(
    session: Session,
    *,
    organisation_id: str,
    page: PageRequest,
    state: str | None = None,
    severity: str | None = None,
    finding_type: str | None = None,
    project_id: str | None = None,
    repository_id: str | None = None,
    scan_id: str | None = None,
    change: str | None = None,
    transition: str | None = None,
    risk_band: str | None = None,
    work_status: str | None = None,
    assignee: str | None = None,
    overdue: bool = False,
    exception: str | None = None,
) -> dict[str, object]:
    """Return a tenant-scoped, safely projected page of retained Findings."""

    canonical_org, filters = _checked_filters(
        session,
        organisation_id=organisation_id,
        state=state,
        severity=severity,
        finding_type=finding_type,
        project_id=project_id,
        repository_id=repository_id,
        scan_id=scan_id,
        change=change,
        transition=transition,
        risk_band=risk_band,
        work_status=work_status,
        assignee=assignee,
        overdue=overdue,
        exception=exception,
    )
    cursor_position = decode_cursor(
        page,
        organisation_id=canonical_org,
        resource="findings",
        filters=filters,
    )
    selected: list[dict[str, object]] = []
    for item in _matching_items(session, canonical_org, filters, cursor_position):
        selected.append(item)
        if len(selected) > page.limit:
            break

    has_more = len(selected) > page.limit
    page_items = selected[: page.limit]
    next_cursor: str | None = None
    if has_more and page_items:
        last = page_items[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=canonical_org,
            resource="findings",
            filters=filters,
            sort_value=cast(str, last["firstSeenAt"]),
            item_id=cast(str, last["findingId"]),
        )
    return {"items": page_items, "nextCursor": next_cursor}


def export_findings(
    session: Session,
    *,
    organisation_id: str,
    state: str | None = None,
    severity: str | None = None,
    finding_type: str | None = None,
    project_id: str | None = None,
    repository_id: str | None = None,
    scan_id: str | None = None,
    change: str | None = None,
    transition: str | None = None,
    risk_band: str | None = None,
    work_status: str | None = None,
    assignee: str | None = None,
    overdue: bool = False,
    exception: str | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Return one bounded, filter-explained snapshot of the safe Finding projection.

    The export reuses the Explorer projection, so redaction is identical to the
    list. Row and serialized-size budgets keep the file bounded; a truncated
    export says which budget stopped it instead of silently dropping rows.
    """

    canonical_org, filters = _checked_filters(
        session,
        organisation_id=organisation_id,
        state=state,
        severity=severity,
        finding_type=finding_type,
        project_id=project_id,
        repository_id=repository_id,
        scan_id=scan_id,
        change=change,
        transition=transition,
        risk_band=risk_band,
        work_status=work_status,
        assignee=assignee,
        overdue=overdue,
        exception=exception,
    )
    exported_at = datetime.now(UTC) if now is None else now
    items: list[dict[str, object]] = []
    size = 0
    truncation: str | None = None
    for item in _matching_items(session, canonical_org, filters, None):
        if len(items) == current.EXPORT_ROW_LIMIT:
            truncation = "rows"
            break
        item_size = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
        if size + item_size > current.EXPORT_BYTE_BUDGET:
            truncation = "bytes"
            break
        items.append(item)
        size += item_size
    return {
        "schemaVersion": "findings-export-v1",
        "organisationId": canonical_org,
        "exportedAt": utc_text(exported_at),
        "filters": filters,
        "order": "firstSeenAt desc, findingId desc",
        "rowLimit": current.EXPORT_ROW_LIMIT,
        "rowCount": len(items),
        "truncated": truncation is not None,
        "truncationReason": truncation,
        "items": items,
    }


def _matching_items(
    session: Session,
    canonical_org: str,
    filters: Mapping[str, object],
    cursor_position: tuple[str, str] | None,
) -> Iterator[dict[str, object]]:
    checked_scan_id = cast(str | None, filters["scanId"])
    checked_severity = filters["severity"]
    checked_risk_band = filters["riskBand"]
    triage = _TriageView.now()
    stmt = _finding_rows(
        organisation_id=canonical_org,
        project_id=cast(str | None, filters["projectId"]),
        repository_id=cast(str | None, filters["repositoryId"]),
        state=cast(str | None, filters["state"]),
        finding_type=cast(str | None, filters["findingType"]),
        change=cast(str | None, filters["change"]),
    )
    transition = cast(str | None, filters.get("transition"))
    if transition is not None:
        kind, start, end, assessed = _transition_window(transition)
        created = timestamp_order_key(session, FindingEvent.created_at)
        matching_transition = (
            select(FindingEvent.id)
            .where(
                FindingEvent.organisation_id == canonical_org,
                FindingEvent.finding_id == Finding.id,
                FindingEvent.event_kind == kind,
                created >= start,
                created < end,
                created <= assessed,
            )
            .correlate(Finding)
            .exists()
        )
        stmt = stmt.where(matching_transition)
    if checked_scan_id is not None:
        observed_findings = (
            select(FindingObservation.finding_id)
            .join(
                Observation,
                and_(
                    Observation.organisation_id == canonical_org,
                    Observation.id == FindingObservation.observation_id,
                    Observation.scan_id == FindingObservation.scan_id,
                ),
            )
            .join(
                Scan,
                and_(
                    Scan.organisation_id == canonical_org,
                    Scan.id == Observation.scan_id,
                    Scan.evidence_id == Observation.evidence_id,
                ),
            )
            .where(
                FindingObservation.organisation_id == canonical_org,
                FindingObservation.scan_id == checked_scan_id,
            )
        )
        stmt = stmt.where(Finding.id.in_(observed_findings))
    first_seen_key = timestamp_order_key(session, Finding.first_seen_at)
    if cursor_position is not None:
        cursor_time = _cursor_datetime(cursor_position[0])
        cursor_id = cursor_position[1]
        stmt = stmt.where(
            or_(
                first_seen_key < cursor_time,
                and_(first_seen_key == cursor_time, Finding.id < cursor_id),
            )
        )
    stmt = stmt.order_by(first_seen_key.desc(), Finding.id.desc())

    for finding, repository, latest_event in session.execute(
        stmt.execution_options(yield_per=250)
    ):
        item = _finding_item(
            session,
            cast(Finding, finding),
            cast(Repository | None, repository),
            cast(FindingEvent | None, latest_event),
            triage,
        )
        if not _matches_triage(item, filters):
            continue
        if checked_severity is not None and item["scannerSeverity"] != checked_severity:
            continue
        current_risk = cast(dict[str, object], item["currentRisk"])
        if checked_risk_band is not None:
            current_risk_band = (
                "not_evaluated"
                if current_risk["status"] == "not_evaluated"
                else current_risk["band"]
            )
            if current_risk_band != checked_risk_band:
                continue
        yield item


def get_finding(
    session: Session, *, organisation_id: str, finding_id: str
) -> dict[str, object] | None:
    """Return one Finding and its bounded, safe descriptive metadata."""

    canonical_org = _query_uuid(organisation_id)
    canonical_finding = _optional_canonical_uuid(finding_id)
    if canonical_finding is None:
        return None
    result = session.execute(
        _finding_rows(
            organisation_id=canonical_org,
            finding_id=canonical_finding,
        )
    ).first()
    if result is None:
        return None
    finding, repository, latest_event = result
    item = _finding_item(
        session,
        cast(Finding, finding),
        cast(Repository | None, repository),
        cast(FindingEvent | None, latest_event),
    )
    metadata = _safe_metadata(cast(Finding, finding))
    item["description"] = metadata["description"]
    item["references"] = metadata["references"]
    item["lineage"] = _lineage(cast(Finding, finding))
    finding_id = cast(str, item["findingId"])
    item["links"] = {
        "risk": f"/api/v1/findings/{finding_id}/risk",
        "events": f"/api/v1/findings/{finding_id}/events",
        "evidence": f"/api/v1/findings/{finding_id}/evidence",
        "scans": f"/api/v1/scans?findingId={finding_id}",
    }
    return item


def get_project_summary(
    session: Session,
    *,
    organisation_id: str,
    project_id: str,
    include_actionable: bool = True,
) -> dict[str, object] | None:
    """Reconcile a project's current Finding state and verified risk summaries."""

    canonical_org = _query_uuid(organisation_id)
    canonical_project = _optional_canonical_uuid(project_id)
    if canonical_project is None or not _project_exists(
        session, canonical_org, canonical_project
    ):
        return None

    stmt = _finding_rows(
        organisation_id=canonical_org,
        project_id=canonical_project,
    ).order_by(Finding.first_seen_at.desc(), Finding.id.desc())
    total = 0
    by_state = dict.fromkeys(_STATES_ORDER, 0)
    by_type = dict.fromkeys(_TYPES_ORDER, 0)
    by_severity = dict.fromkeys(_SEVERITIES_ORDER, 0)
    by_risk_band = dict.fromkeys(_RISK_BANDS_ORDER, 0)
    new_count = 0
    regressed_count = 0
    active: list[dict[str, object]] = []
    for finding, repository, latest_event in session.execute(
        stmt.execution_options(yield_per=250)
    ):
        finding = cast(Finding, finding)
        latest_event = cast(FindingEvent | None, latest_event)
        if include_actionable:
            item = _finding_item(
                session, finding, cast(Repository | None, repository), latest_event
            )
            severity = cast(str, item["scannerSeverity"])
            current_risk = cast(dict[str, object], item["currentRisk"])
            if finding.state == "active":
                insort(active, item, key=_actionable_order)
                if len(active) > _PROJECT_ACTIONABLE_LIMIT:
                    active.pop()
        else:
            severity = cast(str, _safe_metadata(finding)["scannerSeverity"]).lower()
            current_risk = _current_risk(session, finding)
        total += 1
        by_state[finding.state] += 1
        by_type[finding.finding_type] += 1
        by_severity[severity] += 1
        by_risk_band[cast(str, current_risk["band"] or "not_evaluated")] += 1
        if latest_event is not None and latest_event.event_kind == "new":
            new_count += 1
        if latest_event is not None and latest_event.event_kind == "regressed":
            regressed_count += 1

    from repocheck_api.browse.inventory import list_scans

    latest_scans = cast(
        list[dict[str, object]],
        list_scans(
            session,
            organisation_id=canonical_org,
            page=PageRequest(limit=1),
            project_id=canonical_project,
        )["items"],
    )
    return {
        "projectId": canonical_project,
        "organisationId": canonical_org,
        "counts": {
            "total": total,
            "byState": by_state,
            "byType": by_type,
            "bySeverity": by_severity,
            "byRiskBand": by_risk_band,
        },
        "newFindings": new_count,
        "regressedFindings": regressed_count,
        "latestScan": latest_scans[0] if latest_scans else None,
        "topActionableFindings": active,
        "overdue": {"status": "unavailable", "count": None},
        "releaseGate": {"status": "not_configured"},
    }


def _finding_rows(
    *,
    organisation_id: str,
    project_id: str | None = None,
    repository_id: str | None = None,
    finding_id: str | None = None,
    state: str | None = None,
    finding_type: str | None = None,
    change: str | None = None,
):
    latest_meaningful_sequence = (
        select(
            FindingEvent.finding_id.label("finding_id"),
            func.max(FindingEvent.sequence).label("sequence"),
        )
        .where(
            FindingEvent.organisation_id == organisation_id,
            FindingEvent.event_kind.in_(_MEANINGFUL_EVENT_KINDS),
        )
        .group_by(FindingEvent.finding_id)
        .subquery()
    )
    stmt = (
        select(Finding, Repository, FindingEvent)
        .outerjoin(
            Repository,
            and_(
                Repository.organisation_id == organisation_id,
                Repository.id == Finding.repository_id,
            ),
        )
        .outerjoin(
            latest_meaningful_sequence,
            latest_meaningful_sequence.c.finding_id == Finding.id,
        )
        .outerjoin(
            FindingEvent,
            and_(
                FindingEvent.organisation_id == organisation_id,
                FindingEvent.finding_id == Finding.id,
                FindingEvent.sequence == latest_meaningful_sequence.c.sequence,
            ),
        )
        .where(Finding.organisation_id == organisation_id, repository_is_visible())
    )
    if finding_id is not None:
        stmt = stmt.where(Finding.id == finding_id)
    if project_id is not None:
        stmt = stmt.where(Repository.project_id == project_id)
    if repository_id is not None:
        stmt = stmt.where(Finding.repository_id == repository_id)
    if state is not None:
        stmt = stmt.where(Finding.state == state)
    if finding_type is not None:
        stmt = stmt.where(Finding.finding_type == finding_type)
    if change is not None:
        stmt = stmt.where(FindingEvent.event_kind == change)
    return stmt


class _TriageView:
    """One read instant for work/exception projection across a whole page."""

    __slots__ = ("instant", "today")

    def __init__(self, instant: datetime) -> None:
        self.instant = instant
        self.today = instant.date().isoformat()

    @classmethod
    def now(cls) -> _TriageView:
        return cls(datetime.now(UTC))


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _work_view(
    session: Session, finding: Finding, triage: _TriageView
) -> dict[str, object]:
    item = session.get(FindingWorkItem, (finding.organisation_id, finding.id))
    if item is None:
        status = "closed" if finding.operational_state == "resolved" else "untriaged"
        return {
            "status": status,
            "assigneeUserId": None,
            "dueOn": None,
            "version": 0,
            "overdue": False,
        }
    due = item.due_on.isoformat() if item.due_on is not None else None
    return {
        "status": item.status,
        "assigneeUserId": item.assignee_user_id,
        "dueOn": due,
        "version": item.version,
        "overdue": due is not None and item.status != "closed" and due < triage.today,
    }


def _exception_view(
    session: Session, finding: Finding, triage: _TriageView
) -> dict[str, object] | None:
    # Expiry is evaluated here, at read time, exactly like the exception API.
    for row in session.scalars(
        select(FindingException).where(
            FindingException.organisation_id == finding.organisation_id,
            FindingException.finding_id == finding.id,
            FindingException.status == "active",
        )
    ):
        if _as_utc(row.expires_at) > triage.instant:
            return {"kind": row.kind, "expiresAt": utc_text(row.expires_at)}
    return None


def _matches_triage(item: Mapping[str, object], filters: Mapping[str, object]) -> bool:
    work = cast(Mapping[str, object], item["work"])
    if filters["workStatus"] is not None and work["status"] != filters["workStatus"]:
        return False
    if filters["assignee"] is not None:
        expected = None if filters["assignee"] == "unassigned" else filters["assignee"]
        if work["assigneeUserId"] != expected:
            return False
    if filters["overdue"] and work["overdue"] is not True:
        return False
    if filters["exception"] is not None:
        effective = item["exception"] is not None
        if effective != (filters["exception"] == "effective"):
            return False
    return True


def _finding_item(
    session: Session,
    finding: Finding,
    repository: Repository | None,
    latest_event: FindingEvent | None,
    triage: _TriageView | None = None,
) -> dict[str, object]:
    identity = _safe_identity(finding)
    metadata = _safe_metadata(finding)
    risk = _current_risk(session, finding)
    view = triage or _TriageView.now()
    return {
        "findingId": finding.id,
        "organisationId": finding.organisation_id,
        "projectId": None if repository is None else repository.project_id,
        "repositoryId": None if repository is None else repository.id,
        "type": finding.finding_type,
        "state": finding.state,
        "operationalState": finding.operational_state,
        "ruleId": identity["ruleId"],
        "componentIdentity": identity["componentIdentity"],
        "installedVersion": identity["installedVersion"],
        "secretCategory": identity["secretCategory"],
        "location": metadata["location"],
        "title": metadata["title"],
        "scannerSeverity": cast(str, metadata["scannerSeverity"]).lower(),
        "fixedVersions": metadata["fixedVersions"],
        "firstSeenAt": utc_text(finding.first_seen_at),
        "lastSeenAt": utc_text(finding.last_seen_at),
        "resolvedAt": None
        if finding.resolved_at is None
        else utc_text(finding.resolved_at),
        "latestTransition": (
            None
            if latest_event is None
            else {
                "kind": latest_event.event_kind,
                "sequence": latest_event.sequence,
                "createdAt": utc_text(latest_event.created_at),
            }
        ),
        "currentRisk": risk,
        "work": _work_view(session, finding, view),
        "exception": _exception_view(session, finding, view),
    }


def _current_risk(session: Session, finding: Finding) -> dict[str, object]:
    try:
        result = get_finding_risk(
            session,
            organisation_id=finding.organisation_id,
            finding_id=finding.id,
        )
    except RiskNotEvaluatedError:
        return _not_evaluated_risk()
    except RiskIntegrityError:
        raise _integrity_error() from None
    if result is None:
        raise _integrity_error()
    return {
        "status": "evaluated",
        "evaluationId": result["evaluationId"],
        "modelVersion": result["modelVersion"],
        "score": result["score"],
        "band": result["band"],
    }


def _not_evaluated_risk() -> dict[str, object]:
    return {
        "status": "not_evaluated",
        "evaluationId": None,
        "modelVersion": None,
        "score": None,
        "band": None,
    }


def _actionable_order(item: Mapping[str, object]) -> tuple[bool, int, str]:
    risk = cast(dict[str, object], item["currentRisk"])
    score = risk["score"]
    return (
        score is None,
        0 if score is None else -cast(int, score),
        cast(str, item["findingId"]),
    )
