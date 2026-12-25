from __future__ import annotations

import json
import unicodedata
from bisect import insort
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, cast
from uuid import UUID

from sqlalchemy import Row, and_, case, func, not_, or_, select
from sqlalchemy.orm import Session, aliased

from repocheck_api.models import (
    EvidenceObject,
    Finding,
    FindingEvent,
    FindingException,
    FindingObservation,
    FindingPresence,
    FindingScanAssessment,
    FindingScope,
    FindingWorkItem,
    IssuedScanRun,
    Observation,
    Project,
    Repository,
    Scan,
    ThreatIntelRecord,
)
from repocheck_api.risk.core import RiskIntegrityError
from repocheck_api.risk.service import CurrentRiskSummary, current_risk_summaries
from repocheck_api.scan_provenance.core import CoverageProofV1
from repocheck_api.scan_provenance.verification import verify_scan_provenance

from .common import (
    BrowseError,
    CursorPosition,
    PageRequest,
    decode_cursor,
    decode_cursor_position,
    encode_cursor,
    safe_uri,
    timestamp_order_key,
    utc_text,
)
from .schemas import FindingResolutionProofResponse
from .visibility import project_is_visible, repository_is_visible

_STATES = frozenset({"active", "resolved", "historical"})
_TYPES = frozenset({"vulnerability", "misconfiguration", "secret", "license"})
_SEVERITIES = frozenset({"unknown", "low", "medium", "high", "critical"})
_CHANGE_KINDS = frozenset({"new", "regressed"})
_TRANSITION_KINDS = _CHANGE_KINDS | {"resolved"}
TRANSITION_FILTER_MAX_LENGTH = 48
_RISK_BANDS = frozenset(
    {"low", "moderate", "high", "severe", "immediate", "not_evaluated"}
)
_MEANINGFUL_EVENT_KINDS = ("new", "changed", "resolved", "regressed")
_WORK_STATUSES = frozenset(
    {"untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"}
)
_EXCEPTION_FILTERS = frozenset({"effective", "none"})
SEARCH_MAX_LENGTH = 128
MIN_AGE_DAYS_MAX = 3650
# Allow-listed Explorer orders; every order ends with ``findingId`` so pages
# are deterministic. ``firstSeenAt desc`` is the default and the export order.
SORT_KEYS = ("firstSeenAt", "lastSeenAt", "severity")
SORT_ORDERS = ("asc", "desc")
_DEFAULT_SORT = ("firstSeenAt", True)
_SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_KEV_PROVIDER = "cisa-kev"
_FIXED_VERSIONS_LIMIT = 16
_REFERENCES_LIMIT = 20
EXPORT_ROW_LIMIT = 1000
EXPORT_BYTE_BUDGET = 1536 * 1024

_STATES_ORDER = ("active", "resolved", "historical")
_TYPES_ORDER = ("vulnerability", "misconfiguration", "secret", "license")
_SEVERITIES_ORDER = ("unknown", "low", "medium", "high", "critical")
_RISK_BANDS_ORDER = ("low", "moderate", "high", "severe", "immediate", "not_evaluated")
_PROJECT_ACTIONABLE_LIMIT = 10
# Rows whose related records and Risk proofs are read together. Each batch costs
# a fixed number of queries, so a page costs the same whatever its size.
_BATCH_SIZE = 250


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
    q: str | None = None,
    fix_available: bool | None = None,
    kev: bool | None = None,
    min_age_days: int | None = None,
    sort: str | None = None,
    order: str | None = None,
) -> dict[str, object]:
    """Return a tenant-scoped, safely projected page of retained Findings.

    ``nextCursor`` continues after the last item and ``previousCursor`` returns
    the page before the first one. ``total`` counts every Finding matching the
    filters; it is null with a ``riskBand`` filter, which only verification of
    each candidate's current Risk can decide.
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
        q=q,
        fix_available=fix_available,
        kev=kev,
        min_age_days=min_age_days,
    )
    sort_key, descending = _checked_sort(sort, order)
    # The default order keeps the original cursor binding, so existing cursors
    # and saved links stay valid; any other order is bound into the cursor.
    cursor_filters = dict(filters)
    if (sort_key, descending) != _DEFAULT_SORT:
        cursor_filters["sort"] = f"{sort_key} {'desc' if descending else 'asc'}"
    resource = "findings.severity" if sort_key == "severity" else "findings"
    position = decode_cursor_position(
        page,
        organisation_id=canonical_org,
        resource=resource,
        filters=cursor_filters,
    )
    backward = position is not None and position.backward
    triage = _TriageView.now()
    selected: list[dict[str, object]] = []
    for item in _matching_items(
        session,
        canonical_org,
        filters,
        position,
        limit=page.limit + 1,
        sort_key=sort_key,
        descending=descending,
        triage=triage,
    ):
        selected.append(item)
        if len(selected) > page.limit:
            break

    has_more = len(selected) > page.limit
    page_items = selected[: page.limit]
    if backward:
        # A backward page is read in reverse order and shown in the list order.
        page_items.reverse()

    def cursor_at(item: Mapping[str, object], *, before: bool) -> str:
        return encode_cursor(
            page,
            organisation_id=canonical_org,
            resource=resource,
            filters=cursor_filters,
            sort_value=_sort_value(item, sort_key),
            item_id=cast(str, item["findingId"]),
            backward=before,
        )

    next_cursor: str | None = None
    previous_cursor: str | None = None
    if page_items:
        # A backward page always has its cursor's item after it; a forward
        # page that followed a cursor always has that item before it.
        if has_more or backward:
            next_cursor = cursor_at(page_items[-1], before=False)
        if (has_more and backward) or (position is not None and not backward):
            previous_cursor = cursor_at(page_items[0], before=True)
    total: int | None = None
    if filters["riskBand"] is None:
        total = _matching_count(session, canonical_org, filters, triage)
    return {
        "items": page_items,
        "nextCursor": next_cursor,
        "previousCursor": previous_cursor,
        "total": total,
    }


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
    q: str | None = None,
    fix_available: bool | None = None,
    kev: bool | None = None,
    min_age_days: int | None = None,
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
        q=q,
        fix_available=fix_available,
        kev=kev,
        min_age_days=min_age_days,
    )
    exported_at = datetime.now(UTC) if now is None else now
    items: list[dict[str, object]] = []
    size = 0
    truncation: str | None = None
    for item in _matching_items(
        session, canonical_org, filters, None, limit=EXPORT_ROW_LIMIT + 1
    ):
        if len(items) == EXPORT_ROW_LIMIT:
            truncation = "rows"
            break
        item_size = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
        if size + item_size > EXPORT_BYTE_BUDGET:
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
        "rowLimit": EXPORT_ROW_LIMIT,
        "rowCount": len(items),
        "truncated": truncation is not None,
        "truncationReason": truncation,
        "items": items,
    }


def _transition_window(value: str) -> tuple[str, datetime, datetime, datetime]:
    if len(value) > TRANSITION_FILTER_MAX_LENGTH:
        raise _invalid_query()
    try:
        day_text, kind, assessed_text = value.split("/")
        day = date.fromisoformat(day_text)
        assessed = datetime.fromisoformat(assessed_text)
        if (
            day.isoformat() != day_text
            or kind not in _TRANSITION_KINDS
            or not assessed_text.endswith("Z")
            or utc_text(assessed) != assessed_text
            or day > assessed.date()
        ):
            raise _invalid_query()
        start = datetime.combine(day, time.min, tzinfo=UTC)
        return kind, start, start + timedelta(days=1), assessed
    except ValueError, OverflowError:
        raise _invalid_query() from None


def _checked_filters(
    session: Session,
    *,
    organisation_id: str,
    state: str | None,
    severity: str | None,
    finding_type: str | None,
    project_id: str | None,
    repository_id: str | None,
    scan_id: str | None,
    change: str | None,
    risk_band: str | None,
    transition: str | None = None,
    work_status: str | None = None,
    assignee: str | None = None,
    overdue: bool = False,
    exception: str | None = None,
    q: str | None = None,
    fix_available: bool | None = None,
    kev: bool | None = None,
    min_age_days: int | None = None,
) -> tuple[str, dict[str, object]]:
    canonical_org = _query_uuid(organisation_id)
    if q is not None and (
        type(q) is not str
        or not 1 <= len(q) <= SEARCH_MAX_LENGTH
        or q != q.strip()
        or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in q)
    ):
        raise _invalid_query()
    for flag in (fix_available, kev):
        if flag is not None and type(flag) is not bool:
            raise _invalid_query()
    if min_age_days is not None and (
        type(min_age_days) is not int or not 1 <= min_age_days <= MIN_AGE_DAYS_MAX
    ):
        raise _invalid_query()
    checked_state = _enum_filter(state, _STATES)
    checked_severity = _enum_filter(severity, _SEVERITIES)
    checked_type = _enum_filter(finding_type, _TYPES)
    checked_change = _enum_filter(change, _CHANGE_KINDS)
    if transition is not None:
        _transition_window(transition)
    checked_risk_band = _enum_filter(risk_band, _RISK_BANDS)
    checked_work_status = _enum_filter(work_status, _WORK_STATUSES)
    checked_exception = _enum_filter(exception, _EXCEPTION_FILTERS)
    checked_assignee = (
        assignee if assignee in (None, "unassigned") else _optional_uuid(assignee)
    )
    if type(overdue) is not bool:
        raise _invalid_query()
    checked_project_id = _optional_uuid(project_id)
    checked_repository_id = _optional_uuid(repository_id)
    checked_scan_id = _optional_uuid(scan_id)

    if checked_project_id is not None and not _project_exists(
        session, canonical_org, checked_project_id
    ):
        raise _not_found()
    if checked_repository_id is not None and not _repository_exists(
        session, canonical_org, checked_repository_id
    ):
        raise _not_found()

    if (
        checked_scan_id is not None
        and session.scalar(
            select(Scan.id).where(
                Scan.organisation_id == canonical_org, Scan.id == checked_scan_id
            )
        )
        is None
    ):
        raise _not_found()

    return canonical_org, {
        "state": checked_state,
        "severity": checked_severity,
        "findingType": checked_type,
        "projectId": checked_project_id,
        "repositoryId": checked_repository_id,
        "scanId": checked_scan_id,
        "change": checked_change,
        **({"transition": transition} if transition is not None else {}),
        "riskBand": checked_risk_band,
        "workStatus": checked_work_status,
        "assignee": checked_assignee,
        "overdue": overdue,
        "exception": checked_exception,
        # Added filters bind cursors and exports only when they are used, so
        # existing cursors and export envelopes keep their exact form.
        **({"q": q} if q is not None else {}),
        **({"fixAvailable": fix_available} if fix_available is not None else {}),
        **({"kev": kev} if kev is not None else {}),
        **({"minAgeDays": min_age_days} if min_age_days is not None else {}),
    }


def _checked_sort(sort: str | None, order: str | None) -> tuple[str, bool]:
    if sort is not None and (type(sort) is not str or sort not in SORT_KEYS):
        raise _invalid_query()
    if order is not None and (type(order) is not str or order not in SORT_ORDERS):
        raise _invalid_query()
    return sort or _DEFAULT_SORT[0], order != "asc"


def _sort_value(item: Mapping[str, object], sort_key: str) -> str:
    if sort_key == "severity":
        rank = _SEVERITY_RANK[cast(str, item["scannerSeverity"])]
        return f"{rank}|{item['firstSeenAt']}"
    return cast(str, item[sort_key])


def _sort_columns(session: Session, sort_key: str) -> list[Any]:
    """The ordered SQL keys of one sort, without the ``findingId`` tiebreak."""

    first_seen = timestamp_order_key(session, Finding.first_seen_at)
    if sort_key == "lastSeenAt":
        return [timestamp_order_key(session, Finding.last_seen_at)]
    if sort_key == "severity":
        return [_severity_rank_expression(), first_seen]
    return [first_seen]


def _position_values(sort_key: str, position: CursorPosition) -> list[object]:
    if sort_key == "severity":
        rank, _, seen = position.sort_value.partition("|")
        return [int(rank), _cursor_datetime(seen)]
    return [_cursor_datetime(position.sort_value)]


def _severity_rank_expression() -> Any:
    severity = Finding.metadata_snapshot["scannerSeverity"].as_string()
    return case(
        *[(severity == name.upper(), rank) for name, rank in _SEVERITY_RANK.items()],
        else_=0,
    )


def _after(
    columns: Sequence[Any], values: Sequence[object], *, descending: bool
) -> Any:
    """Keyset predicate: rows strictly after ``values`` in the given order.

    The redundant bound on the leading key lets a matching index start at the
    cursor instead of filtering the whole tenant.
    """

    def beyond(column: Any, value: object) -> Any:
        return column < value if descending else column > value

    lead, lead_value = columns[0], values[0]
    bound = lead <= lead_value if descending else lead >= lead_value
    alternatives = [
        and_(
            *[columns[index] == values[index] for index in range(position)],
            beyond(columns[position], values[position]),
        )
        for position in range(len(columns))
    ]
    return and_(bound, or_(*alternatives))


def _matching_items(
    session: Session,
    canonical_org: str,
    filters: Mapping[str, object],
    cursor_position: CursorPosition | None,
    *,
    limit: int,
    sort_key: str = _DEFAULT_SORT[0],
    descending: bool = _DEFAULT_SORT[1],
    triage: _TriageView | None = None,
) -> Iterator[dict[str, object]]:
    """Yield matching items in the sort order, ``findingId`` breaking ties.

    The default is ``firstSeenAt desc, findingId desc``. A backward cursor
    yields the rows before its position, nearest first (the reverse order).

    Every filter on stored values runs in SQL, so without a risk band the
    statement is bounded by ``limit``. The risk band is the verified current
    Risk, which SQL cannot prove: those candidates are streamed in batches and
    each one is verified, exactly as the per-row read did, so a corrupt or
    stale proof among the candidates still fails the read instead of being
    silently filtered out. ``limit`` only bounds the SQL; callers stop reading.
    """

    checked_risk_band = filters["riskBand"]
    triage = _TriageView.now() if triage is None else triage
    stmt = _filtered_rows(session, canonical_org, filters, triage)
    columns = [*_sort_columns(session, sort_key), Finding.id]
    # A backward page reads towards the start of the list, nearest row first.
    reading_descending = descending != (
        cursor_position is not None and cursor_position.backward
    )
    if cursor_position is not None:
        stmt = stmt.where(
            _after(
                columns,
                [
                    *_position_values(sort_key, cursor_position),
                    cursor_position.item_id,
                ],
                descending=reading_descending,
            )
        )
    stmt = stmt.order_by(
        *[column.desc() if reading_descending else column.asc() for column in columns]
    )

    if checked_risk_band is None:
        rows = session.execute(stmt.limit(limit)).all()
        for offset in range(0, len(rows), _BATCH_SIZE):
            yield from _finding_items(
                session, canonical_org, rows[offset : offset + _BATCH_SIZE], triage
            )
        return

    result = session.execute(stmt.execution_options(yield_per=_BATCH_SIZE))
    try:
        for partition in result.partitions():
            for item in _finding_items(session, canonical_org, partition, triage):
                current_risk = cast(dict[str, object], item["currentRisk"])
                current_risk_band = (
                    "not_evaluated"
                    if current_risk["status"] == "not_evaluated"
                    else current_risk["band"]
                )
                if current_risk_band == checked_risk_band:
                    yield item
    finally:
        result.close()


def _matching_count(
    session: Session,
    canonical_org: str,
    filters: Mapping[str, object],
    triage: _TriageView,
) -> int:
    """Count the rows of every stored-value filter with one SQL statement."""

    stmt = _filtered_rows(session, canonical_org, filters, triage)
    return int(
        session.scalar(stmt.with_only_columns(func.count(Finding.id)).order_by(None))
        or 0
    )


def _filtered_rows(
    session: Session,
    canonical_org: str,
    filters: Mapping[str, object],
    triage: _TriageView,
) -> Any:
    """The unordered rows matching every filter on stored values."""

    checked_scan_id = cast(str | None, filters["scanId"])
    stmt = _finding_rows(
        organisation_id=canonical_org,
        project_id=cast(str | None, filters["projectId"]),
        repository_id=cast(str | None, filters["repositoryId"]),
        state=cast(str | None, filters["state"]),
        finding_type=cast(str | None, filters["findingType"]),
        change=cast(str | None, filters["change"]),
    )
    stmt = _stored_value_filters(session, stmt, canonical_org, filters, triage)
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
    return stmt


def _stored_value_filters(
    session: Session,
    stmt: Any,
    organisation_id: str,
    filters: Mapping[str, object],
    triage: _TriageView,
) -> Any:
    """Apply the severity and work/exception filters as SQL predicates.

    Each predicate restates the projection built by ``_finding_item`` for a
    valid row: the scanner severity of the metadata snapshot, the work view
    (an absent work item reads ``closed`` for a resolved Finding and
    ``untriaged`` otherwise) and an active exception that has not expired at
    the page's single read instant. The text search matches the projected
    ``ruleId``, ``componentIdentity`` and ``title``; ``fixAvailable`` reads the
    snapshot's ``fixedVersions``; ``minAgeDays`` compares ``firstSeenAt`` with
    the same read instant.
    """

    severity = cast(str | None, filters["severity"])
    if severity is not None:
        stmt = stmt.where(
            Finding.metadata_snapshot["scannerSeverity"].as_string() == severity.upper()
        )
    work_status = cast(str | None, filters["workStatus"])
    if work_status is not None:
        stmt = stmt.where(_work_status_expression() == work_status)
    assignee = cast(str | None, filters["assignee"])
    if assignee == "unassigned":
        stmt = stmt.where(FindingWorkItem.assignee_user_id.is_(None))
    elif assignee is not None:
        stmt = stmt.where(FindingWorkItem.assignee_user_id == assignee)
    if filters["overdue"]:
        stmt = stmt.where(
            FindingWorkItem.due_on.is_not(None),
            FindingWorkItem.status != "closed",
            FindingWorkItem.due_on < date.fromisoformat(triage.today),
        )
    exception = cast(str | None, filters["exception"])
    if exception is not None:
        effective = (
            select(FindingException.id)
            .where(
                FindingException.organisation_id == organisation_id,
                FindingException.finding_id == Finding.id,
                FindingException.status == "active",
                timestamp_order_key(session, FindingException.expires_at)
                > triage.instant,
            )
            .correlate(Finding)
            .exists()
        )
        stmt = stmt.where(effective if exception == "effective" else ~effective)
    query = cast(str | None, filters.get("q"))
    if query is not None:
        pattern = "%" + _escape_like(query) + "%"
        stmt = stmt.where(
            or_(
                *[
                    field.ilike(pattern, escape="\\")
                    for field in (
                        Finding.identity_snapshot["ruleId"].as_string(),
                        Finding.identity_snapshot["componentIdentity"].as_string(),
                        Finding.metadata_snapshot["title"].as_string(),
                    )
                ]
            )
        )
    fix_available = cast(bool | None, filters.get("fixAvailable"))
    if fix_available is not None:
        # fixedVersions holds only non-empty strings, so a first entry means a
        # scanner-reported fixed version exists.
        first_fix = Finding.metadata_snapshot[("fixedVersions", 0)].as_string()
        stmt = stmt.where(
            first_fix.is_not(None) if fix_available else first_fix.is_(None)
        )
    kev = cast(bool | None, filters.get("kev"))
    if kev is not None:
        stmt = stmt.where(
            _known_exploited(organisation_id)
            if kev
            else not_(_known_exploited(organisation_id))
        )
    min_age_days = cast(int | None, filters.get("minAgeDays"))
    if min_age_days is not None:
        stmt = stmt.where(
            timestamp_order_key(session, Finding.first_seen_at)
            <= triage.instant - timedelta(days=min_age_days)
        )
    return stmt


def _known_exploited(organisation_id: str) -> Any:
    """A vulnerability whose CVE rule is in a retained CISA KEV record.

    This is the intelligence lookup's rule: only a vulnerability's canonical
    CVE rule identifies it, and KEV records always mean known exploited.
    Retained records are never erased by a later feed.
    """

    listed = (
        select(ThreatIntelRecord.id)
        .where(
            ThreatIntelRecord.organisation_id == organisation_id,
            ThreatIntelRecord.provider == _KEV_PROVIDER,
            ThreatIntelRecord.cve_id == Finding.identity_snapshot["ruleId"].as_string(),
        )
        .correlate(Finding)
        .exists()
    )
    return and_(Finding.finding_type == "vulnerability", listed)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _work_status_expression() -> Any:
    return case(
        (
            FindingWorkItem.finding_id.is_(None),
            case(
                (Finding.operational_state == "resolved", "closed"),
                else_="untriaged",
            ),
        ),
        else_=FindingWorkItem.status,
    )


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
    finding = cast(Finding, result[0])
    item = next(_finding_items(session, canonical_org, [result], _TriageView.now()))
    metadata = _safe_metadata(finding)
    item["description"] = metadata["description"]
    item["references"] = metadata["references"]
    item["lineage"] = _lineage(finding)
    finding_id = cast(str, item["findingId"])
    item["links"] = {
        "risk": f"/api/v1/findings/{finding_id}/risk",
        "events": f"/api/v1/findings/{finding_id}/events",
        "evidence": f"/api/v1/findings/{finding_id}/evidence",
        "scans": f"/api/v1/scans?findingId={finding_id}",
    }
    return item


def list_finding_events(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    page: PageRequest,
    event: tuple[str, str] | None = None,
) -> dict[str, object]:
    """Return the retained lifecycle sequence without exposing event payloads."""

    canonical_org = _query_uuid(organisation_id)
    canonical_finding = _optional_canonical_uuid(finding_id)
    if canonical_finding is None or not _finding_exists(
        session, canonical_org, canonical_finding
    ):
        raise _not_found()
    filters: dict[str, object] = {"findingId": canonical_finding}
    cursor_position = decode_cursor(
        page,
        organisation_id=canonical_org,
        resource="finding-events",
        filters=filters,
    )
    stmt = (
        select(FindingEvent, FindingScanAssessment)
        .join(
            FindingScanAssessment,
            and_(
                FindingScanAssessment.organisation_id == canonical_org,
                FindingScanAssessment.id == FindingEvent.assessment_id,
            ),
        )
        .join(
            FindingPresence,
            and_(
                FindingPresence.organisation_id == canonical_org,
                FindingPresence.id == FindingEvent.presence_id,
                FindingPresence.finding_id == FindingEvent.finding_id,
            ),
        )
        .join(
            FindingScope,
            and_(
                FindingScope.organisation_id == canonical_org,
                FindingScope.id == FindingScanAssessment.scope_id,
                FindingScope.id == FindingPresence.scope_id,
            ),
        )
        .where(
            FindingEvent.organisation_id == canonical_org,
            FindingEvent.finding_id == canonical_finding,
            FindingScanAssessment.scan_id.is_not(None),
        )
    )
    if event is not None:
        event_id, scan_id = event
        stmt = stmt.where(
            FindingEvent.id == event_id,
            FindingScanAssessment.scan_id == scan_id,
        )
    if cursor_position is not None:
        sequence = int(cursor_position[0])
        cursor_id = cursor_position[1]
        stmt = stmt.where(
            or_(
                FindingEvent.sequence < sequence,
                and_(FindingEvent.sequence == sequence, FindingEvent.id < cursor_id),
            )
        )
    stmt = stmt.order_by(FindingEvent.sequence.desc(), FindingEvent.id.desc()).limit(
        page.limit + 1
    )
    rows = session.execute(stmt).all()
    if event is not None and not rows:
        raise _not_found()
    visible_rows = rows[: page.limit]
    resolution_proofs = _finding_resolution_proofs(
        session,
        canonical_org,
        [(event_row, assessment) for event_row, assessment in visible_rows],
    )
    selected = [
        {
            "eventId": event_row.id,
            "findingId": event_row.finding_id,
            "kind": event_row.event_kind,
            "sequence": event_row.sequence,
            "createdAt": utc_text(event_row.created_at),
            "assessmentId": event_row.assessment_id,
            "scanId": assessment.scan_id,
            **(
                {"resolutionProof": resolution_proofs[event_row.id]}
                if event_row.id in resolution_proofs
                else {}
            ),
        }
        for event_row, assessment in visible_rows
    ]
    next_cursor: str | None = None
    if len(rows) > page.limit and selected:
        last = selected[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=canonical_org,
            resource="finding-events",
            filters=filters,
            sort_value=str(last["sequence"]),
            item_id=cast(str, last["eventId"]),
        )
    return {"items": selected, "nextCursor": next_cursor}


def _finding_resolution_proofs(
    session: Session,
    organisation_id: str,
    rows: list[tuple[FindingEvent, FindingScanAssessment]],
) -> dict[str, dict[str, object]]:
    pending = [
        (event, anchor)
        for event, anchor in rows
        if type(event.payload) is dict and "resolutionProof" in event.payload
    ]
    if not pending:
        return {}
    try:
        proofs = [
            FindingResolutionProofResponse.model_validate(
                event.payload["resolutionProof"]
            )
            for event, _ in pending
        ]
    except ValueError:
        raise _integrity_error() from None
    records = {
        scan.id: (scan, assessment, run)
        for scan, assessment, run in session.execute(
            select(Scan, FindingScanAssessment, IssuedScanRun)
            .join(
                FindingScanAssessment,
                (FindingScanAssessment.organisation_id == Scan.organisation_id)
                & (FindingScanAssessment.scan_id == Scan.id),
            )
            .join(
                IssuedScanRun,
                (IssuedScanRun.organisation_id == Scan.organisation_id)
                & (IssuedScanRun.id == Scan.issued_run_id),
            )
            .where(
                Scan.organisation_id == organisation_id,
                Scan.id.in_([str(proof.scan_id) for proof in proofs]),
                Scan.status == "completed",
            )
        )
    }
    anchors = {
        run.id: run
        for run in session.scalars(
            select(IssuedScanRun).where(
                IssuedScanRun.organisation_id == organisation_id,
                IssuedScanRun.id.in_([anchor.issued_run_id for _, anchor in pending]),
            )
        )
    }
    results: dict[str, dict[str, object]] = {}
    checked: set[str] = set()
    for (event, anchor), proof in zip(pending, proofs, strict=True):
        bound = records.get(str(proof.scan_id))
        anchor_run = anchors.get(anchor.issued_run_id or "")
        if bound is None or anchor_run is None or event.event_kind != "resolved":
            raise _integrity_error()
        scan, assessment, run = bound
        if (
            assessment.id != str(proof.assessment_id)
            or assessment.issued_run_id != run.id
            or not assessment.current_head_matched
            or scan.evidence_id != str(proof.evidence_id)
            or scan.report_digest != proof.report_digest
            or assessment.scope_id == anchor.scope_id
            or run.repository_id is None
            or run.repository_id != anchor_run.repository_id
            or run.branch_id is None
            or run.branch_id != anchor_run.branch_id
            or run.branch_head_event_id is None
            or run.branch_head_event_id != anchor_run.branch_head_event_id
            or run.repository_revision_id is None
            or run.repository_revision_id != anchor_run.repository_revision_id
            or assessment.branch_generation != anchor.branch_generation
            or assessment.branch_generation != run.branch_generation
            or anchor.assessment_sequence is None
            or assessment.assessment_sequence != anchor.assessment_sequence + 1
            or assessment.assessment_sequence != run.assessment_sequence
        ):
            raise _integrity_error()
        if scan.id not in checked:
            try:
                verify_scan_provenance(session, scan)
                coverage = CoverageProofV1.model_validate(
                    cast(dict[str, object], scan.provenance_snapshot)["coverageProof"]
                )
            except KeyError, TypeError, ValueError:
                raise _integrity_error() from None
            if coverage.proof_digest != assessment.proof_digest or not any(
                item.finding_type == "vulnerability"
                and item.status == "complete_candidate"
                for item in coverage.coverage
            ):
                raise _integrity_error()
            checked.add(scan.id)
        results[event.id] = proof.model_dump(mode="json", by_alias=True)
    return results


def list_finding_evidence(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    page: PageRequest,
) -> dict[str, object]:
    """Return bounded links from a Finding to immutable evidence and scans."""

    canonical_org = _query_uuid(organisation_id)
    canonical_finding = _optional_canonical_uuid(finding_id)
    if canonical_finding is None or not _finding_exists(
        session, canonical_org, canonical_finding
    ):
        raise _not_found()
    filters: dict[str, object] = {"findingId": canonical_finding}
    cursor_position = decode_cursor(
        page,
        organisation_id=canonical_org,
        resource="finding-evidence",
        filters=filters,
    )
    stmt = (
        select(FindingObservation, Observation, EvidenceObject, Scan)
        .join(
            Observation,
            and_(
                Observation.organisation_id == canonical_org,
                Observation.scan_id == FindingObservation.scan_id,
                Observation.id == FindingObservation.observation_id,
            ),
        )
        .join(
            EvidenceObject,
            and_(
                EvidenceObject.organisation_id == canonical_org,
                EvidenceObject.id == Observation.evidence_id,
            ),
        )
        .join(
            Scan,
            and_(
                Scan.organisation_id == canonical_org,
                Scan.id == FindingObservation.scan_id,
                Scan.id == Observation.scan_id,
                Scan.evidence_id == Observation.evidence_id,
            ),
        )
        .where(
            FindingObservation.organisation_id == canonical_org,
            FindingObservation.finding_id == canonical_finding,
        )
    )
    evidence_time_key = timestamp_order_key(session, FindingObservation.created_at)
    if cursor_position is not None:
        cursor_time = _cursor_datetime(cursor_position[0])
        cursor_id = cursor_position[1]
        stmt = stmt.where(
            or_(
                evidence_time_key < cursor_time,
                and_(
                    evidence_time_key == cursor_time,
                    Observation.id < cursor_id,
                ),
            )
        )
    stmt = stmt.order_by(evidence_time_key.desc(), Observation.id.desc()).limit(
        page.limit + 1
    )
    rows = session.execute(stmt).all()
    selected = [
        {
            "evidenceId": observation.evidence_id,
            "scanId": link.scan_id,
            "observationId": observation.id,
            "createdAt": utc_text(link.created_at),
            "metadataUrl": f"/api/v1/evidence/{evidence.id}/metadata",
            "scanUrl": f"/api/v1/scans/{scan.id}",
        }
        for link, observation, evidence, scan in rows[: page.limit]
    ]
    next_cursor: str | None = None
    if len(rows) > page.limit and selected:
        last = selected[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=canonical_org,
            resource="finding-evidence",
            filters=filters,
            sort_value=cast(str, last["createdAt"]),
            item_id=cast(str, last["observationId"]),
        )
    return {"items": selected, "nextCursor": next_cursor}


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
    triage = _TriageView.now()
    result = session.execute(stmt.execution_options(yield_per=_BATCH_SIZE))
    try:
        for partition in result.partitions():
            if include_actionable:
                for item in _finding_items(session, canonical_org, partition, triage):
                    if item["state"] == "active":
                        insort(active, item, key=_actionable_order)
                        if len(active) > _PROJECT_ACTIONABLE_LIMIT:
                            active.pop()
                    severity = cast(str, item["scannerSeverity"])
                    current_risk = cast(dict[str, object], item["currentRisk"])
                    transition = cast(
                        dict[str, object] | None, item["latestTransition"]
                    )
                    latest_kind = None if transition is None else transition["kind"]
                    total += 1
                    by_state[cast(str, item["state"])] += 1
                    by_type[cast(str, item["type"])] += 1
                    by_severity[severity] += 1
                    by_risk_band[
                        cast(str, current_risk["band"] or "not_evaluated")
                    ] += 1
                    new_count += latest_kind == "new"
                    regressed_count += latest_kind == "regressed"
                continue
            findings = [cast(Finding, row[0]) for row in partition]
            latest_events = _latest_events(
                session, canonical_org, [finding.id for finding in findings]
            )
            risks = _current_risks(session, canonical_org, findings)
            for finding in findings:
                severity = cast(str, _safe_metadata(finding)["scannerSeverity"]).lower()
                current_risk = _risk_projection(risks[finding.id])
                latest_event = latest_events.get(finding.id)
                latest_kind = None if latest_event is None else latest_event.event_kind
                total += 1
                by_state[finding.state] += 1
                by_type[finding.finding_type] += 1
                by_severity[severity] += 1
                by_risk_band[cast(str, current_risk["band"] or "not_evaluated")] += 1
                new_count += latest_kind == "new"
                regressed_count += latest_kind == "regressed"
    finally:
        result.close()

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
) -> Any:
    """Select ``(Finding, Repository, FindingWorkItem)`` rows of one tenant.

    The latest meaningful transition is read per batch by ``_latest_events``;
    the ``change`` filter uses the same definition as a correlated lookup on the
    ``(organisation_id, finding_id, sequence)`` key instead of aggregating every
    event of the tenant for each page.
    """

    stmt = (
        select(Finding, Repository, FindingWorkItem)
        .outerjoin(
            Repository,
            and_(
                Repository.organisation_id == organisation_id,
                Repository.id == Finding.repository_id,
            ),
        )
        .outerjoin(
            FindingWorkItem,
            and_(
                FindingWorkItem.organisation_id == organisation_id,
                FindingWorkItem.finding_id == Finding.id,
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
        latest_kind = (
            select(FindingEvent.event_kind)
            .where(
                FindingEvent.organisation_id == organisation_id,
                FindingEvent.finding_id == Finding.id,
                FindingEvent.event_kind.in_(_MEANINGFUL_EVENT_KINDS),
            )
            .order_by(FindingEvent.sequence.desc())
            .limit(1)
            .correlate(Finding)
            .scalar_subquery()
        )
        stmt = stmt.where(latest_kind == change)
    return stmt


def _latest_events(
    session: Session, organisation_id: str, finding_ids: Sequence[str]
) -> dict[str, FindingEvent]:
    """Read the latest meaningful transition of a batch of Findings at once."""

    if not finding_ids:
        return {}
    newer = aliased(FindingEvent)
    latest_sequence = (
        select(func.max(newer.sequence))
        .where(
            newer.organisation_id == organisation_id,
            newer.finding_id == FindingEvent.finding_id,
            newer.event_kind.in_(_MEANINGFUL_EVENT_KINDS),
        )
        .correlate(FindingEvent)
        .scalar_subquery()
    )
    return {
        event.finding_id: event
        for event in session.scalars(
            select(FindingEvent).where(
                FindingEvent.organisation_id == organisation_id,
                FindingEvent.finding_id.in_(sorted(set(finding_ids))),
                FindingEvent.sequence == latest_sequence,
            )
        )
    }


def _effective_exceptions(
    session: Session,
    organisation_id: str,
    finding_ids: Sequence[str],
    triage: _TriageView,
) -> dict[str, FindingException]:
    """Read the effective exception of a batch of Findings at once.

    Expiry is evaluated here, at read time, exactly like the exception API; at
    most one exception per Finding is effective, the newest request wins.
    """

    if not finding_ids:
        return {}
    effective: dict[str, FindingException] = {}
    for row in session.scalars(
        select(FindingException)
        .where(
            FindingException.organisation_id == organisation_id,
            FindingException.finding_id.in_(sorted(set(finding_ids))),
            FindingException.status == "active",
        )
        .order_by(FindingException.requested_at.desc(), FindingException.id.desc())
    ):
        if row.finding_id not in effective and _as_utc(row.expires_at) > triage.instant:
            effective[row.finding_id] = row
    return effective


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
    finding: Finding, item: FindingWorkItem | None, triage: _TriageView
) -> dict[str, object]:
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


def _exception_view(row: FindingException | None) -> dict[str, object] | None:
    if row is None:
        return None
    return {"kind": row.kind, "expiresAt": utc_text(row.expires_at)}


def _finding_items(
    session: Session,
    organisation_id: str,
    rows: Sequence[Row[Any] | tuple[Any, ...]],
    triage: _TriageView,
) -> Iterator[dict[str, object]]:
    """Project one batch of ``_finding_rows`` rows in their given order.

    The batch reads its transitions, exceptions and Risk proofs with a fixed
    number of queries. A row whose data fails verification raises when the
    iteration reaches it, exactly where the per-row read raised.
    """

    findings = [cast(Finding, row[0]) for row in rows]
    finding_ids = [finding.id for finding in findings]
    latest_events = _latest_events(session, organisation_id, finding_ids)
    exceptions = _effective_exceptions(session, organisation_id, finding_ids, triage)
    risks = _current_risks(session, organisation_id, findings)
    for finding, row in zip(findings, rows, strict=True):
        yield _finding_item(
            finding,
            cast(Repository | None, row[1]),
            latest_events.get(finding.id),
            cast(FindingWorkItem | None, row[2]),
            exceptions.get(finding.id),
            risks[finding.id],
            triage,
        )


def _finding_item(
    finding: Finding,
    repository: Repository | None,
    latest_event: FindingEvent | None,
    work_item: FindingWorkItem | None,
    exception: FindingException | None,
    risk: CurrentRiskSummary,
    triage: _TriageView,
) -> dict[str, object]:
    identity = _safe_identity(finding)
    metadata = _safe_metadata(finding)
    current_risk = _risk_projection(risk)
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
        "currentRisk": current_risk,
        "work": _work_view(finding, work_item, triage),
        "exception": _exception_view(exception),
    }


def _safe_identity(finding: Finding) -> dict[str, object]:
    identity = finding.identity_snapshot
    if not isinstance(identity, dict):
        raise _integrity_error()
    rule_id = identity.get("ruleId")
    component = identity.get("componentIdentity")
    version = identity.get("installedVersion")
    category = identity.get("secretCategory")
    if type(rule_id) is not str or not rule_id or len(rule_id) > 128:
        raise _integrity_error()
    if component is not None and (type(component) is not str or len(component) > 2048):
        raise _integrity_error()
    if version is not None and (type(version) is not str or len(version) > 256):
        raise _integrity_error()
    if category is not None and (type(category) is not str or len(category) > 128):
        raise _integrity_error()
    return {
        "ruleId": rule_id,
        "componentIdentity": component,
        "installedVersion": version,
        "secretCategory": category,
    }


def _safe_metadata(finding: Finding) -> dict[str, object]:
    metadata = finding.metadata_snapshot
    if (
        not isinstance(metadata, dict)
        or metadata.get("schemaVersion") != "finding-metadata-v1"
    ):
        raise _integrity_error()
    severity = metadata.get("scannerSeverity")
    title = metadata.get("title")
    description = metadata.get("description")
    raw_versions = metadata.get("fixedVersions")
    raw_references = metadata.get("references")
    location = metadata.get("location")
    if (
        type(severity) is not str
        or severity not in {value.upper() for value in _SEVERITIES}
        or type(title) is not str
        or not title
        or len(title) > 512
        or (
            description is not None
            and (type(description) is not str or len(description) > 4096)
        )
        or type(raw_versions) is not list
        or len(raw_versions) > _FIXED_VERSIONS_LIMIT
        or any(
            type(value) is not str or not value or len(value) > 256
            for value in raw_versions
        )
        or type(raw_references) is not list
        or len(raw_references) > _REFERENCES_LIMIT
        or any(
            type(value) is not str or not value or len(value) > 2048
            for value in raw_references
        )
        or type(location) is not dict
    ):
        raise _integrity_error()
    projected_location: dict[str, object] = {}
    for key in ("path", "resource"):
        value = location.get(key)
        if value is not None and (type(value) is not str or len(value) > 1024):
            raise _integrity_error()
        projected_location[key] = value
    for key in ("startLine", "endLine"):
        value = location.get(key)
        if value is not None and (
            type(value) is not int or value < 1 or value > 2**31 - 1
        ):
            raise _integrity_error()
        projected_location[key] = value
    references: list[str] = []
    for reference in raw_references:
        safe_reference = safe_uri(cast(str, reference))
        if safe_reference is not None:
            references.append(safe_reference)
    return {
        "scannerSeverity": severity,
        "title": title,
        "description": description,
        "fixedVersions": list(raw_versions),
        "references": references,
        "location": projected_location,
    }


def _lineage(finding: Finding) -> dict[str, object]:
    if finding.lineage_kind == "repository":
        return {"kind": "repository", "subjectType": None, "subjectIdentity": None}
    if finding.lineage_kind == "immutable":
        return {
            "kind": "immutable",
            "subjectType": finding.subject_type,
            "subjectIdentity": finding.subject_identity,
        }
    raise _integrity_error()


def _current_risks(
    session: Session, organisation_id: str, findings: Sequence[Finding]
) -> dict[str, CurrentRiskSummary]:
    try:
        return current_risk_summaries(
            session, organisation_id=organisation_id, findings=findings
        )
    except RiskIntegrityError:
        raise _integrity_error() from None


def _risk_projection(summary: CurrentRiskSummary) -> dict[str, object]:
    if summary is None:
        return _not_evaluated_risk()
    if isinstance(summary, RiskIntegrityError):
        raise _integrity_error() from None
    return {"status": "evaluated", **summary}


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


def _project_exists(session: Session, organisation_id: str, project_id: str) -> bool:
    return (
        session.scalar(
            select(Project.id).where(
                Project.organisation_id == organisation_id,
                Project.id == project_id,
                project_is_visible(),
            )
        )
        is not None
    )


def _repository_exists(
    session: Session, organisation_id: str, repository_id: str
) -> bool:
    return (
        session.scalar(
            select(Repository.id).where(
                Repository.organisation_id == organisation_id,
                Repository.id == repository_id,
                repository_is_visible(),
            )
        )
        is not None
    )


def _finding_exists(session: Session, organisation_id: str, finding_id: str) -> bool:
    return (
        session.scalar(
            select(Finding.id)
            .outerjoin(
                Repository,
                and_(
                    Repository.organisation_id == Finding.organisation_id,
                    Repository.id == Finding.repository_id,
                ),
            )
            .where(
                Finding.organisation_id == organisation_id,
                Finding.id == finding_id,
                repository_is_visible(),
            )
        )
        is not None
    )


def _query_uuid(value: object) -> str:
    checked = _optional_canonical_uuid(value)
    if checked is None:
        raise _invalid_query()
    return checked


def _optional_uuid(value: object) -> str | None:
    if value is None:
        return None
    checked = _optional_canonical_uuid(value)
    if checked is None:
        raise _invalid_query()
    return checked


def _optional_canonical_uuid(value: object) -> str | None:
    if type(value) is not str:
        return None
    try:
        parsed = UUID(value)
    except ValueError, AttributeError, TypeError:
        return None
    return value if str(parsed) == value else None


def _enum_filter(value: object, allowed: Iterable[str]) -> str | None:
    if value is None:
        return None
    if type(value) is not str or value not in allowed:
        raise _invalid_query()
    return value


def _cursor_datetime(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError, TypeError:
        raise _invalid_query() from None
    return parsed


def _invalid_query() -> BrowseError:
    return BrowseError(
        status_code=400,
        code="BROWSE_INVALID_QUERY",
        message="The browse query is invalid.",
    )


def _not_found() -> BrowseError:
    return BrowseError(
        status_code=404,
        code="BROWSE_NOT_FOUND",
        message="The requested resource was not found.",
    )


def _integrity_error() -> BrowseError:
    return BrowseError(
        status_code=500,
        code="BROWSE_INTEGRITY_ERROR",
        message="Browse data could not be verified.",
    )


__all__ = [
    "get_finding",
    "get_project_summary",
    "list_finding_events",
    "list_finding_evidence",
    "list_findings",
]
