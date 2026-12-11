from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.models import (
    Finding,
    FindingObservation,
    IssuedScanRun,
    Observation,
    Project,
    Repository,
    Scan,
)

from .common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    safe_uri,
    timestamp_order_key,
    utc_text,
)
from .visibility import project_is_visible, repository_is_visible

_SCAN_STATES = frozenset({"accepted", "processing", "completed", "failed"})


def list_projects(
    session: Session, *, organisation_id: str, page: PageRequest
) -> dict[str, object]:
    resource = "projects"
    filters: dict[str, object] = {}
    position = decode_cursor(
        page,
        organisation_id=organisation_id,
        resource=resource,
        filters=filters,
    )
    created_at_key = timestamp_order_key(session, Project.created_at)
    statement = select(Project).where(
        Project.organisation_id == organisation_id, project_is_visible()
    )
    if position is not None:
        statement = statement.where(
            _after_position(created_at_key, Project.id, position)
        )
    rows = list(
        session.scalars(
            statement.order_by(created_at_key.desc(), Project.id.desc()).limit(
                page.limit + 1
            )
        )
    )
    has_more = len(rows) > page.limit
    rows = rows[: page.limit]
    items = [_project_item(row) for row in rows]
    next_cursor = None
    if has_more and rows:
        last = rows[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=organisation_id,
            resource=resource,
            filters=filters,
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    return {"items": items, "nextCursor": next_cursor}


def get_project(
    session: Session, *, organisation_id: str, project_id: str
) -> dict[str, object] | None:
    row = session.scalar(
        select(Project).where(
            Project.organisation_id == organisation_id,
            Project.id == project_id,
            project_is_visible(),
        )
    )
    return _project_item(row) if row is not None else None


def list_repositories(
    session: Session,
    *,
    organisation_id: str,
    page: PageRequest,
    project_id: str | None = None,
) -> dict[str, object]:
    _validate_optional_uuid(project_id)
    filters: dict[str, object] = {"projectId": project_id}
    resource = "repositories"
    position = decode_cursor(
        page,
        organisation_id=organisation_id,
        resource=resource,
        filters=filters,
    )
    created_at_key = timestamp_order_key(session, Repository.created_at)
    if project_id is not None and not _exists_project(
        session, organisation_id=organisation_id, project_id=project_id
    ):
        raise _not_found()
    statement = select(Repository).where(
        Repository.organisation_id == organisation_id, repository_is_visible()
    )
    if project_id is not None:
        statement = statement.where(Repository.project_id == project_id)
    if position is not None:
        statement = statement.where(
            _after_position(created_at_key, Repository.id, position)
        )
    rows = list(
        session.scalars(
            statement.order_by(created_at_key.desc(), Repository.id.desc()).limit(
                page.limit + 1
            )
        )
    )
    has_more = len(rows) > page.limit
    rows = rows[: page.limit]
    items = [_repository_item(row) for row in rows]
    next_cursor = None
    if has_more and rows:
        last = rows[-1]
        next_cursor = encode_cursor(
            page,
            organisation_id=organisation_id,
            resource=resource,
            filters=filters,
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    return {"items": items, "nextCursor": next_cursor}


def get_repository(
    session: Session, *, organisation_id: str, repository_id: str
) -> dict[str, object] | None:
    row = session.scalar(
        select(Repository).where(
            Repository.organisation_id == organisation_id,
            Repository.id == repository_id,
            repository_is_visible(),
        )
    )
    return _repository_item(row) if row is not None else None


def list_scans(
    session: Session,
    *,
    organisation_id: str,
    page: PageRequest,
    project_id: str | None = None,
    repository_id: str | None = None,
    finding_id: str | None = None,
    state: str | None = None,
) -> dict[str, object]:
    _validate_optional_uuid(project_id)
    _validate_optional_uuid(repository_id)
    _validate_optional_uuid(finding_id)
    if state is not None and (type(state) is not str or state not in _SCAN_STATES):
        raise _invalid_query()
    filters: dict[str, object] = {
        "projectId": project_id,
        "repositoryId": repository_id,
        "findingId": finding_id,
        "state": state,
    }
    resource = "scans"
    position = decode_cursor(
        page,
        organisation_id=organisation_id,
        resource=resource,
        filters=filters,
    )
    created_at_key = timestamp_order_key(session, Scan.created_at)
    if project_id is not None and not _exists_project(
        session, organisation_id=organisation_id, project_id=project_id
    ):
        raise _not_found()
    if repository_id is not None and not _exists_repository(
        session, organisation_id=organisation_id, repository_id=repository_id
    ):
        raise _not_found()
    if finding_id is not None and not _exists_finding(
        session, organisation_id=organisation_id, finding_id=finding_id
    ):
        raise _not_found()

    statement = (
        select(
            Scan,
            IssuedScanRun.id,
            IssuedScanRun.repository_id,
            Repository.id,
            Project.id,
        )
        .outerjoin(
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
        .outerjoin(
            Project,
            and_(
                Project.organisation_id == Repository.organisation_id,
                Project.id == Repository.project_id,
            ),
        )
        .where(Scan.organisation_id == organisation_id, repository_is_visible())
    )
    if project_id is not None:
        statement = statement.where(
            IssuedScanRun.repository_id.in_(
                select(Repository.id).where(
                    Repository.organisation_id == organisation_id,
                    Repository.project_id == project_id,
                )
            )
        )
    if repository_id is not None:
        statement = statement.where(IssuedScanRun.repository_id == repository_id)
    if finding_id is not None:
        linked_scan_ids = (
            select(FindingObservation.scan_id)
            .join(
                Observation,
                and_(
                    Observation.organisation_id == FindingObservation.organisation_id,
                    Observation.scan_id == FindingObservation.scan_id,
                    Observation.id == FindingObservation.observation_id,
                ),
            )
            .where(
                FindingObservation.organisation_id == organisation_id,
                FindingObservation.finding_id == finding_id,
                Observation.organisation_id == organisation_id,
            )
        )
        statement = statement.where(Scan.id.in_(linked_scan_ids))
    if state is not None:
        statement = statement.where(Scan.status == state)
    if position is not None:
        statement = statement.where(_after_position(created_at_key, Scan.id, position))
    rows = list(
        session.execute(
            statement.order_by(created_at_key.desc(), Scan.id.desc()).limit(
                page.limit + 1
            )
        )
    )
    has_more = len(rows) > page.limit
    rows = rows[: page.limit]
    items: list[dict[str, object]] = []
    for scan, run_id, run_repository_id, repository_value, project_value in rows:
        if scan.issued_run_id is not None and run_id is None:
            raise _integrity_error()
        if run_repository_id is not None and repository_value is None:
            raise _integrity_error()
        if repository_value is not None and project_value is None:
            raise _integrity_error()
        items.append(
            _scan_item(
                scan,
                repository_id=repository_value,
                project_id=project_value,
            )
        )
    next_cursor = None
    if has_more and rows:
        last_scan = rows[-1][0]
        next_cursor = encode_cursor(
            page,
            organisation_id=organisation_id,
            resource=resource,
            filters=filters,
            sort_value=utc_text(last_scan.created_at),
            item_id=last_scan.id,
        )
    return {"items": items, "nextCursor": next_cursor}


def _project_item(row: Project) -> dict[str, object]:
    return {
        "projectId": row.id,
        "organisationId": row.organisation_id,
        "slug": row.slug,
        "name": row.name,
        "createdAt": utc_text(row.created_at),
    }


def _repository_item(row: Repository) -> dict[str, object]:
    return {
        "repositoryId": row.id,
        "organisationId": row.organisation_id,
        "projectId": row.project_id,
        "displayUri": safe_uri(row.display_uri),
        "createdAt": utc_text(row.created_at),
    }


def _scan_item(
    row: Scan, *, repository_id: str | None, project_id: str | None
) -> dict[str, object]:
    return {
        "scanId": row.id,
        "organisationId": row.organisation_id,
        "projectId": project_id,
        "repositoryId": repository_id,
        "state": row.status,
        "stage": row.error_stage,
        "createdAt": utc_text(row.created_at),
        "startedAt": utc_text(row.started_at) if row.started_at is not None else None,
        "completedAt": (
            utc_text(row.completed_at) if row.completed_at is not None else None
        ),
        "sourceKind": row.source_kind,
        "scannerVersion": row.scanner_version,
        "reportDigest": row.report_digest,
        "evidenceId": row.evidence_id,
    }


def _after_position(
    created_at_column: Any, id_column: Any, position: tuple[str, str]
) -> Any:
    sort_value, item_id = position
    cursor_time = datetime.fromisoformat(sort_value[:-1] + "+00:00")
    return or_(
        created_at_column < cursor_time,
        and_(created_at_column == cursor_time, id_column < item_id),
    )


def _validate_optional_uuid(value: str | None) -> None:
    if value is None:
        return
    if type(value) is not str:
        raise _invalid_query()
    try:
        if str(UUID(value)) != value:
            raise ValueError
    except ValueError, AttributeError:
        raise _invalid_query() from None


def _exists_project(session: Session, *, organisation_id: str, project_id: str) -> bool:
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


def _exists_repository(
    session: Session, *, organisation_id: str, repository_id: str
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


def _exists_finding(session: Session, *, organisation_id: str, finding_id: str) -> bool:
    return (
        session.scalar(
            select(Finding.id).where(
                Finding.organisation_id == organisation_id,
                Finding.id == finding_id,
            )
        )
        is not None
    )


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
