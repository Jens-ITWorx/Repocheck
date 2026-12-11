"""Explicit SLA policy mutations and bounded verified action-queue reads.

The caller owns the transaction. Reads never create configuration, evaluations,
exceptions or lifecycle events. Cursors are pagination positions, not authority.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import cast

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
)
from repocheck_api.browse.visibility import project_is_visible
from repocheck_api.models import (
    AuditEvent,
    Finding,
    Organisation,
    Project,
    ProjectSlaPolicyActivation,
    ProjectSlaPolicySelection,
    ProjectSlaPolicyVersion,
    Repository,
    new_id,
)
from repocheck_api.risk.core import RiskContextV1, RiskIntegrityError
from repocheck_api.risk.service import (
    RiskNotEvaluatedError,
    _build_input,
    _load_context,
    get_finding_risk,
)
from repocheck_api.sla.core import (
    BANDS,
    QUEUE_RISK_BANDS,
    QUEUE_STATUSES,
    SlaError,
    SlaPolicyDefinition,
    _text,
    _time,
    _uuid,
    project_deadline,
)

MAX_CANDIDATES = 1000
CURSOR_MAX_AGE = timedelta(hours=24)


def _safe[**P, T](function: Callable[P, T]) -> Callable[P, T]:
    @wraps(function)
    def guarded(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return function(*args, **kwargs)
        except SlaError:
            raise
        except BrowseError:
            raise SlaError("SLA_INVALID_QUERY") from None
        except Exception:
            raise SlaError("SLA_INTEGRITY_ERROR") from None

    return guarded


def _now(now: datetime | None) -> datetime:
    return _time(datetime.now(UTC) if now is None else now, code="SLA_INVALID_QUERY")


def _project(
    session: Session, org: str, project_id: str, *, lock: bool = False
) -> Project:
    query = select(Project).where(
        Project.organisation_id == org, Project.id == project_id
    )
    if lock:
        query = query.with_for_update()
    row = session.scalar(query.execution_options(populate_existing=True))
    if row is None:
        raise SlaError("SLA_NOT_FOUND")
    _uuid(row.id, code="SLA_INTEGRITY_ERROR")
    return row


def _lock(session: Session, org: str, project_id: str) -> Project:
    organisation = session.scalar(
        select(Organisation)
        .where(Organisation.id == org)
        .with_for_update(key_share=True)
    )
    if organisation is None:
        raise SlaError("SLA_NOT_FOUND")
    return _project(session, org, project_id, lock=True)


def _read_lock(session: Session, org: str) -> None:
    # READ COMMITTED otherwise permits selection and verification to straddle
    # an ordinary writer commit. Readers coexist under FOR SHARE; every tenant
    # writer uses NO KEY UPDATE. Avoid project/Finding row locks on read paths.
    organisation = session.scalar(
        select(Organisation).where(Organisation.id == org).with_for_update(read=True)
    )
    if organisation is None:
        raise SlaError("SLA_NOT_FOUND")


def _actor(actor_type: str, actor_id: str, request_id: str | None) -> None:
    if actor_type != "user":
        raise SlaError()
    _uuid(actor_id)
    if request_id is not None and (
        type(request_id) is not str
        or not 1 <= len(request_id) <= 120
        or not request_id.isprintable()
    ):
        raise SlaError()


def _version(
    row: ProjectSlaPolicyVersion, *, org: str, project_id: str
) -> SlaPolicyDefinition:
    try:
        _uuid(row.id, code="SLA_INTEGRITY_ERROR")
        _uuid(row.created_by_actor_id, code="SLA_INTEGRITY_ERROR")
        definition = SlaPolicyDefinition.from_dict(row.definition)
        if (
            row.organisation_id != org
            or row.project_id != project_id
            or row.created_by_actor_type != "user"
            or row.version != definition.version
            or row.content_digest != definition.content_digest
        ):
            raise SlaError("SLA_INTEGRITY_ERROR")
        _time(row.created_at, stored=True)
        return definition
    except SlaError:
        raise SlaError("SLA_INTEGRITY_ERROR") from None


def _selection(
    session: Session,
    org: str,
    project_id: str,
) -> tuple[
    ProjectSlaPolicySelection | None,
    ProjectSlaPolicyActivation | None,
    ProjectSlaPolicyVersion | None,
    SlaPolicyDefinition | None,
]:
    selection = session.get(
        ProjectSlaPolicySelection, (org, project_id), populate_existing=True
    )
    maximum = session.scalar(
        select(func.max(ProjectSlaPolicyActivation.sequence)).where(
            ProjectSlaPolicyActivation.organisation_id == org,
            ProjectSlaPolicyActivation.project_id == project_id,
        )
    )
    if selection is None:
        if maximum is not None:
            raise SlaError("SLA_INTEGRITY_ERROR")
        return None, None, None, None
    if (
        selection.organisation_id != org
        or selection.project_id != project_id
        or type(selection.sequence) is not int
        or selection.sequence < 1
        or selection.sequence != maximum
    ):
        raise SlaError("SLA_INTEGRITY_ERROR")
    _uuid(selection.activation_id, code="SLA_INTEGRITY_ERROR")
    activation = session.scalar(
        select(ProjectSlaPolicyActivation)
        .where(
            ProjectSlaPolicyActivation.organisation_id == org,
            ProjectSlaPolicyActivation.project_id == project_id,
            ProjectSlaPolicyActivation.id == selection.activation_id,
            ProjectSlaPolicyActivation.sequence == selection.sequence,
        )
        .execution_options(populate_existing=True)
    )
    if activation is None or activation.actor_type != "user":
        raise SlaError("SLA_INTEGRITY_ERROR")
    _uuid(activation.actor_id, code="SLA_INTEGRITY_ERROR")
    _uuid(activation.audit_event_id, code="SLA_INTEGRITY_ERROR")
    instant = _time(activation.activated_at, stored=True)
    if activation.action not in ("activate", "deactivate"):
        raise SlaError("SLA_INTEGRITY_ERROR")
    audit = session.get(AuditEvent, activation.audit_event_id, populate_existing=True)
    expected_audit = {
        "schemaVersion": "sla-selection-audit-v1",
        "activationId": activation.id,
        "sequence": activation.sequence,
        "policyVersionId": activation.policy_version_id,
        "contentDigest": activation.content_digest,
    }
    if (
        audit is None
        or audit.organisation_id != org
        or audit.actor_type != activation.actor_type
        or audit.actor_id != activation.actor_id
        or audit.target_type != "project"
        or audit.target_id != project_id
        or audit.action != "project.sla_policy." + activation.action
        or type(audit.payload) is not dict
        or type(audit.payload.get("sequence")) is not int
        or audit.payload != expected_audit
        or _time(audit.occurred_at, stored=True) != instant
    ):
        raise SlaError("SLA_INTEGRITY_ERROR")
    if activation.action == "deactivate":
        if (
            activation.policy_version_id is not None
            or activation.content_digest is not None
        ):
            raise SlaError("SLA_INTEGRITY_ERROR")
        return selection, activation, None, None
    version = session.scalar(
        select(ProjectSlaPolicyVersion)
        .where(
            ProjectSlaPolicyVersion.organisation_id == org,
            ProjectSlaPolicyVersion.project_id == project_id,
            ProjectSlaPolicyVersion.id == activation.policy_version_id,
            ProjectSlaPolicyVersion.content_digest == activation.content_digest,
        )
        .execution_options(populate_existing=True)
    )
    if version is None:
        raise SlaError("SLA_INTEGRITY_ERROR")
    definition = _version(version, org=org, project_id=project_id)
    if _time(version.created_at, stored=True) > instant:
        raise SlaError("SLA_INTEGRITY_ERROR")
    return selection, activation, version, definition


def _policy_dto(
    project_id: str,
    activation: ProjectSlaPolicyActivation | None,
    version: ProjectSlaPolicyVersion | None,
    definition: SlaPolicyDefinition | None,
) -> dict[str, object]:
    policy = (
        None
        if version is None or definition is None
        else {
            "versionId": version.id,
            "version": definition.version,
            "contentDigest": version.content_digest,
            "criticality": definition.criticality,
            "bandDays": dict(definition.band_days),
        }
    )
    return {
        "schemaVersion": "project-sla-policy-v1",
        "projectId": project_id,
        "status": "not_configured" if policy is None else "active",
        "policy": policy,
        "activatedAt": _text(activation.activated_at)
        if policy is not None and activation is not None
        else None,
    }


def _change(
    session: Session,
    *,
    org: str,
    project_id: str,
    selection: ProjectSlaPolicySelection | None,
    previous: ProjectSlaPolicyActivation | None,
    version: ProjectSlaPolicyVersion | None,
    actor_type: str,
    actor_id: str,
    request_id: str | None,
    now: datetime,
) -> ProjectSlaPolicyActivation:
    if previous is not None and now < _time(previous.activated_at, stored=True):
        raise SlaError()
    sequence = 1 if selection is None else selection.sequence + 1
    if sequence > 2**31 - 1:
        raise SlaError("SLA_INTEGRITY_ERROR")
    activation_id = new_id()
    audit_id = new_id()
    action = "activate" if version is not None else "deactivate"
    session.add(
        AuditEvent(
            id=audit_id,
            organisation_id=org,
            actor_type=actor_type,
            actor_id=actor_id,
            action="project.sla_policy." + action,
            target_type="project",
            target_id=project_id,
            request_id=request_id,
            occurred_at=now,
            payload={
                "schemaVersion": "sla-selection-audit-v1",
                "activationId": activation_id,
                "sequence": sequence,
                "policyVersionId": version.id if version is not None else None,
                "contentDigest": version.content_digest
                if version is not None
                else None,
            },
        )
    )
    session.flush()
    activation = ProjectSlaPolicyActivation(
        id=activation_id,
        organisation_id=org,
        project_id=project_id,
        sequence=sequence,
        policy_version_id=version.id if version is not None else None,
        content_digest=version.content_digest if version is not None else None,
        action=action,
        actor_type=actor_type,
        actor_id=actor_id,
        audit_event_id=audit_id,
        activated_at=now,
    )
    session.add(activation)
    session.flush()
    if selection is None:
        session.add(
            ProjectSlaPolicySelection(
                organisation_id=org,
                project_id=project_id,
                activation_id=activation.id,
                sequence=sequence,
            )
        )
    else:
        selection.activation_id = activation.id
        selection.sequence = sequence
    session.flush()
    return activation


@_safe
def configure_project_sla(
    session: Session,
    *,
    organisation_id: str,
    project_id: str,
    definition: SlaPolicyDefinition,
    actor_type: str,
    actor_id: str,
    request_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    org, project = _uuid(organisation_id), _uuid(project_id)
    _actor(actor_type, actor_id, request_id)
    if type(definition) is not SlaPolicyDefinition:
        raise SlaError()
    definition = SlaPolicyDefinition.from_dict(definition.as_dict())
    _lock(session, org, project)
    instant = _now(now)  # Sample after tenant/project locks.
    selection, previous, current, _ = _selection(session, org, project)
    retained = session.scalar(
        select(ProjectSlaPolicyVersion)
        .where(
            ProjectSlaPolicyVersion.organisation_id == org,
            ProjectSlaPolicyVersion.project_id == project,
            ProjectSlaPolicyVersion.version == definition.version,
        )
        .execution_options(populate_existing=True)
    )
    if retained is not None:
        existing = _version(retained, org=org, project_id=project)
        if existing.as_dict() != definition.as_dict():
            raise SlaError("SLA_CONFLICT")
        if current is not None and current.id == retained.id:
            return _policy_dto(project, previous, retained, definition)
    with session.begin_nested():
        if retained is None:
            retained = ProjectSlaPolicyVersion(
                id=new_id(),
                organisation_id=org,
                project_id=project,
                version=definition.version,
                definition=definition.as_dict(),
                content_digest=definition.content_digest,
                created_by_actor_type=actor_type,
                created_by_actor_id=actor_id,
                created_at=instant,
            )
            session.add(retained)
            session.flush()
        if _time(retained.created_at, stored=True) > instant:
            raise SlaError()
        activation = _change(
            session,
            org=org,
            project_id=project,
            selection=selection,
            previous=previous,
            version=retained,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=request_id,
            now=instant,
        )
        return _policy_dto(project, activation, retained, definition)


@_safe
def deactivate_project_sla(
    session: Session,
    *,
    organisation_id: str,
    project_id: str,
    actor_type: str,
    actor_id: str,
    request_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    org, project = _uuid(organisation_id), _uuid(project_id)
    _actor(actor_type, actor_id, request_id)
    _lock(session, org, project)
    instant = _now(now)
    selection, previous, current, _ = _selection(session, org, project)
    if current is None:
        return _policy_dto(project, previous, None, None)
    with session.begin_nested():
        activation = _change(
            session,
            org=org,
            project_id=project,
            selection=selection,
            previous=previous,
            version=None,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=request_id,
            now=instant,
        )
        return _policy_dto(project, activation, None, None)


@_safe
def get_project_sla(
    session: Session,
    *,
    organisation_id: str,
    project_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    org, project = _uuid(organisation_id), _uuid(project_id)
    _read_lock(session, org)
    _now(now)
    _project(session, org, project)
    _, activation, version, definition = _selection(session, org, project)
    return _policy_dto(project, activation, version, definition)


@_safe
def get_project_sla_version(
    session: Session, *, organisation_id: str, project_id: str, version_id: str
) -> dict[str, object]:
    org, project, identifier = (
        _uuid(organisation_id),
        _uuid(project_id),
        _uuid(version_id),
    )
    _project(session, org, project)
    row = session.scalar(
        select(ProjectSlaPolicyVersion).where(
            ProjectSlaPolicyVersion.organisation_id == org,
            ProjectSlaPolicyVersion.project_id == project,
            ProjectSlaPolicyVersion.id == identifier,
        )
    )
    if row is None:
        raise SlaError("SLA_NOT_FOUND")
    definition = _version(row, org=org, project_id=project)
    return {
        "schemaVersion": "project-sla-policy-version-v1",
        "organisationId": org,
        "projectId": project,
        "policy": {
            "versionId": row.id,
            "version": definition.version,
            "contentDigest": row.content_digest,
            "criticality": definition.criticality,
            "bandDays": dict(definition.band_days),
        },
    }


def _risk(session: Session, org: str, finding: Finding) -> dict[str, object]:
    try:
        # Unknown evaluation does not authorize corrupt retained Finding facts
        # or missing versioned context references. These checks never write.
        _build_input(finding, context=RiskContextV1(), model_activation_sequence=0)
        result = get_finding_risk(session, organisation_id=org, finding_id=finding.id)
    except RiskNotEvaluatedError:
        organisation = session.get(Organisation, org)
        if organisation is None:
            raise SlaError("SLA_INTEGRITY_ERROR") from None
        try:
            _load_context(
                session, organisation=organisation, finding_id=finding.id, lock=False
            )
        except RiskIntegrityError:
            raise SlaError("SLA_INTEGRITY_ERROR") from None
        return {
            "status": "not_evaluated",
            "evaluationId": None,
            "band": None,
            "score": None,
        }
    except RiskIntegrityError:
        raise SlaError("SLA_INTEGRITY_ERROR") from None
    if result is None or result["band"] not in BANDS:
        raise SlaError("SLA_INTEGRITY_ERROR")
    return {
        "status": "evaluated",
        "evaluationId": result["evaluationId"],
        "band": result["band"],
        "score": result["score"],
    }


def _finding_dto(
    session: Session,
    *,
    org: str,
    finding: Finding,
    repository: Repository | None,
    project: Project | None,
    assessed: datetime,
    policy_cache: dict[
        str, tuple[ProjectSlaPolicyVersion | None, SlaPolicyDefinition | None]
    ],
) -> dict[str, object]:
    _uuid(finding.id, code="SLA_INTEGRITY_ERROR")
    if finding.organisation_id != org:
        raise SlaError("SLA_INTEGRITY_ERROR")
    if finding.repository_id is not None:
        if (
            repository is None
            or repository.id != finding.repository_id
            or repository.organisation_id != org
            or project is None
            or project.id != repository.project_id
            or project.organisation_id != org
        ):
            raise SlaError("SLA_INTEGRITY_ERROR")
    elif repository is not None or project is not None:
        raise SlaError("SLA_INTEGRITY_ERROR")
    project_id = project.id if project is not None else None
    version = None
    definition = None
    if project_id is not None:
        _uuid(project_id, code="SLA_INTEGRITY_ERROR")
        if project_id not in policy_cache:
            _, _, version, definition = _selection(session, org, project_id)
            policy_cache[project_id] = version, definition
        version, definition = policy_cache[project_id]
    risk = _risk(session, org, finding)
    first_seen = _time(finding.first_seen_at, stored=True)
    age, deadline, status = project_deadline(
        first_seen_at=first_seen,
        assessed_at=assessed,
        operational_state=finding.operational_state,
        scoped=project_id is not None,
        policy=definition,
        risk_band=cast(str | None, risk["band"]),
    )
    return {
        "schemaVersion": "finding-sla-v1",
        "findingId": finding.id,
        "projectId": project_id,
        "assessedAt": _text(assessed),
        "firstSeenAt": _text(first_seen),
        "ageSeconds": age,
        "operationalState": finding.operational_state,
        "risk": risk,
        "policy": None
        if version is None or definition is None
        else {
            "versionId": version.id,
            "version": definition.version,
            "contentDigest": version.content_digest,
            "criticality": definition.criticality,
        },
        "deadlineAt": None if deadline is None else _text(deadline),
        "status": status,
    }


def _finding_query(org: str):
    return (
        select(Finding, Repository, Project)
        .outerjoin(
            Repository,
            and_(
                Repository.organisation_id == org,
                Repository.id == Finding.repository_id,
            ),
        )
        .outerjoin(
            Project,
            and_(Project.organisation_id == org, Project.id == Repository.project_id),
        )
        .where(
            Finding.organisation_id == org,
            project_is_visible(),
        )
    )


@_safe
def get_finding_sla(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    org, selected = _uuid(organisation_id), _uuid(finding_id)
    _read_lock(session, org)
    instant = _now(now)
    row = session.execute(
        _finding_query(org).where(Finding.id == selected)
    ).one_or_none()
    if row is None:
        raise SlaError("SLA_NOT_FOUND")
    finding, repository, project = row
    return _finding_dto(
        session,
        org=org,
        finding=finding,
        repository=repository,
        project=project,
        assessed=instant,
        policy_cache={},
    )


def _cursor_time(page: PageRequest, now: datetime) -> datetime:
    if page.cursor is None:
        return now
    # This preliminary bounded extraction is untrusted. decode_cursor below
    # verifies the whole canonical envelope and exact tenant/filter/limit binding.
    try:
        raw = page.cursor.split(".")[0].encode("ascii")
        payload = base64.b64decode(
            raw + b"=" * ((4 - len(raw) % 4) % 4), altchars=b"-_", validate=True
        )
        data = json.loads(payload)
        value = data["filters"]["assessedAt"]
        if type(value) is not str or len(value) > 32:
            raise SlaError()
        assessed = _time(datetime.fromisoformat(value), code="SLA_INVALID_QUERY")
        if (
            _text(assessed) != value
            or assessed > now
            or now - assessed > CURSOR_MAX_AGE
        ):
            raise SlaError()
        return assessed
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        binascii.Error,
        UnicodeError,
        RecursionError,
    ):
        raise SlaError() from None


@_safe
def list_action_queue(
    session: Session,
    *,
    organisation_id: str,
    page: PageRequest,
    project_id: str | None = None,
    status: str | None = None,
    risk_band: str | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    org = _uuid(organisation_id)
    if type(page) is not PageRequest:
        raise SlaError()
    page.__post_init__()
    project_id = None if project_id is None else _uuid(project_id)
    if status is not None and (type(status) is not str or status not in QUEUE_STATUSES):
        raise SlaError()
    if risk_band is not None and (
        type(risk_band) is not str or risk_band not in QUEUE_RISK_BANDS
    ):
        raise SlaError()
    _read_lock(session, org)
    instant = _now(now)
    assessed = _cursor_time(page, instant)
    filters: dict[str, object] = {
        "projectId": project_id,
        "status": status,
        "assessedAt": _text(assessed),
    }
    if risk_band is not None:
        filters["riskBand"] = risk_band
    position = decode_cursor(
        page, organisation_id=org, resource="action-queue", filters=filters
    )
    if project_id is not None:
        _project(session, org, project_id)
    first_seen = timestamp_order_key(session, Finding.first_seen_at)
    query = _finding_query(org).where(Finding.operational_state == "active")
    if project_id is not None:
        query = query.where(Repository.project_id == project_id)
    if position is not None:
        timestamp = _time(datetime.fromisoformat(position[0]), code="SLA_INVALID_QUERY")
        query = query.where(
            or_(
                first_seen > timestamp,
                and_(first_seen == timestamp, Finding.id > position[1]),
            )
        )
    candidates = session.execute(
        query.order_by(first_seen, Finding.id).limit(MAX_CANDIDATES)
    ).all()
    items: list[dict[str, object]] = []
    cache: dict[
        str, tuple[ProjectSlaPolicyVersion | None, SlaPolicyDefinition | None]
    ] = {}
    last = None
    processed = 0
    for finding, repository, project in candidates:
        result = _finding_dto(
            session,
            org=org,
            finding=finding,
            repository=repository,
            project=project,
            assessed=assessed,
            policy_cache=cache,
        )
        last = finding
        processed += 1
        risk = cast(dict[str, object], result["risk"])
        if (status is None or result["status"] == status) and (
            risk_band is None or (risk["band"] or "not_evaluated") == risk_band
        ):
            items.append(result)
            if len(items) == page.limit:
                break
    next_cursor = None
    if last is not None and (
        processed < len(candidates) or len(candidates) == MAX_CANDIDATES
    ):
        next_cursor = encode_cursor(
            page,
            organisation_id=org,
            resource="action-queue",
            filters=filters,
            sort_value=_text(last.first_seen_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "action-queue-v1",
        "assessedAt": _text(assessed),
        "items": items,
        "nextCursor": next_cursor,
    }


@_safe
def assess_active_findings(
    session: Session,
    *,
    organisation_id: str,
    assessed_at: datetime,
    project_id: str | None = None,
    maximum: int = MAX_CANDIDATES,
) -> list[dict[str, object]] | None:
    """Project every active Finding's SLA with the action queue's exact rules.

    Returns None when more than ``maximum`` active Findings exist, so an
    aggregate reports itself incomplete instead of silently truncating.
    """
    org = _uuid(organisation_id)
    selected = None if project_id is None else _uuid(project_id)
    if type(maximum) is not int or not 1 <= maximum <= MAX_CANDIDATES:
        raise SlaError()
    _read_lock(session, org)
    assessed = _now(assessed_at)
    if selected is not None:
        _project(session, org, selected)
    query = _finding_query(org).where(Finding.operational_state == "active")
    if selected is not None:
        query = query.where(Repository.project_id == selected)
    rows = session.execute(query.order_by(Finding.id).limit(maximum + 1)).all()
    if len(rows) > maximum:
        return None
    cache: dict[
        str, tuple[ProjectSlaPolicyVersion | None, SlaPolicyDefinition | None]
    ] = {}
    return [
        _finding_dto(
            session,
            org=org,
            finding=finding,
            repository=repository,
            project=project,
            assessed=assessed,
            policy_cache=cache,
        )
        for finding, repository, project in rows
    ]


__all__ = [
    "assess_active_findings",
    "configure_project_sla",
    "deactivate_project_sla",
    "get_project_sla",
    "get_finding_sla",
    "list_action_queue",
]
