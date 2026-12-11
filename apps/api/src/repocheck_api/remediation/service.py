"""Remediation attempts for one repository Finding, verified by scan evidence (T03).

A person plans an attempt and names the exact fix commit. Whether the attempt
worked is never a person's statement: ``verify_remediation`` looks for a
retained assessment that

1. belongs to the Finding's repository and the scan profile of the assessment
   that last observed the Finding (any branch),
2. was produced by an issued run at exactly the submitted commit,
3. was observed after that baseline assessment, and
4. is authoritative (coverage complete) for the Finding's type,

and then decides ``verified`` (the Finding is absent) or ``failed`` (still
present). Anything less is ``inconclusive`` and changes nothing. Pull request
links and descriptions are context only. Verification never changes the
Finding, its lifecycle, work, exceptions or Risk.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from sqlalchemy import and_, or_, select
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
    FindingEvent,
    FindingObservation,
    FindingRemediation,
    FindingRemediationEvent,
    FindingRemediationVerification,
    FindingScanAssessment,
    FindingScope,
    IssuedScanRun,
    OrganisationMembership,
    RepositoryRevision,
    User,
    new_id,
)

REMEDIATION_ROLES = frozenset(
    {"developer", "project_owner", "security_analyst", "administrator"}
)
LIST_LIMIT = 20
TEXT_LIMIT = 2000
NOTE_LIMIT = 500
FIX_VERSIONS_LIMIT = 20
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_PULL_REQUEST = re.compile(r"https://[^\s/]+/\S{1,480}\Z")
_OPEN = frozenset({"planned", "verification_pending"})


class RemediationError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def _utc(value: datetime) -> datetime:
    # SQLite returns naive values for timezone-aware columns; they are UTC.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    return _utc(value).isoformat() if value is not None else None


def _require_role(actor_type: str, actor_role: str | None) -> None:
    if actor_type != "user" or actor_role not in REMEDIATION_ROLES:
        raise RemediationError(403, "REMEDIATION_ACCESS_DENIED")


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
        raise RemediationError(
            exc.status_code,
            "REMEDIATION_NOT_FOUND"
            if exc.status_code == 404
            else "REMEDIATION_ACCESS_DENIED",
        ) from None
    if not permissions[permission]:
        raise RemediationError(403, "REMEDIATION_ACCESS_DENIED")


def _org_lock(session, organisation_id):
    try:
        lock_organisation(session, organisation_id)
    except AccessError as exc:
        raise RemediationError(
            exc.status_code,
            "REMEDIATION_NOT_FOUND"
            if exc.status_code == 404
            else "REMEDIATION_ACCESS_DENIED",
        ) from None


def _text(value: str | None, *, limit: int, required: bool) -> str | None:
    if value is None:
        if required:
            raise RemediationError(400, "REMEDIATION_INVALID_REQUEST")
        return None
    stripped = value.strip()
    if not 1 <= len(stripped) <= limit:
        raise RemediationError(400, "REMEDIATION_INVALID_REQUEST")
    return stripped


def _person(session: Session, organisation_id: str, user_id: str) -> dict[str, object]:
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


def _finding(
    session: Session, organisation_id: str, finding_id: str, *, lock: bool = False
) -> Finding:
    statement = select(Finding).where(
        Finding.organisation_id == organisation_id, Finding.id == finding_id
    )
    if lock:
        statement = statement.with_for_update().execution_options(
            populate_existing=True
        )
    finding = session.scalar(statement)
    if finding is None:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND")
    return finding


def _locked(
    session: Session, organisation_id: str, remediation_id: str, expected_version: int
) -> FindingRemediation:
    remediation = session.scalar(
        select(FindingRemediation)
        .where(
            FindingRemediation.organisation_id == organisation_id,
            FindingRemediation.id == remediation_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if remediation is None:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND")
    if remediation.version != expected_version:
        raise RemediationError(409, "REMEDIATION_VERSION_CONFLICT")
    return remediation


def _record(
    session: Session,
    remediation: FindingRemediation,
    *,
    kind: str,
    action: str,
    actor_id: str,
    note: str | None,
    request_id: str,
    now: datetime,
    extra: dict[str, object] | None = None,
) -> None:
    audit = AuditEvent(
        id=new_id(),
        organisation_id=remediation.organisation_id,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        target_type="finding_remediation",
        target_id=remediation.id,
        request_id=request_id,
        # Free text (strategy, notes) stays out of the audit row.
        payload={
            "findingId": remediation.finding_id,
            "status": remediation.status,
            "version": remediation.version,
            "fixRevision": remediation.fix_revision,
            "notePresent": note is not None,
            **(extra or {}),
        },
        occurred_at=now,
    )
    session.add(audit)
    session.flush()
    session.add(
        FindingRemediationEvent(
            id=new_id(),
            organisation_id=remediation.organisation_id,
            remediation_id=remediation.id,
            sequence=remediation.version,
            kind=kind,
            actor_id=actor_id,
            audit_event_id=audit.id,
            note=note,
            occurred_at=now,
        )
    )
    session.flush()


def _first_regression_after(
    session: Session, remediation: FindingRemediation, sequence: int
) -> dict[str, str | None] | None:
    row = session.execute(
        select(FindingEvent.id, FindingScanAssessment.scan_id)
        .outerjoin(
            FindingScanAssessment,
            (FindingScanAssessment.organisation_id == FindingEvent.organisation_id)
            & (FindingScanAssessment.id == FindingEvent.assessment_id),
        )
        .where(
            FindingEvent.organisation_id == remediation.organisation_id,
            FindingEvent.finding_id == remediation.finding_id,
            FindingEvent.event_kind == "regressed",
            FindingEvent.sequence > sequence,
        )
        .order_by(FindingEvent.sequence)
        .limit(1)
    ).one_or_none()
    if row is None:
        return None
    event_id, scan_id = row
    return {"eventId": event_id, "scanId": scan_id}


def _dto(session: Session, remediation: FindingRemediation) -> dict[str, object]:
    org = remediation.organisation_id
    baseline_scan_id = session.scalar(
        select(FindingScanAssessment.scan_id)
        .join(
            FindingObservation,
            (
                FindingObservation.organisation_id
                == FindingScanAssessment.organisation_id
            )
            & (FindingObservation.assessment_id == FindingScanAssessment.id)
            & (FindingObservation.scan_id == FindingScanAssessment.scan_id),
        )
        .where(
            FindingScanAssessment.organisation_id == org,
            FindingScanAssessment.id == remediation.baseline_assessment_id,
            FindingObservation.finding_id == remediation.finding_id,
        )
        .limit(1)
    )
    verifications = session.scalars(
        select(FindingRemediationVerification)
        .where(
            FindingRemediationVerification.organisation_id == org,
            FindingRemediationVerification.remediation_id == remediation.id,
        )
        .order_by(FindingRemediationVerification.sequence)
    ).all()
    events = session.scalars(
        select(FindingRemediationEvent)
        .where(
            FindingRemediationEvent.organisation_id == org,
            FindingRemediationEvent.remediation_id == remediation.id,
        )
        .order_by(FindingRemediationEvent.sequence)
    ).all()
    regression_event = None
    if remediation.status == "verified" and verifications:
        sequence = verifications[-1].evidence.get("findingEventSequence")
        if type(sequence) is int and sequence >= 0:
            regression_event = _first_regression_after(session, remediation, sequence)
    return {
        "remediationId": remediation.id,
        "findingId": remediation.finding_id,
        "status": remediation.status,
        "strategy": remediation.strategy,
        "fixVersions": list(remediation.fix_versions),
        "baselineAssessmentId": remediation.baseline_assessment_id,
        "baselineScanId": baseline_scan_id,
        "baselineObservedAt": _iso(remediation.baseline_observed_at),
        "fixRevision": remediation.fix_revision,
        "pullRequestUrl": remediation.pull_request_url,
        "createdBy": _person(session, org, remediation.created_by_user_id),
        "createdAt": _iso(remediation.created_at),
        "closedAt": _iso(remediation.closed_at),
        "version": remediation.version,
        "regressedSinceVerification": regression_event is not None,
        "regressionEvent": regression_event,
        "verifications": [
            {
                "sequence": item.sequence,
                "result": item.result,
                "reason": item.reason,
                "fixRevision": item.fix_revision,
                "assessmentId": item.assessment_id,
                "scanId": item.scan_id,
                "evidence": item.evidence,
                "requestedBy": item.requested_by_user_id,
                "createdAt": _iso(item.created_at),
            }
            for item in verifications
        ],
        "history": [
            {
                "sequence": event.sequence,
                "kind": event.kind,
                "actorId": event.actor_id,
                "note": event.note,
                "occurredAt": _iso(event.occurred_at),
            }
            for event in events
        ],
    }


def remediation_reference(
    session: Session, *, organisation_id: str, remediation_id: str
) -> dict[str, object]:
    finding_id = session.scalar(
        select(FindingRemediation.finding_id).where(
            FindingRemediation.organisation_id == organisation_id,
            FindingRemediation.id == remediation_id,
        )
    )
    if finding_id is None:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND")
    return {"findingId": finding_id, "remediationId": remediation_id}


def list_finding_remediations(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    before: str | None = None,
    attempt_id: str | None = None,
) -> dict[str, object]:
    finding = _finding(session, organisation_id, finding_id)
    statement = select(FindingRemediation).where(
        FindingRemediation.organisation_id == organisation_id,
        FindingRemediation.finding_id == finding_id,
    )
    if attempt_id is not None:
        statement = statement.where(FindingRemediation.id == attempt_id)
    elif before is not None:
        anchor = session.scalars(
            statement.where(FindingRemediation.id == before)
        ).one_or_none()
        if anchor is None:
            raise RemediationError(404, "REMEDIATION_NOT_FOUND")
        statement = statement.where(
            or_(
                FindingRemediation.created_at < anchor.created_at,
                and_(
                    FindingRemediation.created_at == anchor.created_at,
                    FindingRemediation.id < anchor.id,
                ),
            )
        )
    rows = session.scalars(
        statement.order_by(
            FindingRemediation.created_at.desc(), FindingRemediation.id.desc()
        ).limit(1 if attempt_id is not None else LIST_LIMIT + 1)
    ).all()
    if attempt_id is not None and not rows:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND")
    return {
        "findingId": finding_id,
        "supported": finding.lineage_kind == "repository",
        # Lets clients offer a new attempt only where the API would accept one.
        "findingState": finding.state,
        "items": [_dto(session, row) for row in rows[:LIST_LIMIT]],
        "truncated": len(rows) > LIST_LIMIT,
    }


def _baseline(
    session: Session, finding: Finding
) -> tuple[FindingScanAssessment, FindingScope] | None:
    row = session.execute(
        select(FindingScanAssessment, FindingScope)
        .join(
            FindingObservation,
            (
                FindingObservation.organisation_id
                == FindingScanAssessment.organisation_id
            )
            & (FindingObservation.assessment_id == FindingScanAssessment.id),
        )
        .join(
            FindingScope,
            (FindingScope.organisation_id == FindingScanAssessment.organisation_id)
            & (FindingScope.id == FindingScanAssessment.scope_id),
        )
        .where(
            FindingObservation.organisation_id == finding.organisation_id,
            FindingObservation.finding_id == finding.id,
            FindingScope.lineage_kind == "repository",
            FindingScope.repository_id == finding.repository_id,
            FindingScope.scan_profile_id.is_not(None),
        )
        .order_by(
            FindingScanAssessment.observed_at.desc(), FindingScanAssessment.id.desc()
        )
        .limit(1)
    ).first()
    return (row[0], row[1]) if row is not None else None


def create_remediation(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    strategy: str,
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
        "canCreateRemediation",
    )
    current = now or _now()
    text = _text(strategy, limit=TEXT_LIMIT, required=True)
    finding = _finding(session, organisation_id, finding_id, lock=True)
    if finding.lineage_kind != "repository" or finding.repository_id is None:
        raise RemediationError(409, "REMEDIATION_UNSUPPORTED_LINEAGE")
    if finding.state != "active":
        raise RemediationError(409, "REMEDIATION_NOT_ACTIVE")
    open_attempt = session.scalar(
        select(FindingRemediation.id).where(
            FindingRemediation.organisation_id == organisation_id,
            FindingRemediation.finding_id == finding_id,
            FindingRemediation.status.in_(_OPEN),
        )
    )
    if open_attempt is not None:
        raise RemediationError(409, "REMEDIATION_OPEN")
    baseline = _baseline(session, finding)
    if baseline is None:
        # Without a profile-bound observation there is nothing to compare with.
        raise RemediationError(409, "REMEDIATION_NO_BASELINE")
    assessment, scope = baseline
    fixed = finding.metadata_snapshot.get("fixedVersions")
    fix_versions = (
        [value for value in fixed if isinstance(value, str)][:FIX_VERSIONS_LIMIT]
        if isinstance(fixed, list)
        else []
    )
    remediation = FindingRemediation(
        id=new_id(),
        organisation_id=organisation_id,
        finding_id=finding_id,
        status="planned",
        strategy=text,
        fix_versions=fix_versions,
        baseline_assessment_id=assessment.id,
        baseline_observed_at=_utc(assessment.observed_at),
        baseline_scan_profile_id=scope.scan_profile_id,
        created_by_user_id=actor_id,
        created_at=current,
        version=1,
    )
    session.add(remediation)
    session.flush()
    _record(
        session,
        remediation,
        kind="created",
        action="remediation.created",
        actor_id=actor_id,
        note=None,
        request_id=request_id,
        now=current,
    )
    return _dto(session, remediation)


def submit_fix(
    session: Session,
    *,
    organisation_id: str,
    remediation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    expected_version: int,
    revision: str,
    pull_request_url: str | None,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    if not _REVISION.fullmatch(revision):
        raise RemediationError(400, "REMEDIATION_TARGET_INVALID")
    if pull_request_url is not None and not _PULL_REQUEST.fullmatch(pull_request_url):
        raise RemediationError(400, "REMEDIATION_INVALID_REQUEST")
    remediation = _locked(session, organisation_id, remediation_id, expected_version)
    _scope(
        session,
        organisation_id,
        remediation.finding_id,
        actor_type,
        actor_id,
        actor_role,
        "canRecordFix",
    )
    current = now or _now()
    if remediation.status not in _OPEN:
        raise RemediationError(409, "REMEDIATION_CLOSED")
    finding = _finding(session, organisation_id, remediation.finding_id)
    # The commit must be a verified revision of the Finding's own repository.
    target = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == organisation_id,
            RepositoryRevision.repository_id == finding.repository_id,
            RepositoryRevision.revision == revision,
        )
    )
    if target is None:
        raise RemediationError(400, "REMEDIATION_TARGET_INVALID")
    remediation.fix_revision_id = target.id
    remediation.fix_revision = target.revision
    remediation.pull_request_url = pull_request_url
    remediation.status = "verification_pending"
    remediation.version += 1
    _record(
        session,
        remediation,
        kind="fix_submitted",
        action="remediation.fix_submitted",
        actor_id=actor_id,
        note=None,
        request_id=request_id,
        now=current,
    )
    return _dto(session, remediation)


def _decide(
    session: Session, remediation: FindingRemediation, finding: Finding
) -> tuple[str, str, FindingScanAssessment | None, dict[str, object]]:
    evidence: dict[str, object] = {
        "schemaVersion": "remediation-verification-evidence-v1",
        "baselineAssessmentId": remediation.baseline_assessment_id,
        "baselineObservedAt": _iso(remediation.baseline_observed_at),
        "scanProfileId": remediation.baseline_scan_profile_id,
        "repositoryId": finding.repository_id,
        "fixRevision": remediation.fix_revision,
        "findingType": finding.finding_type,
        "findingEventSequence": finding.last_event_sequence,
    }
    rows = (
        session.execute(
            select(FindingScanAssessment)
            .join(
                FindingScope,
                (FindingScope.organisation_id == FindingScanAssessment.organisation_id)
                & (FindingScope.id == FindingScanAssessment.scope_id),
            )
            .join(
                IssuedScanRun,
                (IssuedScanRun.organisation_id == FindingScanAssessment.organisation_id)
                & (IssuedScanRun.id == FindingScanAssessment.issued_run_id),
            )
            .where(
                FindingScanAssessment.organisation_id == remediation.organisation_id,
                FindingScope.lineage_kind == "repository",
                FindingScope.repository_id == finding.repository_id,
                FindingScope.scan_profile_id == remediation.baseline_scan_profile_id,
                IssuedScanRun.repository_revision_id == remediation.fix_revision_id,
            )
            .order_by(
                FindingScanAssessment.observed_at.desc(),
                FindingScanAssessment.id.desc(),
            )
        )
        .scalars()
        .all()
    )
    evidence["candidateAssessments"] = len(rows)
    if not rows:
        return "inconclusive", "no_attributable_rescan", None, evidence
    baseline_at = _utc(remediation.baseline_observed_at)
    newer = [row for row in rows if _utc(row.observed_at) > baseline_at]
    if not newer:
        return "inconclusive", "evidence_older_than_baseline", None, evidence
    assessment = newer[0]
    evidence.update(
        {
            "assessmentId": assessment.id,
            "scanId": assessment.scan_id,
            "observedAt": _iso(assessment.observed_at),
            "provenanceDigest": assessment.provenance_digest,
            "proofDigest": assessment.proof_digest,
        }
    )
    types = assessment.coverage_snapshot.get("types")
    coverage = next(
        (
            entry
            for entry in (types if isinstance(types, list) else [])
            if isinstance(entry, dict)
            and entry.get("findingType") == finding.finding_type
        ),
        None,
    )
    evidence["coverage"] = coverage
    if coverage is None or coverage.get("authoritative") is not True:
        return "inconclusive", "coverage_incomplete", None, evidence
    still_present = session.scalar(
        select(FindingObservation.id)
        .where(
            FindingObservation.organisation_id == remediation.organisation_id,
            FindingObservation.finding_id == finding.id,
            FindingObservation.assessment_id == assessment.id,
        )
        .limit(1)
    )
    if still_present is not None:
        return "failed", "finding_still_present", assessment, evidence
    return "verified", "finding_absent_at_fix_revision", assessment, evidence


def verify_remediation(
    session: Session,
    *,
    organisation_id: str,
    remediation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    expected_version: int,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    """Record the server's decision; the caller supplies no result."""
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    remediation = _locked(session, organisation_id, remediation_id, expected_version)
    _scope(
        session,
        organisation_id,
        remediation.finding_id,
        actor_type,
        actor_id,
        actor_role,
        "canVerifyRemediation",
    )
    current = now or _now()
    if remediation.status != "verification_pending":
        raise RemediationError(409, "REMEDIATION_NOT_PENDING")
    finding = _finding(session, organisation_id, remediation.finding_id)
    result, reason, assessment, evidence = _decide(session, remediation, finding)
    sequence = (
        session.scalar(
            select(FindingRemediationVerification.sequence)
            .where(
                FindingRemediationVerification.organisation_id == organisation_id,
                FindingRemediationVerification.remediation_id == remediation.id,
            )
            .order_by(FindingRemediationVerification.sequence.desc())
            .limit(1)
        )
        or 0
    ) + 1
    session.add(
        FindingRemediationVerification(
            id=new_id(),
            organisation_id=organisation_id,
            remediation_id=remediation.id,
            sequence=sequence,
            result=result,
            reason=reason,
            fix_revision=remediation.fix_revision,
            assessment_id=assessment.id if assessment is not None else None,
            scan_id=assessment.scan_id if assessment is not None else None,
            evidence=evidence,
            requested_by_user_id=actor_id,
            created_at=current,
        )
    )
    if result != "inconclusive":
        remediation.status = result
        remediation.closed_at = current
    remediation.version += 1
    _record(
        session,
        remediation,
        kind="verification_recorded",
        action=f"remediation.{'verification_inconclusive' if result == 'inconclusive' else result}",
        actor_id=actor_id,
        note=None,
        request_id=request_id,
        now=current,
        extra={"result": result, "reason": reason},
    )
    return _dto(session, remediation)


def cancel_remediation(
    session: Session,
    *,
    organisation_id: str,
    remediation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    expected_version: int,
    note: str | None,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    _require_role(actor_type, actor_role)
    _org_lock(session, organisation_id)
    note = _text(note, limit=NOTE_LIMIT, required=False)
    remediation = _locked(session, organisation_id, remediation_id, expected_version)
    _scope(
        session,
        organisation_id,
        remediation.finding_id,
        actor_type,
        actor_id,
        actor_role,
        "canCancelRemediation",
    )
    current = now or _now()
    if actor_role == "developer" and remediation.created_by_user_id != actor_id:
        raise RemediationError(403, "REMEDIATION_ACCESS_DENIED")
    if remediation.status not in _OPEN:
        raise RemediationError(409, "REMEDIATION_CLOSED")
    remediation.status = "cancelled"
    remediation.closed_at = current
    remediation.version += 1
    _record(
        session,
        remediation,
        kind="cancelled",
        action="remediation.cancelled",
        actor_id=actor_id,
        note=note,
        request_id=request_id,
        now=current,
    )
    return _dto(session, remediation)


__all__ = [
    "REMEDIATION_ROLES",
    "RemediationError",
    "cancel_remediation",
    "create_remediation",
    "list_finding_remediations",
    "submit_fix",
    "verify_remediation",
]
