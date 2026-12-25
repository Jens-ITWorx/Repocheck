"""Frozen pre-batching scan correlation and risk writes, kept only as a test oracle.

These are the per-Finding implementations ``repocheck_api.findings.service``,
``repocheck_api.findings.work`` and ``repocheck_api.risk.service`` used before
scan completion was batched. Equivalence tests run them and the current code
on the same database state and compare every written row; application code
never imports this module. Unchanged helpers are shared with the current code.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import cast

from repocheck_api.adapters.sdk import NormalizedObservation
from repocheck_api.findings.core import (
    FindingCorrelationError,
    FindingIdentityV1,
    build_finding_identity,
)
from repocheck_api.findings.service import (
    _AUTHORITY_ORDER,
    _SEVERITY_RANK,
    CorrelationSummary,
    _assessment_for_scan,
    _assessment_order_by_id,
    _Candidate,
    _compare_orders,
    _cursor_for_type,
    _cursor_is_newer,
    _event_payload,
    _get_scope,
    _invalid,
    _lock_organisation,
    _observation_groups,
    _order,
    _order_is_at_least,
    _order_is_at_most,
    _scan_facts,
    _ScanFacts,
    _utc,
)
from repocheck_api.findings.work import _item, _now, _snapshot
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingObservation,
    FindingPresence,
    FindingRiskContext,
    FindingRiskCursor,
    FindingScanAssessment,
    FindingScope,
    FindingScopeTypeCursor,
    FindingWorkEvent,
    Observation,
    Organisation,
    RepositoryBranch,
    RiskEvaluation,
    RiskModelVersion,
    Scan,
    new_id,
)
from repocheck_api.risk.core import RiskContextV1, RiskResultV1, evaluate_risk
from repocheck_api.risk.service import (
    _build_input,
    _canonical_uuid,
    _context_sources,
    _normalise_finding_ids,
    _selected_model,
    _verify_evaluation,
)
from repocheck_api.risk.service import _invalid as _risk_invalid
from repocheck_api.risk.service import _lock_organisation as _risk_lock_organisation
from repocheck_api.scan_provenance.verification import ScanProvenanceIntegrityError
from sqlalchemy import func, select
from sqlalchemy.orm import Session


def _validate_pairs(
    session: Session,
    scan: Scan,
    observations: Sequence[tuple[Observation, NormalizedObservation]],
) -> list[tuple[Observation, NormalizedObservation]]:
    if type(observations) not in (list, tuple) or len(observations) > 10_000:
        raise _invalid()
    result: list[tuple[Observation, NormalizedObservation]] = []
    seen_ids: set[str] = set()
    for pair in observations:
        if type(pair) is not tuple or len(pair) != 2:
            raise _invalid()
        observation, normalized = pair
        if (
            type(observation) is not Observation
            or type(normalized) is not NormalizedObservation
        ):
            raise _invalid()
        if observation.id in seen_ids:
            raise _invalid()
        seen_ids.add(observation.id)
        try:
            normalized.__post_init__()
            expected_payload = normalized.as_dict()
        except Exception:
            raise _invalid() from None
        if (
            observation.organisation_id != scan.organisation_id
            or observation.scan_id != scan.id
            or observation.evidence_id != scan.evidence_id
            or normalized.evidence_id != scan.evidence_id
            or normalized.subject_type != scan.target_type
            or normalized.subject_identity != scan.target_identity
            or observation.finding_type != normalized.finding_type
            or observation.rule_id != normalized.rule_id
            or observation.component_identity != normalized.component_identity
            or observation.installed_version != normalized.installed_version
            or observation.subject_type != normalized.subject_type
            or observation.subject_identity != normalized.subject_identity
            or observation.scanner_severity != normalized.scanner_severity
            or observation.fingerprint_version != normalized.fingerprint_version
            or observation.fingerprint != normalized.fingerprint
            or observation.evidence_locator != normalized.evidence_locator
            or observation.location != normalized.location.as_dict()
            or observation.normalized_payload != expected_payload
            or observation.secret_key_id != normalized.secret_key_id
            or (
                normalized.original_report_digest is not None
                and normalized.original_report_digest != scan.report_digest
            )
        ):
            raise _invalid()
        persisted = session.scalar(
            select(Observation).where(
                Observation.organisation_id == scan.organisation_id,
                Observation.scan_id == scan.id,
                Observation.id == observation.id,
                Observation.evidence_id == scan.evidence_id,
                Observation.fingerprint_version == normalized.fingerprint_version,
                Observation.fingerprint == normalized.fingerprint,
            )
        )
        if (
            persisted is None
            or persisted.normalized_payload != expected_payload
            or persisted.location != normalized.location.as_dict()
        ):
            raise _invalid()
        result.append((observation, normalized))
    persisted_ids = session.scalars(
        select(Observation.id).where(
            Observation.organisation_id == scan.organisation_id,
            Observation.scan_id == scan.id,
        )
    ).all()
    if len(persisted_ids) != len(seen_ids) or set(persisted_ids) != seen_ids:
        raise _invalid()
    return result


def _finding_for_identity(
    session: Session,
    scan: Scan,
    identity: FindingIdentityV1,
    metadata: dict[str, object],
    metadata_digest: str,
    observed_at: datetime,
) -> tuple[Finding, bool]:
    finding = session.scalar(
        select(Finding)
        .where(
            Finding.organisation_id == scan.organisation_id,
            Finding.finding_type == identity.finding_type,
            Finding.fingerprint_version == identity.fingerprint_version,
            Finding.fingerprint == identity.fingerprint,
        )
        .with_for_update()
    )
    if finding is not None:
        if finding.identity_snapshot != identity.as_dict():
            raise _invalid()
        return finding, False
    finding = Finding(
        id=new_id(),
        organisation_id=scan.organisation_id,
        finding_type=identity.finding_type,
        fingerprint_version=identity.fingerprint_version,
        fingerprint=identity.fingerprint,
        identity_snapshot=identity.as_dict(),
        lineage_kind=identity.lineage_kind,
        repository_id=identity.repository_id,
        subject_type=identity.subject_type,
        subject_identity=identity.subject_identity,
        state="historical",
        operational_state="historical",
        metadata_snapshot=metadata,
        metadata_digest=metadata_digest,
        first_seen_at=observed_at,
        last_seen_at=observed_at,
        resolved_at=None,
        last_event_sequence=0,
    )
    session.add(finding)
    session.flush()
    return finding, True


def _existing_current_presence(session: Session, finding: Finding) -> bool:
    return (
        session.scalar(
            select(FindingPresence.id)
            .where(
                FindingPresence.organisation_id == finding.organisation_id,
                FindingPresence.finding_id == finding.id,
                FindingPresence.state.in_(("active", "resolved")),
            )
            .limit(1)
        )
        is not None
    )


def _aggregate_finding(session: Session, finding: Finding) -> None:
    # Test/worker sessionmakers intentionally disable autoflush. Ensure a
    # just-created presence participates in the aggregate query.
    session.flush()
    rows = session.execute(
        select(FindingPresence, FindingScope)
        .join(
            FindingScope,
            (FindingScope.organisation_id == FindingPresence.organisation_id)
            & (FindingScope.id == FindingPresence.scope_id),
        )
        .where(
            FindingPresence.organisation_id == finding.organisation_id,
            FindingPresence.finding_id == finding.id,
        )
    ).all()
    presences = [row[0] for row in rows]
    if not presences:
        raise _invalid()
    current = [presence for presence in presences if presence.state != "historical"]
    if any(presence.state == "active" for presence in current):
        finding.state = "active"
        finding.resolved_at = None
    elif current:
        finding.state = "resolved"
        finding.resolved_at = max(
            (cast(datetime, presence.resolved_at) for presence in current),
            key=_utc,
        )
    else:
        finding.state = "historical"
        finding.resolved_at = None

    finding.operational_state = _repository_operational_state(
        session, finding, rows=rows
    )
    sync_work_with_lifecycle(session, finding)

    metadata_presences = [p for p in presences if p.state == "active"]
    if not metadata_presences:
        metadata_presences = [p for p in presences if p.state == "resolved"]
    if not metadata_presences:
        metadata_presences = [p for p in presences if p.state == "historical"]
    scope_by_id = {scope.id: scope for _, scope in rows}
    chosen = min(
        metadata_presences,
        key=lambda presence: (
            -_SEVERITY_RANK.get(
                cast(str, presence.metadata_snapshot.get("scannerSeverity")), 0
            ),
            scope_by_id[presence.scope_id].fingerprint,
            presence.metadata_digest,
        ),
    )
    finding.metadata_snapshot = chosen.metadata_snapshot
    finding.metadata_digest = chosen.metadata_digest


def _repository_operational_state(
    session: Session,
    finding: Finding,
    *,
    rows: Sequence[tuple[FindingPresence, FindingScope]] | None = None,
) -> str:
    if finding.lineage_kind == "immutable":
        return finding.state
    if rows is None:
        rows = session.execute(
            select(FindingPresence, FindingScope)
            .join(
                FindingScope,
                (FindingScope.organisation_id == FindingPresence.organisation_id)
                & (FindingScope.id == FindingPresence.scope_id),
            )
            .where(
                FindingPresence.organisation_id == finding.organisation_id,
                FindingPresence.finding_id == finding.id,
            )
        ).all()
    tracked_states: list[str] = []
    for presence, scope in rows:
        if scope.branch_id is None:
            continue
        is_tracked = session.scalar(
            select(RepositoryBranch.is_tracked).where(
                RepositoryBranch.organisation_id == finding.organisation_id,
                RepositoryBranch.repository_id == finding.repository_id,
                RepositoryBranch.id == scope.branch_id,
            )
        )
        if is_tracked is True:
            tracked_states.append(presence.state)
    if not tracked_states:
        return "untracked"
    tracked_current = [state for state in tracked_states if state != "historical"]
    if "active" in tracked_current:
        return "active"
    if tracked_current:
        return "resolved"
    return "historical"


def _append_event(
    session: Session,
    *,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    facts: _ScanFacts,
    finding: Finding,
    presence: FindingPresence,
    event_kind: str,
    previous_presence_state: str | None,
    previous_finding_state: str,
    previous_metadata_digest: str | None,
    new_presence: bool,
) -> FindingEvent:
    sequence = finding.last_event_sequence + 1
    event = FindingEvent(
        id=new_id(),
        organisation_id=finding.organisation_id,
        finding_id=finding.id,
        presence_id=presence.id,
        assessment_id=assessment.id,
        sequence=sequence,
        event_kind=event_kind,
        payload=_event_payload(
            scan=scan,
            assessment=assessment,
            scope=scope,
            facts=facts,
            finding=finding,
            presence=presence,
            event_kind=event_kind,
            previous_presence_state=previous_presence_state,
            previous_finding_state=previous_finding_state,
            previous_metadata_digest=previous_metadata_digest,
            new_presence=new_presence,
        ),
    )
    finding.last_event_sequence = sequence
    session.add(event)
    return event


def _ensure_observation_links(
    session: Session,
    scan: Scan,
    assessment: FindingScanAssessment,
    identity_by_observation: dict[str, str],
) -> None:
    for observation_id, finding_id in identity_by_observation.items():
        existing = session.scalar(
            select(FindingObservation.id).where(
                FindingObservation.organisation_id == scan.organisation_id,
                FindingObservation.observation_id == observation_id,
            )
        )
        if existing is not None:
            raise _invalid()
        session.add(
            FindingObservation(
                id=new_id(),
                organisation_id=scan.organisation_id,
                finding_id=finding_id,
                observation_id=observation_id,
                scan_id=scan.id,
                assessment_id=assessment.id,
            )
        )


def _process_positive(
    session: Session,
    *,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    facts: _ScanFacts,
    identity: FindingIdentityV1,
    candidate: _Candidate,
    cursor_assessment: FindingScanAssessment | None,
) -> tuple[Finding, str, bool]:
    finding, finding_created = _finding_for_identity(
        session,
        scan,
        identity,
        candidate.metadata,
        candidate.metadata_digest,
        facts.observed_at,
    )
    had_current_presence = _existing_current_presence(session, finding)
    previous_finding_metadata_digest = finding.metadata_digest
    presence = session.scalar(
        select(FindingPresence)
        .where(
            FindingPresence.organisation_id == scan.organisation_id,
            FindingPresence.finding_id == finding.id,
            FindingPresence.scope_id == scope.id,
        )
        .with_for_update()
    )
    previous_finding_state = finding.state
    incoming_order = _order(session, assessment)
    cursor_order = (
        _order(session, cursor_assessment) if cursor_assessment is not None else None
    )
    current_positive_order = (
        _assessment_order_by_id(
            session,
            scan.organisation_id,
            presence.last_positive_assessment_id,
        )
        if presence is not None
        else None
    )
    current_applied_order = (
        _assessment_order_by_id(
            session,
            scan.organisation_id,
            presence.last_applied_assessment_id,
        )
        if presence is not None
        else None
    )
    is_currently_actionable = (
        facts.provenance_kind == "v1" or facts.authority_scope_eligible
    )
    complete_status = facts.coverage[identity.finding_type] == "complete_candidate"
    stale_by_cursor = (
        facts.provenance_kind == "v2"
        and complete_status
        and cursor_assessment is not None
        and cursor_assessment.id != assessment.id
        and _order_is_at_most(incoming_order, cursor_order)
    )
    stale_by_presence = facts.provenance_kind == "v2" and any(
        _order_is_at_most(incoming_order, current_order)
        for current_order in (current_positive_order, current_applied_order)
    )
    stale = not is_currently_actionable or stale_by_cursor or stale_by_presence

    if presence is None:
        is_resolved_from_cursor = (
            is_currently_actionable
            and facts.provenance_kind == "v2"
            and cursor_assessment is not None
            and cursor_order is not None
            and _compare_orders(incoming_order, cursor_order) == -1
        )
        if stale and not is_resolved_from_cursor:
            presence = FindingPresence(
                id=new_id(),
                organisation_id=scan.organisation_id,
                finding_id=finding.id,
                scope_id=scope.id,
                state="historical",
                first_observed_assessment_id=assessment.id,
                last_positive_assessment_id=assessment.id,
                last_applied_assessment_id=None,
                metadata_snapshot=candidate.metadata,
                metadata_digest=candidate.metadata_digest,
                first_seen_at=facts.observed_at,
                last_seen_at=facts.observed_at,
                resolved_at=None,
            )
            session.add(presence)
            _aggregate_finding(session, finding)
            _append_event(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                finding=finding,
                presence=presence,
                event_kind="historical",
                previous_presence_state=None,
                previous_finding_state=previous_finding_state,
                previous_metadata_digest=None,
                new_presence=True,
            )
            return finding, "historical", True
        if is_resolved_from_cursor:
            applied = cursor_assessment
            if applied is None:
                raise _invalid()
            presence = FindingPresence(
                id=new_id(),
                organisation_id=scan.organisation_id,
                finding_id=finding.id,
                scope_id=scope.id,
                state="resolved",
                first_observed_assessment_id=assessment.id,
                last_positive_assessment_id=assessment.id,
                last_applied_assessment_id=applied.id,
                metadata_snapshot=candidate.metadata,
                metadata_digest=candidate.metadata_digest,
                first_seen_at=facts.observed_at,
                last_seen_at=facts.observed_at,
                resolved_at=applied.observed_at,
            )
            session.add(presence)
            _aggregate_finding(session, finding)
            _append_event(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                finding=finding,
                presence=presence,
                event_kind="historical",
                previous_presence_state=None,
                previous_finding_state=previous_finding_state,
                previous_metadata_digest=None,
                new_presence=True,
            )
            return finding, "historical", True

        presence = FindingPresence(
            id=new_id(),
            organisation_id=scan.organisation_id,
            finding_id=finding.id,
            scope_id=scope.id,
            state="active",
            first_observed_assessment_id=assessment.id,
            last_positive_assessment_id=assessment.id,
            last_applied_assessment_id=assessment.id,
            metadata_snapshot=candidate.metadata,
            metadata_digest=candidate.metadata_digest,
            first_seen_at=facts.observed_at,
            last_seen_at=facts.observed_at,
            resolved_at=None,
        )
        session.add(presence)
        finding.last_seen_at = max(_utc(finding.last_seen_at), facts.observed_at)
        _aggregate_finding(session, finding)
        event_kind = (
            "new"
            if finding_created or not had_current_presence
            else (
                "changed"
                if previous_finding_metadata_digest != candidate.metadata_digest
                else "unchanged"
            )
        )
        _append_event(
            session,
            scan=scan,
            assessment=assessment,
            scope=scope,
            facts=facts,
            finding=finding,
            presence=presence,
            event_kind=event_kind,
            previous_presence_state=None,
            previous_finding_state=previous_finding_state,
            previous_metadata_digest=None,
            new_presence=True,
        )
        return finding, event_kind, True

    previous_presence_state = presence.state
    previous_metadata_digest = presence.metadata_digest
    if stale:
        _append_event(
            session,
            scan=scan,
            assessment=assessment,
            scope=scope,
            facts=facts,
            finding=finding,
            presence=presence,
            event_kind="historical",
            previous_presence_state=previous_presence_state,
            previous_finding_state=previous_finding_state,
            previous_metadata_digest=previous_metadata_digest,
            new_presence=False,
        )
        return finding, "historical", False

    if presence.state == "resolved":
        event_kind = "regressed"
    elif presence.state == "historical" and not had_current_presence:
        event_kind = "new"
    elif presence.metadata_digest != candidate.metadata_digest:
        event_kind = "changed"
    else:
        event_kind = "unchanged"
    presence.state = "active"
    presence.last_positive_assessment_id = assessment.id
    presence.last_applied_assessment_id = assessment.id
    presence.metadata_snapshot = candidate.metadata
    presence.metadata_digest = candidate.metadata_digest
    presence.last_seen_at = max(_utc(presence.last_seen_at), facts.observed_at)
    presence.resolved_at = None
    finding.last_seen_at = max(_utc(finding.last_seen_at), facts.observed_at)
    _aggregate_finding(session, finding)
    _append_event(
        session,
        scan=scan,
        assessment=assessment,
        scope=scope,
        facts=facts,
        finding=finding,
        presence=presence,
        event_kind=event_kind,
        previous_presence_state=previous_presence_state,
        previous_finding_state=previous_finding_state,
        previous_metadata_digest=previous_metadata_digest,
        new_presence=False,
    )
    return finding, event_kind, False


def _resolve_presence(
    session: Session,
    *,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    facts: _ScanFacts,
    finding: Finding,
    presence: FindingPresence,
    resolved_at: datetime,
    resolution_proof: dict[str, object] | None = None,
) -> None:
    previous_finding_state = finding.state
    presence.state = "resolved"
    presence.last_applied_assessment_id = assessment.id
    presence.resolved_at = resolved_at
    _aggregate_finding(session, finding)
    event = _append_event(
        session,
        scan=scan,
        assessment=assessment,
        scope=scope,
        facts=facts,
        finding=finding,
        presence=presence,
        event_kind="resolved",
        previous_presence_state="active",
        previous_finding_state=previous_finding_state,
        previous_metadata_digest=presence.metadata_digest,
        new_presence=False,
    )
    if resolution_proof is not None:
        event.payload = {**event.payload, "resolutionProof": resolution_proof}


def _advance_cursors_and_resolve(
    session: Session,
    *,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    facts: _ScanFacts,
    observed_finding_ids: set[str],
    event_findings: set[str],
) -> None:
    if facts.provenance_kind != "v2" or not facts.authority_scope_eligible:
        return
    order = _order(session, assessment)
    if order is None:
        raise _invalid()
    for finding_type in _AUTHORITY_ORDER:
        if facts.coverage[finding_type] != "complete_candidate":
            continue
        cursor, previous_assessment = _cursor_for_type(
            session,
            scan.organisation_id,
            scope.id,
            finding_type,
        )
        if not _cursor_is_newer(session, assessment, previous_assessment):
            continue
        if cursor is None:
            cursor = FindingScopeTypeCursor(
                id=new_id(),
                organisation_id=scan.organisation_id,
                scope_id=scope.id,
                finding_type=finding_type,
                assessment_id=assessment.id,
            )
            session.add(cursor)
        else:
            cursor.assessment_id = assessment.id

        presence_rows = session.execute(
            select(FindingPresence, Finding)
            .join(
                Finding,
                (Finding.organisation_id == FindingPresence.organisation_id)
                & (Finding.id == FindingPresence.finding_id),
            )
            .where(
                FindingPresence.organisation_id == scan.organisation_id,
                FindingPresence.scope_id == scope.id,
                Finding.finding_type == finding_type,
                FindingPresence.state == "active",
            )
            .with_for_update()
        ).all()
        for presence, finding in presence_rows:
            if finding.id in observed_finding_ids:
                continue
            positive_order = _assessment_order_by_id(
                session,
                scan.organisation_id,
                presence.last_positive_assessment_id,
            )
            applied_order = _assessment_order_by_id(
                session,
                scan.organisation_id,
                presence.last_applied_assessment_id,
            )
            if any(
                _order_is_at_least(prior, order)
                for prior in (positive_order, applied_order)
            ):
                continue
            _resolve_presence(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                finding=finding,
                presence=presence,
                resolved_at=facts.observed_at,
            )
            event_findings.add(finding.id)


def correlate_scan_result(
    session: Session,
    scan: Scan,
    observations: Sequence[tuple[Observation, NormalizedObservation]],
) -> CorrelationSummary:
    """Persist canonical identities, per-scope lifecycle, and immutable history.

    The caller owns a live transaction and must have completed lease fencing,
    independent report verification, and Observation insertion before calling.
    This function deliberately never commits, rolls back, or creates sessions.
    """
    if type(scan) is not Scan:
        raise _invalid()
    _lock_organisation(session, scan.organisation_id)
    try:
        facts = _scan_facts(session, scan)
        pairs = _validate_pairs(session, scan, observations)
        scope = _get_scope(session, scan, facts)
        observation_ids = {observation.id for observation, _ in pairs}
        assessment, replay = _assessment_for_scan(
            session,
            scan,
            scope,
            facts,
            observation_ids,
        )
        if replay:
            linked_findings = session.scalars(
                select(FindingObservation.finding_id)
                .where(
                    FindingObservation.organisation_id == scan.organisation_id,
                    FindingObservation.scan_id == scan.id,
                    FindingObservation.assessment_id == assessment.id,
                )
                .order_by(FindingObservation.finding_id)
            ).all()
            return CorrelationSummary(
                finding_ids=tuple(sorted(set(linked_findings))),
                event_count=0,
                assessment_id=assessment.id,
            )

        candidates = _observation_groups(pairs, scan, facts)
        cursor_before: dict[str, FindingScanAssessment | None] = {}
        for finding_type in _AUTHORITY_ORDER:
            _, cursor_assessment = _cursor_for_type(
                session,
                scan.organisation_id,
                scope.id,
                finding_type,
            )
            cursor_before[finding_type] = cursor_assessment

        identity_by_observation: dict[str, str] = {}
        linked_finding_ids: set[str] = set()
        event_finding_ids: set[str] = set()
        initial_event_count = session.scalar(
            select(FindingEvent.id)
            .where(
                FindingEvent.organisation_id == scan.organisation_id,
                FindingEvent.assessment_id == assessment.id,
            )
            .limit(1)
        )
        if initial_event_count is not None:
            raise _invalid()

        finding_by_identity: dict[tuple[str, str, str], str] = {}
        for key in sorted(candidates):
            identity, candidate = candidates[key]
            finding, event_kind, _ = _process_positive(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                identity=identity,
                candidate=candidate,
                cursor_assessment=cursor_before[identity.finding_type],
            )
            linked_finding_ids.add(finding.id)
            finding_by_identity[key] = finding.id
            if event_kind:
                event_finding_ids.add(finding.id)

        # Link every immutable Observation by canonical Finding identity, even
        # if scanner-specific fingerprints differ within a merged identity.
        for observation, normalized in pairs:
            identity = build_finding_identity(
                normalized,
                organisation_id=scan.organisation_id,
                repository_id=(
                    facts.repository_id
                    if facts.provenance_kind == "v2"
                    and facts.lineage_kind == "repository"
                    else None
                ),
            )
            key = (
                identity.finding_type,
                identity.fingerprint_version,
                identity.fingerprint,
            )
            finding_id = finding_by_identity.get(key)
            if finding_id is None:
                raise _invalid()
            identity_by_observation[observation.id] = finding_id

        _ensure_observation_links(
            session,
            scan,
            assessment,
            identity_by_observation,
        )
        _advance_cursors_and_resolve(
            session,
            scan=scan,
            assessment=assessment,
            scope=scope,
            facts=facts,
            observed_finding_ids=linked_finding_ids,
            event_findings=event_finding_ids,
        )
        session.flush()
        # The summary counts the events this assessment appended; there is one
        # per affected finding. Querying a bounded scalar count avoids exposing
        # event payloads to callers.
        total_events = session.scalar(
            select(func.count())
            .select_from(FindingEvent)
            .where(
                FindingEvent.organisation_id == scan.organisation_id,
                FindingEvent.assessment_id == assessment.id,
            )
        )
        return CorrelationSummary(
            finding_ids=tuple(sorted(linked_finding_ids | event_finding_ids)),
            event_count=int(total_events or 0),
            assessment_id=assessment.id,
        )
    except FindingCorrelationError:
        raise
    except ScanProvenanceIntegrityError:
        raise _invalid() from None
    except KeyError, TypeError, ValueError, AttributeError, IndexError:
        raise _invalid() from None


def sync_work_with_lifecycle(session: Session, finding: Finding) -> None:
    """Close work when scan evidence resolves the Finding; reopen on regression.

    Called from the canonical lifecycle writers after ``operational_state`` is
    recomputed. A Finding without a work item needs no row: its effective
    status is derived from the lifecycle on read.
    """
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


def _evaluation_for_result(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    model: RiskModelVersion,
    result: RiskResultV1,
) -> RiskEvaluation:
    _context_sources(
        session,
        organisation_id=organisation_id,
        finding_id=finding_id,
        context=result.input.context,
    )
    existing = session.scalar(
        select(RiskEvaluation)
        .where(
            RiskEvaluation.organisation_id == organisation_id,
            RiskEvaluation.finding_id == finding_id,
            RiskEvaluation.model_version_id == model.id,
            RiskEvaluation.input_digest == result.input_digest,
        )
        .with_for_update()
    )
    if existing is not None:
        expected, _ = _verify_evaluation(
            session,
            existing,
            expected_organisation_id=organisation_id,
            expected_finding_id=finding_id,
        )
        if expected.as_dict() != result.as_dict():
            raise _risk_invalid()
        return existing

    payload = result.as_dict()
    row = RiskEvaluation(
        id=new_id(),
        organisation_id=organisation_id,
        finding_id=finding_id,
        model_version_id=model.id,
        model_definition_digest=model.definition_digest,
        input_digest=result.input_digest,
        evaluation_digest=result.evaluation_digest,
        input_snapshot=cast(dict[str, object], payload["inputSnapshot"]),
        contributions=cast(list[dict[str, object]], payload["contributions"]),
        score=result.score,
        band=result.band,
    )
    session.add(row)
    session.flush()
    return row


def _set_cursor(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    evaluation_id: str,
) -> None:
    cursor = session.scalar(
        select(FindingRiskCursor)
        .where(
            FindingRiskCursor.organisation_id == organisation_id,
            FindingRiskCursor.finding_id == finding_id,
        )
        .with_for_update()
    )
    if cursor is None:
        session.add(
            FindingRiskCursor(
                id=new_id(),
                organisation_id=organisation_id,
                finding_id=finding_id,
                evaluation_id=evaluation_id,
            )
        )
        session.flush()
        return
    if cursor.organisation_id != organisation_id or cursor.finding_id != finding_id:
        raise _risk_invalid()
    _canonical_uuid(cursor.id)
    if cursor.evaluation_id != evaluation_id:
        cursor.evaluation_id = evaluation_id
        cursor.updated_at = func.now()
        session.flush()


def _evaluate_locked(
    session: Session,
    *,
    organisation: Organisation,
    findings: Sequence[Finding],
) -> tuple[RiskEvaluation, ...]:
    if not findings:
        return ()
    model, definition, activation_sequence, _ = _selected_model(
        session, organisation.id
    )
    contexts: dict[str, RiskContextV1] = {}
    context_rows = session.scalars(
        select(FindingRiskContext)
        .where(
            FindingRiskContext.organisation_id == organisation.id,
            FindingRiskContext.finding_id.in_([item.id for item in findings]),
        )
        .order_by(FindingRiskContext.finding_id)
        .with_for_update()
    ).all()
    for row in context_rows:
        _canonical_uuid(row.id)
        if row.finding_id in contexts:
            raise _risk_invalid()
        context = RiskContextV1.from_dict(cast(dict[str, object], row.snapshot))
        if (
            row.organisation_id != organisation.id
            or row.context_digest != context.context_digest
            or (context.data_mode == "synthetic" and organisation.mode != "demo")
        ):
            raise _risk_invalid()
        _context_sources(
            session,
            organisation_id=organisation.id,
            finding_id=row.finding_id,
            context=context,
        )
        contexts[row.finding_id] = context

    prepared: list[tuple[Finding, RiskResultV1]] = []
    for finding in findings:
        if finding.organisation_id != organisation.id:
            raise _risk_invalid()
        inputs = _build_input(
            finding,
            context=contexts.get(finding.id, RiskContextV1()),
            model_activation_sequence=activation_sequence,
        )
        prepared.append((finding, evaluate_risk(inputs, model=definition)))

    persisted: list[RiskEvaluation] = []
    for finding, result in prepared:
        evaluation = _evaluation_for_result(
            session,
            organisation_id=organisation.id,
            finding_id=finding.id,
            model=model,
            result=result,
        )
        _set_cursor(
            session,
            organisation_id=organisation.id,
            finding_id=finding.id,
            evaluation_id=evaluation.id,
        )
        persisted.append(evaluation)
    return tuple(persisted)


def _risk_finding_rows(
    session: Session, *, organisation_id: str, finding_ids: Sequence[str] | None = None
) -> list[Finding]:
    query = select(Finding).where(Finding.organisation_id == organisation_id)
    if finding_ids is not None:
        query = query.where(Finding.id.in_(finding_ids))
    rows = session.scalars(query.order_by(Finding.id).with_for_update()).all()
    return list(rows)


def evaluate_findings(
    session: Session, *, organisation_id: str, finding_ids: Sequence[str]
) -> tuple[str, ...]:
    """Evaluate current aggregate Finding facts and move exact tenant cursors."""

    canonical_org = _canonical_uuid(organisation_id)
    checked_ids = _normalise_finding_ids(finding_ids)
    if not checked_ids:
        return ()
    organisation = _risk_lock_organisation(session, canonical_org)
    findings = _risk_finding_rows(
        session, organisation_id=canonical_org, finding_ids=checked_ids
    )
    if tuple(item.id for item in findings) != checked_ids:
        raise _risk_invalid()
    rows = _evaluate_locked(session, organisation=organisation, findings=findings)
    return tuple(row.id for row in rows)
