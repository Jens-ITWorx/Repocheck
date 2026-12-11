"""Bounded comparisons of retained scan observations, never current Finding state."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.adapters.sdk import NormalizedObservation, ObservationLocation
from repocheck_api.findings.core import (
    FindingCorrelationError,
    build_finding_identity,
    finding_metadata_digest,
)
from repocheck_api.findings.service import _order
from repocheck_api.models import (
    EvidenceObject,
    Finding,
    FindingEvent,
    FindingObservation,
    FindingPresence,
    FindingScanAssessment,
    FindingScope,
    IssuedScanRun,
    Observation,
    Scan,
)
from repocheck_api.scan_provenance.core import CoverageProofV1
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)
from repocheck_api.scans.report import canonical_json_bytes

from .common import PageRequest, decode_cursor, encode_cursor
from .findings import (
    _finding_resolution_proofs,
    _integrity_error,
    _invalid_query,
    _not_found,
    _query_uuid,
)

_TYPES = ("vulnerability", "misconfiguration", "secret", "license")
_MAX_ROWS = 10_000
_MAX_PROJECTED_OBSERVATION_IDS = 100
_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# A constant position component lets the common bounded cursor carry a UUID key.
# This timestamp is a format sentinel, never scan ordering evidence.
_CURSOR_SENTINEL = "1970-01-01T00:00:00.000000Z"


@dataclass
class _RetainedScan:
    scan: Scan
    assessment: FindingScanAssessment
    scope: FindingScope
    order: tuple[str, tuple[int, ...]] | None
    coverage: dict[str, dict[str, object]]
    observations: dict[str, list[tuple[Observation, NormalizedObservation, str]]]
    events: dict[str, FindingEvent]


def compare_scans(
    session: Session,
    *,
    organisation_id: str,
    baseline_scan_id: str,
    target_scan_id: str,
    page: PageRequest,
) -> dict[str, object]:
    """Compare two completed scans using only retained evidence and assessments.

    The caller authenticates and authorizes before entering this read service.
    Queries and in-memory work have explicit caps; overflow fails closed.
    """
    organisation_id = _query_uuid(organisation_id)
    baseline_scan_id = _query_uuid(baseline_scan_id)
    target_scan_id = _query_uuid(target_scan_id)
    filters: dict[str, object] = {
        "baselineScanId": baseline_scan_id,
        "targetScanId": target_scan_id,
    }
    position = decode_cursor(
        page,
        organisation_id=organisation_id,
        resource="scan-comparison",
        filters=filters,
    )
    if position is not None and position[0] != _CURSOR_SENTINEL:
        raise _invalid_query()
    with session.no_autoflush:
        scans = {
            scan.id: scan
            for scan in session.scalars(
                select(Scan).where(
                    Scan.organisation_id == organisation_id,
                    Scan.id.in_((baseline_scan_id, target_scan_id)),
                )
            )
        }
        if baseline_scan_id not in scans or target_scan_id not in scans:
            raise _not_found()
        if baseline_scan_id == target_scan_id or any(
            scan.status != "completed" for scan in scans.values()
        ):
            raise _invalid_query()
        try:
            baseline = _load(session, scans[baseline_scan_id])
            target = _load(session, scans[target_scan_id])
            observed_ids = sorted(set(baseline.observations) | set(target.observations))
            pair_ids = (baseline_scan_id, target_scan_id)
            _load_events(session, baseline, observed_ids, pair_ids)
            _load_events(session, target, observed_ids, pair_ids)
        except (
            ScanProvenanceIntegrityError,
            FindingCorrelationError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OverflowError,
        ):
            raise _integrity_error() from None
        reasons = _pair_reasons(baseline, target)
        coverage: list[dict[str, object]] = []
        comparable: dict[str, bool] = {}
        for kind in _TYPES:
            comparable[kind] = not reasons and bool(
                baseline.coverage[kind]["authoritative"]
                and target.coverage[kind]["authoritative"]
            )
            coverage.append(
                {
                    "type": kind,
                    "baseline": baseline.coverage[kind],
                    "target": target.coverage[kind],
                    "comparable": comparable[kind],
                }
            )
        ids = observed_ids
        if position is not None:
            ids = [item for item in ids if item > position[1]]
        selected = ids[: page.limit]
        items = [
            _item(finding_id, baseline, target, reasons, comparable)
            for finding_id in selected
        ]
        next_cursor = None
        if len(ids) > page.limit:
            next_cursor = encode_cursor(
                page,
                organisation_id=organisation_id,
                resource="scan-comparison",
                filters=filters,
                sort_value=_CURSOR_SENTINEL,
                item_id=selected[-1],
            )
        complete = all(comparable.values())
        return {
            **filters,
            "status": "authoritative" if complete else "observed_only",
            "reasons": reasons or ([] if complete else ["coverage_not_authoritative"]),
            "coverage": coverage,
            "items": items,
            "nextCursor": next_cursor,
        }


def _load(session: Session, scan: Scan) -> _RetainedScan:
    verify_scan_provenance(session, scan)
    assessment = session.scalar(
        select(FindingScanAssessment).where(
            FindingScanAssessment.organisation_id == scan.organisation_id,
            FindingScanAssessment.scan_id == scan.id,
        )
    )
    if assessment is None:
        raise _integrity_error()
    scope = session.scalar(
        select(FindingScope).where(
            FindingScope.organisation_id == scan.organisation_id,
            FindingScope.id == assessment.scope_id,
        )
    )
    evidence = session.scalar(
        select(EvidenceObject.id).where(
            EvidenceObject.organisation_id == scan.organisation_id,
            EvidenceObject.id == scan.evidence_id,
        )
    )
    if scope is None or evidence is None:
        raise _integrity_error()
    order = _order(session, assessment)  # Read-only retained server sequence check.
    coverage = _coverage(session, scan, assessment, scope, order)
    rows = session.execute(
        select(Observation, FindingObservation, Finding)
        .outerjoin(
            FindingObservation,
            (FindingObservation.organisation_id == scan.organisation_id)
            & (FindingObservation.observation_id == Observation.id),
        )
        .outerjoin(
            Finding,
            (Finding.organisation_id == scan.organisation_id)
            & (Finding.id == FindingObservation.finding_id),
        )
        .where(
            Observation.organisation_id == scan.organisation_id,
            Observation.scan_id == scan.id,
        )
        .order_by(Observation.id)
        .limit(_MAX_ROWS + 1)
    ).all()
    if len(rows) > _MAX_ROWS:
        raise _integrity_error()
    observations: dict[str, list[tuple[Observation, NormalizedObservation, str]]] = (
        defaultdict(list)
    )
    for observation, link, finding in rows:
        if (
            link is None
            or finding is None
            or link.scan_id != scan.id
            or link.assessment_id != assessment.id
            or observation.evidence_id != scan.evidence_id
            or observation.subject_type != scan.target_type
            or observation.subject_identity != scan.target_identity
            or observation.adapter_id != scan.adapter_id
            or observation.adapter_version != scan.adapter_version
        ):
            raise _integrity_error()
        normalized = _normalized(observation)
        identity = build_finding_identity(
            normalized,
            organisation_id=scan.organisation_id,
            repository_id=scope.repository_id,
        )
        if (
            identity.finding_type != finding.finding_type
            or identity.fingerprint != finding.fingerprint
            or identity.fingerprint_version != finding.fingerprint_version
        ):
            raise _integrity_error()
        group = observations[finding.id]
        group.append((observation, normalized, finding_metadata_digest(normalized)))
    # Detect orphaned/misbound links instead of silently dropping them through joins.
    links = session.scalars(
        select(FindingObservation)
        .where(
            FindingObservation.organisation_id == scan.organisation_id,
            FindingObservation.scan_id == scan.id,
        )
        .limit(_MAX_ROWS + 1)
    ).all()
    if len(links) != len(rows) or {link.observation_id for link in links} != {
        row[0].id for row in rows
    }:
        raise _integrity_error()
    return _RetainedScan(
        scan, assessment, scope, order, coverage, dict(observations), {}
    )


def _load_events(
    session: Session,
    retained: _RetainedScan,
    finding_ids: list[str],
    scan_ids: tuple[str, str],
) -> None:
    scan, assessment, scope = retained.scan, retained.assessment, retained.scope
    # A clean assessment can resolve more Findings than a single report can
    # observe. Only the bounded pair-observed union participates in this view.
    event_rows = session.execute(
        select(FindingEvent, Finding, FindingPresence)
        .outerjoin(
            Finding,
            (Finding.organisation_id == scan.organisation_id)
            & (Finding.id == FindingEvent.finding_id),
        )
        .outerjoin(
            FindingPresence,
            (FindingPresence.organisation_id == scan.organisation_id)
            & (FindingPresence.id == FindingEvent.presence_id),
        )
        .where(
            FindingEvent.organisation_id == scan.organisation_id,
            FindingEvent.assessment_id == assessment.id,
            FindingEvent.finding_id.in_(
                select(FindingObservation.finding_id).where(
                    FindingObservation.organisation_id == scan.organisation_id,
                    FindingObservation.scan_id.in_(scan_ids),
                )
            ),
        )
        .limit(len(finding_ids) + 1)
    ).all()
    if len(event_rows) > len(finding_ids):
        raise _integrity_error()
    _finding_resolution_proofs(
        session,
        scan.organisation_id,
        [(event, assessment) for event, _, _ in event_rows],
    )
    events_list = []
    for event, finding, presence in event_rows:
        if (
            finding is None
            or presence is None
            or presence.finding_id != event.finding_id
            or presence.scope_id != scope.id
            or type(event.payload) is not dict
            or event.payload.get("fingerprint") != finding.fingerprint
            or event.payload.get("fingerprintVersion") != finding.fingerprint_version
            or event.payload.get("findingType") != finding.finding_type
        ):
            raise _integrity_error()
        # A profile reconciliation uses this assessment only as the
        # old-scope ordering anchor. It does not change this scan's coverage
        # or make that scan an authoritative comparison target.
        if "resolutionProof" in event.payload:
            if (
                event.event_kind != "resolved"
                or event.finding_id in retained.observations
                or event.payload.get("findingType") != "vulnerability"
                or retained.coverage["vulnerability"]["authoritative"]
            ):
                raise _integrity_error()
            continue
        events_list.append(event)
    events = {event.finding_id: event for event in events_list}
    if len(events) != len(events_list) or not set(retained.observations).issubset(
        events
    ):
        raise _integrity_error()
    retained.events = events
    for event in events.values():
        _validate_event(retained, event)


def _coverage(
    session: Session,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    order: tuple[str, tuple[int, ...]] | None,
) -> dict[str, dict[str, object]]:
    from hashlib import sha256

    snapshot = assessment.coverage_snapshot
    legacy = scan.request_digest_version == "scan-request-v1"
    proof = None
    eligible = False
    if legacy:
        fingerprint = sha256(
            canonical_json_bytes(
                {
                    "schemaVersion": "finding-observational-scope-v1",
                    "organisationId": scan.organisation_id,
                    "subjectType": scan.target_type,
                    "subjectIdentity": scan.target_identity,
                }
            )
        ).hexdigest()
        domain = "observational-only-v1"
        if (
            scope.provenance_kind != "v1"
            or scope.fingerprint != fingerprint
            or scope.subject_type != scan.target_type
            or scope.subject_identity != scan.target_identity
            or assessment.proof_digest is not None
            or assessment.branch_generation is not None
            or assessment.current_head_matched
        ):
            raise _integrity_error()
    else:
        raw = cast(dict[str, Any], scan.provenance_snapshot)
        proof = CoverageProofV1.model_validate(raw["coverageProof"])
        run = session.scalar(
            select(IssuedScanRun).where(
                IssuedScanRun.organisation_id == scan.organisation_id,
                IssuedScanRun.id == scan.issued_run_id,
            )
        )
        if (
            run is None
            or scope.provenance_kind != "v2"
            or scope.fingerprint != scan.coverage_equivalence_fingerprint
            or scope.fingerprint_version != scan.coverage_equivalence_version
            or scope.profile_digest != run.profile_digest
            or scope.repository_id != run.repository_id
            or scope.branch_id != run.branch_id
            or assessment.assessment_sequence != run.assessment_sequence
            or assessment.branch_generation != run.branch_generation
            or assessment.proof_digest != proof.proof_digest
        ):
            raise _integrity_error()
        domain = (
            order[0]
            if order is not None
            else "immutable-profile-counter-incomparable-v1"
        )
        if scope.lineage_kind == "repository":
            eligible = assessment.current_head_matched
        elif scope.lineage_kind == "immutable":
            if (
                scope.subject_type != scan.target_type
                or scope.subject_identity != scan.target_identity
                or assessment.current_head_matched
            ):
                raise _integrity_error()
            eligible = order is not None
        else:
            raise _integrity_error()
    if (
        assessment.issued_run_id != scan.issued_run_id
        or assessment.provenance_digest != scan.provenance_digest
        or type(snapshot) is not dict
        or snapshot.get("schemaVersion") != "finding-coverage-assessment-v1"
        or snapshot.get("provenanceKind") != ("v1" if legacy else "v2")
        or snapshot.get("scopeFingerprint") != scope.fingerprint
        or snapshot.get("scopeFingerprintVersion") != scope.fingerprint_version
        or snapshot.get("proofDigest") != assessment.proof_digest
        or snapshot.get("provenanceDigest") != assessment.provenance_digest
        or snapshot.get("currentHeadMatched") is not assessment.current_head_matched
        or snapshot.get("orderDomain", domain) != domain
    ):
        raise _integrity_error()
    expected: dict[str, dict[str, object]] = {}
    for kind in _TYPES:
        status = "unproven"
        reasons = ["legacy_observational_only"]
        if proof is not None:
            coverage = next(
                entry for entry in proof.coverage if entry.finding_type == kind
            )
            status = coverage.status
            reasons = list(coverage.reasons)
        if status != "complete_candidate":
            reasons.append("coverage_not_complete_candidate")
        elif not eligible:
            reasons.append(
                "incomparable_legacy_immutable_order"
                if order is None
                else "historical_head"
            )
        expected[kind] = {
            "status": status,
            "reasons": sorted(set(reasons)),
            "authoritative": eligible and status == "complete_candidate",
        }
    entries = snapshot.get("types")
    if not isinstance(entries, list) or len(entries) != len(_TYPES):
        raise _integrity_error()
    actual = {}
    for entry in entries:
        if type(entry) is not dict or set(entry) != {
            "findingType",
            "status",
            "reasons",
            "authoritative",
        }:
            raise _integrity_error()
        if type(entry["authoritative"]) is not bool:
            raise _integrity_error()
        actual[entry["findingType"]] = {
            key: entry[key] for key in ("status", "reasons", "authoritative")
        }
    if actual != expected:
        raise _integrity_error()
    return expected


def _normalized(observation: Observation) -> NormalizedObservation:
    payload = cast(dict[str, Any], observation.normalized_payload)
    location = cast(dict[str, Any], observation.location)
    normalized = NormalizedObservation(
        finding_type=cast(Any, observation.finding_type),
        rule_id=observation.rule_id,
        component_identity=observation.component_identity,
        installed_version=observation.installed_version,
        subject_type=observation.subject_type,
        subject_identity=observation.subject_identity,
        location=ObservationLocation(
            path=location["path"],
            resource=location["resource"],
            start_line=location["startLine"],
            end_line=location["endLine"],
        ),
        scanner_severity=cast(Any, observation.scanner_severity),
        title=payload["title"],
        description=payload["description"],
        fixed_versions=tuple(payload["fixedVersions"]),
        references=tuple(payload["references"]),
        fingerprint_version=observation.fingerprint_version,
        fingerprint=observation.fingerprint,
        evidence_id=observation.evidence_id,
        evidence_locator=observation.evidence_locator,
        secret_key_id=observation.secret_key_id,
        secret_category=payload.get("secretCategory"),
        secret_value_hmac_sha256=payload.get("secretValueHmacSha256"),
        secret_scope_organisation_id=payload.get("organisationId"),
        original_report_digest=payload.get("originalReportDigest"),
        source_locator=payload.get("sourceLocator"),
    )
    if normalized.as_dict() != payload:
        raise _integrity_error()
    return normalized


def _representative(
    scan: _RetainedScan, finding_id: str
) -> tuple[Observation, NormalizedObservation, str] | None:
    group = scan.observations.get(finding_id)
    return (
        min(group, key=lambda row: (-_RANK[row[1].scanner_severity], row[2], row[0].id))
        if group
        else None
    )


def _validate_event(scan: _RetainedScan, event: FindingEvent) -> None:
    payload = event.payload
    expected_order = None
    if scan.order is not None:
        expected_order = {"assessmentSequence": scan.assessment.assessment_sequence}
        if scan.assessment.branch_generation is not None:
            expected_order["branchGeneration"] = scan.assessment.branch_generation
    if (
        type(payload) is not dict
        or payload.get("schemaVersion") != "finding-event-v1"
        or payload.get("eventKind") != event.event_kind
        or payload.get("scanId") != scan.scan.id
        or payload.get("assessmentId") != scan.assessment.id
        or payload.get("scopeFingerprint") != scan.scope.fingerprint
        or payload.get("proofDigest") != scan.assessment.proof_digest
        or payload.get("provenanceDigest") != scan.assessment.provenance_digest
        or payload.get("sourceOrder") != expected_order
        or payload.get("orderDomain")
        != scan.assessment.coverage_snapshot.get("orderDomain")
        or payload.get("findingType") not in _TYPES
        or event.event_kind
        not in {"new", "unchanged", "changed", "resolved", "regressed", "historical"}
    ):
        raise _integrity_error()
    selected = _representative(scan, event.finding_id)
    if selected is not None:
        if (
            payload["findingType"] != selected[1].finding_type
            or event.event_kind == "resolved"
        ):
            raise _integrity_error()
        # Historical events can retain earlier presence metadata; never use it as scan metadata.
        if (
            event.event_kind != "historical"
            and payload.get("metadataDigest") != selected[2]
        ):
            raise _integrity_error()
    elif event.event_kind != "resolved":
        raise _integrity_error()
    if event.event_kind == "resolved" and (
        payload.get("presenceState") != "resolved"
        or payload.get("previousPresenceState") != "active"
        or not scan.coverage[cast(str, payload["findingType"])]["authoritative"]
    ):
        raise _integrity_error()
    if event.event_kind == "regressed" and (
        payload.get("presenceState") != "active"
        or payload.get("previousPresenceState") != "resolved"
    ):
        raise _integrity_error()


def _pair_reasons(baseline: _RetainedScan, target: _RetainedScan) -> list[str]:
    if baseline.scope.id != target.scope.id:
        return ["scope_mismatch"]
    if (
        baseline.order is None
        or target.order is None
        or baseline.order[0] != target.order[0]
    ):
        return ["order_unproven"]
    if target.order[1] <= baseline.order[1]:
        return ["target_not_after_baseline"]
    return []


def _projection(scan: _RetainedScan, finding_id: str) -> dict[str, object] | None:
    selected = _representative(scan, finding_id)
    if selected is None:
        return None
    observation, normalized, _ = selected
    return {
        "scanId": scan.scan.id,
        "evidenceId": observation.evidence_id,
        "observationIds": sorted(row[0].id for row in scan.observations[finding_id])[
            :_MAX_PROJECTED_OBSERVATION_IDS
        ],
        "observationCount": len(scan.observations[finding_id]),
        "observationIdsTruncated": len(scan.observations[finding_id])
        > _MAX_PROJECTED_OBSERVATION_IDS,
        "scannerSeverity": normalized.scanner_severity.lower(),
        "ruleId": normalized.rule_id,
        "componentIdentity": normalized.component_identity,
        "installedVersion": normalized.installed_version,
    }


def _item(
    finding_id: str,
    baseline: _RetainedScan,
    target: _RetainedScan,
    pair_reasons: list[str],
    comparable: dict[str, bool],
) -> dict[str, object]:
    before = _representative(baseline, finding_id)
    after = _representative(target, finding_id)
    selected = after or before
    if selected is None:
        raise _integrity_error()
    kind = selected[1].finding_type
    event = target.events.get(finding_id)
    reasons = list(pair_reasons)
    classification = "observed_only"
    if not reasons and not comparable[kind]:
        reasons.append("coverage_not_authoritative")
    if not reasons:
        if (
            event is None
            or event.event_kind == "historical"
            or (
                before is not None
                and baseline.events[finding_id].event_kind == "historical"
            )
        ):
            reasons.append("transition_not_proven")
        elif before is not None and after is not None:
            classification = "unchanged" if before[2] == after[2] else "changed"
        elif before is not None and event.event_kind == "resolved":
            classification = "resolved"
        elif after is not None and event.event_kind in {"new", "regressed"}:
            classification = event.event_kind
        else:
            reasons.append("transition_not_proven")
    return {
        "findingId": finding_id,
        "type": kind,
        "classification": classification,
        "reasons": reasons,
        "baseline": _projection(baseline, finding_id),
        "target": _projection(target, finding_id),
        "eventId": event.id if event else None,
    }


def retained_scan_contents(
    session: Session, *, organisation_id: str, scan_id: str
) -> dict[str, object]:
    """Coverage per Finding type and the Findings one completed scan observed.

    Used by release readiness (G03): the same verified retained evidence as a
    comparison, for one scan. Overflow and integrity failures fail closed.
    """
    organisation_id = _query_uuid(organisation_id)
    scan_id = _query_uuid(scan_id)
    scan = session.scalar(
        select(Scan).where(Scan.organisation_id == organisation_id, Scan.id == scan_id)
    )
    if scan is None:
        raise _not_found()
    if scan.status != "completed":
        raise _invalid_query()
    with session.no_autoflush:
        try:
            retained = _load(session, scan)
            findings = []
            for finding_id in sorted(retained.observations):
                selected = _representative(retained, finding_id)
                if selected is None:
                    raise _integrity_error()
                normalized = selected[1]
                findings.append(
                    {
                        "findingId": finding_id,
                        "type": normalized.finding_type,
                        "severity": normalized.scanner_severity.lower(),
                    }
                )
        except (
            ScanProvenanceIntegrityError,
            FindingCorrelationError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OverflowError,
        ):
            raise _integrity_error() from None
    return {
        "scanId": scan.id,
        "subjectType": retained.scope.subject_type,
        "subjectIdentity": retained.scope.subject_identity,
        "coverage": {kind: _coverage_class(retained.coverage[kind]) for kind in _TYPES},
        "findings": findings,
    }


def _coverage_class(entry: dict[str, object]) -> str:
    """complete, unsupported (the target type cannot prove this type) or incomplete."""
    if entry["status"] == "complete_candidate":
        return "complete"
    if "unsupported_target_type" in cast(list[str], entry["reasons"]):
        return "unsupported"
    return "incomplete"
