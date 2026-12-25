"""Atomic canonical Finding correlation for completed scans."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import func, insert, select, tuple_
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from repocheck_api.adapters.sdk import FINDING_TYPES, NormalizedObservation
from repocheck_api.findings.core import (
    FindingCorrelationError,
    FindingIdentityV1,
    build_finding_identity,
    finding_metadata_digest,
    finding_metadata_snapshot,
)
from repocheck_api.findings.work import (
    lifecycle_work_items_prefetched,
    sync_work_with_lifecycle,
)
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingObservation,
    FindingPresence,
    FindingScanAssessment,
    FindingScope,
    FindingScopeTypeCursor,
    ImmutableTargetDigestRunCounter,
    IssuedScanRun,
    Observation,
    Organisation,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    Scan,
    ScanProfile,
    new_id,
)
from repocheck_api.scan_provenance.core import (
    CoverageProofV1,
    IssuedScanRunV1,
    ScanProfileV1,
    TrustedRunReceiptV1,
)
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)

_SCOPE_V1_VERSION = "finding-observational-scope-v1"
_ASSESSMENT_SCHEMA = "finding-coverage-assessment-v1"
_EVENT_SCHEMA = "finding-event-v1"
_SEVERITY_RANK = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_AUTHORITY_ORDER = FINDING_TYPES
# Rows handled per prefetch/flush round trip. Every Finding is still decided
# by the same per-Finding logic; a batch only replaces per-row lookups with
# one locked or unlocked query for the batch.
_BATCH_SIZE = 500


@dataclass(frozen=True, slots=True)
class CorrelationSummary:
    """Safe immutable summary of effects added for one completed scan."""

    finding_ids: tuple[str, ...]
    event_count: int
    assessment_id: str


@dataclass(frozen=True, slots=True)
class _ScanFacts:
    provenance_kind: str
    scope_fingerprint_version: str
    scope_fingerprint: str
    lineage_kind: str
    repository_id: str | None
    branch_id: str | None
    subject_type: str | None
    subject_identity: str | None
    scan_profile_id: str | None
    profile_digest: str | None
    run_row: IssuedScanRun | None
    run: IssuedScanRunV1 | None
    profile: ScanProfileV1 | None
    receipt: TrustedRunReceiptV1 | None
    proof: CoverageProofV1 | None
    proof_digest: str | None
    provenance_digest: str | None
    branch_generation: int | None
    assessment_sequence: int | None
    order_domain: str
    observed_at: datetime
    current_head_matched: bool
    authority_scope_eligible: bool
    coverage: dict[str, str]
    coverage_reasons: dict[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class _Candidate:
    observation: Observation
    normalized: NormalizedObservation
    metadata: dict[str, object]
    metadata_digest: str


def _invalid() -> FindingCorrelationError:
    return FindingCorrelationError()


def _canonical_json(payload: dict[str, object]) -> str:
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except TypeError, ValueError:
        raise _invalid() from None


def _digest(payload: dict[str, object]) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise _invalid()
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    try:
        return value.astimezone(UTC)
    except OverflowError, ValueError:
        raise _invalid() from None


def _lock_organisation(session: Session, organisation_id: str) -> None:
    # key_share=True without read=True emits PostgreSQL FOR NO KEY UPDATE.
    # It serializes canonical writes while remaining compatible with the
    # completion-audit FK KEY SHARE lock held before this service is called.
    row_id = session.scalar(_organisation_lock_statement(organisation_id))
    if row_id != organisation_id:
        raise _invalid()


def _organisation_lock_statement(organisation_id: str) -> Select[str]:
    return (
        select(Organisation.id)
        .where(Organisation.id == organisation_id)
        .with_for_update(key_share=True)
    )


def _scan_facts(session: Session, scan: Scan) -> _ScanFacts:
    if scan.status != "completed":
        raise _invalid()
    try:
        verify_scan_provenance(session, scan)
    except ScanProvenanceIntegrityError:
        raise _invalid() from None

    if scan.request_digest_version == "scan-request-v1":
        if any(
            value is not None
            for value in (
                scan.issued_run_id,
                scan.receipt_id,
                scan.provenance_snapshot,
                scan.provenance_digest,
                scan.coverage_equivalence_fingerprint,
                scan.coverage_equivalence_version,
            )
        ):
            raise _invalid()
        scope_payload: dict[str, object] = {
            "schemaVersion": _SCOPE_V1_VERSION,
            "organisationId": scan.organisation_id,
            "subjectType": scan.target_type,
            "subjectIdentity": scan.target_identity,
        }
        return _ScanFacts(
            provenance_kind="v1",
            scope_fingerprint_version=_SCOPE_V1_VERSION,
            scope_fingerprint=_digest(scope_payload),
            lineage_kind="immutable",
            repository_id=None,
            branch_id=None,
            subject_type=scan.target_type,
            subject_identity=scan.target_identity,
            scan_profile_id=None,
            profile_digest=None,
            run_row=None,
            run=None,
            profile=None,
            receipt=None,
            proof=None,
            proof_digest=None,
            provenance_digest=None,
            branch_generation=None,
            assessment_sequence=None,
            order_domain="observational-only-v1",
            observed_at=_utc(scan.created_at),
            current_head_matched=False,
            authority_scope_eligible=False,
            coverage={finding_type: "unproven" for finding_type in FINDING_TYPES},
            coverage_reasons={
                finding_type: ("legacy_observational_only",)
                for finding_type in FINDING_TYPES
            },
        )

    if scan.request_digest_version != "scan-request-v2":
        raise _invalid()
    snapshot = scan.provenance_snapshot
    if type(snapshot) is not dict:
        raise _invalid()
    try:
        run = IssuedScanRunV1.model_validate(snapshot["run"])
        profile = ScanProfileV1.model_validate(snapshot["profile"])
        receipt = TrustedRunReceiptV1.model_validate(snapshot["receipt"])
        proof = CoverageProofV1.model_validate(snapshot["coverageProof"])
    except KeyError, TypeError, ValueError:
        raise _invalid() from None

    if (
        scan.issued_run_id is None
        or scan.receipt_id is None
        or scan.provenance_digest is None
        or scan.coverage_equivalence_fingerprint is None
        or scan.coverage_equivalence_version is None
        or run.organization_id != scan.organisation_id
        or run.run_id != scan.issued_run_id
        or receipt.receipt_id != scan.receipt_id
        or run.subject_type != scan.target_type
        or run.subject_identity != scan.target_identity
        or receipt.subject_type != scan.target_type
        or receipt.subject_identity != scan.target_identity
        or proof.organization_id != scan.organisation_id
        or proof.run_id != run.run_id
        or proof.receipt_id != receipt.receipt_id
        or proof.profile_digest != run.profile_digest
        or proof.report_sha256 != scan.report_digest.removeprefix("sha256:")
        or proof.report_size_bytes != scan.report_size_bytes
    ):
        raise _invalid()

    run_row = session.scalar(
        select(IssuedScanRun).where(
            IssuedScanRun.organisation_id == scan.organisation_id,
            IssuedScanRun.id == scan.issued_run_id,
        )
    )
    if run_row is None:
        raise _invalid()
    profile_row = session.scalar(
        select(ScanProfile).where(
            ScanProfile.organisation_id == scan.organisation_id,
            ScanProfile.id == run_row.scan_profile_id,
        )
    )
    if (
        profile_row is None
        or run_row.profile_digest != run.profile_digest
        or profile_row.profile_digest != run.profile_digest
        or run_row.run_snapshot != snapshot["run"]
        or profile_row.profile_snapshot != snapshot["profile"]
    ):
        raise _invalid()

    is_repository = run.repository_id is not None
    if is_repository:
        if (
            run.branch_id is None
            or run.revision_id is None
            or run.branch_generation is None
            or run_row.branch_id != run.branch_id
            or run_row.branch_generation != run.branch_generation
            or run_row.repository_revision_id != run.revision_id
            or run_row.repository_id != run.repository_id
            or run_row.branch_head_event_id is None
        ):
            raise _invalid()
        branch = session.scalar(
            select(RepositoryBranch)
            .where(
                RepositoryBranch.organisation_id == scan.organisation_id,
                RepositoryBranch.repository_id == run.repository_id,
                RepositoryBranch.id == run.branch_id,
            )
            .with_for_update()
        )
        event = session.scalar(
            select(RepositoryBranchHeadEvent).where(
                RepositoryBranchHeadEvent.organisation_id == scan.organisation_id,
                RepositoryBranchHeadEvent.repository_id == run.repository_id,
                RepositoryBranchHeadEvent.branch_id == run.branch_id,
                RepositoryBranchHeadEvent.id == run_row.branch_head_event_id,
                RepositoryBranchHeadEvent.generation == run.branch_generation,
                RepositoryBranchHeadEvent.revision_id == run.revision_id,
            )
        )
        if branch is None or event is None:
            raise _invalid()
        current_head_matched = (
            branch.head_generation == run.branch_generation
            and branch.head_revision_id == run.revision_id
        )
        authority_scope_eligible = current_head_matched
        lineage_kind = "repository"
        repository_id = run.repository_id
        branch_id = run.branch_id
        subject_type = None
        subject_identity = None
        generation = run.branch_generation
    else:
        if (
            run.branch_id is not None
            or run.revision_id is not None
            or run.branch_generation is not None
            or run_row.branch_id is not None
            or run_row.repository_id is not None
            or run_row.branch_generation is not None
        ):
            raise _invalid()
        # Immutable targets have no source branch head. Only runs issued from
        # the digest-keyed counter share an ordering domain across equivalent
        # profile rows. Pre-cutover profile-keyed counters remain history-only.
        current_head_matched = False
        counter_id = run_row.immutable_target_digest_counter_id
        if counter_id is None:
            order_domain = "immutable-profile-counter-incomparable-v1"
            authority_scope_eligible = False
        else:
            counter = session.get(ImmutableTargetDigestRunCounter, counter_id)
            counter_profile = (
                session.get(ScanProfile, counter.scan_profile_id)
                if counter is not None
                else None
            )
            if (
                counter is None
                or counter.organisation_id != scan.organisation_id
                or counter.profile_digest != run.profile_digest
                or counter.subject_type != run.subject_type
                or counter.subject_identity != run.subject_identity
                or counter.last_sequence < run.assessment_sequence
                or counter_profile is None
                or counter_profile.organisation_id != scan.organisation_id
                or counter_profile.profile_digest != run.profile_digest
            ):
                raise _invalid()
            order_domain = "immutable-target-profile-digest-v1"
            authority_scope_eligible = True
        lineage_kind = "immutable"
        repository_id = None
        branch_id = None
        subject_type = scan.target_type
        subject_identity = scan.target_identity
        generation = None

    if (
        run.assessment_sequence < 1
        or run.profile_digest != proof.profile_digest
        or scan.coverage_equivalence_version is None
        or len(scan.coverage_equivalence_fingerprint) != 64
    ):
        raise _invalid()

    coverage: dict[str, str] = {
        str(item.finding_type): str(item.status) for item in proof.coverage
    }
    reasons: dict[str, tuple[str, ...]] = {
        str(item.finding_type): tuple(str(reason) for reason in item.reasons)
        for item in proof.coverage
    }
    if set(coverage) != set(FINDING_TYPES):
        raise _invalid()
    return _ScanFacts(
        provenance_kind="v2",
        scope_fingerprint_version=scan.coverage_equivalence_version,
        scope_fingerprint=scan.coverage_equivalence_fingerprint,
        lineage_kind=lineage_kind,
        repository_id=repository_id,
        branch_id=branch_id,
        subject_type=subject_type,
        subject_identity=subject_identity,
        scan_profile_id=run_row.scan_profile_id,
        profile_digest=run.profile_digest,
        run_row=run_row,
        run=run,
        profile=profile,
        receipt=receipt,
        proof=proof,
        proof_digest=proof.proof_digest,
        provenance_digest=scan.provenance_digest,
        branch_generation=generation,
        assessment_sequence=run.assessment_sequence,
        order_domain=(
            "repository-branch-generation-v1" if is_repository else order_domain
        ),
        observed_at=_utc(receipt.completed_at),
        current_head_matched=current_head_matched,
        authority_scope_eligible=authority_scope_eligible,
        coverage=coverage,
        coverage_reasons=reasons,
    )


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
        result.append((observation, normalized))
    for start in range(0, len(result), _BATCH_SIZE):
        batch = result[start : start + _BATCH_SIZE]
        persisted_by_id = {
            row.id: row
            for row in session.scalars(
                select(Observation).where(
                    Observation.organisation_id == scan.organisation_id,
                    Observation.scan_id == scan.id,
                    Observation.evidence_id == scan.evidence_id,
                    Observation.id.in_([observation.id for observation, _ in batch]),
                )
            )
        }
        for observation, normalized in batch:
            persisted = persisted_by_id.get(observation.id)
            if (
                persisted is None
                or persisted.fingerprint_version != normalized.fingerprint_version
                or persisted.fingerprint != normalized.fingerprint
            ):
                raise _invalid()
            # The persisted row is normally this very (identity-mapped) object,
            # whose payload and location were compared above.
            if persisted is not observation and (
                persisted.normalized_payload != normalized.as_dict()
                or persisted.location != normalized.location.as_dict()
            ):
                raise _invalid()
    persisted_ids = session.scalars(
        select(Observation.id).where(
            Observation.organisation_id == scan.organisation_id,
            Observation.scan_id == scan.id,
        )
    ).all()
    if len(persisted_ids) != len(seen_ids) or set(persisted_ids) != seen_ids:
        raise _invalid()
    return result


def _get_scope(session: Session, scan: Scan, facts: _ScanFacts) -> FindingScope:
    scope = session.scalar(
        select(FindingScope)
        .where(
            FindingScope.organisation_id == scan.organisation_id,
            FindingScope.fingerprint_version == facts.scope_fingerprint_version,
            FindingScope.fingerprint == facts.scope_fingerprint,
        )
        .with_for_update()
    )
    expected = (
        facts.lineage_kind,
        facts.repository_id,
        facts.branch_id,
        facts.subject_type,
        facts.subject_identity,
        facts.profile_digest,
        facts.provenance_kind,
    )
    if scope is None:
        scope = FindingScope(
            id=new_id(),
            organisation_id=scan.organisation_id,
            fingerprint_version=facts.scope_fingerprint_version,
            fingerprint=facts.scope_fingerprint,
            lineage_kind=facts.lineage_kind,
            repository_id=facts.repository_id,
            branch_id=facts.branch_id,
            subject_type=facts.subject_type,
            subject_identity=facts.subject_identity,
            scan_profile_id=facts.scan_profile_id,
            profile_digest=facts.profile_digest,
            provenance_kind=facts.provenance_kind,
        )
        session.add(scope)
        session.flush()
        return scope
    actual = (
        scope.lineage_kind,
        scope.repository_id,
        scope.branch_id,
        scope.subject_type,
        scope.subject_identity,
        scope.profile_digest,
        scope.provenance_kind,
    )
    if actual != expected:
        raise _invalid()
    # Equal profile digests can have different profile row IDs. Preserve the
    # first valid scope FK while reusing the digest-equivalent scope.
    return scope


def _assessment_snapshot(facts: _ScanFacts) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    for finding_type in _AUTHORITY_ORDER:
        status = facts.coverage[finding_type]
        authoritative = (
            facts.provenance_kind == "v2"
            and facts.authority_scope_eligible
            and status == "complete_candidate"
        )
        reasons = list(facts.coverage_reasons[finding_type])
        if status != "complete_candidate":
            reasons.append("coverage_not_complete_candidate")
        elif not facts.authority_scope_eligible:
            reasons.append(
                "incomparable_legacy_immutable_order"
                if facts.order_domain == "immutable-profile-counter-incomparable-v1"
                else "historical_head"
            )
        entries.append(
            {
                "findingType": finding_type,
                "status": status,
                "reasons": sorted(set(reasons)),
                "authoritative": authoritative,
            }
        )
    return {
        "schemaVersion": _ASSESSMENT_SCHEMA,
        "provenanceKind": facts.provenance_kind,
        "scopeFingerprintVersion": facts.scope_fingerprint_version,
        "scopeFingerprint": facts.scope_fingerprint,
        "proofDigest": facts.proof_digest,
        "provenanceDigest": facts.provenance_digest,
        "currentHeadMatched": facts.current_head_matched,
        "orderDomain": facts.order_domain,
        "types": entries,
    }


def _assessment_for_scan(
    session: Session,
    scan: Scan,
    scope: FindingScope,
    facts: _ScanFacts,
    observation_ids: set[str],
) -> tuple[FindingScanAssessment, bool]:
    existing = session.scalar(
        select(FindingScanAssessment)
        .where(
            FindingScanAssessment.organisation_id == scan.organisation_id,
            FindingScanAssessment.scan_id == scan.id,
        )
        .with_for_update()
    )
    if existing is not None:
        if (
            existing.scope_id != scope.id
            or existing.issued_run_id != scan.issued_run_id
            or existing.branch_generation != facts.branch_generation
            or existing.assessment_sequence != facts.assessment_sequence
            or existing.provenance_digest != facts.provenance_digest
            or existing.proof_digest != facts.proof_digest
        ):
            raise _invalid()
        links = session.scalars(
            select(FindingObservation.observation_id).where(
                FindingObservation.organisation_id == scan.organisation_id,
                FindingObservation.scan_id == scan.id,
                FindingObservation.assessment_id == existing.id,
            )
        ).all()
        if set(links) != observation_ids or len(links) != len(observation_ids):
            raise _invalid()
        return existing, True

    assessment = FindingScanAssessment(
        id=new_id(),
        organisation_id=scan.organisation_id,
        scope_id=scope.id,
        scan_id=scan.id,
        issued_run_id=scan.issued_run_id,
        branch_generation=facts.branch_generation,
        assessment_sequence=facts.assessment_sequence,
        provenance_digest=facts.provenance_digest,
        proof_digest=facts.proof_digest,
        coverage_snapshot=_assessment_snapshot(facts),
        current_head_matched=facts.current_head_matched,
        observed_at=facts.observed_at,
    )
    session.add(assessment)
    session.flush()
    return assessment, False


_AssessmentOrder = tuple[str, tuple[int, ...]]


def _order(
    session: Session, assessment: FindingScanAssessment
) -> _AssessmentOrder | None:
    if assessment.issued_run_id is None:
        if assessment.assessment_sequence is not None:
            raise _invalid()
        if assessment.coverage_snapshot.get("orderDomain") not in (
            None,
            "observational-only-v1",
        ):
            raise _invalid()
        return None
    if assessment.assessment_sequence is None:
        raise _invalid()
    order: tuple[int, ...] | None
    run = session.get(IssuedScanRun, assessment.issued_run_id)
    if (
        run is None
        or run.organisation_id != assessment.organisation_id
        or run.assessment_sequence != assessment.assessment_sequence
    ):
        raise _invalid()
    if run.repository_id is not None:
        if (
            run.branch_id is None
            or run.branch_generation is None
            or assessment.branch_generation != run.branch_generation
            or run.immutable_target_digest_counter_id is not None
        ):
            raise _invalid()
        domain = "repository-branch-generation-v1"
        order = (run.branch_generation, run.assessment_sequence)
    else:
        if assessment.branch_generation is not None:
            raise _invalid()
        counter_id = run.immutable_target_digest_counter_id
        if counter_id is None:
            domain = "immutable-profile-counter-incomparable-v1"
            order = None
        else:
            counter = session.get(ImmutableTargetDigestRunCounter, counter_id)
            counter_profile = (
                session.get(ScanProfile, counter.scan_profile_id)
                if counter is not None
                else None
            )
            if (
                counter is None
                or counter.organisation_id != assessment.organisation_id
                or counter.profile_digest != run.profile_digest
                or counter.subject_type != run.subject_type
                or counter.subject_identity != run.subject_identity
                or counter.last_sequence < run.assessment_sequence
                or counter_profile is None
                or counter_profile.organisation_id != assessment.organisation_id
                or counter_profile.profile_digest != run.profile_digest
            ):
                raise _invalid()
            domain = "immutable-target-profile-digest-v1"
            order = (run.assessment_sequence,)
    stored_domain = assessment.coverage_snapshot.get("orderDomain")
    if stored_domain is not None and stored_domain != domain:
        raise _invalid()
    if order is None:
        return None
    return (domain, order)


def _compare_orders(
    incoming: _AssessmentOrder | None, previous: _AssessmentOrder | None
) -> int | None:
    """Compare only within a proved domain; None domains remain incomparable."""
    if incoming is None:
        return None
    if previous is None:
        return 1
    if incoming[0] != previous[0]:
        raise _invalid()
    return (incoming[1] > previous[1]) - (incoming[1] < previous[1])


def _order_is_at_most(
    incoming: _AssessmentOrder | None, previous: _AssessmentOrder | None
) -> bool:
    comparison = _compare_orders(incoming, previous)
    return comparison is not None and comparison <= 0


def _order_is_at_least(
    incoming: _AssessmentOrder | None, previous: _AssessmentOrder | None
) -> bool:
    comparison = _compare_orders(incoming, previous)
    return comparison is not None and comparison >= 0


def _assessment_order_by_id(
    session: Session, organisation_id: str, assessment_id: str | None
) -> _AssessmentOrder | None:
    if assessment_id is None:
        return None
    row = session.get(FindingScanAssessment, assessment_id)
    if row is None or row.organisation_id != organisation_id:
        raise _invalid()
    return _order(session, row)


class _OrderMemo:
    """Assessment orders resolved once per correlation.

    ``_order`` reads the immutable run/counter rows behind an assessment. The
    session only weakly holds those rows, so repeated per-Finding lookups
    re-queried them; the result for one assessment cannot change within the
    correlation transaction and is computed (and validated) once.
    """

    def __init__(self, session: Session, organisation_id: str) -> None:
        self._session = session
        self._organisation_id = organisation_id
        self._orders: dict[str, _AssessmentOrder | None] = {}

    def of(self, assessment: FindingScanAssessment) -> _AssessmentOrder | None:
        if assessment.id not in self._orders:
            self._orders[assessment.id] = _order(self._session, assessment)
        return self._orders[assessment.id]

    def by_id(self, assessment_id: str | None) -> _AssessmentOrder | None:
        if assessment_id is None:
            return None
        if assessment_id not in self._orders:
            self._orders[assessment_id] = _assessment_order_by_id(
                self._session, self._organisation_id, assessment_id
            )
        return self._orders[assessment_id]


def _observation_groups(
    pairs: list[tuple[Observation, NormalizedObservation]],
    scan: Scan,
    facts: _ScanFacts,
) -> dict[tuple[str, str, str], tuple[FindingIdentityV1, _Candidate]]:
    grouped: dict[tuple[str, str, str], list[tuple[FindingIdentityV1, _Candidate]]] = (
        defaultdict(list)
    )
    for observation, normalized in pairs:
        try:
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
            metadata = finding_metadata_snapshot(normalized)
            metadata_digest = finding_metadata_digest(normalized)
        except FindingCorrelationError:
            raise
        except Exception:
            raise _invalid() from None
        key: tuple[str, str, str] = (
            identity.finding_type,
            identity.fingerprint_version,
            identity.fingerprint,
        )
        grouped[key].append(
            (
                identity,
                _Candidate(observation, normalized, metadata, metadata_digest),
            )
        )

    selected: dict[tuple[str, str, str], tuple[FindingIdentityV1, _Candidate]] = {}
    for key, candidates in grouped.items():
        identity = candidates[0][0]
        if any(
            candidate_identity.as_dict() != identity.as_dict()
            for candidate_identity, _ in candidates[1:]
        ):
            raise _invalid()
        selected_candidate = min(
            (candidate for _, candidate in candidates),
            key=lambda candidate: (
                -_SEVERITY_RANK[candidate.normalized.scanner_severity],
                candidate.metadata_digest,
            ),
        )
        selected[key] = (identity, selected_candidate)
    return selected


def _findings_for_identities(
    session: Session,
    scan: Scan,
    entries: Sequence[tuple[FindingIdentityV1, _Candidate]],
    observed_at: datetime,
) -> list[tuple[Finding, bool]]:
    """Lock existing canonical Findings of a batch, creating the missing ones.

    One locked query replaces a locked lookup per identity; new Findings are
    inserted together. Identity checks are unchanged.
    """
    keys = [
        (identity.finding_type, identity.fingerprint_version, identity.fingerprint)
        for identity, _ in entries
    ]
    existing: dict[tuple[str, str, str], Finding] = {}
    if keys:
        for row in session.scalars(
            select(Finding)
            .where(
                Finding.organisation_id == scan.organisation_id,
                tuple_(
                    Finding.finding_type,
                    Finding.fingerprint_version,
                    Finding.fingerprint,
                ).in_(keys),
            )
            .order_by(
                Finding.finding_type, Finding.fingerprint_version, Finding.fingerprint
            )
            .with_for_update()
        ):
            key = (row.finding_type, row.fingerprint_version, row.fingerprint)
            existing[key] = row
    result: list[tuple[Finding, bool]] = []
    created = False
    for key, (identity, candidate) in zip(keys, entries, strict=True):
        finding = existing.get(key)
        if finding is not None:
            if finding.identity_snapshot != identity.as_dict():
                raise _invalid()
            result.append((finding, False))
            continue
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
            metadata_snapshot=candidate.metadata,
            metadata_digest=candidate.metadata_digest,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
            resolved_at=None,
            last_event_sequence=0,
        )
        session.add(finding)
        result.append((finding, True))
        created = True
    if created:
        session.flush()
    return result


def _findings_with_current_presence(
    session: Session, organisation_id: str, finding_ids: Sequence[str]
) -> set[str]:
    if not finding_ids:
        return set()
    return set(
        session.scalars(
            select(FindingPresence.finding_id)
            .where(
                FindingPresence.organisation_id == organisation_id,
                FindingPresence.finding_id.in_(finding_ids),
                FindingPresence.state.in_(("active", "resolved")),
            )
            .distinct()
        )
    )


def _locked_scope_presences(
    session: Session, organisation_id: str, scope_id: str, finding_ids: Sequence[str]
) -> dict[str, FindingPresence]:
    if not finding_ids:
        return {}
    return {
        row.finding_id: row
        for row in session.scalars(
            select(FindingPresence)
            .where(
                FindingPresence.organisation_id == organisation_id,
                FindingPresence.finding_id.in_(finding_ids),
                FindingPresence.scope_id == scope_id,
            )
            .order_by(FindingPresence.finding_id)
            .with_for_update()
        )
    }


class _AggregateReads:
    """Every row ``_aggregate_finding`` reads for a batch of Findings.

    The presences (with their scopes) of each Finding and the tracking flag of
    each referenced branch are loaded once per batch. Presences this batch
    adds are registered here, so an aggregate sees exactly the rows a flushed
    per-Finding query would return. Canonical writers hold the organisation
    lock, so no other transaction changes these rows meanwhile.
    """

    def __init__(
        self,
        session: Session,
        organisation_id: str,
        findings: Sequence[Finding],
        *,
        extra_scopes: Sequence[FindingScope] = (),
    ) -> None:
        self._rows: dict[str, list[tuple[FindingPresence, FindingScope]]] = {
            finding.id: [] for finding in findings
        }
        if findings:
            for presence, scope in session.execute(
                select(FindingPresence, FindingScope)
                .join(
                    FindingScope,
                    (FindingScope.organisation_id == FindingPresence.organisation_id)
                    & (FindingScope.id == FindingPresence.scope_id),
                )
                .where(
                    FindingPresence.organisation_id == organisation_id,
                    FindingPresence.finding_id.in_(list(self._rows)),
                )
            ).tuples():
                self._rows[presence.finding_id].append((presence, scope))
        branch_ids = {
            scope.branch_id
            for rows in self._rows.values()
            for _, scope in rows
            if scope.branch_id is not None
        } | {scope.branch_id for scope in extra_scopes if scope.branch_id is not None}
        self._tracked: dict[tuple[str, str], bool] = {}
        if branch_ids:
            for repository_id, branch_id, is_tracked in session.execute(
                select(
                    RepositoryBranch.repository_id,
                    RepositoryBranch.id,
                    RepositoryBranch.is_tracked,
                ).where(
                    RepositoryBranch.organisation_id == organisation_id,
                    RepositoryBranch.id.in_(sorted(branch_ids)),
                )
            ).tuples():
                self._tracked[(repository_id, branch_id)] = is_tracked

    def add(self, presence: FindingPresence, scope: FindingScope) -> None:
        self._rows[presence.finding_id].append((presence, scope))

    def rows(self, finding: Finding) -> list[tuple[FindingPresence, FindingScope]]:
        return self._rows[finding.id]

    def is_tracked(self, finding: Finding, branch_id: str) -> bool | None:
        if finding.repository_id is None:
            return None
        return self._tracked.get((finding.repository_id, branch_id))


def _aggregate_finding(
    session: Session, finding: Finding, reads: _AggregateReads | None = None
) -> None:
    rows: Sequence[tuple[FindingPresence, FindingScope]]
    if reads is not None:
        rows = reads.rows(finding)
    else:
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
        session, finding, rows=rows, reads=reads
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
    reads: _AggregateReads | None = None,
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
        if reads is not None:
            is_tracked = reads.is_tracked(finding, scope.branch_id)
        else:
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


def _event_payload(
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
) -> dict[str, object]:
    order: dict[str, object] | None = None
    if facts.order_domain == "repository-branch-generation-v1":
        if facts.assessment_sequence is None or facts.branch_generation is None:
            raise _invalid()
        order = {"assessmentSequence": facts.assessment_sequence}
        order["branchGeneration"] = facts.branch_generation
    elif facts.order_domain == "immutable-target-profile-digest-v1":
        if facts.assessment_sequence is None:
            raise _invalid()
        order = {"assessmentSequence": facts.assessment_sequence}
    return {
        "schemaVersion": _EVENT_SCHEMA,
        "eventKind": event_kind,
        "scanId": scan.id,
        "assessmentId": assessment.id,
        "scopeFingerprint": scope.fingerprint,
        "orderDomain": facts.order_domain,
        "findingType": finding.finding_type,
        "fingerprintVersion": finding.fingerprint_version,
        "fingerprint": finding.fingerprint,
        "previousPresenceState": previous_presence_state,
        "presenceState": presence.state,
        "previousFindingState": previous_finding_state,
        "findingState": finding.state,
        "previousMetadataDigest": previous_metadata_digest,
        "metadataDigest": presence.metadata_digest,
        "newPresence": new_presence,
        "sourceOrder": order,
        "proofDigest": facts.proof_digest,
        "provenanceDigest": facts.provenance_digest,
    }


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
    sink: list[FindingEvent] | None = None,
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
    if sink is None:
        session.add(event)
    else:
        # Added after the batch's presences are flushed (events reference them).
        sink.append(event)
    return event


def _cursor_for_type(
    session: Session,
    organisation_id: str,
    scope_id: str,
    finding_type: str,
) -> tuple[FindingScopeTypeCursor | None, FindingScanAssessment | None]:
    cursor = session.scalar(
        select(FindingScopeTypeCursor)
        .where(
            FindingScopeTypeCursor.organisation_id == organisation_id,
            FindingScopeTypeCursor.scope_id == scope_id,
            FindingScopeTypeCursor.finding_type == finding_type,
        )
        .with_for_update()
    )
    if cursor is None:
        return None, None
    assessment = session.scalar(
        select(FindingScanAssessment).where(
            FindingScanAssessment.organisation_id == organisation_id,
            FindingScanAssessment.scope_id == scope_id,
            FindingScanAssessment.id == cursor.assessment_id,
        )
    )
    if assessment is None:
        raise _invalid()
    return cursor, assessment


def _cursor_is_newer(
    session: Session,
    incoming: FindingScanAssessment,
    cursor_assessment: FindingScanAssessment | None,
) -> bool:
    if cursor_assessment is None:
        return _order(session, incoming) is not None
    comparison = _compare_orders(
        _order(session, incoming), _order(session, cursor_assessment)
    )
    return comparison == 1


def _ensure_observation_links(
    session: Session,
    scan: Scan,
    assessment: FindingScanAssessment,
    identity_by_observation: dict[str, str],
) -> None:
    items = list(identity_by_observation.items())
    for start in range(0, len(items), _BATCH_SIZE):
        batch = items[start : start + _BATCH_SIZE]
        existing = session.scalar(
            select(FindingObservation.id)
            .where(
                FindingObservation.organisation_id == scan.organisation_id,
                FindingObservation.observation_id.in_(
                    [observation_id for observation_id, _ in batch]
                ),
            )
            .limit(1)
        )
        if existing is not None:
            raise _invalid()
        # Plain bulk INSERT: link rows are write-only here and need no
        # identity-map entries.
        session.execute(
            insert(FindingObservation),
            [
                {
                    "id": new_id(),
                    "organisation_id": scan.organisation_id,
                    "finding_id": finding_id,
                    "observation_id": observation_id,
                    "scan_id": scan.id,
                    "assessment_id": assessment.id,
                }
                for observation_id, finding_id in batch
            ],
        )


def _flush_batch(session: Session, events: list[FindingEvent]) -> None:
    """Persist a batch: Finding/presence/work changes first, then its events."""
    session.flush()
    if events:
        session.add_all(events)
        session.flush()
        events.clear()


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
    finding: Finding,
    finding_created: bool,
    had_current_presence: bool,
    presence: FindingPresence | None,
    reads: _AggregateReads,
    events: list[FindingEvent],
    orders: _OrderMemo,
) -> tuple[Finding, str, bool]:
    """Apply one positive identity using its batch-prefetched rows.

    ``finding`` is locked (or new), ``had_current_presence`` reflects the rows
    before this scan, and ``presence`` is this scope's locked presence.
    """
    previous_finding_metadata_digest = finding.metadata_digest
    previous_finding_state = finding.state
    incoming_order = orders.of(assessment)
    cursor_order = (
        orders.of(cursor_assessment) if cursor_assessment is not None else None
    )
    current_positive_order = (
        orders.by_id(presence.last_positive_assessment_id)
        if presence is not None
        else None
    )
    current_applied_order = (
        orders.by_id(presence.last_applied_assessment_id)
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
            reads.add(presence, scope)
            _aggregate_finding(session, finding, reads)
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
                sink=events,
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
            reads.add(presence, scope)
            _aggregate_finding(session, finding, reads)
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
                sink=events,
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
        reads.add(presence, scope)
        finding.last_seen_at = max(_utc(finding.last_seen_at), facts.observed_at)
        _aggregate_finding(session, finding, reads)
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
            sink=events,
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
            sink=events,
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
    _aggregate_finding(session, finding, reads)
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
        sink=events,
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
    reads: _AggregateReads | None = None,
    events: list[FindingEvent] | None = None,
) -> None:
    previous_finding_state = finding.state
    presence.state = "resolved"
    presence.last_applied_assessment_id = assessment.id
    presence.resolved_at = resolved_at
    _aggregate_finding(session, finding, reads)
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
        sink=events,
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
    orders: _OrderMemo,
) -> None:
    if facts.provenance_kind != "v2" or not facts.authority_scope_eligible:
        return
    order = orders.of(assessment)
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

        # The rows this used to lock with one presence-to-Finding join are
        # locked in two steps that cannot degrade into a nested-loop scan when
        # the scope's presences were all written in this transaction: active
        # presences of the scope (one index read), then, per batch, the
        # unobserved Findings of this type and their presences, re-checked
        # under lock. Observed Findings and their presences in this scope were
        # already locked (or inserted) by this transaction.
        active = session.execute(
            select(FindingPresence.id, FindingPresence.finding_id).where(
                FindingPresence.organisation_id == scan.organisation_id,
                FindingPresence.scope_id == scope.id,
                FindingPresence.state == "active",
            )
        ).all()
        unobserved = sorted(
            (finding_id, presence_id)
            for presence_id, finding_id in active
            if finding_id not in observed_finding_ids
        )
        presence_rows: list[tuple[str, str, str | None, str | None]] = []
        for start in range(0, len(unobserved), _BATCH_SIZE):
            batch = unobserved[start : start + _BATCH_SIZE]
            typed = set(
                session.scalars(
                    select(Finding.id)
                    .where(
                        Finding.organisation_id == scan.organisation_id,
                        Finding.id.in_([finding_id for finding_id, _ in batch]),
                        Finding.finding_type == finding_type,
                    )
                    .order_by(Finding.id)
                    .with_for_update()
                )
            )
            presence_ids = [
                presence_id for finding_id, presence_id in batch if finding_id in typed
            ]
            if not presence_ids:
                continue
            presence_rows.extend(
                session.execute(
                    select(
                        FindingPresence.id,
                        FindingPresence.finding_id,
                        FindingPresence.last_positive_assessment_id,
                        FindingPresence.last_applied_assessment_id,
                    )
                    .where(
                        FindingPresence.organisation_id == scan.organisation_id,
                        FindingPresence.id.in_(presence_ids),
                        FindingPresence.scope_id == scope.id,
                        FindingPresence.state == "active",
                    )
                    .order_by(FindingPresence.id)
                    .with_for_update()
                ).tuples()
            )
        to_resolve: list[tuple[str, str]] = []
        for presence_id, finding_id, positive_id, applied_id in presence_rows:
            if finding_id in observed_finding_ids:
                continue
            positive_order = orders.by_id(positive_id)
            applied_order = orders.by_id(applied_id)
            if any(
                _order_is_at_least(prior, order)
                for prior in (positive_order, applied_order)
            ):
                continue
            to_resolve.append((presence_id, finding_id))
        for start in range(0, len(to_resolve), _BATCH_SIZE):
            _resolve_batch(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                batch=to_resolve[start : start + _BATCH_SIZE],
                event_findings=event_findings,
            )


def _resolve_batch(
    session: Session,
    *,
    scan: Scan,
    assessment: FindingScanAssessment,
    scope: FindingScope,
    facts: _ScanFacts,
    batch: Sequence[tuple[str, str]],
    event_findings: set[str],
) -> None:
    finding_ids = [finding_id for _, finding_id in batch]
    findings = {
        row.id: row
        for row in session.scalars(
            select(Finding).where(
                Finding.organisation_id == scan.organisation_id,
                Finding.id.in_(finding_ids),
            )
        )
    }
    presences = {
        row.id: row
        for row in session.scalars(
            select(FindingPresence).where(
                FindingPresence.organisation_id == scan.organisation_id,
                FindingPresence.id.in_([presence_id for presence_id, _ in batch]),
            )
        )
    }
    ordered = [findings[finding_id] for finding_id in finding_ids]
    reads = _AggregateReads(session, scan.organisation_id, ordered)
    events: list[FindingEvent] = []
    with lifecycle_work_items_prefetched(session, scan.organisation_id, finding_ids):
        for presence_id, finding_id in batch:
            _resolve_presence(
                session,
                scan=scan,
                assessment=assessment,
                scope=scope,
                facts=facts,
                finding=findings[finding_id],
                presence=presences[presence_id],
                resolved_at=facts.observed_at,
                reads=reads,
                events=events,
            )
            event_findings.add(finding_id)
        _flush_batch(session, events)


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
        ordered_keys = sorted(candidates)
        orders = _OrderMemo(session, scan.organisation_id)
        for start in range(0, len(ordered_keys), _BATCH_SIZE):
            batch_keys = ordered_keys[start : start + _BATCH_SIZE]
            entries = [candidates[key] for key in batch_keys]
            located = _findings_for_identities(
                session, scan, entries, facts.observed_at
            )
            batch_ids = [finding.id for finding, _ in located]
            with_current = _findings_with_current_presence(
                session,
                scan.organisation_id,
                [finding.id for finding, created in located if not created],
            )
            scope_presences = _locked_scope_presences(
                session, scan.organisation_id, scope.id, batch_ids
            )
            reads = _AggregateReads(
                session,
                scan.organisation_id,
                [finding for finding, _ in located],
                extra_scopes=(scope,),
            )
            events: list[FindingEvent] = []
            with lifecycle_work_items_prefetched(
                session, scan.organisation_id, batch_ids
            ):
                for key, (identity, candidate), (located_finding, created) in zip(
                    batch_keys, entries, located, strict=True
                ):
                    finding, event_kind, _ = _process_positive(
                        session,
                        scan=scan,
                        assessment=assessment,
                        scope=scope,
                        facts=facts,
                        identity=identity,
                        candidate=candidate,
                        cursor_assessment=cursor_before[identity.finding_type],
                        finding=located_finding,
                        finding_created=created,
                        had_current_presence=located_finding.id in with_current,
                        presence=scope_presences.get(located_finding.id),
                        reads=reads,
                        events=events,
                        orders=orders,
                    )
                    linked_finding_ids.add(finding.id)
                    finding_by_identity[key] = finding.id
                    if event_kind:
                        event_finding_ids.add(finding.id)
                _flush_batch(session, events)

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
            orders=orders,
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


def recompute_repository_operational_states(
    session: Session,
    *,
    organisation_id: str,
    repository_id: str,
) -> None:
    """Refresh derived repository Finding operation from tracked branches."""
    _lock_organisation(session, organisation_id)
    findings = session.scalars(
        select(Finding)
        .where(
            Finding.organisation_id == organisation_id,
            Finding.lineage_kind == "repository",
            Finding.repository_id == repository_id,
        )
        .order_by(Finding.id)
        .with_for_update()
    ).all()
    for finding in findings:
        finding.operational_state = _repository_operational_state(session, finding)
        sync_work_with_lifecycle(session, finding)


__all__ = [
    "CorrelationSummary",
    "FindingCorrelationError",
    "correlate_scan_result",
    "recompute_repository_operational_states",
]
