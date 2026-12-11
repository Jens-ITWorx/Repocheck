"""Reconcile retained repository vulnerability evidence after a profile expansion."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import cast
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from repocheck_api.browse.comparison import retained_scan_contents
from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence import MAX_EVIDENCE_BYTES
from repocheck_api.evidence.blob_retention import require_raw_admission
from repocheck_api.evidence.storage import EvidenceReader, S3EvidenceStore
from repocheck_api.findings.service import (
    _assessment_order_by_id,
    _assessment_snapshot,
    _digest,
    _lock_organisation,
    _order,
    _order_is_at_least,
    _order_is_at_most,
    _resolve_presence,
    _scan_facts,
    _ScanFacts,
)
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Finding,
    FindingEvent,
    FindingPresence,
    FindingScanAssessment,
    FindingScope,
    RepositoryBranch,
    RepositoryBranchRunCounter,
    Scan,
)
from repocheck_api.risk.service import evaluate_findings
from repocheck_api.scan_provenance.core import parse_bounded_trivy_report
from repocheck_api.settings import Settings

_MODE = "repository-vulnerability-os-analyzer-expansion-v1"
_LIBRARY = "vulnerability_library"
_OS = "vulnerability_os"
_LIMIT = 500
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class ProfileReconciliationError(ValueError):
    """A retained scan, scope or plan failed the operator's proof gate."""


@dataclass(frozen=True, slots=True)
class _BoundScan:
    scan: Scan
    assessment: FindingScanAssessment
    scope: FindingScope
    facts: _ScanFacts


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ProfileReconciliationError(code)


def _canonical_uuid(value: str) -> str:
    try:
        if str(UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a canonical UUID")


def _load(session: Session, organisation_id: str, scan_id: str) -> _BoundScan:
    scan = session.get(Scan, scan_id)
    if scan is None or scan.organisation_id != organisation_id:
        raise ProfileReconciliationError("RECONCILIATION_SCAN_NOT_FOUND")
    facts = _scan_facts(session, scan)
    assessment = session.scalar(
        select(FindingScanAssessment).where(
            FindingScanAssessment.organisation_id == organisation_id,
            FindingScanAssessment.scan_id == scan_id,
        )
    )
    scope = session.get(FindingScope, assessment.scope_id) if assessment else None
    if (
        assessment is None
        or scope is None
        or facts.run_row is None
        or facts.profile is None
        or facts.receipt is None
        or facts.provenance_kind != "v2"
        or facts.lineage_kind != "repository"
        or scope.organisation_id != organisation_id
        or scope.lineage_kind != facts.lineage_kind
        or scope.repository_id != facts.repository_id
        or scope.branch_id != facts.branch_id
        or scope.provenance_kind != facts.provenance_kind
        or scope.profile_digest != facts.profile_digest
        or scope.fingerprint != facts.scope_fingerprint
        or scope.fingerprint_version != facts.scope_fingerprint_version
        or assessment.issued_run_id != facts.run_row.id
        or assessment.branch_generation != facts.branch_generation
        or assessment.assessment_sequence != facts.assessment_sequence
        or assessment.provenance_digest != facts.provenance_digest
        or assessment.proof_digest != facts.proof_digest
        or not assessment.current_head_matched
        or assessment.coverage_snapshot
        != _assessment_snapshot(
            replace(facts, current_head_matched=True, authority_scope_eligible=True)
        )
    ):
        raise ProfileReconciliationError("RECONCILIATION_INVALID_PROVENANCE")
    return _BoundScan(scan, assessment, scope, facts)


def _validate_pair(
    session: Session,
    baseline: _BoundScan,
    anchor: _BoundScan,
    verification: _BoundScan,
    revision: str,
    report_sha256: str,
) -> None:
    old, weak, strong = (item.facts for item in (baseline, anchor, verification))
    weak_run, strong_run = weak.run_row, strong.run_row
    if (
        weak_run is None
        or strong_run is None
        or weak.profile is None
        or strong.profile is None
        or weak.receipt is None
        or strong.receipt is None
    ):
        raise ProfileReconciliationError("RECONCILIATION_INVALID_PROVENANCE")
    branch = session.get(RepositoryBranch, strong.branch_id)
    _require(
        baseline.scope.id == anchor.scope.id
        and anchor.scope.id != verification.scope.id
        and old.profile_digest == weak.profile_digest
        and old.repository_id == weak.repository_id == strong.repository_id
        and old.branch_id == weak.branch_id == strong.branch_id
        and branch is not None
        and branch.is_tracked
        and weak.current_head_matched
        and strong.current_head_matched
        and weak_run.branch_head_event_id == strong_run.branch_head_event_id
        and weak_run.repository_revision_id == strong_run.repository_revision_id
        and weak_run.issuer_service_identity_id == strong_run.issuer_service_identity_id
        and weak_run.report_uploader_service_identity_id
        == strong_run.report_uploader_service_identity_id
        and weak_run.receipt_producer_service_identity_id
        == strong_run.receipt_producer_service_identity_id
        and baseline.scan.target_identity != verification.scan.target_identity
        and anchor.scan.target_identity
        == verification.scan.target_identity
        == f"git:{'sha1' if len(revision) == 40 else 'sha256'}:{revision}",
        "RECONCILIATION_HEAD_MISMATCH",
    )
    counter = session.scalar(
        select(RepositoryBranchRunCounter)
        .where(
            RepositoryBranchRunCounter.organisation_id
            == verification.scan.organisation_id,
            RepositoryBranchRunCounter.branch_id == strong.branch_id,
            RepositoryBranchRunCounter.generation == strong.branch_generation,
        )
        .with_for_update()
    )
    _require(
        _order_is_at_most(
            _order(session, baseline.assessment), _order(session, anchor.assessment)
        )
        and old.branch_generation is not None
        and weak.branch_generation is not None
        and old.branch_generation < weak.branch_generation
        and strong_run.assessment_sequence == weak_run.assessment_sequence + 1
        and counter is not None
        and counter.last_sequence == strong_run.assessment_sequence,
        "RECONCILIATION_ORDER_CHANGED",
    )
    _require(
        set(weak.profile.enabled_analyzers) == {_LIBRARY}
        and set(strong.profile.enabled_analyzers) == {_LIBRARY, _OS}
        and weak.profile.model_dump(exclude={"enabled_analyzers"})
        == strong.profile.model_dump(exclude={"enabled_analyzers"})
        and weak.coverage["vulnerability"] == "disabled"
        and strong.coverage["vulnerability"] == "complete_candidate"
        and weak.receipt.outcome == strong.receipt.outcome == "succeeded"
        and tuple(
            (outcome.analyzer, outcome.outcome)
            for outcome in weak.receipt.analyzer_outcomes
        )
        == ((_LIBRARY, "complete"),)
        and verification.scan.report_digest == f"sha256:{report_sha256}",
        "RECONCILIATION_COVERAGE_MISMATCH",
    )


def _read_vulnerabilities(
    session: Session, reader: EvidenceReader, scan: Scan, *, require_clean: bool
) -> tuple[str, ...]:
    row = session.get(EvidenceObject, scan.evidence_id)
    if (
        row is None
        or row.organisation_id != scan.organisation_id
        or row.evidence_class != "raw_scan_report"
        or not row.immutable
        or f"sha256:{row.sha256}" != scan.report_digest
        or row.size_bytes != scan.report_size_bytes
        or row.object_key != f"{scan.organisation_id}/{row.sha256[:2]}/{row.sha256}"
    ):
        raise ProfileReconciliationError("RECONCILIATION_EVIDENCE_MISMATCH")
    require_raw_admission(session, scan.organisation_id, row.id)
    with reader.get_verified(
        row.object_key, sha256=row.sha256, size_bytes=row.size_bytes
    ) as stream:
        if require_clean:
            results = parse_bounded_trivy_report(
                stream.read(MAX_EVIDENCE_BYTES + 1)
            ).get("Results")
            _require(
                type(results) is list
                and bool(results)
                and all(
                    type(result) is dict and result.get("Vulnerabilities") in (None, [])
                    for result in results
                ),
                "RECONCILIATION_SCAN_NOT_CLEAN",
            )
    contents = retained_scan_contents(
        session, organisation_id=scan.organisation_id, scan_id=scan.id
    )
    vulnerabilities = tuple(
        finding["findingId"]
        for finding in cast(list[dict[str, str]], contents["findings"])
        if finding["type"] == "vulnerability"
    )
    _require(not (require_clean and vulnerabilities), "RECONCILIATION_SCAN_NOT_CLEAN")
    return vulnerabilities


def reconcile_repository_profile(
    session: Session,
    reader: EvidenceReader,
    *,
    organisation_id: str,
    baseline_scan_id: str,
    anchor_scan_id: str,
    verification_scan_id: str,
    revision: str,
    report_sha256: str,
    apply_plan_sha256: str | None = None,
) -> dict[str, object]:
    """Preview or apply an evidence-bound plan in the caller's transaction."""

    _require(
        _REVISION.fullmatch(revision) is not None
        and _SHA256.fullmatch(report_sha256) is not None
        and len({baseline_scan_id, anchor_scan_id, verification_scan_id}) == 3,
        "RECONCILIATION_INVALID_INPUT",
    )
    _lock_organisation(session, organisation_id)
    baseline, anchor, verification = (
        _load(session, organisation_id, scan_id)
        for scan_id in (baseline_scan_id, anchor_scan_id, verification_scan_id)
    )
    _validate_pair(session, baseline, anchor, verification, revision, report_sha256)
    observed = _read_vulnerabilities(
        session, reader, baseline.scan, require_clean=False
    )
    for bound in (anchor, verification):
        _read_vulnerabilities(session, reader, bound.scan, require_clean=True)
    _require(len(observed) <= _LIMIT, "RECONCILIATION_LIMIT_EXCEEDED")

    rows = (
        session.execute(
            select(FindingPresence, Finding)
            .join(
                Finding,
                (Finding.organisation_id == FindingPresence.organisation_id)
                & (Finding.id == FindingPresence.finding_id),
            )
            .where(
                FindingPresence.organisation_id == organisation_id,
                FindingPresence.scope_id == baseline.scope.id,
                FindingPresence.state == "active",
                Finding.lineage_kind == "repository",
                Finding.repository_id == baseline.scope.repository_id,
                Finding.finding_type == "vulnerability",
                Finding.id.in_(observed),
                Finding.id.not_in(
                    select(FindingEvent.finding_id).where(
                        FindingEvent.organisation_id == organisation_id,
                        FindingEvent.assessment_id == anchor.assessment.id,
                    )
                ),
            )
            .order_by(Finding.id)
            .limit(_LIMIT + 1)
            .with_for_update()
        )
        .tuples()
        .all()
    )
    _require(len(rows) <= _LIMIT, "RECONCILIATION_LIMIT_EXCEEDED")
    anchor_order = _order(session, anchor.assessment)
    selected = [
        (presence, finding)
        for presence, finding in rows
        if not any(
            _order_is_at_least(
                _assessment_order_by_id(session, organisation_id, pointer), anchor_order
            )
            for pointer in (
                presence.last_positive_assessment_id,
                presence.last_applied_assessment_id,
            )
        )
    ]
    proof: dict[str, object] = {
        "scanId": verification_scan_id,
        "assessmentId": verification.assessment.id,
        "evidenceId": verification.scan.evidence_id,
        "reportDigest": verification.scan.report_digest,
    }
    plan: dict[str, object] = {
        "mode": _MODE,
        "organisationId": organisation_id,
        "branchId": anchor.facts.branch_id,
        "branchGeneration": anchor.facts.branch_generation,
        "revision": revision,
        "baselineScanId": baseline_scan_id,
        "anchorScanId": anchor_scan_id,
        "resolutionProof": proof,
        "findingIds": [finding.id for _, finding in selected],
        "priorLifecycle": [
            [
                presence.id,
                presence.last_applied_assessment_id,
                finding.last_event_sequence,
            ]
            for presence, finding in selected
        ],
    }
    plan_sha256 = _digest(plan)
    result = {**plan, "planSha256": plan_sha256, "count": len(selected)}
    if apply_plan_sha256 is None:
        return {**result, "status": "preview"}
    _require(apply_plan_sha256 == plan_sha256, "RECONCILIATION_PLAN_CHANGED")
    if not selected:
        return {**result, "status": "no_change"}
    for presence, finding in selected:
        _resolve_presence(
            session,
            scan=anchor.scan,
            assessment=anchor.assessment,
            scope=anchor.scope,
            facts=anchor.facts,
            finding=finding,
            presence=presence,
            resolved_at=verification.facts.observed_at,
            resolution_proof=proof,
        )
    evaluate_findings(
        session,
        organisation_id=organisation_id,
        finding_ids=tuple(finding.id for _, finding in selected),
    )
    session.add(
        AuditEvent(
            organisation_id=organisation_id,
            actor_type="system",
            actor_id=None,
            action="finding.profile_reconciled",
            target_type="scan",
            target_id=verification_scan_id,
            payload=result,
        )
    )
    return {**result, "status": "applied"}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "organisation-id",
        "baseline-scan-id",
        "anchor-scan-id",
        "verification-scan-id",
    ):
        parser.add_argument("--" + name, required=True, type=_canonical_uuid)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--report-sha256", required=True)
    parser.add_argument("--apply-plan-sha256")
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_env()
        _require(
            settings.environment == "production"
            and make_url(settings.database_url).drivername == "postgresql+psycopg",
            "RECONCILIATION_REQUIRES_PRODUCTION_POSTGRESQL",
        )
        engine = build_engine(settings.database_url)
        try:
            sessions = build_session_factory(engine)
            with sessions() as session, session.begin():
                session.execute(text("SET LOCAL statement_timeout = '30s'"))
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                result = reconcile_repository_profile(
                    session, S3EvidenceStore.from_settings(settings), **vars(args)
                )
        finally:
            engine.dispose()
    except ProfileReconciliationError as error:
        print(json.dumps({"status": "error", "code": str(error)}), file=sys.stderr)
        return 2
    except Exception:
        print(
            json.dumps({"status": "error", "code": "RECONCILIATION_UNAVAILABLE"}),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
