"""Worker verification against independently retained provenance records."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.models import IssuedScanRun, Scan, ScanProfile, ScanRunReceipt
from repocheck_api.scan_provenance.core import (
    CoverageProofV1,
    IssuedScanRunV1,
    ScanProfileV1,
    TrivyReportShapeV1,
    TrustedRunReceiptV1,
    receipt_digest,
    scan_profile_digest,
    verify_coverage_proof,
)
from repocheck_api.scans.report import canonical_json_bytes
from repocheck_api.scans.report_v2 import (
    COVERAGE_EQUIVALENCE_V1_VERSION,
    EXECUTION_FINGERPRINT_V2_VERSION,
    scan_coverage_equivalence_fingerprint_v2,
    scan_execution_fingerprint_v2,
)

_SNAPSHOT_KEYS = frozenset(
    {"schemaVersion", "profile", "run", "receipt", "reportShape", "coverageProof"}
)


class ScanProvenanceIntegrityError(ValueError):
    """Fixed safe error; never includes untrusted snapshot contents."""

    def __init__(self) -> None:
        super().__init__("Scan provenance integrity verification failed.")


def _utc(value: datetime) -> datetime:
    # SQLite strips SQL timezone information; persisted timestamps are UTC.
    if not isinstance(value, datetime):
        raise ScanProvenanceIntegrityError
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def verify_scan_provenance(session: Session, scan: Scan) -> None:
    """Check v2 proof without active credentials or mutable trust configuration.

    Called on worker load and again after the live lease lock at completion.
    Legacy scans must have no v2 fields. Each accepted snapshot must match its
    separately persisted immutable profile, run and receipt before classification.
    """
    values = (
        scan.issued_run_id,
        scan.receipt_id,
        scan.provenance_snapshot,
        scan.provenance_digest,
        scan.coverage_equivalence_fingerprint,
        scan.coverage_equivalence_version,
    )
    if all(value is None for value in values):
        if scan.request_digest_version != "scan-request-v1":
            raise ScanProvenanceIntegrityError
        return
    if any(value is None for value in values):
        raise ScanProvenanceIntegrityError
    if scan.issued_run_id is None:
        raise ScanProvenanceIntegrityError
    if scan.request_digest_version != "scan-request-v2":
        raise ScanProvenanceIntegrityError

    snapshot = scan.provenance_snapshot
    runtime = scan.target_type == "runtime_image"
    assessment = scan.target_type == "assessment_source"
    if (
        type(snapshot) is not dict
        or set(snapshot)
        != (
            _SNAPSHOT_KEYS | {"runtimeBinding"}
            if runtime
            else _SNAPSHOT_KEYS | {"assessmentBinding"}
            if assessment
            else _SNAPSHOT_KEYS
        )
        or snapshot["schemaVersion"]
        != (
            "runtime-scan-provenance-v1"
            if runtime
            else "assessment-scan-provenance-v1"
            if assessment
            else "scan-provenance-snapshot-v1"
        )
    ):
        raise ScanProvenanceIntegrityError
    try:
        if runtime:
            from repocheck_api.runtime.scan_jobs import binding_for_run

            try:
                if snapshot["runtimeBinding"] != binding_for_run(
                    session, scan.organisation_id, scan.issued_run_id
                ):
                    raise ValueError
            except ValueError:
                raise ScanProvenanceIntegrityError from None
        if assessment:
            from repocheck_api.external_assessment.jobs import (
                binding_for_run as assessment_binding,
            )

            try:
                if snapshot["assessmentBinding"] != assessment_binding(
                    session, scan.organisation_id, scan.issued_run_id
                ):
                    raise ValueError
            except ValueError:
                raise ScanProvenanceIntegrityError from None
        if sha256(canonical_json_bytes(snapshot)).hexdigest() != scan.provenance_digest:
            raise ScanProvenanceIntegrityError
        row = session.execute(
            select(IssuedScanRun, ScanRunReceipt, ScanProfile)
            .join(
                ScanRunReceipt,
                (ScanRunReceipt.organisation_id == IssuedScanRun.organisation_id)
                & (ScanRunReceipt.issued_scan_run_id == IssuedScanRun.id),
            )
            .join(
                ScanProfile,
                (ScanProfile.organisation_id == IssuedScanRun.organisation_id)
                & (ScanProfile.id == IssuedScanRun.scan_profile_id),
            )
            .where(
                IssuedScanRun.organisation_id == scan.organisation_id,
                IssuedScanRun.id == scan.issued_run_id,
                ScanRunReceipt.id == scan.receipt_id,
            )
        ).one_or_none()
        if row is None:
            raise ScanProvenanceIntegrityError
        run_row, receipt_row, profile_row = row
        if (
            snapshot["profile"] != profile_row.profile_snapshot
            or snapshot["profile"] != run_row.profile_snapshot
            or snapshot["run"] != run_row.run_snapshot
            or sha256(canonical_json_bytes(snapshot["run"])).hexdigest()
            != run_row.run_digest
            or snapshot["receipt"] != receipt_row.receipt_snapshot
            or run_row.subject_type != scan.target_type
            or run_row.subject_identity != scan.target_identity
            or receipt_row.report_digest != scan.report_digest
            or receipt_row.report_size_bytes != scan.report_size_bytes
            or receipt_row.receipt_producer_service_identity_id
            != run_row.receipt_producer_service_identity_id
            or receipt_row.profile_digest != run_row.profile_digest
            or profile_row.profile_digest != run_row.profile_digest
            or receipt_row.subject_type != scan.target_type
            or receipt_row.subject_identity != scan.target_identity
            or receipt_row.source_started_at != scan.source_started_at
            or receipt_row.source_completed_at != scan.source_completed_at
        ):
            raise ScanProvenanceIntegrityError
        expected_scope = scan_coverage_equivalence_fingerprint_v2(
            organisation_id=scan.organisation_id,
            profile_digest=run_row.profile_digest,
            subject_type=scan.target_type,
            target_identity=scan.target_identity,
            repository_id=run_row.repository_id,
            branch_id=run_row.branch_id,
        )
        if (
            scan.coverage_equivalence_version != COVERAGE_EQUIVALENCE_V1_VERSION
            or scan.coverage_equivalence_fingerprint != expected_scope
            or scan.execution_fingerprint_version != EXECUTION_FINGERPRINT_V2_VERSION
            or scan.execution_fingerprint
            != scan_execution_fingerprint_v2(
                issued_run_id=scan.issued_run_id,
                organisation_id=scan.organisation_id,
                producer_identity=f"service:{run_row.receipt_producer_service_identity_id}",
            )
        ):
            raise ScanProvenanceIntegrityError
        profile = ScanProfileV1.model_validate_json(
            canonical_json_bytes(snapshot["profile"])
        )
        run = IssuedScanRunV1.model_validate_json(canonical_json_bytes(snapshot["run"]))
        receipt = TrustedRunReceiptV1.model_validate_json(
            canonical_json_bytes(snapshot["receipt"])
        )
        shape = TrivyReportShapeV1.model_validate_json(
            canonical_json_bytes(snapshot["reportShape"])
        )
        proof = CoverageProofV1.model_validate_json(
            canonical_json_bytes(snapshot["coverageProof"])
        )
        if (
            run.organization_id != scan.organisation_id
            or receipt.organization_id != scan.organisation_id
            or run.run_id != scan.issued_run_id
            or receipt.run_id != scan.issued_run_id
            or receipt.receipt_id != scan.receipt_id
            or run.receipt_producer_id != run_row.receipt_producer_service_identity_id
            or receipt.producer_id != receipt_row.receipt_producer_service_identity_id
            or run.repository_id != run_row.repository_id
            or run.revision_id != run_row.repository_revision_id
            or run.branch_id != run_row.branch_id
            or run.branch_generation != run_row.branch_generation
            or run.assessment_sequence != run_row.assessment_sequence
            or run.subject_type != scan.target_type
            or run.subject_identity != scan.target_identity
            or scan.source_kind != profile.scanner_kind
            or scan.scanner_version != profile.scanner_version
            or scan.report_format != profile.report_format
            or _utc(run.issued_at) != _utc(run_row.issued_at)
            or _utc(run.expires_at) != _utc(run_row.expires_at)
            or scan_profile_digest(profile) != profile_row.profile_digest
            or receipt_digest(receipt) != receipt_row.receipt_digest
            or receipt.report_sha256 != scan.report_digest.removeprefix("sha256:")
            or receipt.report_size_bytes != scan.report_size_bytes
            or _utc(receipt.started_at) != _utc(receipt_row.source_started_at)
            or _utc(receipt.completed_at) != _utc(receipt_row.source_completed_at)
            or receipt.outcome != receipt_row.outcome
            or [
                item.model_dump(mode="json", by_alias=True)
                for item in receipt.analyzer_outcomes
            ]
            != receipt_row.analyzer_outcomes
            or shape.original_sha256 != receipt.report_sha256
            or shape.original_size_bytes != receipt.report_size_bytes
        ):
            raise ScanProvenanceIntegrityError
        verify_coverage_proof(proof, profile, run, receipt, shape)
    except ScanProvenanceIntegrityError:
        raise
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        raise ScanProvenanceIntegrityError from error
