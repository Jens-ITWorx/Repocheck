"""Legacy and malformed-proof worker rejection before any database effects."""

from datetime import timedelta
from hashlib import sha256
from types import SimpleNamespace
from typing import cast

import pytest
from repocheck_api.models import Scan
from repocheck_api.scan_provenance.core import classify_scan_coverage, receipt_digest
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)
from repocheck_api.scans.report import canonical_json_bytes
from repocheck_api.scans.report_v2 import (
    COVERAGE_EQUIVALENCE_V1_VERSION,
    EXECUTION_FINGERPRINT_V2_VERSION,
    scan_coverage_equivalence_fingerprint_v2,
    scan_execution_fingerprint_v2,
)
from sqlalchemy.orm import Session
from test_scan_provenance_core import make_profile, make_receipt, make_run, make_shape


class NoDatabase:
    def execute(self, *_args: object, **_kwargs: object) -> None:
        pytest.fail("Invalid or legacy provenance must not query new records")


def legacy_scan() -> Scan:
    return cast(
        Scan,
        SimpleNamespace(
            issued_run_id=None,
            receipt_id=None,
            provenance_snapshot=None,
            provenance_digest=None,
            coverage_equivalence_fingerprint=None,
            coverage_equivalence_version=None,
            request_digest_version="scan-request-v1",
        ),
    )


def test_legacy_scan_needs_no_provenance_database_records() -> None:
    verify_scan_provenance(cast(Session, NoDatabase()), legacy_scan())


@pytest.mark.parametrize(
    "field",
    [
        "issued_run_id",
        "receipt_id",
        "provenance_snapshot",
        "provenance_digest",
        "coverage_equivalence_fingerprint",
        "coverage_equivalence_version",
    ],
)
def test_partial_provenance_cannot_promote_a_legacy_scan(field: str) -> None:
    scan = legacy_scan()
    setattr(scan, field, "unexpected-proof-fragment")
    with pytest.raises(ScanProvenanceIntegrityError, match="^Scan provenance"):
        verify_scan_provenance(cast(Session, NoDatabase()), scan)


def test_v2_scan_without_proof_is_rejected_without_database_effects() -> None:
    scan = legacy_scan()
    scan.request_digest_version = "scan-request-v2"
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, NoDatabase()), scan)


def persisted_provenance():
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run)
    shape = make_shape()
    proof = classify_scan_coverage(profile, run, receipt, shape)
    snapshot = {
        "schemaVersion": "scan-provenance-snapshot-v1",
        **{
            key: model.model_dump(mode="json", by_alias=True)
            for key, model in (
                ("profile", profile),
                ("run", run),
                ("receipt", receipt),
                ("reportShape", shape),
                ("coverageProof", proof),
            )
        },
    }
    scan = SimpleNamespace(
        organisation_id=run.organization_id,
        issued_run_id=run.run_id,
        receipt_id=receipt.receipt_id,
        provenance_snapshot=snapshot,
        provenance_digest=sha256(canonical_json_bytes(snapshot)).hexdigest(),
        request_digest_version="scan-request-v2",
        execution_fingerprint_version=EXECUTION_FINGERPRINT_V2_VERSION,
        execution_fingerprint=scan_execution_fingerprint_v2(
            issued_run_id=run.run_id,
            organisation_id=run.organization_id,
            producer_identity=f"service:{run.receipt_producer_id}",
        ),
        target_type=run.subject_type,
        target_identity=run.subject_identity,
        source_kind=profile.scanner_kind,
        scanner_version=profile.scanner_version,
        report_format=profile.report_format,
        report_digest=f"sha256:{receipt.report_sha256}",
        report_size_bytes=receipt.report_size_bytes,
        source_started_at=receipt.started_at,
        source_completed_at=receipt.completed_at,
        coverage_equivalence_version=COVERAGE_EQUIVALENCE_V1_VERSION,
        coverage_equivalence_fingerprint=scan_coverage_equivalence_fingerprint_v2(
            organisation_id=run.organization_id,
            profile_digest=run.profile_digest,
            subject_type=run.subject_type,
            target_identity=run.subject_identity,
            repository_id=run.repository_id,
            branch_id=run.branch_id,
        ),
    )
    run_row = SimpleNamespace(
        profile_snapshot=snapshot["profile"],
        run_snapshot=snapshot["run"],
        run_digest=sha256(canonical_json_bytes(snapshot["run"])).hexdigest(),
        profile_digest=run.profile_digest,
        subject_type=run.subject_type,
        subject_identity=run.subject_identity,
        receipt_producer_service_identity_id=run.receipt_producer_id,
        repository_id=run.repository_id,
        repository_revision_id=run.revision_id,
        branch_id=run.branch_id,
        branch_generation=run.branch_generation,
        assessment_sequence=run.assessment_sequence,
        issued_at=run.issued_at,
        expires_at=run.expires_at,
    )
    receipt_row = SimpleNamespace(
        receipt_snapshot=snapshot["receipt"],
        receipt_digest=receipt_digest(receipt),
        outcome=receipt.outcome,
        analyzer_outcomes=[
            item.model_dump(mode="json", by_alias=True)
            for item in receipt.analyzer_outcomes
        ],
        receipt_producer_service_identity_id=receipt.producer_id,
        profile_digest=receipt.profile_digest,
        subject_type=receipt.subject_type,
        subject_identity=receipt.subject_identity,
        report_digest=scan.report_digest,
        report_size_bytes=receipt.report_size_bytes,
        source_started_at=receipt.started_at,
        source_completed_at=receipt.completed_at,
    )
    profile_row = SimpleNamespace(
        profile_snapshot=snapshot["profile"], profile_digest=run.profile_digest
    )
    return cast(Scan, scan), (run_row, receipt_row, profile_row)


class StoredRecords:
    def __init__(self, rows: tuple) -> None:
        self.rows = rows

    def execute(self, *_args: object, **_kwargs: object):
        return SimpleNamespace(one_or_none=lambda: self.rows)


def test_worker_checks_valid_snapshot_against_independent_records() -> None:
    scan, rows = persisted_provenance()
    verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


@pytest.mark.parametrize("field", ["assessment_sequence", "branch_generation"])
def test_independent_run_order_mismatch_is_rejected(field: str) -> None:
    scan, rows = persisted_provenance()
    setattr(rows[0], field, getattr(rows[0], field) + 1)
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


def test_independent_receipt_digest_mismatch_is_rejected() -> None:
    scan, rows = persisted_provenance()
    rows[1].receipt_digest = "f" * 64
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


def test_independent_run_digest_mismatch_is_rejected() -> None:
    scan, rows = persisted_provenance()
    rows[0].run_digest = "f" * 64
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


@pytest.mark.parametrize(
    "field", ["execution_fingerprint", "execution_fingerprint_version"]
)
def test_execution_identity_mismatch_is_rejected(field: str) -> None:
    scan, rows = persisted_provenance()
    setattr(scan, field, "incorrect-execution-identity")
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


@pytest.mark.parametrize("field", ["source_kind", "scanner_version", "report_format"])
def test_scanner_profile_mismatch_is_rejected(field: str) -> None:
    scan, rows = persisted_provenance()
    setattr(scan, field, "unbound-scanner")
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


@pytest.mark.parametrize("field", ["outcome", "analyzer_outcomes"])
def test_independent_receipt_execution_mismatch_is_rejected(field: str) -> None:
    scan, rows = persisted_provenance()
    setattr(rows[1], field, "mismatched-receipt-execution")
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)


def test_sqlite_utc_timestamps_preserve_exact_provenance_instants() -> None:
    scan, rows = persisted_provenance()
    for row, fields in (
        (rows[0], ("issued_at", "expires_at")),
        (rows[1], ("source_started_at", "source_completed_at")),
        (scan, ("source_started_at", "source_completed_at")),
    ):
        for field in fields:
            setattr(row, field, getattr(row, field).replace(tzinfo=None))
    verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)
    rows[0].issued_at += timedelta(microseconds=1)
    with pytest.raises(ScanProvenanceIntegrityError):
        verify_scan_provenance(cast(Session, StoredRecords(rows)), scan)
