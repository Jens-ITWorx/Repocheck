"""Fenced, atomic persistence of real scanner adapter output."""

from __future__ import annotations

import re
from typing import Final
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterResult,
    NormalizedObservation,
)
from repocheck_api.adapters.trivy import secret_observations_from_projection
from repocheck_api.evidence import (
    ALLOWED_CONTENT_TYPES,
    ALLOWED_EVIDENCE_CLASSES,
    MAX_EVIDENCE_BYTES,
)
from repocheck_api.findings.core import FindingCorrelationError
from repocheck_api.findings.service import correlate_scan_result
from repocheck_api.models import EvidenceObject, Observation, Scan
from repocheck_api.risk.core import RiskIntegrityError
from repocheck_api.risk.service import evaluate_findings
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)
from repocheck_api.scans.jobs import JobLease, finish_job
from repocheck_api.scans.secret_manifest import report_secret_records

_SCAN_NORMALIZATION_VERSION: Final = "scan-normalization-v1"
_TRIVY_ADAPTER_ID: Final = "trivy-json"
_TRIVY_ADAPTER_VERSION: Final = "1"
_TRIVY_SCANNER_KIND: Final = "trivy"
_SUPPORTED_TYPES: Final = ("license", "misconfiguration", "secret", "vulnerability")
_SHA256_REPORT = re.compile(r"sha256:([0-9a-f]{64})\Z")


class ObservationCompletionError(Exception):
    """A safe terminal reason why adapter output cannot be committed."""

    def __init__(self, error_code: str) -> None:
        if error_code not in {
            "SCAN_EVIDENCE_INTEGRITY",
            "SCAN_ADAPTER_INTERNAL_ERROR",
        }:
            raise ValueError("invalid observation completion error")
        self.error_code = error_code
        super().__init__(error_code)


def complete_scan_result(
    session_factory: sessionmaker[Session],
    lease: JobLease,
    context: AdapterContext,
    result: AdapterResult,
    *,
    expected_provenance_digest: str | None = None,
) -> bool:
    """Commit observations and job completion under the current lease fence.

    The lease is locked and revalidated before any result row or Scan metadata is
    written. The job state, scan state, audit event, adapter snapshot and every
    immutable Observation, canonical Finding correlation and lifecycle event
    share one database transaction.
    """
    _validate_context_lease(context, lease)
    with session_factory() as session, session.begin():
        # This must remain the first database operation in the transaction:
        # it obtains the job-row lock and verifies the live server-side lease.
        if not finish_job(session, lease):
            return False

        row = session.execute(
            select(Scan, EvidenceObject)
            .join(
                EvidenceObject,
                (EvidenceObject.organisation_id == Scan.organisation_id)
                & (EvidenceObject.id == Scan.evidence_id),
            )
            .where(
                Scan.id == lease.scan_id,
                Scan.organisation_id == lease.organisation_id,
            )
        ).one_or_none()
        if row is None:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")
        scan, evidence = row
        try:
            verify_scan_provenance(session, scan)
        except ScanProvenanceIntegrityError as error:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY") from error
        if scan.provenance_digest != expected_provenance_digest:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")
        _validate_scan_evidence_context(scan, evidence, context)
        _validate_adapter_result(result, context, scan)
        if scan.adapter_id is not None or scan.normalization_metadata is not None:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")
        existing_observation_id = session.scalar(
            select(Observation.id)
            .where(
                Observation.organisation_id == scan.organisation_id,
                Observation.scan_id == scan.id,
            )
            .limit(1)
        )
        if existing_observation_id is not None:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")

        scan.adapter_id = result.adapter_id
        scan.adapter_version = result.adapter_version
        scan.normalization_metadata = {
            "schemaVersion": _SCAN_NORMALIZATION_VERSION,
            "adapterId": result.adapter_id,
            "adapterVersion": result.adapter_version,
            "scannerKind": result.scanner_kind,
            "scannerVersion": result.scanner_version,
            "capabilities": result.capabilities.as_dict(),
            "diagnostics": list(result.diagnostics),
        }
        correlation_pairs: list[tuple[Observation, NormalizedObservation]] = []
        for normalized in result.observations:
            observation = Observation(
                organisation_id=scan.organisation_id,
                scan_id=scan.id,
                evidence_id=evidence.id,
                finding_type=normalized.finding_type,
                rule_id=normalized.rule_id,
                component_identity=normalized.component_identity,
                installed_version=normalized.installed_version,
                subject_type=normalized.subject_type,
                subject_identity=normalized.subject_identity,
                scanner_severity=normalized.scanner_severity,
                fingerprint_version=normalized.fingerprint_version,
                fingerprint=normalized.fingerprint,
                adapter_id=result.adapter_id,
                adapter_version=result.adapter_version,
                evidence_locator=normalized.evidence_locator,
                location=normalized.location.as_dict(),
                normalized_payload=normalized.as_dict(),
                secret_key_id=normalized.secret_key_id,
            )
            session.add(observation)
            correlation_pairs.append((observation, normalized))
        session.flush()
        try:
            summary = correlate_scan_result(session, scan, correlation_pairs)
            evaluate_findings(
                session,
                organisation_id=scan.organisation_id,
                finding_ids=summary.finding_ids,
            )
        except (FindingCorrelationError, RiskIntegrityError) as error:
            raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY") from error
    return True


def _validate_context_lease(context: AdapterContext, lease: JobLease) -> None:
    try:
        for value in (
            lease.organisation_id,
            lease.scan_id,
            context.organisation_id,
            context.scan_id,
            context.evidence_id,
        ):
            if str(UUID(value)) != value:
                raise ValueError
    except AttributeError, TypeError, ValueError:
        raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY") from None
    if (
        context.organisation_id != lease.organisation_id
        or context.scan_id != lease.scan_id
        or not isinstance(context.report_digest, str)
        or _SHA256_REPORT.fullmatch(context.report_digest) is None
    ):
        raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")


def _validate_scan_evidence_context(
    scan: Scan,
    evidence: EvidenceObject,
    context: AdapterContext,
) -> None:
    report_match = _SHA256_REPORT.fullmatch(scan.retained_report_digest)
    if (
        report_match is None
        or context.organisation_id != scan.organisation_id
        or context.scan_id != scan.id
        or context.evidence_id != evidence.id
        or context.scanner_version != scan.scanner_version
        or context.subject_type != scan.target_type
        or context.subject_identity != scan.target_identity
        or context.report_digest != scan.retained_report_digest
        or context.original_report_digest != scan.report_digest
        or context.original_report_size_bytes != scan.report_size_bytes
        or context.evidence_transform_version != scan.evidence_transform_version
        or evidence.organisation_id != scan.organisation_id
        or evidence.sha256 != report_match.group(1)
        or not evidence.immutable
        or not 1 <= evidence.size_bytes <= MAX_EVIDENCE_BYTES
        or type(scan.retained_report_size_bytes) is not int
        or scan.retained_report_size_bytes != evidence.size_bytes
        or evidence.content_type not in ALLOWED_CONTENT_TYPES
        or evidence.evidence_class not in ALLOWED_EVIDENCE_CLASSES
        or evidence.object_key
        != f"{scan.organisation_id}/{evidence.sha256[:2]}/{evidence.sha256}"
        or scan.source_kind != _TRIVY_SCANNER_KIND
        or scan.report_format != _TRIVY_ADAPTER_ID
        or scan.adapter_hint != _TRIVY_ADAPTER_ID
    ):
        raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")
    try:
        records = report_secret_records(
            organisation_id=scan.organisation_id,
            scan_id=scan.id,
            evidence_id=evidence.id,
            original_report_digest=scan.report_digest,
            original_report_size_bytes=scan.report_size_bytes,
            retained_report_digest=scan.retained_report_digest,
            retained_report_size_bytes=scan.retained_report_size_bytes,
            transform_version=scan.evidence_transform_version,
            manifest=scan.secret_manifest,
        )
        if context.secret_projection != records:
            raise ValueError("invalid secret manifest")
    except TypeError, ValueError:
        raise ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY") from None


def _validate_adapter_result(
    result: AdapterResult,
    context: AdapterContext,
    scan: Scan,
) -> None:
    if (
        type(result) is not AdapterResult
        or result.adapter_id != _TRIVY_ADAPTER_ID
        or result.adapter_version != _TRIVY_ADAPTER_VERSION
        or result.scanner_kind != scan.source_kind
        or result.scanner_version != context.scanner_version
        or result.capabilities.supported_types != _SUPPORTED_TYPES
        or result.capabilities.authoritative_types
    ):
        raise ObservationCompletionError("SCAN_ADAPTER_INTERNAL_ERROR")

    actual_types = tuple(sorted({item.finding_type for item in result.observations}))
    if actual_types != result.capabilities.observed_types:
        raise ObservationCompletionError("SCAN_ADAPTER_INTERNAL_ERROR")
    try:
        expected_secrets = secret_observations_from_projection(context)
    except TypeError, ValueError:
        raise ObservationCompletionError("SCAN_ADAPTER_INTERNAL_ERROR") from None
    actual_secrets = tuple(
        item for item in result.observations if item.finding_type == "secret"
    )
    if actual_secrets != expected_secrets:
        raise ObservationCompletionError("SCAN_ADAPTER_INTERNAL_ERROR")
    for item in result.observations:
        if (
            item.finding_type not in _SUPPORTED_TYPES
            or item.evidence_id != context.evidence_id
            or item.subject_type != context.subject_type
            or item.subject_identity != context.subject_identity
        ):
            raise ObservationCompletionError("SCAN_ADAPTER_INTERNAL_ERROR")


__all__ = ["ObservationCompletionError", "complete_scan_result"]
