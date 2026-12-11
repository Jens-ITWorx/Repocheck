from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterError,
    AdapterResult,
    ScannerAdapter,
)
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.evidence import (
    ALLOWED_CONTENT_TYPES,
    ALLOWED_EVIDENCE_CLASSES,
    MAX_EVIDENCE_BYTES,
    EvidenceError,
    EvidenceStoreError,
)
from repocheck_api.evidence.storage import EvidenceReader
from repocheck_api.models import EvidenceObject, Scan, ScanProcessingJob
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)
from repocheck_api.scans.jobs import JobLease, finish_job
from repocheck_api.scans.observations import (
    ObservationCompletionError,
    complete_scan_result,
)
from repocheck_api.scans.secret_manifest import report_secret_records

_REPORT_DIGEST_PATTERN = re.compile(r"^sha256:([0-9a-f]{64})$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ADAPTER_ERROR_CODES = {
    "unsupported_format": "SCAN_ADAPTER_UNSUPPORTED_FORMAT",
    "malformed_report": "SCAN_ADAPTER_MALFORMED_REPORT",
    "unsupported_version": "SCAN_ADAPTER_UNSUPPORTED_VERSION",
    "resource_limit": "SCAN_ADAPTER_RESOURCE_LIMIT",
    "unsafe_content": "SCAN_ADAPTER_UNSAFE_CONTENT",
    "internal_adapter_error": "SCAN_ADAPTER_INTERNAL_ERROR",
}


ProcessorRegistry = Mapping[str, ScannerAdapter]
DEFAULT_PROCESSORS: Mapping[str, TrivyJsonAdapter] = MappingProxyType(
    {"trivy-json": TrivyJsonAdapter()}
)


@dataclass(frozen=True, slots=True)
class _VerifiedReference:
    scan_id: str
    organisation_id: str
    evidence_id: str
    object_key: str
    sha256: str
    size_bytes: int
    adapter_hint: str | None
    source_kind: str
    scanner_version: str
    report_format: str
    expected_digest: str
    original_digest: str
    original_size_bytes: int
    retained_size_bytes: int
    transform_version: str | None
    secret_manifest: dict[str, object] | None
    target_type: str
    target_identity: str
    evidence_class: str
    content_type: str
    immutable: bool
    provenance_digest: str | None = None


def process_job(
    session_factory: sessionmaker[Session],
    reader: EvidenceReader,
    lease: JobLease,
    *,
    processors: ProcessorRegistry | None = None,
    max_attempts: int = 3,
    retry_delay_seconds: int = 2,
) -> None:
    """Verify retained report bytes, normalize them, and atomically persist output.

    Adapter selection is server-owned. Passing an explicit empty mapping keeps
    every adapter unavailable, which is useful for deployment and failure tests.
    """
    try:
        _validate_retry_settings(max_attempts, retry_delay_seconds)
    except ValueError:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_PROCESSING_FAILED",
            error_stage="worker",
            retryable=False,
        )
        return

    try:
        reference = _load_verified_reference(session_factory, lease)
    except EvidenceError as error:
        _finish_safely(
            session_factory,
            lease,
            error_code=error.code,
            error_stage="evidence",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return
    except ScanProvenanceIntegrityError:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_EVIDENCE_INTEGRITY",
            error_stage="evidence",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return
    except Exception:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_PROCESSING_FAILED",
            error_stage="worker",
            retryable=True,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return
    if reference is None:
        return
    if not _metadata_matches(reference):
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_EVIDENCE_INTEGRITY",
            error_stage="evidence",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return

    registry: ProcessorRegistry = (
        DEFAULT_PROCESSORS if processors is None else processors
    )
    processor = registry.get(reference.adapter_hint or "")
    if processor is None:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_ADAPTER_UNAVAILABLE",
            error_stage="adapter",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return

    try:
        context = AdapterContext(
            organisation_id=reference.organisation_id,
            scan_id=reference.scan_id,
            evidence_id=reference.evidence_id,
            scanner_version=reference.scanner_version,
            subject_type=reference.target_type,
            subject_identity=reference.target_identity,
            report_digest=reference.expected_digest,
            original_report_digest=reference.original_digest,
            original_report_size_bytes=reference.original_size_bytes,
            evidence_transform_version=reference.transform_version,
            secret_projection=report_secret_records(
                organisation_id=reference.organisation_id,
                scan_id=reference.scan_id,
                evidence_id=reference.evidence_id,
                original_report_digest=reference.original_digest,
                original_report_size_bytes=reference.original_size_bytes,
                retained_report_digest=reference.expected_digest,
                retained_report_size_bytes=reference.retained_size_bytes,
                transform_version=reference.transform_version,
                manifest=reference.secret_manifest,
            ),
        )
    except TypeError, ValueError:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_EVIDENCE_INTEGRITY",
            error_stage="evidence",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return

    try:
        payload = reader.get_verified(
            reference.object_key,
            sha256=reference.sha256,
            size_bytes=reference.size_bytes,
            max_bytes=MAX_EVIDENCE_BYTES,
        )
        with payload:
            result = processor.parse(payload, context)
    except AdapterError as error:
        retryable = error.code == "internal_adapter_error"
        _finish_safely(
            session_factory,
            lease,
            error_code=_ADAPTER_ERROR_CODES[error.code],
            error_stage="adapter",
            retryable=retryable,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return
    except EvidenceStoreError as error:
        if error.code == "EVIDENCE_STORAGE_INTEGRITY":
            error_code = "SCAN_EVIDENCE_INTEGRITY"
            retryable = False
        else:
            error_code = "SCAN_EVIDENCE_UNAVAILABLE"
            retryable = True
        _finish_safely(
            session_factory,
            lease,
            error_code=error_code,
            error_stage="evidence",
            retryable=retryable,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return
    except Exception:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_PROCESSING_FAILED",
            error_stage="worker",
            retryable=True,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return

    if type(result) is not AdapterResult or (
        result.adapter_id != processor.adapter_id
        or result.adapter_version != processor.adapter_version
    ):
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_ADAPTER_INTERNAL_ERROR",
            error_stage="adapter",
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return

    try:
        if reference.provenance_digest is None:
            complete_scan_result(session_factory, lease, context, result)
        else:
            complete_scan_result(
                session_factory,
                lease,
                context,
                result,
                expected_provenance_digest=reference.provenance_digest,
            )
    except ObservationCompletionError as error:
        _finish_safely(
            session_factory,
            lease,
            error_code=error.error_code,
            error_stage=(
                "adapter"
                if error.error_code.startswith("SCAN_ADAPTER_")
                else "evidence"
            ),
            retryable=False,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
    except Exception:
        _finish_safely(
            session_factory,
            lease,
            error_code="SCAN_PROCESSING_FAILED",
            error_stage="worker",
            retryable=True,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )


def _load_verified_reference(
    session_factory: sessionmaker[Session], lease: JobLease
) -> _VerifiedReference | None:
    with session_factory() as session:
        row = session.execute(
            select(Scan, EvidenceObject, ScanProcessingJob)
            .join(
                EvidenceObject,
                and_(
                    EvidenceObject.id == Scan.evidence_id,
                    EvidenceObject.organisation_id == Scan.organisation_id,
                ),
            )
            .join(
                ScanProcessingJob,
                and_(
                    ScanProcessingJob.scan_id == Scan.id,
                    ScanProcessingJob.organisation_id == Scan.organisation_id,
                ),
            )
            .where(
                Scan.id == lease.scan_id,
                Scan.organisation_id == lease.organisation_id,
                ScanProcessingJob.id == lease.job_id,
                ScanProcessingJob.status == "processing",
                ScanProcessingJob.lease_token == lease.lease_token,
                ScanProcessingJob.attempts == lease.attempt,
                ScanProcessingJob.lease_expires_at > func.clock_timestamp(),
                Scan.status == "processing",
            )
        ).one_or_none()
        if row is None:
            return None
        scan, evidence, _job = row
        from repocheck_api.evidence.blob_retention import require_raw_admission

        require_raw_admission(session, scan.organisation_id, evidence.id)
        verify_scan_provenance(session, scan)
        return _VerifiedReference(
            scan_id=scan.id,
            organisation_id=scan.organisation_id,
            evidence_id=evidence.id,
            object_key=evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            adapter_hint=scan.adapter_hint,
            source_kind=scan.source_kind,
            scanner_version=scan.scanner_version,
            report_format=scan.report_format,
            expected_digest=scan.retained_report_digest,
            original_digest=scan.report_digest,
            original_size_bytes=scan.report_size_bytes,
            retained_size_bytes=scan.retained_report_size_bytes,
            transform_version=scan.evidence_transform_version,
            secret_manifest=scan.secret_manifest,
            target_type=scan.target_type,
            target_identity=scan.target_identity,
            evidence_class=evidence.evidence_class,
            content_type=evidence.content_type,
            immutable=evidence.immutable,
            provenance_digest=scan.provenance_digest,
        )


def _metadata_matches(reference: _VerifiedReference) -> bool:
    digest_match = _REPORT_DIGEST_PATTERN.fullmatch(reference.expected_digest)
    if digest_match is None or not _SHA256_PATTERN.fullmatch(reference.sha256):
        return False
    digest = digest_match.group(1)
    expected_key = f"{reference.organisation_id}/{digest[:2]}/{digest}"
    return (
        reference.expected_digest == f"sha256:{reference.sha256}"
        and reference.object_key == expected_key
        and reference.evidence_class in ALLOWED_EVIDENCE_CLASSES
        and reference.content_type in ALLOWED_CONTENT_TYPES
        and reference.source_kind == "trivy"
        and reference.report_format == "trivy-json"
        and reference.adapter_hint == "trivy-json"
        and reference.immutable
        and 1 <= reference.size_bytes <= MAX_EVIDENCE_BYTES
        and type(reference.retained_size_bytes) is int
        and reference.retained_size_bytes == reference.size_bytes
    )


def _finish_safely(
    session_factory: sessionmaker[Session],
    lease: JobLease,
    *,
    error_code: str | None = None,
    error_stage: str | None = None,
    retryable: bool = False,
    max_attempts: int = 3,
    retry_delay_seconds: int = 2,
) -> bool:
    try:
        with session_factory() as session, session.begin():
            return finish_job(
                session,
                lease,
                error_code=error_code,
                error_stage=error_stage,
                retryable=retryable,
                max_attempts=max_attempts,
                retry_delay_seconds=retry_delay_seconds,
            )
    except Exception:
        return False


def _validate_retry_settings(max_attempts: int, retry_delay_seconds: int) -> None:
    if (
        isinstance(max_attempts, bool)
        or not isinstance(max_attempts, int)
        or not 1 <= max_attempts <= 20
    ):
        raise ValueError("max_attempts is invalid")
    if (
        isinstance(retry_delay_seconds, bool)
        or not isinstance(retry_delay_seconds, int)
        or not 1 <= retry_delay_seconds <= 3600
    ):
        raise ValueError("retry_delay_seconds is invalid")


__all__ = ["DEFAULT_PROCESSORS", "ProcessorRegistry", "process_job"]
