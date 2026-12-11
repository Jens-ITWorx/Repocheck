from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import uuid4

from sqlalchemy import ColumnElement, and_, func, or_, select, update
from sqlalchemy.orm import Session

from repocheck_api.models import AuditEvent, Scan, ScanProcessingJob

_ERROR_CODE_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,79}$")
_ERROR_STAGE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_SAFE_ERROR_SUMMARIES = {
    "SCAN_ADAPTER_UNAVAILABLE": "The required scan adapter is unavailable.",
    "SCAN_ADAPTER_UNSUPPORTED_FORMAT": "The scanner report format is not supported.",
    "SCAN_ADAPTER_MALFORMED_REPORT": "The scanner report is malformed.",
    "SCAN_ADAPTER_UNSUPPORTED_VERSION": "The scanner report version is not supported.",
    "SCAN_ADAPTER_RESOURCE_LIMIT": "The scanner report exceeds processing limits.",
    "SCAN_ADAPTER_UNSAFE_CONTENT": "The scanner report contains unsafe content.",
    "SCAN_ADAPTER_INTERNAL_ERROR": "The scanner adapter could not process the report.",
    "SCAN_EVIDENCE_INTEGRITY": "The evidence object failed integrity verification.",
    "SCAN_EVIDENCE_UNAVAILABLE": "The evidence object could not be read.",
    "EVIDENCE_RAW_RETIRING": "The raw report is awaiting retirement.",
    "EVIDENCE_RAW_RETIRED": "The raw report was retired; normalized results remain retained.",
    "EVIDENCE_RAW_RETENTION_INTEGRITY": "Raw report retirement metadata could not be verified.",
    "SCAN_PROCESSING_FAILED": "Scan processing failed.",
    "SCAN_RETRY_EXHAUSTED": "Scan processing exhausted its retry attempts.",
}


@dataclass(frozen=True, slots=True)
class JobLease:
    job_id: str
    scan_id: str
    organisation_id: str
    lease_token: str
    attempt: int


def pending_job_is_due(now: datetime | ColumnElement[datetime]) -> ColumnElement[bool]:
    job = ScanProcessingJob
    # Ingest gives both timestamps the same transaction default for work that
    # is immediately due. A backward clock step must not turn it into a delay.
    # Retried work and any explicitly scheduled first attempt keep their deadline.
    return or_(
        job.available_at <= now,
        and_(job.attempts == 0, job.available_at == job.created_at),
    )


def claim_job(
    session: Session,
    *,
    job_id: str | None = None,
    lease_seconds: int = 60,
    max_attempts: int = 3,
) -> JobLease | None:
    """Claim one due job using PostgreSQL row locking and server time.

    Redis messages are hints only. Calling this with no ID scans the durable
    pending/expired rows so jobs remain recoverable after queue loss.
    """
    _validate_positive_setting(lease_seconds, 1, 3600, "lease_seconds")
    _validate_positive_setting(max_attempts, 1, 20, "max_attempts")

    now_expression = func.clock_timestamp()
    eligible = or_(
        and_(
            ScanProcessingJob.status == "pending",
            pending_job_is_due(now_expression),
        ),
        and_(
            ScanProcessingJob.status == "processing",
            ScanProcessingJob.lease_expires_at <= now_expression,
        ),
    )
    statement = (
        select(ScanProcessingJob, Scan)
        .join(
            Scan,
            and_(
                Scan.id == ScanProcessingJob.scan_id,
                Scan.organisation_id == ScanProcessingJob.organisation_id,
            ),
        )
        .where(
            eligible,
            Scan.status.in_(("accepted", "processing")),
        )
        .order_by(
            ScanProcessingJob.available_at.asc(),
            ScanProcessingJob.created_at.asc(),
            ScanProcessingJob.id.asc(),
        )
        .limit(1)
        .with_for_update(skip_locked=True, of=ScanProcessingJob)
        .execution_options(populate_existing=True)
    )
    if job_id is not None:
        statement = statement.where(ScanProcessingJob.id == job_id)

    row = session.execute(statement).first()
    if row is None:
        return None
    job, scan = row

    # Re-read the PostgreSQL clock after acquiring the row lock. A queued row
    # can become unavailable while the query is being evaluated.
    now = session.scalar(select(func.clock_timestamp()))
    if not isinstance(now, datetime):
        return None
    if (
        job.status == "pending"
        and job.available_at > now
        and (job.attempts != 0 or job.available_at != job.created_at)
    ):
        return None
    if job.status == "processing" and (
        job.lease_expires_at is None or job.lease_expires_at > now
    ):
        return None

    if job.attempts >= max_attempts:
        _fail_exhausted_job(session, job, scan, now)
        return None

    was_accepted = scan.status == "accepted"
    token = str(uuid4())
    job.status = "processing"
    job.attempts += 1
    job.lease_token = token
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.error_code = None
    scan.status = "processing"
    if scan.started_at is None:
        scan.started_at = now
    if was_accepted:
        _add_scan_event(
            session,
            scan,
            action="scan.processing_started",
            payload={"attempt": job.attempts},
        )

    return JobLease(
        job_id=job.id,
        scan_id=job.scan_id,
        organisation_id=job.organisation_id,
        lease_token=token,
        attempt=job.attempts,
    )


def renew_job_lease(session: Session, lease: JobLease, *, lease_seconds: int) -> bool:
    """Move a live lease's deadline to server time plus ``lease_seconds``.

    The update only matches while this exact lease (token and attempt) still
    owns a processing job and has not yet expired by PostgreSQL time. An
    expired lease is lost even when no other worker has reclaimed it yet, so a
    stalled worker can never revive it. Returns False when the lease is lost.
    The caller bounds the total processing time by shortening the extension.
    """
    _validate_positive_setting(lease_seconds, 1, 3600, "lease_seconds")
    now_expression = func.clock_timestamp()
    result = session.execute(
        update(ScanProcessingJob)
        .where(
            ScanProcessingJob.id == lease.job_id,
            ScanProcessingJob.scan_id == lease.scan_id,
            ScanProcessingJob.organisation_id == lease.organisation_id,
            ScanProcessingJob.status == "processing",
            ScanProcessingJob.lease_token == lease.lease_token,
            ScanProcessingJob.attempts == lease.attempt,
            ScanProcessingJob.lease_expires_at > now_expression,
        )
        .values(lease_expires_at=now_expression + timedelta(seconds=lease_seconds))
        .execution_options(synchronize_session=False)
    )
    return getattr(result, "rowcount", 0) == 1


def finish_job(
    session: Session,
    lease: JobLease,
    *,
    error_code: str | None = None,
    error_stage: str | None = None,
    retryable: bool = False,
    max_attempts: int = 3,
    retry_delay_seconds: int = 2,
) -> bool:
    """Finish or reschedule a job only while its current lease is valid.

    Returns False for stale, expired, already-finished, or mismatched leases.
    Scan and job state plus audit transitions commit in the caller's one SQL
    transaction.
    """
    _validate_positive_setting(max_attempts, 1, 20, "max_attempts")
    _validate_positive_setting(retry_delay_seconds, 1, 3600, "retry_delay_seconds")
    if not isinstance(retryable, bool):
        raise ValueError("retryable must be a boolean")

    statement = (
        select(ScanProcessingJob, Scan)
        .join(
            Scan,
            and_(
                Scan.id == ScanProcessingJob.scan_id,
                Scan.organisation_id == ScanProcessingJob.organisation_id,
            ),
        )
        .where(
            ScanProcessingJob.id == lease.job_id,
            ScanProcessingJob.scan_id == lease.scan_id,
            ScanProcessingJob.organisation_id == lease.organisation_id,
        )
        .with_for_update(skip_locked=False, of=ScanProcessingJob)
        .execution_options(populate_existing=True)
    )
    row = session.execute(statement).first()
    if row is None:
        return False
    job, scan = row

    # clock_timestamp(), unlike transaction_timestamp()/now(), advances even
    # when a caller opened this session before the lease expired.
    now = session.scalar(select(func.clock_timestamp()))
    if not isinstance(now, datetime):
        return False
    if (
        job.status != "processing"
        or scan.status != "processing"
        or job.lease_token != lease.lease_token
        or job.attempts != lease.attempt
        or job.lease_expires_at is None
        or job.lease_expires_at <= now
    ):
        return False

    if error_code is None:
        job.status = "completed"
        job.error_code = None
        job.lease_token = None
        job.lease_expires_at = None
        scan.status = "completed"
        scan.completed_at = _ordered_completion_time(scan, now)
        scan.error_stage = None
        scan.error_code = None
        scan.safe_error_summary = None
        _add_scan_event(session, scan, action="scan.completed", payload={})
        return True

    safe_code = _safe_error_code(error_code)
    safe_stage = _safe_error_stage(error_stage)
    job.error_code = safe_code
    job.lease_token = None
    job.lease_expires_at = None

    if retryable and job.attempts < max_attempts:
        job.status = "pending"
        job.available_at = now + timedelta(seconds=retry_delay_seconds)
        return True

    job.status = "failed"
    scan.status = "failed"
    scan.completed_at = _ordered_completion_time(scan, now)
    scan.error_stage = safe_stage
    scan.error_code = safe_code
    scan.safe_error_summary = _SAFE_ERROR_SUMMARIES.get(
        safe_code,
        "Scan processing failed.",
    )
    _add_scan_event(
        session,
        scan,
        action="scan.failed",
        payload={"stage": safe_stage, "code": safe_code},
    )
    return True


def _fail_exhausted_job(
    session: Session,
    job: ScanProcessingJob,
    scan: Scan,
    now: datetime,
) -> None:
    error_code = "SCAN_RETRY_EXHAUSTED"
    job.status = "failed"
    job.error_code = error_code
    job.lease_token = None
    job.lease_expires_at = None
    scan.status = "failed"
    scan.completed_at = _ordered_completion_time(scan, now)
    scan.error_stage = "worker"
    scan.error_code = error_code
    scan.safe_error_summary = _SAFE_ERROR_SUMMARIES[error_code]
    _add_scan_event(
        session,
        scan,
        action="scan.failed",
        payload={"stage": "worker", "code": error_code},
    )


def _ordered_completion_time(scan: Scan, now: datetime) -> datetime:
    # A backwards database clock step must not roll back an otherwise valid
    # terminal transition. Lease expiry still uses the actual database time.
    return max(now, scan.started_at) if scan.started_at is not None else now


def _add_scan_event(
    session: Session,
    scan: Scan,
    *,
    action: str,
    payload: dict[str, object],
) -> None:
    session.add(
        AuditEvent(
            organisation_id=scan.organisation_id,
            actor_type="system",
            actor_id=None,
            action=action,
            target_type="scan",
            target_id=scan.id,
            request_id=None,
            payload=payload,
        )
    )


def _safe_error_code(value: str) -> str:
    if _ERROR_CODE_PATTERN.fullmatch(value):
        return value
    return "SCAN_PROCESSING_FAILED"


def _safe_error_stage(value: str | None) -> str:
    if value is not None and _ERROR_STAGE_PATTERN.fullmatch(value):
        return value
    return "worker"


def _validate_positive_setting(
    value: int, minimum: int, maximum: int, name: str
) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
