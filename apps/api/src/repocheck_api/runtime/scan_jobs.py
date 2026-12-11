"""Host-fenced runtime execution and a bridge into the ordinary ingest worker."""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, BinaryIO

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.evidence.json_preflight import ParsedJson
from repocheck_api.evidence.storage import EvidenceStore
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    Collector,
    CollectorCredential,
    IssuedScanRun,
    RuntimeHost,
    RuntimeInventoryHistoryReceipt,
    RuntimeInventorySnapshot,
    RuntimeScanAttempt,
    RuntimeScanGrant,
    RuntimeScanJob,
    RuntimeScanProfile,
    Scan,
    ScanProfileTrust,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import TrustedRunReceiptV1
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    create_scan_profile_trust,
    issue_scan_run,
)
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2
from repocheck_api.scans.secret_projection import (
    SecretProjectionError,
    parse_projection_report,
)
from repocheck_api.scans.service_v2 import (
    _map_secret_projection_error,
    ingest_scan_v2,
)

from . import inventory, scan_profiles
from .inventory_history import verify_receipt
from .scan_schemas import RequestBody, UploadBody
from .service import CollectorError, _collector, _lock_org, require_human, utc


def _now(session: Session) -> datetime:
    if session.get_bind().dialect.name == "postgresql":
        value = session.scalar(select(func.clock_timestamp()))
        if not isinstance(value, datetime):
            raise CollectorError(503, "RUNTIME_SCAN_CLOCK_UNAVAILABLE")
        return utc(value)
    return datetime.now(UTC)


def _write(actor: Actor) -> None:
    require_human(actor)
    if actor.role not in {"security_analyst", "administrator"}:
        raise CollectorError(403, "RUNTIME_SCAN_ACCESS_DENIED")


def _grant_valid(
    session: Session, grant: RuntimeScanGrant | None, *, profile_active: bool = True
):
    if grant is None:
        raise CollectorError(401, "RUNTIME_SCAN_GRANT_UNAVAILABLE")
    collector = _collector(session, grant.organisation_id, grant.collector_id)
    host = inventory._host(session, collector)
    credential = session.get(CollectorCredential, grant.credential_generation)
    producer = session.get(ServiceIdentity, grant.producer_id)
    issuer = session.get(ServiceIdentity, grant.issuer_id)
    if (
        grant.revoked_at is not None
        or collector.revoked_at is not None
        or collector.protocol_version != 1
        or collector.inventory_profile != "docker-list-v1"
        or host is None
        or host.credential_generation != grant.credential_generation
        or collector.service_identity_id != grant.producer_id
        or credential is None
        or credential.revoked_at is not None
        or credential.inventory_profile != "docker-list-v1"
        or producer is None
        or producer.disabled_at is not None
        or issuer is None
        or issuer.disabled_at is not None
    ):
        raise CollectorError(401, "RUNTIME_SCAN_GRANT_UNAVAILABLE")
    approved, core, manifest = scan_profiles.verified(
        session, grant.organisation_id, grant.profile_id, active=profile_active
    )
    return collector, host, approved, core, manifest


def authenticate(
    session: Session, collector_id: str, token: str, *, allow_history: bool = False
):
    if re.fullmatch(r"vwcs_[A-Za-z0-9_-]{43}", token) is None:
        raise CollectorError(401, "RUNTIME_SCAN_AUTHENTICATION_REQUIRED")
    grant = session.scalar(
        select(RuntimeScanGrant).where(
            RuntimeScanGrant.token_hash == hash_service_token(token)
        )
    )
    if grant is None:
        raise CollectorError(401, "RUNTIME_SCAN_AUTHENTICATION_REQUIRED")
    if grant.collector_id != collector_id:
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    _lock_org(session, grant.organisation_id)
    session.refresh(grant)
    return grant, _grant_valid(session, grant, profile_active=not allow_history)


def connect(session: Session, collector_id: str, token: str, body):
    grant, (collector, _, profile, core, _) = authenticate(session, collector_id, token)
    if (
        body.hostIdentity != collector.stable_identity
        or body.credentialGeneration != grant.credential_generation
        or body.manifestDigest != "sha256:" + profile.manifest_digest
    ):
        raise CollectorError(403, "RUNTIME_SCAN_PROFILE_MISMATCH")
    return {
        "schemaVersion": "runtime-scan-connected-v1",
        "grantId": grant.id,
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "credentialGeneration": grant.credential_generation,
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
    }


def _job(
    session: Session, org: str, collector_id: str, job_id: str, *, lock: bool = True
) -> RuntimeScanJob:
    statement = select(RuntimeScanJob).where(
        RuntimeScanJob.organisation_id == org,
        RuntimeScanJob.collector_id == collector_id,
        RuntimeScanJob.id == job_id,
    )
    if lock:
        statement = statement.with_for_update().execution_options(
            populate_existing=True
        )
    row = session.scalar(statement)
    if row is None:
        raise CollectorError(404, "RUNTIME_SCAN_NOT_FOUND")
    return row


def _status(
    session: Session, job: RuntimeScanJob
) -> tuple[str, str | None, str | None]:
    if job.status == "cancelled":
        return "cancelled", None, job.collector_id
    source: RuntimeScanJob | None = job
    if job.source_job_id is not None:
        source = session.scalar(
            select(RuntimeScanJob).where(
                RuntimeScanJob.organisation_id == job.organisation_id,
                RuntimeScanJob.id == job.source_job_id,
            )
        )
        if source is None or source.source_job_id is not None:
            raise CollectorError(503, "RUNTIME_SCAN_INTEGRITY_FAILED")
    if source is None:
        raise CollectorError(503, "RUNTIME_SCAN_INTEGRITY_FAILED")
    status = source.status
    if source.scan_id is not None:
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == job.organisation_id, Scan.id == source.scan_id
            )
        )
        if (
            scan is None
            or scan.target_type != "runtime_image"
            or scan.target_identity != job.config_digest
        ):
            raise CollectorError(503, "RUNTIME_SCAN_INTEGRITY_FAILED")
        status = (
            "completed"
            if scan.status == "completed"
            else "failed"
            if scan.status == "failed"
            else "processing"
        )
    elif status in {"queued", "leased"} and utc(source.expires_at) <= _now(session):
        status = "expired"
    return status, source.scan_id, source.collector_id


def dto(session: Session, job: RuntimeScanJob) -> dict[str, Any]:
    grant = session.get(RuntimeScanGrant, job.grant_id)
    if grant is None or grant.organisation_id != job.organisation_id:
        raise CollectorError(503, "RUNTIME_SCAN_INTEGRITY_FAILED")
    profile, core, _ = scan_profiles.verified(
        session, job.organisation_id, grant.profile_id
    )
    status, scan_id, source = _status(session, job)
    return {
        "schemaVersion": "runtime-scan-job-v1",
        "jobId": job.id,
        "collectorId": job.collector_id,
        "configDigest": job.config_digest,
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "status": status,
        "createdAt": instant_text(job.created_at),
        "expiresAt": instant_text(job.expires_at),
        "attempt": job.attempts,
        "scanId": scan_id,
        "errorCode": job.error_code,
        "sourceCollectorId": source,
    }


def request_scans(
    session: Session,
    actor: Actor,
    collector_id: str,
    body: RequestBody,
    request_id: str,
):
    _write(actor)
    _lock_org(session, actor.organisation_id)
    _collector(session, actor.organisation_id, collector_id)
    grant = session.scalar(
        select(RuntimeScanGrant)
        .where(
            RuntimeScanGrant.organisation_id == actor.organisation_id,
            RuntimeScanGrant.collector_id == collector_id,
            RuntimeScanGrant.profile_id == body.profileId,
            RuntimeScanGrant.revoked_at.is_(None),
        )
        .order_by(RuntimeScanGrant.created_at.desc())
        .limit(1)
    )
    if grant is None:
        raise CollectorError(409, "RUNTIME_SCAN_GRANT_REQUIRED")
    _, host, profile, _, _ = _grant_valid(session, grant)
    status = inventory.status(session, actor, collector_id)
    if (
        status["freshness"] != "fresh"
        or status["lastComplete"]["snapshotId"] != body.snapshotId
    ):
        raise CollectorError(409, "RUNTIME_FRESH_INVENTORY_REQUIRED")
    snapshot = session.scalar(
        select(RuntimeInventorySnapshot).where(
            RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
            RuntimeInventorySnapshot.host_id == host.id,
            RuntimeInventorySnapshot.id == body.snapshotId,
        )
    )
    if snapshot is None:
        raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    data = inventory._verified(session, snapshot)
    images = {item["configDigest"] for item in data["images"]}
    chosen = (
        sorted(
            {
                item["imageConfigDigest"]
                for item in data["workloads"]
                if item["state"] == "running"
            }
        )
        if body.selection == "running"
        else body.configDigests
    )
    if not set(chosen) <= images:
        raise CollectorError(400, "RUNTIME_IMAGE_NOT_PRESENT")
    now = _now(session)
    jobs, deduped = [], 0
    for config in chosen:
        candidates = session.scalars(
            select(RuntimeScanJob)
            .join(
                RuntimeScanGrant,
                (RuntimeScanGrant.organisation_id == RuntimeScanJob.organisation_id)
                & (RuntimeScanGrant.id == RuntimeScanJob.grant_id),
            )
            .where(
                RuntimeScanJob.organisation_id == actor.organisation_id,
                RuntimeScanJob.collector_id == collector_id,
                RuntimeScanJob.config_digest == config,
                RuntimeScanGrant.profile_id == profile.id,
                RuntimeScanGrant.revoked_at.is_(None),
                RuntimeScanJob.source_job_id.is_(None),
                RuntimeScanJob.created_at > now - timedelta(minutes=15),
            )
            .order_by(RuntimeScanJob.created_at.desc())
            .limit(100)
        ).all()
        reusable = None
        for candidate in candidates:
            try:
                _grant_valid(session, session.get(RuntimeScanGrant, candidate.grant_id))
                candidate_status, _, _ = _status(session, candidate)
                if candidate_status in {"queued", "leased", "processing", "completed"}:
                    reusable = candidate
                    break
            except CollectorError:
                continue
        if reusable is not None and reusable.collector_id == collector_id:
            jobs.append(dto(session, reusable))
            deduped += 1
            continue
        row = RuntimeScanJob(
            id=new_id(),
            organisation_id=actor.organisation_id,
            collector_id=collector_id,
            host_id=host.id,
            snapshot_id=snapshot.id,
            grant_id=grant.id,
            config_digest=config,
            selection=body.selection,
            status="queued",
            attempts=0,
            source_job_id=None if reusable is None else reusable.id,
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        session.add(row)
        session.flush()
        jobs.append(dto(session, row))
        deduped += int(reusable is not None)
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="runtime.scan_requested",
            target_type="runtime_scan_job",
            target_id=row.id,
            request_id=request_id,
            payload={
                "configDigest": config,
                "profileId": profile.id,
                "snapshotId": snapshot.id,
                "sourceJobId": row.source_job_id,
            },
            now=now,
        )
    return {
        "schemaVersion": "runtime-scan-request-result-v1",
        "items": jobs,
        "deduplicatedCount": deduped,
    }


def list_jobs(
    session: Session, actor: Actor, collector_id: str, limit: int, offset: int
):
    require_human(actor)
    _collector(session, actor.organisation_id, collector_id)
    rows = session.scalars(
        select(RuntimeScanJob)
        .where(
            RuntimeScanJob.organisation_id == actor.organisation_id,
            RuntimeScanJob.collector_id == collector_id,
        )
        .order_by(RuntimeScanJob.created_at.desc(), RuntimeScanJob.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "runtime-scan-job-list-v1",
        "collectorId": collector_id,
        "items": [dto(session, row) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def get_job(session: Session, actor: Actor, collector_id: str, job_id: str):
    require_human(actor)
    job = _job(session, actor.organisation_id, collector_id, job_id, lock=False)
    return {
        **dto(session, job),
        "requestObservation": _request_observation(session, job),
        "attemptHistory": _attempt_history(session, job),
    }


def _attempt_history(
    session: Session, job: RuntimeScanJob
) -> list[dict[str, Any]] | None:
    if not 0 <= job.attempts <= 3:
        return None
    attempts = session.execute(
        select(
            RuntimeScanAttempt.id,
            RuntimeScanAttempt.number,
            RuntimeScanAttempt.lease_expires_at,
            RuntimeScanAttempt.closed_at,
            RuntimeScanAttempt.accepted_at,
        )
        .where(
            RuntimeScanAttempt.organisation_id == job.organisation_id,
            RuntimeScanAttempt.job_id == job.id,
            RuntimeScanAttempt.number <= job.attempts,
        )
        .order_by(RuntimeScanAttempt.number)
        .limit(4)
    ).all()
    if [attempt.number for attempt in attempts] != list(range(1, job.attempts + 1)):
        return None
    return [
        {
            "attemptId": entry.id,
            "number": entry.number,
            "leaseExpiresAt": instant_text(entry.lease_expires_at),
            "closedAt": instant_text(entry.closed_at) if entry.closed_at else None,
            "acceptedAt": instant_text(entry.accepted_at)
            if entry.accepted_at
            else None,
        }
        for entry in attempts
    ]


def get_job_reference(session: Session, actor: Actor, job_id: str) -> dict[str, str]:
    require_human(actor)
    collector_id = session.scalar(
        select(RuntimeScanJob.collector_id)
        .join(Collector, Collector.id == RuntimeScanJob.collector_id)
        .where(
            RuntimeScanJob.id == job_id,
            RuntimeScanJob.organisation_id == actor.organisation_id,
            Collector.organisation_id == actor.organisation_id,
        )
    )
    if collector_id is None:
        raise CollectorError(404, "RUNTIME_SCAN_NOT_FOUND")
    return {
        "schemaVersion": "runtime-scan-job-reference-v1",
        "organisationId": actor.organisation_id,
        "collectorId": collector_id,
        "jobId": job_id,
    }


def get_attempt_reference(
    session: Session, actor: Actor, attempt_id: str
) -> dict[str, str]:
    require_human(actor)
    reference = session.execute(
        select(RuntimeScanJob.id, RuntimeScanJob.collector_id)
        .select_from(RuntimeScanAttempt)
        .join(
            RuntimeScanJob,
            (RuntimeScanJob.id == RuntimeScanAttempt.job_id)
            & (RuntimeScanJob.organisation_id == RuntimeScanAttempt.organisation_id),
        )
        .join(Collector, Collector.id == RuntimeScanJob.collector_id)
        .where(
            RuntimeScanAttempt.id == attempt_id,
            RuntimeScanAttempt.organisation_id == actor.organisation_id,
            Collector.organisation_id == actor.organisation_id,
        )
    ).one_or_none()
    if reference is None:
        raise CollectorError(404, "RUNTIME_SCAN_NOT_FOUND")
    job_id, collector_id = reference
    return {
        "schemaVersion": "runtime-scan-attempt-reference-v1",
        "organisationId": actor.organisation_id,
        "collectorId": collector_id,
        "jobId": job_id,
        "attemptId": attempt_id,
    }


def _request_observation(
    session: Session, job: RuntimeScanJob
) -> dict[str, str] | None:
    grant = session.get(RuntimeScanGrant, job.grant_id)
    if (
        grant is None
        or grant.organisation_id != job.organisation_id
        or grant.collector_id != job.collector_id
    ):
        return None
    snapshot = session.scalar(
        select(RuntimeInventorySnapshot)
        .join(
            RuntimeHost,
            (RuntimeHost.organisation_id == RuntimeInventorySnapshot.organisation_id)
            & (RuntimeHost.id == RuntimeInventorySnapshot.host_id),
        )
        .where(
            RuntimeInventorySnapshot.organisation_id == job.organisation_id,
            RuntimeInventorySnapshot.host_id == job.host_id,
            RuntimeInventorySnapshot.id == job.snapshot_id,
            RuntimeInventorySnapshot.credential_generation
            == grant.credential_generation,
            RuntimeInventorySnapshot.complete.is_(True),
            RuntimeHost.collector_id == job.collector_id,
        )
    )
    if snapshot is None:
        return None
    receipt = session.get(
        RuntimeInventoryHistoryReceipt, (job.organisation_id, snapshot.id)
    )
    try:
        facts = (
            inventory._verified(session, snapshot)
            if receipt is None
            else verify_receipt(session, receipt)
        )
    except CollectorError:
        return None
    if not any(item["configDigest"] == job.config_digest for item in facts["images"]):
        return None
    return {
        "collectorId": job.collector_id,
        "snapshotId": snapshot.id,
        "manifestDigest": "sha256:" + snapshot.manifest_digest,
        "configDigest": job.config_digest,
    }


def cancel(
    session: Session, actor: Actor, collector_id: str, job_id: str, request_id: str
):
    _write(actor)
    _lock_org(session, actor.organisation_id)
    job = _job(session, actor.organisation_id, collector_id, job_id)
    if (
        job.scan_id is not None
        or job.source_job_id is not None
        and _status(session, job)[1] is not None
    ):
        raise CollectorError(409, "RUNTIME_SCAN_ALREADY_ACCEPTED")
    if job.status != "cancelled":
        job.status = "cancelled"
        now = _now(session)
        for attempt in session.scalars(
            select(RuntimeScanAttempt).where(
                RuntimeScanAttempt.organisation_id == actor.organisation_id,
                RuntimeScanAttempt.job_id == job.id,
                RuntimeScanAttempt.closed_at.is_(None),
            )
        ):
            attempt.closed_at = now
            run = session.get(IssuedScanRun, attempt.run_id)
            if run is not None:
                (
                    run.cancelled_at,
                    run.cancelled_by_actor_type,
                    run.cancelled_by_actor_id,
                ) = now, "user", actor.actor_id
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="runtime.scan_cancelled",
            target_type="runtime_scan_job",
            target_id=job.id,
            request_id=request_id,
            payload={},
            now=now,
        )
    return dto(session, job)


def _binding(
    job: RuntimeScanJob,
    grant: RuntimeScanGrant,
    profile: RuntimeScanProfile,
    profile_digest: str,
    attempt_id: str,
    run_id: str,
):
    return {
        "schemaVersion": "runtime-scan-binding-v1",
        "jobId": job.id,
        "attemptId": attempt_id,
        "runId": run_id,
        "runtimeHostId": job.host_id,
        "collectorId": job.collector_id,
        "credentialGeneration": grant.credential_generation,
        "grantId": grant.id,
        "inventorySnapshotId": job.snapshot_id,
        "configDigest": job.config_digest,
        "profileId": profile.id,
        "profileDigest": "sha256:" + profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "issuerId": grant.issuer_id,
        "producerId": grant.producer_id,
        "uploaderId": grant.producer_id,
    }


def binding_for_run(session: Session, org: str, run_id: str) -> dict[str, object]:
    try:
        attempt = session.scalar(
            select(RuntimeScanAttempt).where(
                RuntimeScanAttempt.organisation_id == org,
                RuntimeScanAttempt.run_id == run_id,
            )
        )
        if attempt is None:
            raise ValueError
        job = session.scalar(
            select(RuntimeScanJob).where(
                RuntimeScanJob.organisation_id == org,
                RuntimeScanJob.id == attempt.job_id,
            )
        )
        grant = (
            None
            if job is None
            else session.scalar(
                select(RuntimeScanGrant).where(
                    RuntimeScanGrant.organisation_id == org,
                    RuntimeScanGrant.id == job.grant_id,
                )
            )
        )
        run = session.scalar(
            select(IssuedScanRun).where(
                IssuedScanRun.organisation_id == org, IssuedScanRun.id == run_id
            )
        )
        if job is None or grant is None or run is None:
            raise ValueError
        host = session.scalar(
            select(RuntimeHost).where(
                RuntimeHost.organisation_id == org, RuntimeHost.id == job.host_id
            )
        )
        generation = session.scalar(
            select(CollectorCredential).where(
                CollectorCredential.organisation_id == org,
                CollectorCredential.id == grant.credential_generation,
            )
        )
        if (
            grant.collector_id != job.collector_id
            or host is None
            or host.collector_id != job.collector_id
            or generation is None
            or generation.collector_id != job.collector_id
        ):
            raise ValueError
        profile, core, _ = scan_profiles.verified(session, org, grant.profile_id)
        snapshot = session.scalar(
            select(RuntimeInventorySnapshot).where(
                RuntimeInventorySnapshot.organisation_id == org,
                RuntimeInventorySnapshot.host_id == job.host_id,
                RuntimeInventorySnapshot.id == job.snapshot_id,
                RuntimeInventorySnapshot.complete.is_(True),
            )
        )
        if snapshot is None:
            raise ValueError
        facts = inventory._verified(session, snapshot)
        if (
            snapshot.credential_generation != grant.credential_generation
            or job.config_digest
            not in {item["configDigest"] for item in facts["images"]}
            or run.subject_type != "runtime_image"
            or run.subject_identity != job.config_digest
            or run.scan_profile_id != core.id
            or run.profile_digest != core.profile_digest
            or run.receipt_producer_service_identity_id != grant.producer_id
            or run.report_uploader_service_identity_id != grant.producer_id
            or run.issuer_service_identity_id != grant.issuer_id
        ):
            raise ValueError
        expected = _binding(
            job, grant, profile, core.profile_digest, attempt.id, run_id
        )
        if attempt.execution is not None:
            from .scan_schemas import Execution

            execution = Execution.model_validate(attempt.execution)
            if (
                execution.model_dump(mode="json") != attempt.execution
                or execution.configDigest != job.config_digest
                or execution.profileDigest != "sha256:" + core.profile_digest
                or execution.manifestDigest != "sha256:" + profile.manifest_digest
            ):
                raise ValueError
            expected["executionDigest"] = "sha256:" + digest(attempt.execution)
        if expected != attempt.binding:
            raise ValueError
        return expected
    except Exception:
        raise ValueError("Runtime scan binding could not be verified.") from None


def claim(
    session: Session,
    collector_id: str,
    token: str,
    manifest_digest: str,
    request_id: str,
):
    grant, (collector, host, profile, core, _) = authenticate(
        session, collector_id, token
    )
    if manifest_digest != "sha256:" + profile.manifest_digest:
        raise CollectorError(403, "RUNTIME_SCAN_PROFILE_MISMATCH")
    now = _now(session)
    # One active local execution; an expired attempt is closed, never renewed.
    for old in session.scalars(
        select(RuntimeScanJob).where(
            RuntimeScanJob.organisation_id == grant.organisation_id,
            RuntimeScanJob.collector_id == collector_id,
            RuntimeScanJob.status == "leased",
            RuntimeScanJob.source_job_id.is_(None),
        )
    ):
        attempt = session.scalar(
            select(RuntimeScanAttempt)
            .where(
                RuntimeScanAttempt.organisation_id == grant.organisation_id,
                RuntimeScanAttempt.job_id == old.id,
            )
            .order_by(RuntimeScanAttempt.number.desc())
            .limit(1)
        )
        if (
            attempt is not None
            and attempt.closed_at is None
            and utc(attempt.lease_expires_at) > now
        ):
            return {
                "schemaVersion": "runtime-scan-lease-v1",
                "lease": None,
                "renewAfterSeconds": 30,
            }
        if attempt is not None:
            attempt.closed_at = attempt.closed_at or now
        old.status = (
            "queued" if old.attempts < 3 and utc(old.expires_at) > now else "expired"
        )
    session.flush()
    job = session.scalar(
        select(RuntimeScanJob)
        .where(
            RuntimeScanJob.organisation_id == grant.organisation_id,
            RuntimeScanJob.collector_id == collector_id,
            RuntimeScanJob.grant_id == grant.id,
            RuntimeScanJob.status == "queued",
            RuntimeScanJob.source_job_id.is_(None),
            RuntimeScanJob.expires_at > now,
        )
        .order_by(RuntimeScanJob.created_at, RuntimeScanJob.id)
        .with_for_update()
        .limit(1)
    )
    if job is None:
        return {
            "schemaVersion": "runtime-scan-lease-v1",
            "lease": None,
            "renewAfterSeconds": 30,
        }
    current = inventory._latest(session, host, complete=True)
    if (
        current is None
        or current.credential_generation != grant.credential_generation
        or (now - utc(current.observed_at)).total_seconds() >= 900
        or (now - utc(current.received_at)).total_seconds() >= 900
    ):
        raise CollectorError(409, "RUNTIME_FRESH_INVENTORY_REQUIRED")
    facts = inventory._verified(session, current)
    eligible = (
        {
            item["imageConfigDigest"]
            for item in facts["workloads"]
            if item["state"] == "running"
        }
        if job.selection == "running"
        else {item["configDigest"] for item in facts["images"]}
    )
    if job.config_digest not in eligible:
        job.status, job.error_code = "failed", "RUNTIME_IMAGE_NOT_PRESENT"
        return {
            "schemaVersion": "runtime-scan-lease-v1",
            "lease": None,
            "renewAfterSeconds": 30,
        }
    internal = Actor(
        "service",
        grant.issuer_id,
        grant.organisation_id,
        scopes=("scan-profiles:write", "scan-runs:write"),
    )
    trust = session.scalar(
        select(ScanProfileTrust).where(
            ScanProfileTrust.organisation_id == grant.organisation_id,
            ScanProfileTrust.scan_profile_id == core.id,
            ScanProfileTrust.scope_subject_type == "runtime_image",
            ScanProfileTrust.scope_subject_identity == job.config_digest,
            ScanProfileTrust.issuer_service_identity_id == grant.issuer_id,
            ScanProfileTrust.report_uploader_service_identity_id == grant.producer_id,
            ScanProfileTrust.receipt_producer_service_identity_id == grant.producer_id,
            ScanProfileTrust.revoked_at.is_(None),
        )
    )
    if trust is None:
        trust = create_scan_profile_trust(
            session,
            internal,
            scan_profile_id=core.id,
            repository_id=None,
            scope_subject_type="runtime_image",
            scope_subject_identity=job.config_digest,
            issuer_service_identity_id=grant.issuer_id,
            report_uploader_service_identity_id=grant.producer_id,
            receipt_producer_service_identity_id=grant.producer_id,
            authorized_by_grant=grant.id,
        )
    remaining = max(1, min(900, int((utc(job.expires_at) - now).total_seconds())))
    run = issue_scan_run(
        session,
        internal,
        trust_id=trust.id,
        subject_type="runtime_image",
        subject_identity=job.config_digest,
        expires_in_seconds=remaining,
        runtime_authorized=True,
    )
    attempt_id, lease_token = new_id(), "vwl_" + secrets.token_urlsafe(32)
    job.attempts += 1
    job.status = "leased"
    attempt = RuntimeScanAttempt(
        id=attempt_id,
        organisation_id=grant.organisation_id,
        job_id=job.id,
        run_id=run.id,
        receipt_id=new_id(),
        number=job.attempts,
        lease_hash=hash_service_token(lease_token),
        lease_expires_at=min(now + timedelta(seconds=90), utc(run.expires_at)),
        binding=_binding(job, grant, profile, core.profile_digest, attempt_id, run.id),
    )
    session.add(attempt)
    _audit(
        session,
        organisation_id=grant.organisation_id,
        actor_type="service",
        actor_id=grant.producer_id,
        action="runtime.scan_leased",
        target_type="runtime_scan_attempt",
        target_id=attempt.id,
        request_id=request_id,
        payload={"jobId": job.id, "runId": run.id, "attempt": attempt.number},
        now=now,
    )
    return {
        "schemaVersion": "runtime-scan-lease-v1",
        "renewAfterSeconds": 30,
        "lease": {
            "job": dto(session, job),
            "attemptId": attempt.id,
            "runId": run.id,
            "receiptId": attempt.receipt_id,
            "attemptNonce": attempt.id,
            "leaseToken": lease_token,
            "leaseExpiresAt": instant_text(attempt.lease_expires_at),
            "runExpiresAt": instant_text(run.expires_at),
            "leasedSubject": {
                "jobId": job.id,
                "attemptId": attempt.id,
                "runId": run.id,
                "configDigest": job.config_digest,
                "profileDigest": "sha256:" + core.profile_digest,
                "manifestDigest": "sha256:" + profile.manifest_digest,
            },
        },
    }


def _attempt(
    session: Session,
    grant: RuntimeScanGrant,
    job_id: str,
    attempt_id: str,
    lease_token: str,
    *,
    replay: bool = False,
):
    job = _job(session, grant.organisation_id, grant.collector_id, job_id)
    attempt = session.scalar(
        select(RuntimeScanAttempt).where(
            RuntimeScanAttempt.organisation_id == grant.organisation_id,
            RuntimeScanAttempt.job_id == job.id,
            RuntimeScanAttempt.id == attempt_id,
        )
    )
    if (
        attempt is None
        or job.grant_id != grant.id
        or not secrets.compare_digest(
            attempt.lease_hash, hash_service_token(lease_token)
        )
    ):
        raise CollectorError(403, "RUNTIME_SCAN_LEASE_INVALID")
    if replay and attempt.accepted_at is not None:
        return job, attempt
    now = _now(session)
    if (
        job.status != "leased"
        or attempt.number != job.attempts
        or attempt.closed_at is not None
        or utc(attempt.lease_expires_at) <= now
        or utc(job.expires_at) <= now
    ):
        raise CollectorError(409, "RUNTIME_SCAN_LEASE_EXPIRED")
    return job, attempt


def renew(session: Session, collector_id: str, token: str, job_id: str, body):
    grant, _ = authenticate(session, collector_id, token)
    _, attempt = _attempt(session, grant, job_id, body.attemptId, body.leaseToken)
    run = session.get(IssuedScanRun, attempt.run_id)
    if (
        run is None
        or run.cancelled_at is not None
        or utc(run.expires_at) <= _now(session)
    ):
        raise CollectorError(409, "RUNTIME_SCAN_LEASE_EXPIRED")
    attempt.lease_expires_at = min(
        _now(session) + timedelta(seconds=90), utc(run.expires_at)
    )
    return {
        "schemaVersion": "runtime-scan-renewed-v1",
        "leaseExpiresAt": instant_text(attempt.lease_expires_at),
        "cancelled": False,
    }


def fail(session: Session, collector_id: str, token: str, job_id: str, body):
    grant, _ = authenticate(session, collector_id, token)
    job, attempt = _attempt(session, grant, job_id, body.attemptId, body.leaseToken)
    attempt.closed_at = _now(session)
    job.status, job.error_code = (
        (
            "queued"
            if body.errorCode in {"RUNTIME_SCANNER_FAILED", "RUNTIME_SCANNER_CANCELLED"}
            and job.attempts < 3
            and utc(job.expires_at) > _now(session)
            else "failed"
        ),
        body.errorCode,
    )
    return dto(session, job)


def _parse_report(original: bytes) -> ParsedJson:
    try:
        return parse_projection_report(original)
    except SecretProjectionError as exc:
        if exc.code == "resource_limit":
            # Same outcome ingest reports for an over-complex report.
            raise _map_secret_projection_error(exc) from None
        raise CollectorError(400, "RUNTIME_SCAN_REPORT_INVALID") from None


def upload(
    session: Session,
    collector_id: str,
    token: str,
    job_id: str,
    body: UploadBody,
    report: BinaryIO,
    *,
    store_factory: Callable[[], EvidenceStore],
    settings,
    request_id: str,
):
    grant, (_, _, profile, core, manifest) = authenticate(
        session, collector_id, token, allow_history=True
    )
    job, attempt = _attempt(
        session, grant, job_id, body.attemptId, body.leaseToken, replay=True
    )
    execution = body.execution
    execution_json = execution.model_dump(mode="json")
    if (
        body.attemptNonce != attempt.id
        or execution.configDigest != job.config_digest
        or execution.profileDigest != "sha256:" + core.profile_digest
        or execution.manifestDigest != "sha256:" + profile.manifest_digest
        or execution.scannerArtifactDigest != manifest.scanner.binarySha256
    ):
        raise CollectorError(409, "RUNTIME_SCAN_EXECUTION_MISMATCH")
    original = report.read(16777217)
    from hashlib import sha256

    if (
        len(original) > 16777216
        or len(original) != execution.reportSizeBytes
        or sha256(original).hexdigest() != execution.reportSha256
    ):
        raise CollectorError(409, "RUNTIME_SCAN_REPORT_MISMATCH")
    # Parse once, under the shared structural bounds; ingest reuses it.
    parsed_report = _parse_report(original)
    parsed = parsed_report.document_for(original)
    if (
        not isinstance(parsed, dict)
        or parsed.get("SchemaVersion") != 2
        or not isinstance(parsed.get("Metadata"), dict)
        or parsed["Metadata"].get("ImageID") != job.config_digest
    ):
        raise CollectorError(400, "RUNTIME_SCAN_REPORT_INVALID")
    if attempt.accepted_at is not None:
        if attempt.execution != execution_json or job.scan_id is None:
            raise CollectorError(409, "RUNTIME_SCAN_REPLAY_CONFLICT")
        scan = session.get(Scan, job.scan_id)
        if scan is None:
            raise CollectorError(503, "RUNTIME_SCAN_INTEGRITY_FAILED")
        from repocheck_api.scan_provenance.verification import verify_scan_provenance

        verify_scan_provenance(session, scan)
        return {
            "schemaVersion": "runtime-scan-accepted-v1",
            "jobId": job.id,
            "attemptId": attempt.id,
            "scanId": scan.id,
            "evidenceId": scan.evidence_id,
            "status": "completed" if scan.status == "completed" else "processing",
        }
    if execution.outcome != "succeeded" or any(
        outcome.outcome != "complete" for outcome in execution.analyzerOutcomes
    ):
        raise CollectorError(409, "RUNTIME_SCAN_NOT_SUCCESSFUL")
    scan_profiles.verified(session, grant.organisation_id, profile.id, active=True)
    attempt.execution = execution_json
    attempt.binding = {
        **attempt.binding,
        "executionDigest": "sha256:" + digest(execution_json),
    }
    session.flush()
    actor = Actor(
        "service",
        grant.producer_id,
        grant.organisation_id,
        scopes=("scan-receipts:write", "scans:ingest"),
    )
    receipt = TrustedRunReceiptV1.model_validate(
        {
            "schemaVersion": "trusted-run-receipt-v1",
            "receiptId": attempt.receipt_id,
            "organizationId": grant.organisation_id,
            "runId": attempt.run_id,
            "producerId": grant.producer_id,
            "profileDigest": core.profile_digest,
            "subjectType": "runtime_image",
            "subjectIdentity": job.config_digest,
            "reportSha256": execution.reportSha256,
            "reportSizeBytes": execution.reportSizeBytes,
            "startedAt": execution.startedAt,
            "completedAt": execution.completedAt,
            "outcome": execution.outcome,
            "analyzerOutcomes": [
                outcome.model_dump() for outcome in execution.analyzerOutcomes
            ],
        }
    )
    accept_scan_run_receipt(
        session, actor, run_id=attempt.run_id, receipt=receipt, runtime_authorized=True
    )
    envelope = IngestEnvelopeV2.model_validate(
        {
            "schemaVersion": "2",
            "scanRunId": attempt.run_id,
            "receiptId": attempt.receipt_id,
            "source": {
                "kind": "trivy",
                "version": "0.75.0",
                "adapterHint": "trivy-json",
            },
            "subject": {
                "type": "runtime_image",
                "artifactDigest": job.config_digest,
                "runtimeHostId": job.host_id,
            },
            "execution": {
                "runId": attempt.id,
                "environment": "production",
                "startedAt": instant_text(execution.startedAt),
                "completedAt": instant_text(execution.completedAt),
            },
            "report": {
                "format": "trivy-json",
                "sha256": execution.reportSha256,
                "size": execution.reportSizeBytes,
            },
        }
    )
    from io import BytesIO

    result = ingest_scan_v2(
        session,
        actor,
        envelope,
        BytesIO(original),
        idempotency_key="runtime-attempt:" + attempt.id,
        store_factory=store_factory,
        request_id=request_id,
        max_bytes=16777216,
        secret_hmac_key_hex=settings.scan_secret_hmac_key_hex,
        secret_hmac_key_id=settings.scan_secret_hmac_key_id,
        runtime_authorized=True,
        parsed_report=parsed_report,
    )
    _attempt(
        session, grant, job.id, attempt.id, body.leaseToken
    )  # Fence after storage, before commit.
    attempt.execution, attempt.accepted_at, attempt.closed_at = (
        execution_json,
        _now(session),
        _now(session),
    )
    job.scan_id, job.status = result.scan.id, "processing"
    session.flush()
    return {
        "schemaVersion": "runtime-scan-accepted-v1",
        "jobId": job.id,
        "attemptId": attempt.id,
        "scanId": result.scan.id,
        "evidenceId": result.scan.evidence_id,
        "status": "processing",
    }


def findings(
    session: Session, actor: Actor, collector_id: str, limit: int, offset: int
):
    require_human(actor)
    collector = _collector(session, actor.organisation_id, collector_id)
    host = inventory._host(session, collector)
    snapshot = None if host is None else inventory._latest(session, host, complete=True)
    data = None if snapshot is None else inventory._verified(session, snapshot)
    items: list[dict[str, Any]] = []
    if data is not None:
        running: dict[str, list[str]] = {}
        for workload in data["workloads"]:
            if workload["state"] == "running":
                running.setdefault(workload["imageConfigDigest"], []).append(
                    workload["containerId"]
                )
        from . import read_model

        chosen = read_model.ranked(
            session,
            actor.organisation_id,
            collector_id,
            sorted(running),
            None if host is None else host.credential_generation,
            completed=True,
        )
        for config, job in sorted(chosen.items()):
            if host is None:
                raise read_model.integrity()
            scan, retained = read_model.completed_scan(session, job, host)
            for finding in read_model.positive_findings(
                session, actor.organisation_id, retained
            ):
                if len(items) >= read_model.MAX_FINDINGS:
                    raise CollectorError(409, "RUNTIME_FINDINGS_TOO_LARGE")
                items.append(
                    {
                        "configDigest": config,
                        "scanId": scan["scanId"],
                        "findingId": finding["findingId"],
                        "type": finding["type"],
                        "severity": finding["severity"],
                        "status": finding["operationalState"],
                        "workloadIds": sorted(running[config]),
                    }
                )
    items.sort(key=lambda item: (item["configDigest"], item["findingId"]))
    return {
        "schemaVersion": "runtime-finding-list-v1",
        "collectorId": collector_id,
        "snapshotId": None if snapshot is None else snapshot.id,
        "items": items[offset : offset + limit],
        "nextOffset": offset + limit if len(items) > offset + limit else None,
        "assessmentScope": "vulnerability_only",
        "overallClean": None,
    }
