"""Fenced source acquisition, qualified producer binding and normal scan ingestion."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from typing import Any, cast

from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    AssessmentQualification,
    EvidenceObject,
    ExternalAssessmentAttempt,
    ExternalAssessmentJob,
    IssuedScanRun,
    Scan,
    ScanProfileTrust,
    new_id,
)
from repocheck_api.runtime.service import _lock_org, utc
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
from sqlalchemy import func, select

from . import profiles, qualification
from .common import AssessmentError, integrity, scope
from .schemas import FETCH, Envelope, Execution, source_identity
from .sources import provider_for

QUEUE_LIMIT = 25


def now(session):
    if session.get_bind().dialect.name == "postgresql":
        value = session.scalar(select(func.clock_timestamp()))
        if not isinstance(value, datetime):
            raise integrity()
        return utc(value)
    return datetime.now(UTC)


def _job(session, org, job_id):
    row = session.scalar(
        select(ExternalAssessmentJob)
        .where(
            ExternalAssessmentJob.organisation_id == org,
            ExternalAssessmentJob.id == job_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise AssessmentError(404, "EXTERNAL_ASSESSMENT_NOT_FOUND")
    return row


def _latest(session, job):
    return session.scalar(
        select(ExternalAssessmentAttempt)
        .where(
            ExternalAssessmentAttempt.organisation_id == job.organisation_id,
            ExternalAssessmentAttempt.job_id == job.id,
        )
        .order_by(ExternalAssessmentAttempt.number.desc())
        .limit(1)
    )


def dto(session, job, settings, store):
    profile, core, _ = profiles.verified(session, job.organisation_id, job.profile_id)
    attempt = _latest(session, job)
    source = None if attempt is None else attempt.source
    status = job.status
    error = job.error_code
    if job.scan_id is not None:
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == job.organisation_id, Scan.id == job.scan_id
            )
        )
        if scan is None or scan.target_type != "assessment_source":
            raise integrity()
        from repocheck_api.scan_provenance.verification import verify_scan_provenance

        verify_scan_provenance(session, scan)
        status = (
            "completed"
            if scan.status == "completed"
            else "failed"
            if scan.status == "failed"
            else "processing"
        )
    elif status in {"queued", "leased"} and utc(job.expires_at) <= now(session):
        status = "expired"
    elif status == "queued" and not qualification.available(
        session, profile, settings, store
    ):
        status, error = "blocked", "EXTERNAL_EXECUTOR_UNQUALIFIED"
    fetch = None if source is None else source["fetchManifest"]
    return {
        "schemaVersion": "external-assessment-v1",
        "jobId": job.id,
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "status": status,
        "repositoryUrl": job.repository_url,
        "requestedRef": job.requested_ref,
        "resolvedSha": None if fetch is None else fetch["resolvedSha"],
        "providerRepositoryId": None
        if fetch is None
        else fetch["repository"]["repositoryId"],
        "subjectDigest": None if source is None else source["subjectDigest"],
        "treeDigest": None if source is None else source["treeDigest"],
        "archiveDigest": None if fetch is None else fetch["archive"]["sha256"],
        "sourceBinding": None if source is None else "provider_asserted",
        "createdAt": instant_text(job.created_at),
        "updatedAt": instant_text(job.updated_at),
        "expiresAt": instant_text(job.expires_at),
        "attempt": job.attempts,
        "scanId": job.scan_id,
        "errorCode": error,
        "assessmentScope": "quick",
        "overallClean": None,
    }


def create(session, actor, body, settings, store, key, request_id):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    provider_for(body.repositoryUrl, settings)
    row = enqueue(
        session,
        organisation_id=actor.organisation_id,
        profile_id=body.profileId,
        repository_url=body.repositoryUrl,
        requested_ref=body.requestedRef,
        key=key,
        request_digest=digest(body.model_dump(mode="json")),
        actor_type="user",
        actor_id=actor.actor_id,
        request_id=request_id,
    )
    return dto(session, row, settings, store)


def enqueue(
    session,
    *,
    organisation_id,
    profile_id,
    repository_url,
    requested_ref,
    key,
    request_digest,
    actor_type,
    actor_id,
    request_id,
    audit_payload=None,
):
    """One idempotent queued job; the caller holds the organisation lock.

    Shared by human requests and repository watches so both use the same
    bounded queue, profile check and executor claim path.
    """
    profiles.verified(session, organisation_id, profile_id, active=True)
    keyhash = sha256(key.encode()).hexdigest()
    row = session.scalar(
        select(ExternalAssessmentJob).where(
            ExternalAssessmentJob.organisation_id == organisation_id,
            ExternalAssessmentJob.request_key == keyhash,
        )
    )
    if row is not None:
        if row.request_digest != request_digest:
            raise AssessmentError(409, "EXTERNAL_IDEMPOTENCY_CONFLICT")
        return row
    pending = session.scalar(
        select(func.count())
        .select_from(ExternalAssessmentJob)
        .where(
            ExternalAssessmentJob.organisation_id == organisation_id,
            ExternalAssessmentJob.status.in_(["queued", "leased"]),
            ExternalAssessmentJob.expires_at > now(session),
        )
    )
    if pending >= QUEUE_LIMIT:
        raise AssessmentError(409, "EXTERNAL_QUEUE_FULL")
    instant = now(session)
    row = ExternalAssessmentJob(
        id=new_id(),
        organisation_id=organisation_id,
        profile_id=profile_id,
        request_key=keyhash,
        request_digest=request_digest,
        repository_url=repository_url,
        requested_ref=requested_ref,
        status="queued",
        attempts=0,
        created_at=instant,
        updated_at=instant,
        expires_at=instant + timedelta(minutes=30),
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="external.assessment_requested",
        target_type="external_assessment",
        target_id=row.id,
        request_id=request_id,
        payload={"profileId": row.profile_id, **(audit_payload or {})},
        now=instant,
    )
    return row


def list_jobs(session, actor, settings, store, limit, offset):
    scope(actor)
    rows = session.scalars(
        select(ExternalAssessmentJob)
        .where(ExternalAssessmentJob.organisation_id == actor.organisation_id)
        .order_by(
            ExternalAssessmentJob.created_at.desc(), ExternalAssessmentJob.id.desc()
        )
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "external-assessment-list-v1",
        "items": [dto(session, row, settings, store) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def detail(session, actor, job_id, settings, store):
    scope(actor)
    return dto(session, _job(session, actor.organisation_id, job_id), settings, store)


def mutate(session, actor, job_id, settings, store, request_id, *, retry=False):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    job = _job(session, actor.organisation_id, job_id)
    if job.scan_id is not None:
        raise AssessmentError(409, "EXTERNAL_ALREADY_ACCEPTED")
    instant = now(session)
    if retry:
        if job.status in {"queued", "leased"} and utc(job.expires_at) <= instant:
            job.status = "expired"
        if job.status not in {"failed", "expired"} or job.attempts >= 3:
            raise AssessmentError(409, "EXTERNAL_RETRY_UNAVAILABLE")
        profiles.verified(session, actor.organisation_id, job.profile_id, active=True)
        job.status, job.error_code, job.expires_at = (
            "queued",
            None,
            instant + timedelta(minutes=30),
        )
    elif job.status != "cancelled":
        job.status, job.error_code = "cancelled", "EXTERNAL_CANCELLED"
        attempt = _latest(session, job)
        if attempt is not None:
            attempt.closed_at = attempt.closed_at or instant
            if attempt.run_id is not None:
                run = session.get(IssuedScanRun, attempt.run_id)
                (
                    run.cancelled_at,
                    run.cancelled_by_actor_type,
                    run.cancelled_by_actor_id,
                ) = instant, "user", actor.actor_id
    job.updated_at = instant
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="external.assessment_retried"
        if retry
        else "external.assessment_cancelled",
        target_type="external_assessment",
        target_id=job.id,
        request_id=request_id,
        payload={},
        now=instant,
    )
    return dto(session, job, settings, store)


def authenticate(session, token, settings, store, *, dispatch=True):
    if re.fullmatch(r"vwae_[A-Za-z0-9_-]{43}", token) is None:
        raise AssessmentError(401, "EXTERNAL_EXECUTOR_AUTHENTICATION_REQUIRED")
    row = session.scalar(
        select(AssessmentQualification).where(
            AssessmentQualification.token_hash == hash_service_token(token)
        )
    )
    if row is None:
        raise AssessmentError(401, "EXTERNAL_EXECUTOR_AUTHENTICATION_REQUIRED")
    _lock_org(session, row.organisation_id)
    session.refresh(row)
    return row, qualification.verified(session, row, settings, store, dispatch=dispatch)


def connect(session, token, body, settings, store):
    qual, (profile, core, _, envelope) = authenticate(session, token, settings, store)
    if body.manifestDigest != "sha256:" + profile.manifest_digest:
        raise AssessmentError(403, "EXTERNAL_PROFILE_MISMATCH")
    return {
        "schemaVersion": "assessment-executor-connected-v1",
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "qualificationId": qual.id,
        "qualificationExpiresAt": instant_text(envelope.payload.expiresAt),
        "organisationId": qual.organisation_id,
    }


def claim(session, token, body, settings, store, request_id):
    qual, (profile, core, _, _) = authenticate(session, token, settings, store)
    if body.manifestDigest != "sha256:" + profile.manifest_digest:
        raise AssessmentError(403, "EXTERNAL_PROFILE_MISMATCH")
    instant = now(session)
    attempts = session.scalars(
        select(ExternalAssessmentAttempt)
        .join(
            ExternalAssessmentJob,
            (
                ExternalAssessmentJob.organisation_id
                == ExternalAssessmentAttempt.organisation_id
            )
            & (ExternalAssessmentJob.id == ExternalAssessmentAttempt.job_id),
        )
        .where(
            ExternalAssessmentAttempt.organisation_id == qual.organisation_id,
            ExternalAssessmentJob.profile_id == profile.id,
            ExternalAssessmentAttempt.closed_at.is_(None),
        )
        .order_by(
            ExternalAssessmentAttempt.created_at.asc(),
            ExternalAssessmentAttempt.id.asc(),
        )
        .limit(100)
    ).all()
    for attempt in attempts:
        old = _job(session, qual.organisation_id, attempt.job_id)
        expired = (
            utc(attempt.lease_expires_at) <= instant
            or utc(attempt.created_at) + timedelta(minutes=15) <= instant
            or utc(old.expires_at) <= instant
        )
        if not expired and old.status == "leased":
            if attempt.qualification_id == qual.id:
                return {
                    "schemaVersion": "assessment-lease-v1",
                    "lease": None,
                    "renewAfterSeconds": 30,
                }
            continue
        attempt.closed_at = instant
        if old.status == "leased":
            old.status = (
                "queued"
                if old.attempts < 3 and utc(old.expires_at) > instant
                else "expired"
            )
    session.flush()
    if len(attempts) == 100:
        # A full bounded cleanup page cannot prove that no live holder remains.
        # Commit expired cleanup now; a later claim inspects the remaining page.
        return {
            "schemaVersion": "assessment-lease-v1",
            "lease": None,
            "renewAfterSeconds": 30,
        }
    job = session.scalar(
        select(ExternalAssessmentJob)
        .where(
            ExternalAssessmentJob.organisation_id == qual.organisation_id,
            ExternalAssessmentJob.profile_id == profile.id,
            ExternalAssessmentJob.status == "queued",
            ExternalAssessmentJob.expires_at > instant,
            ExternalAssessmentJob.attempts < 3,
        )
        .order_by(ExternalAssessmentJob.created_at, ExternalAssessmentJob.id)
        .limit(1)
        .with_for_update()
    )
    if job is None:
        return {
            "schemaVersion": "assessment-lease-v1",
            "lease": None,
            "renewAfterSeconds": 30,
        }
    token = "vwal_" + secrets.token_urlsafe(32)
    identifier = new_id()
    job.status = "leased"
    job.attempts += 1
    job.updated_at = instant
    attempt = ExternalAssessmentAttempt(
        id=identifier,
        organisation_id=qual.organisation_id,
        job_id=job.id,
        qualification_id=qual.id,
        number=job.attempts,
        lease_hash=hash_service_token(token),
        lease_expires_at=min(instant + timedelta(seconds=90), utc(job.expires_at)),
        created_at=instant,
    )
    session.add(attempt)
    session.flush()
    _audit(
        session,
        organisation_id=qual.organisation_id,
        actor_type="service",
        actor_id=qual.producer_id,
        action="external.assessment_leased",
        target_type="external_assessment_attempt",
        target_id=attempt.id,
        request_id=request_id,
        payload={"jobId": job.id},
        now=instant,
    )
    return {
        "schemaVersion": "assessment-lease-v1",
        "lease": {
            "job": dto(session, job, settings, store),
            "attemptId": identifier,
            "attemptNonce": identifier,
            "leaseToken": token,
            "leaseExpiresAt": instant_text(attempt.lease_expires_at),
            "runExpiresAt": None,
            "leasedSubject": {
                "jobId": job.id,
                "attemptId": identifier,
                "profileDigest": "sha256:" + core.profile_digest,
                "manifestDigest": "sha256:" + profile.manifest_digest,
                "canonicalUrl": job.repository_url,
                "requestedRef": job.requested_ref,
            },
        },
        "renewAfterSeconds": 30,
    }


def fence(session, qual, job_id, body, *, replay=False):
    job = _job(session, qual.organisation_id, job_id)
    attempt = session.scalar(
        select(ExternalAssessmentAttempt).where(
            ExternalAssessmentAttempt.organisation_id == qual.organisation_id,
            ExternalAssessmentAttempt.job_id == job.id,
            ExternalAssessmentAttempt.id == body.attemptId,
            ExternalAssessmentAttempt.qualification_id == qual.id,
        )
    )
    if attempt is None or not secrets.compare_digest(
        attempt.lease_hash, hash_service_token(body.leaseToken)
    ):
        raise AssessmentError(403, "EXTERNAL_LEASE_INVALID")
    if replay and attempt.accepted_at is not None:
        return job, attempt
    instant = now(session)
    if (
        job.status != "leased"
        or attempt.number != job.attempts
        or attempt.closed_at is not None
        or utc(attempt.lease_expires_at) <= instant
        or utc(job.expires_at) <= instant
        or instant >= utc(attempt.created_at) + timedelta(minutes=15)
    ):
        raise AssessmentError(409, "EXTERNAL_LEASE_EXPIRED")
    if attempt.run_id is not None:
        run = session.get(IssuedScanRun, attempt.run_id)
        if (
            run is None
            or run.cancelled_at is not None
            or utc(run.expires_at) <= instant
        ):
            raise AssessmentError(409, "EXTERNAL_LEASE_EXPIRED")
    return job, attempt


def renew(session, token, job_id, body, settings, store):
    qual, _ = authenticate(session, token, settings, store)
    job, attempt = fence(session, qual, job_id, body)
    attempt.lease_expires_at = min(
        now(session) + timedelta(seconds=90),
        utc(job.expires_at),
        utc(attempt.created_at) + timedelta(minutes=15),
    )
    return {
        "schemaVersion": "assessment-renewed-v1",
        "leaseExpiresAt": instant_text(attempt.lease_expires_at),
        "cancelled": False,
    }


def fail(session, token, job_id, body, settings, store):
    qual, _ = authenticate(session, token, settings, store)
    job, attempt = fence(session, qual, job_id, body)
    attempt.closed_at = now(session)
    job.status = "failed"
    job.error_code = body.errorCode
    job.updated_at = now(session)
    return {
        "schemaVersion": "assessment-failed-v1",
        "jobId": job.id,
        "attemptId": attempt.id,
    }


def source_document(fetch, tree):
    value = source_identity(fetch, tree.treeDigest)
    return {
        "fetchManifest": fetch.model_dump(mode="json"),
        "treeDigest": tree.treeDigest,
        "treeManifestDigest": "sha256:" + digest(tree.model_dump(mode="json")),
        "subjectDigest": "sha256:" + digest(value),
    }


def _binding(job, attempt, qual, profile, core):
    source = attempt.source
    if source is None:
        raise integrity()
    return {
        "schemaVersion": "assessment-scan-binding-v1",
        "jobId": job.id,
        "attemptId": attempt.id,
        "runId": attempt.run_id,
        "qualificationId": qual.id,
        "qualificationDigest": "sha256:" + qual.envelope_digest,
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "subjectDigest": source["subjectDigest"],
        "sourceBindingDigest": "sha256:" + digest(source),
        "fetchEvidenceId": attempt.fetch_evidence_id,
        "treeEvidenceId": attempt.tree_evidence_id,
        "issuerId": qual.issuer_id,
        "producerId": qual.producer_id,
        "uploaderId": qual.producer_id,
    }


def _bound_response(session, job, attempt, profile, core):
    source = attempt.source
    return {
        "schemaVersion": "assessment-source-bound-v1",
        "jobId": job.id,
        "attemptId": attempt.id,
        "runId": attempt.run_id,
        "receiptId": attempt.receipt_id,
        "subjectDigest": source["subjectDigest"],
        "sourceBindingDigest": "sha256:" + digest(source),
        "runExpiresAt": instant_text(
            session.get(IssuedScanRun, attempt.run_id).expires_at
        ),
        "leasedSubject": {
            "jobId": job.id,
            "attemptId": attempt.id,
            "runId": attempt.run_id,
            "subjectDigest": source["subjectDigest"],
            "sourceBindingDigest": "sha256:" + digest(source),
            "profileDigest": "sha256:" + core.profile_digest,
            "manifestDigest": "sha256:" + profile.manifest_digest,
        },
    }


def resolve(session, token, job_id, body, settings, store, request_id):
    qual, (profile, core, _, _) = authenticate(session, token, settings, store)
    job, attempt = fence(session, qual, job_id, body)
    fetch, tree = body.fetchManifest, body.treeManifest
    if (
        fetch.repository.canonicalUrl != job.repository_url
        or fetch.requestedRef != job.requested_ref
        or job.requested_ref is not None
        and re.fullmatch(r"[0-9a-f]{40}", job.requested_ref)
        and fetch.resolvedSha != job.requested_ref
    ):
        raise AssessmentError(409, "EXTERNAL_SOURCE_MISMATCH")
    try:
        # An origin removed from the operator allow-list fails closed here too.
        provider = provider_for(job.repository_url, settings)
    except AssessmentError:
        raise AssessmentError(409, "EXTERNAL_SOURCE_MISMATCH") from None
    if (provider == "gitea") != (fetch.schemaVersion == "gitea-fetch-v1"):
        raise AssessmentError(409, "EXTERNAL_SOURCE_MISMATCH")
    document = source_document(fetch, tree)
    if attempt.source is not None:
        if attempt.source != document:
            raise AssessmentError(409, "EXTERNAL_SOURCE_REPLAY_CONFLICT")
        return _bound_response(session, job, attempt, profile, core)
    actor = Actor(
        "service", qual.producer_id, qual.organisation_id, scopes=("scans:ingest",)
    )
    objects = []
    for value in (fetch.model_dump(mode="json"), tree.model_dump(mode="json")):
        raw = canonical_json(value).encode()
        evidence, _ = ingest_evidence(
            session,
            store,
            actor,
            BytesIO(raw),
            sha256=sha256(raw).hexdigest(),
            content_type="application/json",
            evidence_class="provenance",
            request_id=request_id,
            max_bytes=16777216,
        )
        objects.append(evidence)
    attempt.fetch_evidence_id, attempt.tree_evidence_id = objects[0].id, objects[1].id
    attempt.source = document
    internal = Actor(
        "service",
        qual.issuer_id,
        qual.organisation_id,
        scopes=("scan-profiles:write", "scan-runs:write"),
    )
    trust = session.scalar(
        select(ScanProfileTrust).where(
            ScanProfileTrust.organisation_id == qual.organisation_id,
            ScanProfileTrust.scan_profile_id == core.id,
            ScanProfileTrust.scope_subject_type == "assessment_source",
            ScanProfileTrust.scope_subject_identity == document["subjectDigest"],
            ScanProfileTrust.issuer_service_identity_id == qual.issuer_id,
            ScanProfileTrust.revoked_at.is_(None),
        )
    )
    if trust is None:
        trust = create_scan_profile_trust(
            session,
            internal,
            scan_profile_id=core.id,
            repository_id=None,
            scope_subject_type="assessment_source",
            scope_subject_identity=document["subjectDigest"],
            issuer_service_identity_id=qual.issuer_id,
            report_uploader_service_identity_id=qual.producer_id,
            receipt_producer_service_identity_id=qual.producer_id,
            authorized_by_grant=qual.id,
        )
    remaining = int(
        (utc(attempt.created_at) + timedelta(minutes=15) - now(session)).total_seconds()
    )
    if remaining < 1:
        raise AssessmentError(409, "EXTERNAL_LEASE_EXPIRED")
    run = issue_scan_run(
        session,
        internal,
        trust_id=trust.id,
        subject_type="assessment_source",
        subject_identity=document["subjectDigest"],
        expires_in_seconds=min(900, remaining),
        assessment_authorized=True,
    )
    attempt.run_id, attempt.receipt_id = run.id, new_id()
    attempt.binding = _binding(job, attempt, qual, profile, core)
    session.flush()
    fence(session, qual, job_id, body)
    return _bound_response(session, job, attempt, profile, core)


def binding_for_run(session, org, run_id):
    try:
        attempt = session.scalar(
            select(ExternalAssessmentAttempt).where(
                ExternalAssessmentAttempt.organisation_id == org,
                ExternalAssessmentAttempt.run_id == run_id,
            )
        )
        if attempt is None or attempt.source is None:
            raise ValueError
        job = _job(session, org, attempt.job_id)
        qual = session.scalar(
            select(AssessmentQualification).where(
                AssessmentQualification.organisation_id == org,
                AssessmentQualification.id == attempt.qualification_id,
            )
        )
        if qual is None:
            raise ValueError
        envelope = Envelope.model_validate(qual.envelope)
        profile, core, manifest = profiles.verified(session, org, job.profile_id)
        if (
            qual.profile_id != profile.id
            or digest(qual.envelope) != qual.envelope_digest
            or envelope.payload.qualificationId != qual.id
            or envelope.payload.organisationId != org
            or envelope.payload.profileDigest != "sha256:" + core.profile_digest
            or envelope.payload.manifestDigest != "sha256:" + profile.manifest_digest
        ):
            raise ValueError
        source = attempt.source
        fetch = FETCH.validate_python(source["fetchManifest"])
        if (
            fetch.repository.canonicalUrl != job.repository_url
            or fetch.requestedRef != job.requested_ref
        ):
            raise ValueError
        tree_row = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == attempt.tree_evidence_id,
            )
        )
        fetch_row = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == attempt.fetch_evidence_id,
            )
        )
        if (
            tree_row is None
            or fetch_row is None
            or not tree_row.immutable
            or not fetch_row.immutable
            or tree_row.evidence_class != "provenance"
            or fetch_row.evidence_class != "provenance"
            or source["treeManifestDigest"] != "sha256:" + tree_row.sha256
            or fetch_row.sha256 != digest(fetch.model_dump(mode="json"))
        ):
            raise ValueError
        value = source_identity(fetch, source["treeDigest"])
        if source["subjectDigest"] != "sha256:" + digest(value):
            raise ValueError
        run = session.get(IssuedScanRun, run_id)
        if (
            run is None
            or run.organisation_id != org
            or run.subject_type != "assessment_source"
            or run.subject_identity != source["subjectDigest"]
            or run.scan_profile_id != core.id
            or run.issuer_service_identity_id != qual.issuer_id
            or run.report_uploader_service_identity_id != qual.producer_id
            or run.receipt_producer_service_identity_id != qual.producer_id
        ):
            raise ValueError
        expected = _binding(job, attempt, qual, profile, core)
        if attempt.execution is not None:
            execution = Execution.model_validate(attempt.execution)
            if (
                execution.model_dump(mode="json") != attempt.execution
                or execution.subjectDigest != source["subjectDigest"]
                or execution.sourceBindingDigest != "sha256:" + digest(source)
                or execution.profileDigest != "sha256:" + core.profile_digest
                or execution.scannerArtifactDigest != manifest.scanner.binarySha256
            ):
                raise ValueError
            expected["executionDigest"] = "sha256:" + digest(attempt.execution)
        if expected != attempt.binding:
            raise ValueError
        return expected
    except Exception:
        raise ValueError("External assessment binding could not be verified.") from None


def upload(session, token, job_id, body, report, settings, store, request_id):
    qual, (profile, core, manifest, _) = authenticate(
        session, token, settings, store, dispatch=False
    )
    job, attempt = fence(session, qual, job_id, body, replay=True)
    ex = body.execution
    execution = ex.model_dump(mode="json")
    raw = report.read(16777217)
    if (
        attempt.source is None
        or attempt.run_id is None
        or body.attemptNonce != attempt.id
        or ex.subjectDigest != attempt.source["subjectDigest"]
        or ex.sourceBindingDigest != "sha256:" + digest(attempt.source)
        or ex.profileDigest != "sha256:" + core.profile_digest
        or ex.manifestDigest != "sha256:" + profile.manifest_digest
        or ex.scannerArtifactDigest != manifest.scanner.binarySha256
        or len(raw) > 16777216
        or len(raw) != ex.reportSizeBytes
        or sha256(raw).hexdigest() != ex.reportSha256
    ):
        raise AssessmentError(409, "EXTERNAL_REPORT_MISMATCH")
    if attempt.accepted_at is not None:
        if execution != attempt.execution or job.scan_id is None:
            raise AssessmentError(409, "EXTERNAL_REPORT_REPLAY_CONFLICT")
        from repocheck_api.scan_provenance.verification import verify_scan_provenance

        scan = session.get(Scan, job.scan_id)
        verify_scan_provenance(session, scan)
        return {
            "schemaVersion": "assessment-accepted-v1",
            "jobId": job.id,
            "attemptId": attempt.id,
            "scanId": scan.id,
            "evidenceId": scan.evidence_id,
            "status": "completed" if scan.status == "completed" else "processing",
        }
    qualification.verified(session, qual, settings, store, dispatch=True)
    # Parse once, under the shared structural bounds; ingest reuses it.
    try:
        parsed_report = parse_projection_report(raw)
    except SecretProjectionError as exc:
        if exc.code == "resource_limit":
            # Same outcome ingest reports for an over-complex report.
            raise _map_secret_projection_error(exc) from None
        raise AssessmentError(400, "EXTERNAL_REPORT_INVALID") from None
    parsed = parsed_report.document_for(raw)
    if (
        type(parsed) is not dict
        or parsed.get("SchemaVersion") != 2
        or type(parsed.get("Results")) is not list
    ):
        raise AssessmentError(400, "EXTERNAL_REPORT_INVALID")
    if ex.outcome != "succeeded" or any(
        a.outcome != "complete" for a in ex.analyzerOutcomes
    ):
        raise AssessmentError(409, "EXTERNAL_SCAN_NOT_SUCCESSFUL")
    attempt.execution = execution
    attempt.binding = {
        **attempt.binding,
        "executionDigest": "sha256:" + digest(execution),
    }
    session.flush()
    actor = Actor(
        "service",
        qual.producer_id,
        qual.organisation_id,
        scopes=("scan-receipts:write", "scans:ingest"),
    )
    receipt = TrustedRunReceiptV1.model_validate(
        {
            "schemaVersion": "trusted-run-receipt-v1",
            "receiptId": attempt.receipt_id,
            "organizationId": qual.organisation_id,
            "runId": attempt.run_id,
            "producerId": qual.producer_id,
            "profileDigest": core.profile_digest,
            "subjectType": "assessment_source",
            "subjectIdentity": ex.subjectDigest,
            "reportSha256": ex.reportSha256,
            "reportSizeBytes": ex.reportSizeBytes,
            "startedAt": ex.startedAt,
            "completedAt": ex.completedAt,
            "outcome": "succeeded",
            "analyzerOutcomes": [a.model_dump() for a in ex.analyzerOutcomes],
        }
    )
    accept_scan_run_receipt(
        session,
        actor,
        run_id=attempt.run_id,
        receipt=receipt,
        assessment_authorized=True,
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
                "type": "assessment_source",
                "assessmentSourceDigest": ex.subjectDigest,
                "externalAssessmentId": job.id,
            },
            "execution": {
                "runId": attempt.id,
                "environment": "production",
                "startedAt": instant_text(ex.startedAt),
                "completedAt": instant_text(ex.completedAt),
            },
            "report": {
                "format": "trivy-json",
                "sha256": ex.reportSha256,
                "size": ex.reportSizeBytes,
            },
        }
    )
    result = ingest_scan_v2(
        session,
        actor,
        envelope,
        BytesIO(raw),
        idempotency_key="external-attempt:" + attempt.id,
        store_factory=lambda: store,
        request_id=request_id,
        max_bytes=16777216,
        secret_hmac_key_hex=settings.scan_secret_hmac_key_hex,
        secret_hmac_key_id=settings.scan_secret_hmac_key_id,
        assessment_authorized=True,
        parsed_report=parsed_report,
    )
    fence(session, qual, job_id, body)
    attempt.accepted_at = attempt.closed_at = now(session)
    job.scan_id = result.scan.id
    job.status = "processing"
    job.updated_at = now(session)
    session.flush()
    return {
        "schemaVersion": "assessment-accepted-v1",
        "jobId": job.id,
        "attemptId": attempt.id,
        "scanId": result.scan.id,
        "evidenceId": result.scan.evidence_id,
        "status": "processing",
    }


def findings(session, actor, job_id, settings, store, limit, offset):
    scope(actor)
    job = _job(session, actor.organisation_id, job_id)
    status = dto(session, job, settings, store)
    items: list[dict[str, Any]] = []
    if status["status"] == "completed":
        from repocheck_api.browse.comparison import retained_scan_contents

        contents = retained_scan_contents(
            session, organisation_id=actor.organisation_id, scan_id=job.scan_id
        )
        items = cast(list[dict[str, Any]], contents["findings"])
        if len(items) > 1000:
            raise AssessmentError(409, "EXTERNAL_FINDINGS_TOO_LARGE")
    return {
        "schemaVersion": "external-assessment-finding-list-v1",
        "jobId": job.id,
        "scanId": job.scan_id,
        "items": items[offset : offset + limit],
        "nextOffset": offset + limit if len(items) > offset + limit else None,
        "assessmentScope": "quick",
        "overallClean": None,
    }
