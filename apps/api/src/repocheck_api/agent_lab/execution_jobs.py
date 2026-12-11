"""Tenant-scoped provided candidates, qualified leases and independent results."""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import func, select

from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    LabExecutionAttempt,
    LabExecutionResult,
    LabExecutionRun,
    new_id,
)
from repocheck_api.settings import Settings

from . import (
    challenges,
    core,
)
from . import (
    execution_profiles as profiles,
)
from . import (
    execution_qualification as qualification,
)
from . import (
    execution_schemas as schemas,
)
from .core import LabError
from .execution_core import (
    audit,
    candidate_identity,
    canonical,
    clock,
    digest,
    integrity,
    producer,
    read_bytes,
    result_document,
    store_bytes,
    utc,
)


def _historical_settings():
    return Settings()


LEASE_SECONDS = 90
RUN_SECONDS = 900
MAX_ATTEMPTS = 3


def _run(session, org, identifier, *, lock=False):
    query = select(LabExecutionRun).where(
        LabExecutionRun.organisation_id == org, LabExecutionRun.id == identifier
    )
    row = session.scalar(
        query.with_for_update().execution_options(populate_existing=True)
        if lock
        else query
    )
    if row is None:
        raise LabError(404, "LAB_RUN_NOT_FOUND")
    return row


def _attempt(session, row, *, lock=False):
    query = select(LabExecutionAttempt).where(
        LabExecutionAttempt.organisation_id == row.organisation_id,
        LabExecutionAttempt.run_id == row.id,
        LabExecutionAttempt.number == row.attempt_count,
    )
    attempt = session.scalar(
        query.with_for_update().execution_options(populate_existing=True)
        if lock
        else query
    )
    if attempt is None or _claim_digest(row, attempt) != attempt.claim_digest:
        raise integrity()
    return attempt


def _claim_digest(row, attempt):
    return digest(
        {
            "schemaVersion": "lab-execution-claim-v1",
            "organisationId": row.organisation_id,
            "runId": row.id,
            "requestDigest": "sha256:" + row.request_digest,
            "candidateDigest": "sha256:" + row.candidate_digest,
            "challengeManifestDigest": "sha256:" + row.challenge_manifest_digest,
            "profileId": row.profile_id,
            "manifestDigest": "sha256:" + row.manifest_digest,
            "qualificationId": attempt.qualification_id,
            "attemptId": attempt.id,
            "attemptNonce": attempt.nonce,
            "number": attempt.number,
            "leaseHash": attempt.lease_hash,
            "startedAt": instant_text(attempt.started_at),
            "runExpiresAt": instant_text(attempt.run_expires_at),
        }
    )[7:]


def verified(session, row, store):
    profile, _ = profiles.verified(session, row.organisation_id, row.profile_id)
    challenge, _ = challenges.verified(
        session, row.organisation_id, row.challenge_version_id, store
    )
    evidence, raw = read_bytes(
        session, store, row.organisation_id, row.candidate_evidence_id, maximum=262144
    )
    sha, identity = candidate_identity(raw)
    try:
        candidate = schemas.Candidate(path="app.py", contentUTF8=raw.decode("utf-8"))
        request = schemas.Submit(
            schemaVersion="lab-run-request-v1",
            requestId=row.request_id,
            challengeVersionId=row.challenge_version_id,
            profileId=row.profile_id,
            candidate=candidate,
        )
    except ValueError, UnicodeError:
        raise integrity() from None
    if (
        row.candidate_bytes != len(raw)
        or row.candidate_sha256 != sha[7:]
        or row.candidate_digest != identity[7:]
        or row.request_digest != digest(request.model_dump(mode="json"))[7:]
        or row.manifest_digest != profile.manifest_digest
        or row.challenge_manifest_digest != challenge.manifest_digest
        or evidence.content_type != "application/octet-stream"
    ):
        raise integrity()
    return raw, challenge


def _result(session, row, store):
    result = session.scalar(
        select(LabExecutionResult).where(
            LabExecutionResult.organisation_id == row.organisation_id,
            LabExecutionResult.run_id == row.id,
        )
    )
    if result is None:
        if row.status == "completed":
            raise integrity()
        return None
    attempt = _attempt(session, row)
    retained = session.get(
        qualification.LabExecutionQualification, result.qualification_id
    )
    if retained is None:
        raise integrity()
    qualification.verified(session, retained, _historical_settings(), store)
    try:
        receipt = schemas.Execution.model_validate(result.receipt).model_dump(
            mode="json"
        )
    except ValueError:
        raise integrity() from None
    _, raw = read_bytes(
        session, store, row.organisation_id, result.evidence_id, maximum=65536
    )
    _binding(row, attempt, receipt)
    if (
        row.status != "completed"
        or attempt.status != "accepted"
        or result.attempt_id != attempt.id
        or result.qualification_id != attempt.qualification_id
        or result.receipt_digest != digest(receipt)[7:]
        or receipt != result.receipt
        or canonical(receipt) != raw
        or result.scores != core.score_cases(receipt["observations"])
        or result.result_digest != digest(result_document(result))[7:]
        or row.finished_at is None
        or utc(result.accepted_at) != utc(row.finished_at)
        or attempt.closed_at is None
        or utc(attempt.closed_at) != utc(result.accepted_at)
    ):
        raise integrity()
    return {**result_document(result), "resultDigest": "sha256:" + result.result_digest}


def dto(session, row, store):
    verified(session, row, store)
    return {
        "schemaVersion": "lab-run-v1",
        "runId": row.id,
        "organisationId": row.organisation_id,
        "requestId": row.request_id,
        "mode": "provided_candidate",
        "challengeVersionId": row.challenge_version_id,
        "challengeManifestDigest": "sha256:" + row.challenge_manifest_digest,
        "profileId": row.profile_id,
        "profileDigest": "sha256:" + row.manifest_digest,
        "manifestDigest": "sha256:" + row.manifest_digest,
        "candidate": {
            "path": "app.py",
            "bytes": row.candidate_bytes,
            "sha256": "sha256:" + row.candidate_sha256,
            "candidateDigest": "sha256:" + row.candidate_digest,
        },
        "createdAt": instant_text(row.created_at),
        "createdBy": {"actorType": "user", "actorId": row.created_by_user_id},
        "status": row.status,
        "attemptCount": row.attempt_count,
        "startedAt": None if row.started_at is None else instant_text(row.started_at),
        "finishedAt": None
        if row.finished_at is None
        else instant_text(row.finished_at),
        "errorCode": row.error_code,
        "result": _result(session, row, store),
    }


def submit(session, actor, body, store, settings):
    challenges.scope(actor)
    if actor.role not in {"security_analyst", "administrator"}:
        raise LabError(403, "LAB_ACCESS_DENIED")
    request = body.model_dump(mode="json")
    sha = digest(request)[7:]
    existing = session.scalar(
        select(LabExecutionRun).where(
            LabExecutionRun.organisation_id == actor.organisation_id,
            LabExecutionRun.request_id == body.requestId,
        )
    )
    # Reserved UUIDs belong to an immutable prospective plan. Keep the historical
    # Submit document unchanged so old request digests and exact replays survive.
    from . import plans

    plan_created_at = plans.reserved_admission(session, actor, body, existing, store)
    if existing is not None:
        if existing.request_digest != sha:
            raise LabError(409, "LAB_RUN_REQUEST_CONFLICT")
        return dto(session, existing, store), False
    profile, _ = profiles.verified(session, actor.organisation_id, body.profileId)
    if not settings.lab_execution_enabled or not qualification.available(
        session, profile, settings, store
    ):
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED")
    challenge, _ = challenges.verified(
        session, actor.organisation_id, body.challengeVersionId, store
    )
    if challenge.withdrawn_at is not None:
        raise LabError(409, "LAB_CHALLENGE_WITHDRAWN")
    at = clock(session)
    # Do not persist a run that its own immutable plan would reject on replay.
    if plan_created_at is not None and at < plan_created_at:
        raise plans.integrity()
    start = at.replace(hour=0, minute=0, second=0, microsecond=0)
    active = session.scalar(
        select(func.count())
        .select_from(LabExecutionRun)
        .where(
            LabExecutionRun.organisation_id == actor.organisation_id,
            LabExecutionRun.status.in_(["queued", "leased"]),
        )
    )
    daily = session.scalar(
        select(func.count())
        .select_from(LabExecutionRun)
        .where(
            LabExecutionRun.organisation_id == actor.organisation_id,
            LabExecutionRun.created_at >= start,
            LabExecutionRun.created_at < start + timedelta(days=1),
        )
    )
    if active >= 32 or daily >= 32:
        raise LabError(409, "LAB_RUN_QUOTA_EXCEEDED")
    raw = body.candidate.contentUTF8.encode("utf-8")
    candidate_sha, identity = candidate_identity(raw)
    evidence = store_bytes(session, store, actor, raw)
    row = LabExecutionRun(
        id=new_id(),
        organisation_id=actor.organisation_id,
        request_id=body.requestId,
        request_digest=sha,
        challenge_version_id=challenge.id,
        challenge_manifest_digest=challenge.manifest_digest,
        profile_id=profile.id,
        manifest_digest=profile.manifest_digest,
        candidate_evidence_id=evidence.id,
        candidate_digest=identity[7:],
        candidate_sha256=candidate_sha[7:],
        candidate_bytes=len(raw),
        created_at=at,
        created_by_user_id=actor.actor_id,
        status="queued",
        attempt_count=0,
    )
    session.add(row)
    session.flush()
    audit(
        session,
        row.organisation_id,
        actor,
        "run_submitted",
        row.id,
        {
            "candidateDigest": identity,
            "challengeVersionId": challenge.id,
            "manifestDigest": "sha256:" + row.manifest_digest,
        },
        at,
    )
    return dto(session, row, store), True


def listing(session, actor, store, limit, offset):
    challenges.scope(actor)
    rows = list(
        session.scalars(
            select(LabExecutionRun)
            .where(LabExecutionRun.organisation_id == actor.organisation_id)
            .order_by(LabExecutionRun.created_at.desc(), LabExecutionRun.id)
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "lab-run-list-v1",
        "organisationId": actor.organisation_id,
        "items": [dto(session, row, store) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def terminal(session, row, at, code, actor, *, cancel=False):
    if row.status not in {"queued", "leased"}:
        return
    if row.status == "leased":
        attempt = _attempt(session, row, lock=True)
        attempt.status = "cancelled" if cancel else "failed"
        attempt.closed_at = at
    row.status = "cancelled" if cancel else "failed"
    row.finished_at = at
    row.error_code = code
    session.flush()
    audit(
        session,
        row.organisation_id,
        actor,
        "run_" + row.status,
        row.id,
        {"errorCode": code},
        at,
    )


def cancel(session, actor, identifier, store):
    challenges.scope(actor)
    if actor.role not in {"security_analyst", "administrator"}:
        raise LabError(403, "LAB_ACCESS_DENIED")
    row = _run(session, actor.organisation_id, identifier, lock=True)
    if row.status == "completed":
        raise LabError(409, "LAB_RUN_ALREADY_ACCEPTED")
    terminal(
        session, row, clock(session), "LAB_EXECUTION_CANCELLED", actor, cancel=True
    )
    return dto(session, row, store)


def connect(session, q, body, settings, store):
    profile, _, envelope = qualification.verified(
        session, q, settings, store, dispatch=True, at=clock(session)
    )
    if (
        profile.id != body.profileId
        or body.manifestDigest != "sha256:" + profile.manifest_digest
    ):
        raise LabError(403, "LAB_EXECUTOR_SCOPE_DENIED")
    return {
        "schemaVersion": "lab-executor-connected-v1",
        "organisationId": q.organisation_id,
        "profileId": profile.id,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "qualificationId": q.id,
        "qualificationExpiresAt": instant_text(envelope.payload.expiresAt),
    }


def claim(session, q, body, settings, store):
    connect(session, q, body, settings, store)
    at = clock(session)
    # Tenant mutex serializes all own-profile claim/recovery/accept operations.
    attempts = list(
        session.scalars(
            select(LabExecutionAttempt)
            .join(
                LabExecutionRun,
                (LabExecutionRun.organisation_id == LabExecutionAttempt.organisation_id)
                & (LabExecutionRun.id == LabExecutionAttempt.run_id),
            )
            .where(
                LabExecutionAttempt.organisation_id == q.organisation_id,
                LabExecutionRun.profile_id == q.profile_id,
                LabExecutionAttempt.status == "leased",
            )
            .order_by(LabExecutionAttempt.lease_until, LabExecutionAttempt.id)
            .limit(33)
            .with_for_update()
        )
    )
    if len(attempts) > 32:
        raise LabError(409, "LAB_BUDGET_EXCEEDED")
    holder = False
    for attempt in attempts:
        row = _run(session, q.organisation_id, attempt.run_id, lock=True)
        if (
            row.status != "leased"
            or _claim_digest(row, attempt) != attempt.claim_digest
        ):
            raise integrity()
        old_qualification = session.get(
            qualification.LabExecutionQualification, attempt.qualification_id
        )
        if old_qualification is None:
            raise integrity()
        if (
            utc(attempt.lease_until) > at
            and utc(attempt.run_expires_at) > at
            and old_qualification.revoked_at is None
        ):
            holder = holder or attempt.qualification_id == q.id
            continue
        attempt.status = "expired"
        attempt.closed_at = at
        if row.attempt_count >= MAX_ATTEMPTS:
            row.status = "failed"
            row.finished_at = at
            row.error_code = "LAB_EXECUTION_RETRY_EXHAUSTED"
        else:
            row.status = "queued"
            row.started_at = None
    session.flush()
    if holder:
        return {"schemaVersion": "lab-executor-claimed-v1", "lease": None}
    row = session.scalar(
        select(LabExecutionRun)
        .where(
            LabExecutionRun.organisation_id == q.organisation_id,
            LabExecutionRun.profile_id == q.profile_id,
            LabExecutionRun.status == "queued",
        )
        .order_by(LabExecutionRun.created_at, LabExecutionRun.id)
        .limit(1)
        .with_for_update()
    )
    if row is None:
        return {"schemaVersion": "lab-executor-claimed-v1", "lease": None}
    raw, challenge = verified(session, row, store)
    at = clock(session)
    qualification.verified(session, q, settings, store, dispatch=True, at=at)
    if challenge.withdrawn_at is not None:
        terminal(session, row, at, "LAB_CHALLENGE_WITHDRAWN", producer(q))
        return {"schemaVersion": "lab-executor-claimed-v1", "lease": None}
    if row.attempt_count >= 3:
        terminal(session, row, at, "LAB_EXECUTION_RETRY_EXHAUSTED", producer(q))
        return {"schemaVersion": "lab-executor-claimed-v1", "lease": None}
    token = secrets.token_urlsafe(32)
    row.status = "leased"
    row.attempt_count += 1
    row.started_at = at
    attempt = LabExecutionAttempt(
        id=new_id(),
        organisation_id=row.organisation_id,
        run_id=row.id,
        qualification_id=q.id,
        number=row.attempt_count,
        nonce=new_id(),
        lease_hash=hashlib.sha256(token.encode()).hexdigest(),
        claim_digest="0" * 64,
        started_at=at,
        lease_until=at + timedelta(seconds=90),
        run_expires_at=at + timedelta(seconds=900),
        status="leased",
    )
    attempt.claim_digest = _claim_digest(row, attempt)
    session.add(attempt)
    session.flush()
    audit(
        session,
        row.organisation_id,
        producer(q),
        "run_claimed",
        row.id,
        {"attemptId": attempt.id, "qualificationId": q.id},
        at,
    )
    return {
        "schemaVersion": "lab-executor-claimed-v1",
        "lease": {
            "run": dto(session, row, store),
            "attemptId": attempt.id,
            "attemptNonce": attempt.nonce,
            "leaseToken": token,
            "leaseExpiresAt": instant_text(attempt.lease_until),
            "runExpiresAt": instant_text(attempt.run_expires_at),
            "candidate": {"path": "app.py", "contentUTF8": raw.decode("utf-8")},
        },
    }


def fence(session, q, identifier, body, settings, store, *, accepted=False):
    row = _run(session, q.organisation_id, identifier, lock=True)
    attempt = _attempt(session, row, lock=True)
    at = clock(session)
    if (
        attempt.id != body.attemptId
        or attempt.nonce != body.attemptNonce
        or attempt.qualification_id != q.id
        or not secrets.compare_digest(
            attempt.lease_hash, hashlib.sha256(body.leaseToken.encode()).hexdigest()
        )
    ):
        raise LabError(409, "LAB_EXECUTION_LEASE_INVALID")
    if accepted and row.status == "completed" and attempt.status == "accepted":
        return row, attempt, at
    qualification.verified(session, q, settings, store, dispatch=True, at=at)
    _, challenge = verified(session, row, store)
    at = clock(session)
    if (
        utc(q.expires_at) <= at
        or row.status != "leased"
        or attempt.status != "leased"
        or attempt.closed_at is not None
        or utc(attempt.lease_until) <= at
        or utc(attempt.run_expires_at) <= at
    ):
        raise LabError(409, "LAB_EXECUTION_LEASE_EXPIRED")
    if challenge.withdrawn_at is not None:
        raise LabError(409, "LAB_CHALLENGE_WITHDRAWN")
    return row, attempt, at


def renew(session, q, identifier, body, settings, store):
    row, attempt, at = fence(session, q, identifier, body, settings, store)
    attempt.lease_until = min(at + timedelta(seconds=90), utc(attempt.run_expires_at))
    session.flush()
    return {
        "schemaVersion": "lab-executor-renewed-v1",
        "leaseExpiresAt": instant_text(attempt.lease_until),
        "runExpiresAt": instant_text(attempt.run_expires_at),
    }


def _binding(row, attempt, receipt):
    expected = {
        "runId": row.id,
        "attemptId": attempt.id,
        "attemptNonce": attempt.nonce,
        "qualificationId": attempt.qualification_id,
        "challengeVersionId": row.challenge_version_id,
        "challengeManifestDigest": "sha256:" + row.challenge_manifest_digest,
        "candidateDigest": "sha256:" + row.candidate_digest,
        "profileDigest": "sha256:" + row.manifest_digest,
        "manifestDigest": "sha256:" + row.manifest_digest,
    }
    started = utc(
        __import__("datetime").datetime.fromisoformat(
            receipt["startedAt"].replace("Z", "+00:00")
        )
    )
    completed = utc(
        __import__("datetime").datetime.fromisoformat(
            receipt["completedAt"].replace("Z", "+00:00")
        )
    )
    if (
        any(receipt[k] != v for k, v in expected.items())
        or started < utc(attempt.started_at)
        or completed > utc(attempt.run_expires_at)
    ):
        raise integrity()


def _ack(result):
    return {
        "schemaVersion": "lab-executor-accepted-v1",
        "runId": result.run_id,
        "attemptId": result.attempt_id,
        "resultId": result.id,
        "receiptDigest": "sha256:" + result.receipt_digest,
        "resultDigest": "sha256:" + result.result_digest,
    }


def report(session, q, identifier, body, settings, store):
    row, attempt, at = fence(
        session, q, identifier, body, settings, store, accepted=True
    )
    receipt = body.execution.model_dump(mode="json")
    _binding(row, attempt, receipt)
    sha = digest(receipt)[7:]
    if row.status == "completed":
        verified(session, row, store)
        _result(session, row, store)
        result = session.scalar(
            select(LabExecutionResult).where(
                LabExecutionResult.organisation_id == row.organisation_id,
                LabExecutionResult.run_id == row.id,
            )
        )
        if result.receipt_digest != sha:
            raise LabError(409, "LAB_EXECUTION_RECEIPT_CONFLICT")
        return _ack(result)
    if body.execution.completedAt > at + timedelta(seconds=5):
        raise LabError(409, "LAB_EXECUTION_INVALID")
    raw = canonical(receipt)
    if len(raw) > 65536:
        raise LabError(413, "LAB_BODY_TOO_LARGE")
    evidence = store_bytes(session, store, producer(q), raw, json=True)
    # Evidence write and signature/evidence verification may block; authority
    # is sampled again after all storage work and before accepted persistence.
    row, attempt, at = fence(session, q, identifier, body, settings, store)
    result = LabExecutionResult(
        id=new_id(),
        organisation_id=row.organisation_id,
        run_id=row.id,
        attempt_id=attempt.id,
        qualification_id=q.id,
        evidence_id=evidence.id,
        receipt=receipt,
        receipt_digest=sha,
        scores=core.score_cases(receipt["observations"]),
        result_digest="0" * 64,
        accepted_at=at,
    )
    result.result_digest = digest(result_document(result))[7:]
    session.add(result)
    row.status = "completed"
    row.finished_at = at
    attempt.status = "accepted"
    attempt.closed_at = at
    session.flush()
    _result(session, row, store)
    final = clock(session)
    qualification.verified(session, q, settings, store, dispatch=True, at=final)
    if final >= utc(attempt.lease_until) or final >= utc(attempt.run_expires_at):
        raise LabError(409, "LAB_EXECUTION_LEASE_EXPIRED")
    audit(
        session,
        row.organisation_id,
        producer(q),
        "run_completed",
        row.id,
        {
            "resultId": result.id,
            "receiptDigest": "sha256:" + sha,
            "qualificationId": q.id,
        },
        at,
    )
    final = clock(session)
    if (
        final >= utc(attempt.lease_until)
        or final >= utc(attempt.run_expires_at)
        or final >= utc(q.expires_at)
    ):
        raise LabError(409, "LAB_EXECUTION_LEASE_EXPIRED")
    return _ack(result)


def fail(session, q, identifier, body, settings, store):
    row, _, at = fence(session, q, identifier, body, settings, store)
    terminal(session, row, at, body.errorCode, producer(q))
    return {
        "schemaVersion": "lab-executor-failed-v1",
        "runId": row.id,
        "status": row.status,
    }


def receipt(session, actor, identifier, store):
    challenges.scope(actor)
    row = _run(session, actor.organisation_id, identifier)
    verified(session, row, store)
    result = _result(session, row, store)
    if result is None:
        raise LabError(409, "LAB_RUN_RESULT_UNAVAILABLE")
    stored = session.scalar(
        select(LabExecutionResult).where(
            LabExecutionResult.organisation_id == row.organisation_id,
            LabExecutionResult.run_id == row.id,
        )
    )
    return canonical(stored.receipt)
