"""Server-receipt freshness and host-bound, separate-namespace credentials."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    AuditEvent,
    Collector,
    CollectorCredential,
    CollectorEnrollment,
    Organisation,
    RuntimeHost,
    ServiceIdentity,
    new_id,
)

from .schemas import (
    EnrollBody,
    EnrollBodyV2,
    EnrollmentBody,
    EnrollmentBodyV2,
    HeartbeatBody,
)

READ_ROLES = frozenset({"security_analyst", "project_owner", "administrator"})


class CollectorError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code, self.code = status_code, code
        super().__init__(code)


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def require_human(actor: Actor, *, admin: bool = False) -> None:
    if actor.actor_type != "user" or (
        actor.role != "administrator" if admin else actor.role not in READ_ROLES
    ):
        raise CollectorError(403, "COLLECTOR_ACCESS_DENIED")


# Longest a request waits for the tenant mutex before failing as retryable.
ORG_LOCK_TIMEOUT = "5s"


def _lock_org(session: Session, org: str) -> None:
    """Take the tenant mutex before any collector, lease or executor row.

    Invariant: state changes of one organisation's collectors, runtime scan
    grants/jobs/attempts, external-assessment and lab-executor leases run one
    at a time, and every such transaction locks the organisation row before
    any subordinate row, so they serialize without deadlocking. PostgreSQL
    FOR NO KEY UPDATE (``key_share=True``) keeps that mutual exclusion against
    every other holder of the tenant mutex (evidence, scan ingest, governance
    and access writers already use it) and still blocks deleting the
    organisation. Unlike FOR UPDATE it does not block unrelated inserts whose
    foreign-key checks take FOR KEY SHARE on the organisation row.

    The wait is bounded: a request queued behind a slow holder gives up after
    ``ORG_LOCK_TIMEOUT`` with a retryable 503 instead of pinning a worker
    thread. The caller's own lock timeout is restored once the lock is held.
    """
    postgres = session.get_bind().dialect.name == "postgresql"
    previous: str | None = None
    if postgres:
        previous = session.scalar(text("SELECT current_setting('lock_timeout')"))
        session.execute(
            text("SELECT set_config('lock_timeout', :timeout, true)"),
            {"timeout": ORG_LOCK_TIMEOUT},
        )
    try:
        row = session.scalar(
            select(Organisation)
            .where(Organisation.id == org)
            .with_for_update(key_share=True)
        )
    except OperationalError as exc:
        if getattr(exc.orig, "sqlstate", None) == "55P03":  # lock_not_available
            raise CollectorError(503, "COLLECTOR_BUSY") from None
        raise
    if postgres:
        session.execute(
            text("SELECT set_config('lock_timeout', :timeout, true)"),
            {"timeout": previous},
        )
    if row is None:
        raise CollectorError(404, "COLLECTOR_NOT_FOUND")


def _collector(
    session: Session, org: str, identifier: str, *, lock: bool = False
) -> Collector:
    query = select(Collector).where(
        Collector.organisation_id == org, Collector.id == identifier
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = session.scalar(query)
    if row is None:
        raise CollectorError(404, "COLLECTOR_NOT_FOUND")
    return row


def collector_contact_status(
    now: datetime,
    last_seen_at: datetime | None,
    protocol_version: int,
    capabilities: list[str],
) -> Literal["healthy", "stale", "offline", "incompatible"]:
    if protocol_version != 1 or capabilities != ["heartbeat"]:
        return "incompatible"
    if last_seen_at is None:
        return "offline"
    age = now - utc(last_seen_at)
    if age >= timedelta(seconds=900):
        return "offline"
    return "stale" if age >= timedelta(seconds=180) else "healthy"


def _dto(row: Collector, now: datetime) -> dict[str, Any]:
    status = (
        "revoked"
        if row.revoked_at is not None
        else collector_contact_status(
            now, row.last_seen_at, row.protocol_version, row.capabilities
        )
    )
    return {
        "schemaVersion": "collector-v1",
        "collectorId": row.id,
        "displayName": row.display_name,
        "hostIdentity": row.stable_identity,
        "collectorVersion": row.version,
        "protocolVersion": row.protocol_version,
        "capabilities": row.capabilities,
        "status": status,
        "lastSeenAt": None
        if row.last_seen_at is None
        else instant_text(row.last_seen_at),
        "lastSequence": row.last_sequence,
        "createdAt": instant_text(row.created_at),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
        "assessedAt": instant_text(now),
        "heartbeatIntervalSeconds": 60,
        "staleAfterSeconds": 180,
        "offlineAfterSeconds": 900,
        "inventoryProfile": row.inventory_profile,
    }


def list_collectors(
    session: Session,
    actor: Actor,
    *,
    limit: int,
    offset: int,
    host_identity: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    require_human(actor)
    instant = utc(now or datetime.now(UTC))
    query = select(Collector).where(Collector.organisation_id == actor.organisation_id)
    if host_identity is not None:
        query = query.where(Collector.stable_identity == host_identity)
    rows = session.scalars(
        query.order_by(Collector.created_at.desc(), Collector.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "collector-list-v1",
        "assessedAt": instant_text(instant),
        "items": [_dto(row, instant) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def get_collector(
    session: Session, actor: Actor, identifier: str, *, now: datetime | None = None
) -> dict[str, Any]:
    require_human(actor)
    return _dto(
        _collector(session, actor.organisation_id, identifier),
        utc(now or datetime.now(UTC)),
    )


def create_enrollment(
    session: Session,
    actor: Actor,
    body: EnrollmentBody | EnrollmentBodyV2,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    require_human(actor, admin=True)
    instant = utc(now or datetime.now(UTC))
    profile = body.inventoryProfile if isinstance(body, EnrollmentBodyV2) else None
    _lock_org(session, actor.organisation_id)
    existing = session.scalar(
        select(Collector).where(
            Collector.organisation_id == actor.organisation_id,
            Collector.stable_identity == body.hostIdentity,
        )
    )
    if existing is not None and existing.revoked_at is None:
        raise CollectorError(409, "COLLECTOR_HOST_ALREADY_ENROLLED")
    # A new admin-issued token replaces pending tokens for this host. Old token
    # rows remain as history, never becoming valid again after expiry/revoke.
    pending = session.scalars(
        select(CollectorEnrollment).where(
            CollectorEnrollment.organisation_id == actor.organisation_id,
            CollectorEnrollment.host_identity == body.hostIdentity,
            CollectorEnrollment.consumed_at.is_(None),
            CollectorEnrollment.cancelled_at.is_(None),
        )
    ).all()
    for prior in pending:
        prior.cancelled_at = instant
    token = "vwce_" + secrets.token_urlsafe(32)
    row = CollectorEnrollment(
        id=new_id(),
        organisation_id=actor.organisation_id,
        host_identity=body.hostIdentity,
        display_name=body.displayName,
        token_hash=hash_service_token(token),
        created_at=instant,
        expires_at=instant + timedelta(minutes=15),
        inventory_profile=profile,
    )
    session.add(row)
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="collector.enrollment_created",
        target_type="collector_enrollment",
        target_id=row.id,
        request_id=request_id,
        payload={
            "hostIdentity": body.hostIdentity,
            "expiresAt": instant_text(row.expires_at),
        },
        now=instant,
    )
    response = {
        "schemaVersion": "collector-enrollment-v1",
        "enrollmentId": row.id,
        "hostIdentity": row.host_identity,
        "displayName": row.display_name,
        "enrollmentToken": token,
        "expiresAt": instant_text(row.expires_at),
    }
    if profile is not None:
        response.update(
            {"schemaVersion": "collector-enrollment-v2", "inventoryProfile": profile}
        )
    return response


def _enrollment(
    session: Session, actor: Actor, enrollment_id: str
) -> CollectorEnrollment:
    row = session.scalar(
        select(CollectorEnrollment).where(
            CollectorEnrollment.organisation_id == actor.organisation_id,
            CollectorEnrollment.id == enrollment_id,
        )
    )
    if row is None:
        raise CollectorError(404, "COLLECTOR_NOT_FOUND")
    return row


def _enrollment_status(row: CollectorEnrollment, instant: datetime) -> dict[str, Any]:
    if row.consumed_at is not None:
        state = "exchanged"
    elif row.cancelled_at is not None:
        state = "cancelled"
    elif utc(row.expires_at) <= instant:
        state = "expired"
    else:
        state = "pending"
    return {
        "schemaVersion": "collector-enrollment-status-v1",
        "enrollmentId": row.id,
        "hostIdentity": row.host_identity,
        "expiresAt": instant_text(row.expires_at),
        "state": state,
    }


def enrollment_status(
    session: Session, actor: Actor, enrollment_id: str, *, now: datetime | None = None
) -> dict[str, Any]:
    require_human(actor, admin=True)
    return _enrollment_status(
        _enrollment(session, actor, enrollment_id), utc(now or datetime.now(UTC))
    )


def enrollment_registration(
    session: Session, actor: Actor, enrollment_id: str
) -> tuple[
    CollectorEnrollment,
    Literal["unavailable", "superseded", "current"],
    Collector | None,
]:
    require_human(actor, admin=True)
    enrollment = _enrollment(session, actor, enrollment_id)
    if enrollment.consumed_at is None:
        return enrollment, "unavailable", None
    # The logical Collector ID survives re-enrollment. The service actor in the
    # retained exchange event identifies the generation that used this invitation.
    rows = session.execute(
        select(Collector, AuditEvent.actor_id)
        .join(
            AuditEvent,
            (AuditEvent.organisation_id == Collector.organisation_id)
            & (AuditEvent.target_id == Collector.id),
        )
        .where(
            Collector.organisation_id == actor.organisation_id,
            Collector.stable_identity == enrollment.host_identity,
            AuditEvent.action == "collector.enrolled",
            AuditEvent.target_type == "collector",
            AuditEvent.actor_type == "service",
            AuditEvent.actor_id.is_not(None),
            AuditEvent.payload["enrollmentId"].as_string() == enrollment.id,
        )
        .limit(2)
    ).all()
    if len(rows) != 1:
        return enrollment, "unavailable", None
    collector, generation_actor = rows[0]
    if collector.service_identity_id != generation_actor:
        return enrollment, "superseded", None
    return enrollment, "current", collector


def enrollment_heartbeat(
    session: Session, actor: Actor, enrollment_id: str, *, now: datetime | None = None
) -> dict[str, Any]:
    enrollment, state, collector = enrollment_registration(
        session, actor, enrollment_id
    )
    return {
        "schemaVersion": "collector-enrollment-heartbeat-v1",
        "enrollmentId": enrollment.id,
        "hostIdentity": enrollment.host_identity,
        "state": state,
        "collector": None
        if collector is None
        else _dto(collector, utc(now or datetime.now(UTC))),
    }


def cancel_enrollment(
    session: Session,
    actor: Actor,
    enrollment_id: str,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    require_human(actor, admin=True)
    _lock_org(session, actor.organisation_id)
    row = _enrollment(session, actor, enrollment_id)
    instant = utc(now or datetime.now(UTC))
    status = _enrollment_status(row, instant)
    if status["state"] != "pending":
        return status
    row.cancelled_at = instant
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="collector.enrollment_cancelled",
        target_type="collector_enrollment",
        target_id=row.id,
        request_id=request_id,
        payload={"hostIdentity": row.host_identity},
        now=instant,
    )
    return _enrollment_status(row, instant)


def enroll(
    session: Session,
    body: EnrollBody | EnrollBodyV2,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    instant = utc(now or datetime.now(UTC))
    token_hash = hash_service_token(body.enrollmentToken)
    candidate = session.scalar(
        select(CollectorEnrollment.organisation_id).where(
            CollectorEnrollment.token_hash == token_hash
        )
    )
    if candidate is None:
        raise CollectorError(401, "COLLECTOR_ENROLLMENT_INVALID")
    _lock_org(session, candidate)
    invitation = session.scalar(
        select(CollectorEnrollment)
        .where(CollectorEnrollment.token_hash == token_hash)
        .with_for_update()
    )
    if (
        invitation is None
        or invitation.consumed_at is not None
        or invitation.cancelled_at is not None
        or utc(invitation.expires_at) <= instant
    ):
        raise CollectorError(401, "COLLECTOR_ENROLLMENT_INVALID")
    if body.hostIdentity != invitation.host_identity:
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    profile = body.inventoryProfile if isinstance(body, EnrollBodyV2) else None
    if profile != invitation.inventory_profile:
        raise CollectorError(403, "COLLECTOR_INVENTORY_PROFILE_MISMATCH")
    row = session.scalar(
        select(Collector)
        .where(
            Collector.organisation_id == invitation.organisation_id,
            Collector.stable_identity == body.hostIdentity,
        )
        .with_for_update()
    )
    if row is not None and row.revoked_at is None:
        raise CollectorError(409, "COLLECTOR_HOST_ALREADY_ENROLLED")
    if row is None:
        identifier = new_id()
        identity = ServiceIdentity(
            id=identifier,
            organisation_id=invitation.organisation_id,
            name=f"collector-{identifier}",
            kind="collector",
        )
        session.add(identity)
        session.flush()
        row = Collector(
            id=identifier,
            organisation_id=invitation.organisation_id,
            service_identity_id=identity.id,
            stable_identity=body.hostIdentity,
            display_name=invitation.display_name,
            version=body.collectorVersion,
            protocol_version=body.protocolVersion,
            capabilities=body.capabilities,
            last_sequence=0,
            created_at=instant,
        )
        session.add(row)
    else:
        # Explicit new admin enrollment reactivates the same logical host while
        # old credentials remain revoked and their rows/audit remain intact.
        old_identity = session.get(ServiceIdentity, row.service_identity_id)
        if old_identity is None or old_identity.organisation_id != row.organisation_id:
            raise CollectorError(503, "COLLECTOR_INTEGRITY_FAILED")
        old_identity.disabled_at = old_identity.disabled_at or instant
        # Never resurrect API tokens associated with an earlier service actor.
        # The logical host remains stable, while each enrollment generation has
        # a new service identity and permanent revocation of previous actors.
        identity = ServiceIdentity(
            id=new_id(),
            organisation_id=row.organisation_id,
            name=f"collector-{new_id()}",
            kind="collector",
        )
        session.add(identity)
        session.flush()
        row.service_identity_id = identity.id
        row.display_name, row.version, row.protocol_version = (
            invitation.display_name,
            body.collectorVersion,
            body.protocolVersion,
        )
        row.capabilities, row.last_seen_at, row.last_sequence = (
            [str(capability) for capability in body.capabilities],
            None,
            0,
        )
        row.last_heartbeat_digest, row.revoked_at = None, None
    session.flush()
    row.inventory_profile = profile
    token = ("vwci_" if profile is not None else "vwcc_") + secrets.token_urlsafe(32)
    generation = new_id()
    session.add(
        CollectorCredential(
            id=generation,
            organisation_id=row.organisation_id,
            collector_id=row.id,
            token_hash=hash_service_token(token),
            created_at=instant,
            inventory_profile=profile,
        )
    )
    session.flush()
    if profile is not None:
        host = session.scalar(
            select(RuntimeHost).where(
                RuntimeHost.organisation_id == row.organisation_id,
                RuntimeHost.collector_id == row.id,
            )
        )
        if host is None:
            session.add(
                RuntimeHost(
                    id=new_id(),
                    organisation_id=row.organisation_id,
                    collector_id=row.id,
                    credential_generation=generation,
                    last_sequence=0,
                    revision=0,
                    created_at=instant,
                )
            )
        else:
            host.credential_generation, host.last_sequence = generation, 0
    invitation.consumed_at = instant
    _audit(
        session,
        organisation_id=row.organisation_id,
        actor_type="service",
        actor_id=row.service_identity_id,
        action="collector.enrolled",
        target_type="collector",
        target_id=row.id,
        request_id=request_id,
        payload={
            "enrollmentId": invitation.id,
            "hostIdentity": row.stable_identity,
            "protocolVersion": row.protocol_version,
            "capabilities": row.capabilities,
        },
        now=instant,
    )
    response: dict[str, Any] = {
        "schemaVersion": "collector-enrolled-v1",
        "collectorId": row.id,
        "hostIdentity": row.stable_identity,
        "credential": token,
        "protocolVersion": 1,
        "heartbeatIntervalSeconds": 60,
        "nextSequence": 1,
    }
    if profile is not None:
        response.update(
            {
                "schemaVersion": "collector-enrolled-v2",
                "inventoryProfile": profile,
                "credentialGeneration": generation,
                "inventoryIntervalSeconds": 300,
                "nextInventorySequence": 1,
            }
        )
    return response


def heartbeat(
    session: Session,
    identifier: str,
    token: str,
    body: HeartbeatBody,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    instant = utc(now or datetime.now(UTC))
    if re.fullmatch(r"vwc[ci]_[A-Za-z0-9_-]{43}", token) is None:
        raise CollectorError(401, "COLLECTOR_AUTHENTICATION_REQUIRED")
    hashed = hash_service_token(token)
    candidate = session.execute(
        select(
            CollectorCredential.organisation_id, CollectorCredential.collector_id
        ).where(CollectorCredential.token_hash == hashed)
    ).one_or_none()
    if candidate is None:
        raise CollectorError(401, "COLLECTOR_AUTHENTICATION_REQUIRED")
    if candidate.collector_id != identifier:
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    row = _collector(session, candidate.organisation_id, identifier, lock=True)
    credential = session.scalar(
        select(CollectorCredential)
        .where(CollectorCredential.token_hash == hashed)
        .execution_options(populate_existing=True)
    )
    identity = session.get(ServiceIdentity, row.service_identity_id)
    if (
        credential is None
        or credential.revoked_at is not None
        or row.revoked_at is not None
        or identity is None
        or identity.disabled_at is not None
    ):
        raise CollectorError(401, "COLLECTOR_AUTHENTICATION_REQUIRED")
    if (
        token.startswith("vwci_") and credential.inventory_profile != "docker-list-v1"
    ) or (token.startswith("vwcc_") and credential.inventory_profile is not None):
        raise CollectorError(401, "COLLECTOR_AUTHENTICATION_REQUIRED")
    if body.hostIdentity != row.stable_identity:
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    fingerprint = digest(body.model_dump())
    if (
        body.sequence < row.last_sequence
        or body.sequence == row.last_sequence
        and fingerprint != row.last_heartbeat_digest
    ):
        raise CollectorError(409, "COLLECTOR_SEQUENCE_CONFLICT")
    if body.sequence == row.last_sequence:
        return _dto(row, instant)
    previous_status = _dto(row, instant)["status"]
    row.version, row.protocol_version, row.capabilities = (
        body.collectorVersion,
        body.protocolVersion,
        [str(capability) for capability in body.capabilities],
    )
    row.last_sequence, row.last_heartbeat_digest, row.last_seen_at = (
        body.sequence,
        fingerprint,
        instant,
    )
    current = _dto(row, instant)
    # Persist metadata and transition audits; avoid an append-only audit row
    # every minute forever when the Collector simply remains healthy.
    if previous_status != current["status"]:
        _audit(
            session,
            organisation_id=row.organisation_id,
            actor_type="service",
            actor_id=row.service_identity_id,
            action="collector.health_changed",
            target_type="collector",
            target_id=row.id,
            request_id=request_id,
            payload={
                "before": previous_status,
                "after": current["status"],
                "sequence": row.last_sequence,
            },
            now=instant,
        )
    session.flush()
    return current


def revoke(
    session: Session,
    actor: Actor,
    identifier: str,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    require_human(actor, admin=True)
    instant = utc(now or datetime.now(UTC))
    _lock_org(session, actor.organisation_id)
    row = _collector(session, actor.organisation_id, identifier, lock=True)
    if row.revoked_at is not None:
        return _dto(row, instant)
    row.revoked_at = instant
    identity = session.get(ServiceIdentity, row.service_identity_id)
    if identity is not None:
        identity.disabled_at = instant
    for credential in session.scalars(
        select(CollectorCredential).where(
            CollectorCredential.organisation_id == actor.organisation_id,
            CollectorCredential.collector_id == identifier,
            CollectorCredential.revoked_at.is_(None),
        )
    ):
        credential.revoked_at = instant
    for invitation in session.scalars(
        select(CollectorEnrollment).where(
            CollectorEnrollment.organisation_id == actor.organisation_id,
            CollectorEnrollment.host_identity == row.stable_identity,
            CollectorEnrollment.consumed_at.is_(None),
            CollectorEnrollment.cancelled_at.is_(None),
        )
    ):
        invitation.cancelled_at = instant
    _audit(
        session,
        organisation_id=row.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="collector.revoked",
        target_type="collector",
        target_id=row.id,
        request_id=request_id,
        payload={"hostIdentity": row.stable_identity},
        now=instant,
    )
    return _dto(row, instant)
