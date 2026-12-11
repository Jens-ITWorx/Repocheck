from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    CollectorCredential,
    RuntimeScanGrant,
    RuntimeScanProfile,
    ScanProfile,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import ScanProfileV1, scan_profile_digest
from repocheck_api.scan_provenance.service import create_scan_profile

from .inventory import _host
from .scan_schemas import Manifest
from .service import CollectorError, _collector, _lock_org, require_human, utc


def definition(manifest: Manifest) -> ScanProfileV1:
    return ScanProfileV1.model_validate(
        {
            "schemaVersion": "trivy-scan-profile-v1",
            "scannerKind": "trivy",
            "scannerVersion": "0.75.0",
            "scannerArtifactDigest": manifest.scanner.binarySha256,
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "normalizerVersion": "scan-normalization-v1",
            "reportFormat": "trivy-json",
            "reportSchema": 2,
            "subjectType": "runtime_image",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": ["vulnerability_library", "vulnerability_os"],
            "filters": {
                "includePaths": [],
                "excludePaths": [],
                "excludedRuleIds": [],
                "excludedPackageIds": [],
                "severityAllowlist": None,
                "ignoreUnfixed": False,
                "ignorePolicyDigest": None,
            },
            "externalConfigDigest": "sha256:"
            + digest(manifest.model_dump(mode="json")),
            "externalConfigMode": "default_full",
        }
    )


def verified(
    session: Session, org: str, identifier: str, *, active: bool = False
) -> tuple[RuntimeScanProfile, ScanProfile, Manifest]:
    row = session.scalar(
        select(RuntimeScanProfile).where(
            RuntimeScanProfile.organisation_id == org,
            RuntimeScanProfile.id == identifier,
        )
    )
    if row is None:
        raise CollectorError(404, "RUNTIME_PROFILE_NOT_FOUND")
    try:
        manifest = Manifest.model_validate(row.manifest)
        core = session.scalar(
            select(ScanProfile).where(
                ScanProfile.organisation_id == org,
                ScanProfile.id == row.scan_profile_id,
            )
        )
        expected = definition(manifest)
        if (
            core is None
            or row.manifest != manifest.model_dump(mode="json")
            or digest(row.manifest) != row.manifest_digest
            or scan_profile_digest(expected) != core.profile_digest
            or expected.model_dump(mode="json", by_alias=True, exclude_none=False)
            != core.profile_snapshot
        ):
            raise ValueError
        if active:
            now = datetime.now(UTC)
            if (
                row.revoked_at is not None
                or core.retired_at is not None
                or any(
                    utc(db.nextUpdate) <= now
                    or utc(db.updatedAt) > now + timedelta(minutes=5)
                    for db in (manifest.database.vulnerability, manifest.database.java)
                )
            ):
                raise CollectorError(409, "RUNTIME_PROFILE_UNAVAILABLE")
        return row, core, manifest
    except ValueError, TypeError, AttributeError:
        raise CollectorError(503, "RUNTIME_PROFILE_INTEGRITY_FAILED") from None


def dto(session: Session, row: RuntimeScanProfile) -> dict[str, Any]:
    row, core, _ = verified(session, row.organisation_id, row.id)
    return {
        "schemaVersion": "runtime-scan-profile-v1",
        "profileId": row.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + row.manifest_digest,
        "manifest": row.manifest,
        "approvedAt": instant_text(row.approved_at),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
    }


def approve(
    session: Session, actor: Actor, manifest: Manifest, request_id: str
) -> dict[str, Any]:
    require_human(actor, admin=True)
    _lock_org(session, actor.organisation_id)
    hashed = digest(manifest.model_dump(mode="json"))
    old = session.scalar(
        select(RuntimeScanProfile).where(
            RuntimeScanProfile.organisation_id == actor.organisation_id,
            RuntimeScanProfile.manifest_digest == hashed,
        )
    )
    if old is not None:
        return dto(session, old)
    core = create_scan_profile(
        session,
        actor,
        profile_key="runtime-" + hashed[:32],
        profile_version=1,
        profile=definition(manifest),
    )
    row = RuntimeScanProfile(
        id=new_id(),
        organisation_id=actor.organisation_id,
        scan_profile_id=core.id,
        manifest=manifest.model_dump(mode="json"),
        manifest_digest=hashed,
        approved_at=datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    verified(session, actor.organisation_id, row.id, active=True)
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="runtime.scan_profile_approved",
        target_type="runtime_scan_profile",
        target_id=row.id,
        request_id=request_id,
        payload={"manifestDigest": "sha256:" + hashed},
        now=row.approved_at,
    )
    return dto(session, row)


def list_profiles(
    session: Session, actor: Actor, limit: int, offset: int
) -> dict[str, Any]:
    require_human(actor)
    rows = session.scalars(
        select(RuntimeScanProfile)
        .where(RuntimeScanProfile.organisation_id == actor.organisation_id)
        .order_by(RuntimeScanProfile.approved_at.desc(), RuntimeScanProfile.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "runtime-scan-profile-list-v1",
        "items": [dto(session, row) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def revoke_profile(
    session: Session, actor: Actor, identifier: str, request_id: str
) -> dict[str, Any]:
    require_human(actor, admin=True)
    _lock_org(session, actor.organisation_id)
    row, _, _ = verified(session, actor.organisation_id, identifier)
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="runtime.scan_profile_revoked",
            target_type="runtime_scan_profile",
            target_id=row.id,
            request_id=request_id,
            payload={},
            now=row.revoked_at,
        )
    return dto(session, row)


def grant(
    session: Session, actor: Actor, collector_id: str, profile_id: str, request_id: str
) -> dict[str, Any]:
    require_human(actor, admin=True)
    _lock_org(session, actor.organisation_id)
    collector = _collector(session, actor.organisation_id, collector_id, lock=True)
    host = _host(session, collector)
    row, core, _ = verified(session, actor.organisation_id, profile_id, active=True)
    credential = (
        None
        if host is None
        else session.get(CollectorCredential, host.credential_generation)
    )
    if (
        collector.revoked_at is not None
        or collector.inventory_profile != "docker-list-v1"
        or host is None
        or credential is None
        or credential.revoked_at is not None
    ):
        raise CollectorError(409, "RUNTIME_INVENTORY_GRANT_REQUIRED")
    issuer = session.scalar(
        select(ServiceIdentity).where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.name == "runtime-server-issuer-v1",
        )
    )
    if issuer is None:
        issuer = ServiceIdentity(
            id=new_id(),
            organisation_id=actor.organisation_id,
            name="runtime-server-issuer-v1",
            kind="integration",
        )
        session.add(issuer)
        session.flush()
    now = datetime.now(UTC)
    for old in session.scalars(
        select(RuntimeScanGrant).where(
            RuntimeScanGrant.organisation_id == actor.organisation_id,
            RuntimeScanGrant.collector_id == collector_id,
            RuntimeScanGrant.profile_id == profile_id,
            RuntimeScanGrant.revoked_at.is_(None),
        )
    ):
        old.revoked_at = now
    token = "vwcs_" + secrets.token_urlsafe(32)
    result = RuntimeScanGrant(
        id=new_id(),
        organisation_id=actor.organisation_id,
        collector_id=collector_id,
        credential_generation=host.credential_generation,
        profile_id=profile_id,
        producer_id=collector.service_identity_id,
        issuer_id=issuer.id,
        token_hash=hash_service_token(token),
        created_at=now,
    )
    session.add(result)
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="runtime.scan_grant_created",
        target_type="runtime_scan_grant",
        target_id=result.id,
        request_id=request_id,
        payload={
            "collectorId": collector_id,
            "profileId": profile_id,
            "credentialGeneration": host.credential_generation,
        },
        now=now,
    )
    return {
        "schemaVersion": "runtime-scan-grant-v1",
        "grantId": result.id,
        "collectorId": collector_id,
        "hostIdentity": collector.stable_identity,
        "credentialGeneration": host.credential_generation,
        "profileId": profile_id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + row.manifest_digest,
        "scanCredential": token,
        "createdAt": instant_text(now),
    }


def grant_summary(session: Session, row: RuntimeScanGrant):
    from .scan_jobs import _grant_valid

    collector = _collector(session, row.organisation_id, row.collector_id)
    profile, core, _ = verified(session, row.organisation_id, row.profile_id)
    try:
        _grant_valid(session, row)
        active = True
    except CollectorError:
        active = False
    return {
        "schemaVersion": "runtime-scan-grant-summary-v1",
        "grantId": row.id,
        "collectorId": row.collector_id,
        "hostIdentity": collector.stable_identity,
        "credentialGeneration": row.credential_generation,
        "profileId": profile.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + profile.manifest_digest,
        "createdAt": instant_text(row.created_at),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
        "active": active,
    }


def list_grants(
    session: Session, actor: Actor, collector_id: str, limit: int, offset: int
):
    require_human(actor)
    _collector(session, actor.organisation_id, collector_id)
    rows = session.scalars(
        select(RuntimeScanGrant)
        .where(
            RuntimeScanGrant.organisation_id == actor.organisation_id,
            RuntimeScanGrant.collector_id == collector_id,
        )
        .order_by(RuntimeScanGrant.created_at.desc(), RuntimeScanGrant.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "runtime-scan-grant-list-v1",
        "collectorId": collector_id,
        "items": [grant_summary(session, row) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def revoke_grant(
    session: Session, actor: Actor, collector_id: str, grant_id: str, request_id: str
):
    require_human(actor, admin=True)
    _lock_org(session, actor.organisation_id)
    row = session.scalar(
        select(RuntimeScanGrant).where(
            RuntimeScanGrant.organisation_id == actor.organisation_id,
            RuntimeScanGrant.collector_id == collector_id,
            RuntimeScanGrant.id == grant_id,
        )
    )
    if row is None:
        raise CollectorError(404, "RUNTIME_SCAN_GRANT_NOT_FOUND")
    if row.revoked_at is None:
        from repocheck_api.models import RuntimeScanJob

        row.revoked_at = datetime.now(UTC)
        for job in session.scalars(
            select(RuntimeScanJob).where(
                RuntimeScanJob.organisation_id == actor.organisation_id,
                RuntimeScanJob.grant_id == row.id,
                RuntimeScanJob.scan_id.is_(None),
                RuntimeScanJob.status.in_(("queued", "leased")),
            )
        ):
            job.status, job.error_code = "cancelled", "RUNTIME_SCAN_GRANT_REVOKED"
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="runtime.scan_grant_revoked",
            target_type="runtime_scan_grant",
            target_id=row.id,
            request_id=request_id,
            payload={"collectorId": collector_id},
            now=row.revoked_at,
        )
    return grant_summary(session, row)
