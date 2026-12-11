"""Immutable approved filesystem profiles; approving is not qualifying execution."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.models import (
    AssessmentProfile,
    ScanProfile,
    new_id,
)
from repocheck_api.runtime.scan_profiles import definition as runtime_definition
from repocheck_api.scan_provenance.core import ScanProfileV1, scan_profile_digest
from repocheck_api.scan_provenance.service import create_scan_profile
from sqlalchemy import select

from .common import AssessmentError, integrity, scope
from .schemas import ANALYZERS, Manifest


def definition(manifest: Manifest):
    # Same fixed normalizer/filter contract, distinct immutable subject/profile.
    value = runtime_definition(cast(Any, manifest)).model_dump(
        mode="json", by_alias=True, exclude_none=False
    )
    value.update(
        subjectType="assessment_source",
        enabledAnalyzers=ANALYZERS,
        externalConfigDigest="sha256:" + digest(manifest.model_dump(mode="json")),
    )
    return ScanProfileV1.model_validate(value)


def verified(session, org, profile_id, *, active=False):
    row = session.scalar(
        select(AssessmentProfile).where(
            AssessmentProfile.organisation_id == org, AssessmentProfile.id == profile_id
        )
    )
    if row is None:
        raise AssessmentError(404, "EXTERNAL_PROFILE_NOT_FOUND")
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
            or manifest.model_dump(mode="json") != row.manifest
            or digest(row.manifest) != row.manifest_digest
            or scan_profile_digest(expected) != core.profile_digest
            or expected.model_dump(mode="json", by_alias=True, exclude_none=False)
            != core.profile_snapshot
        ):
            raise ValueError
        if active and (
            row.revoked_at is not None
            or core.retired_at is not None
            or any(
                db.nextUpdate <= datetime.now(UTC)
                or db.updatedAt > datetime.now(UTC) + timedelta(minutes=5)
                for db in (manifest.database.vulnerability, manifest.database.java)
            )
        ):
            raise AssessmentError(409, "EXTERNAL_PROFILE_UNAVAILABLE")
        return row, core, manifest
    except AssessmentError:
        raise
    except Exception:
        raise integrity() from None


def dto(session, row, settings, store):
    from .qualification import available

    row, core, manifest = verified(session, row.organisation_id, row.id)
    qualified = available(session, row, settings, store)
    return {
        "schemaVersion": "assessment-profile-v1",
        "profileId": row.id,
        "profileDigest": "sha256:" + core.profile_digest,
        "manifestDigest": "sha256:" + row.manifest_digest,
        "manifest": manifest.model_dump(mode="json"),
        "approvedAt": instant_text(row.approved_at),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
        "executionStatus": "qualified" if qualified else "unqualified",
        "executionReason": None if qualified else "EXTERNAL_EXECUTOR_UNQUALIFIED",
    }


def approve(session, actor, manifest, settings, store, request_id):
    scope(actor, admin=True)
    raw = manifest.model_dump(mode="json")
    hashed = digest(raw)
    row = session.scalar(
        select(AssessmentProfile).where(
            AssessmentProfile.organisation_id == actor.organisation_id,
            AssessmentProfile.manifest_digest == hashed,
        )
    )
    if row is None:
        core = create_scan_profile(
            session,
            actor,
            profile_key="external-" + hashed[:32],
            profile_version=1,
            profile=definition(manifest),
        )
        row = AssessmentProfile(
            id=new_id(),
            organisation_id=actor.organisation_id,
            scan_profile_id=core.id,
            manifest=raw,
            manifest_digest=hashed,
            approved_at=datetime.now(UTC),
        )
        session.add(row)
        session.flush()
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="external.profile_approved",
            target_type="assessment_profile",
            target_id=row.id,
            request_id=request_id,
            payload={"manifestDigest": hashed},
            now=row.approved_at,
        )
    return dto(session, row, settings, store)


def list_profiles(session, actor, settings, store, limit, offset):
    scope(actor)
    rows = session.scalars(
        select(AssessmentProfile)
        .where(AssessmentProfile.organisation_id == actor.organisation_id)
        .order_by(AssessmentProfile.approved_at.desc(), AssessmentProfile.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "assessment-profile-list-v1",
        "items": [dto(session, row, settings, store) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def revoke(session, actor, profile_id, settings, store, request_id):
    scope(actor, admin=True)
    row, _, _ = verified(session, actor.organisation_id, profile_id)
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="external.profile_revoked",
            target_type="assessment_profile",
            target_id=row.id,
            request_id=request_id,
            payload={},
            now=row.revoked_at,
        )
    return dto(session, row, settings, store)
