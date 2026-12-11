"""Immutable fixed profiles; availability is separate from retained registration."""

from sqlalchemy import select

from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import LabExecutionProfile, new_id

from . import execution_schemas as schemas
from .challenges import scope
from .core import LabError
from .execution_core import audit, clock, digest, integrity


def verified(session, org, identifier):
    row = session.scalar(
        select(LabExecutionProfile).where(
            LabExecutionProfile.organisation_id == org,
            LabExecutionProfile.id == identifier,
        )
    )
    if row is None:
        raise LabError(404, "LAB_EXECUTION_PROFILE_NOT_FOUND")
    try:
        manifest = schemas.Manifest.model_validate(row.manifest).model_dump(mode="json")
        if manifest != row.manifest or digest(manifest)[7:] != row.manifest_digest:
            raise integrity()
    except ValueError, TypeError, KeyError:
        raise integrity() from None
    return row, manifest


def dto(session, row, settings, store):
    from .execution_qualification import available

    _, manifest = verified(session, row.organisation_id, row.id)
    return {
        "schemaVersion": "lab-execution-profile-v1",
        "profileId": row.id,
        "organisationId": row.organisation_id,
        "createdAt": instant_text(row.created_at),
        "createdBy": {"actorType": "user", "actorId": row.created_by_user_id},
        "manifestDigest": "sha256:" + row.manifest_digest,
        "profileDigest": "sha256:" + row.manifest_digest,
        "manifest": manifest,
        "executionStatus": "disabled"
        if not settings.lab_execution_enabled
        else "available"
        if available(session, row, settings, store)
        else "unqualified",
    }


def register(session, actor, body, settings, store):
    scope(actor, admin=True)
    manifest = body.manifest.model_dump(mode="json")
    sha = digest(manifest)[7:]
    row = session.scalar(
        select(LabExecutionProfile).where(
            LabExecutionProfile.organisation_id == actor.organisation_id,
            LabExecutionProfile.manifest_digest == sha,
        )
    )
    if row is None:
        at = clock(session)
        row = LabExecutionProfile(
            id=new_id(),
            organisation_id=actor.organisation_id,
            manifest=manifest,
            manifest_digest=sha,
            created_at=at,
            created_by_user_id=actor.actor_id,
        )
        session.add(row)
        session.flush()
        audit(
            session,
            actor.organisation_id,
            actor,
            "execution_profile_registered",
            row.id,
            {"manifestDigest": "sha256:" + sha},
            at,
        )
    return dto(session, row, settings, store)


def listing(session, actor, settings, store, limit, offset):
    scope(actor)
    rows = list(
        session.scalars(
            select(LabExecutionProfile)
            .where(LabExecutionProfile.organisation_id == actor.organisation_id)
            .order_by(LabExecutionProfile.created_at.desc(), LabExecutionProfile.id)
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "lab-execution-profile-list-v1",
        "organisationId": actor.organisation_id,
        "items": [dto(session, r, settings, store) for r in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
