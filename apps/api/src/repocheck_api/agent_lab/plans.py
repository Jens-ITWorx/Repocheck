"""Immutable prospective supplied-candidate plans and reserved run admission.

Plans retain declarations, not candidate source or generation provenance. A
detail verifies at most four normal run DTOs plus one challenge/profile. Existing
object limits bound reads to 46.25 MiB; returned JSON is capped at 256 KiB.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi.responses import JSONResponse
from sqlalchemy import func, or_, select

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    AuditEvent,
    LabCandidatePlan,
    LabCandidatePlanSlot,
    LabExecutionRun,
    OrganisationMembership,
    User,
    new_id,
)

from . import challenges, core
from . import execution_jobs as jobs
from . import execution_profiles as profiles
from . import plan_schemas as schemas
from .execution_core import candidate_identity, clock, utc

MAX_RESPONSE_BYTES = 256 * 1024


def integrity():
    return core.LabError(503, "LAB_CANDIDATE_PLAN_INTEGRITY_ERROR")


def _creator(session, actor):
    challenges.scope(actor)
    if actor.role not in {"security_analyst", "administrator"}:
        raise core.LabError(403, "LAB_ACCESS_DENIED")
    member = session.execute(
        select(OrganisationMembership.role, User.disabled_at)
        .join(
            User,
            User.id == OrganisationMembership.user_id,
        )
        .where(
            OrganisationMembership.organisation_id == actor.organisation_id,
            OrganisationMembership.user_id == actor.actor_id,
        )
    ).one_or_none()
    if (
        member is None
        or member.disabled_at is not None
        or member.role not in {"security_analyst", "administrator"}
    ):
        raise core.LabError(403, "LAB_ACCESS_DENIED")


def _request(manifest):
    return {
        "schemaVersion": "lab-candidate-plan-create-v1",
        **{
            key: manifest[key]
            for key in (
                "requestId",
                "challengeVersionId",
                "profileId",
                "replications",
                "variants",
            )
        },
    }


def _row(session, org, identifier):
    row = session.scalar(
        select(LabCandidatePlan).where(
            LabCandidatePlan.organisation_id == org,
            LabCandidatePlan.id == identifier,
        )
    )
    if row is None:
        raise core.LabError(404, "LAB_CANDIDATE_PLAN_NOT_FOUND")
    return row


def verified(session, row, store):
    try:
        manifest = schemas.Manifest.model_validate(row.manifest).model_dump(mode="json")
        if (
            manifest != row.manifest
            or core.digest(manifest)[7:] != row.manifest_digest
            or manifest["organisationId"] != row.organisation_id
            or manifest["planId"] != row.id
            or manifest["requestId"] != row.request_id
            or manifest["createdAt"] != instant_text(utc(row.created_at))
            or manifest["createdBy"]
            != {"actorType": "user", "actorId": row.created_by_user_id}
            or manifest["challengeVersionId"] != row.challenge_version_id
            or manifest["profileId"] != row.profile_id
            or core.digest(_request(manifest))[7:] != row.request_digest
        ):
            raise integrity()
        slots = list(
            session.scalars(
                select(LabCandidatePlanSlot)
                .where(
                    LabCandidatePlanSlot.organisation_id == row.organisation_id,
                    LabCandidatePlanSlot.plan_id == row.id,
                )
                .order_by(LabCandidatePlanSlot.ordinal)
                .limit(5)
            )
        )
        if [
            {
                "slotId": s.id,
                "requestId": s.request_id,
                "ordinal": s.ordinal,
                "variantKey": s.variant_key,
                "replication": s.replication,
            }
            for s in slots
        ] != manifest["slots"]:
            raise integrity()
        events = list(
            session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.organisation_id == row.organisation_id,
                    AuditEvent.action == "lab.candidate_plan_created",
                    AuditEvent.target_type == "lab_candidate_plan",
                    AuditEvent.target_id == row.id,
                )
                .limit(2)
            )
        )
        if len(events) != 1:
            raise integrity()
        event = events[0]
        if (
            event.actor_type != "user"
            or event.actor_id != row.created_by_user_id
            or utc(event.occurred_at) != utc(row.created_at)
            or event.request_id != row.request_id
            or event.payload
            != {
                "manifestDigest": "sha256:" + row.manifest_digest,
                "slotCount": len(slots),
            }
        ):
            raise integrity()
        challenge, _ = challenges.verified(
            session, row.organisation_id, row.challenge_version_id, store
        )
        profile, _ = profiles.verified(session, row.organisation_id, row.profile_id)
        if (
            manifest["challengeManifestDigest"] != "sha256:" + challenge.manifest_digest
            or manifest["profileDigest"] != "sha256:" + profile.manifest_digest
        ):
            raise integrity()
        return manifest
    except core.LabError:
        raise
    except ValueError, TypeError, KeyError, AttributeError, OverflowError:
        raise integrity() from None


def _variant(manifest, slot):
    return next(
        v["candidate"]
        for v in manifest["variants"]
        if v["variantKey"] == slot["variantKey"]
    )


def _bound(row, plan, manifest, slot):
    candidate = _variant(manifest, slot)
    if (
        row.organisation_id != plan.organisation_id
        or row.request_id != slot["requestId"]
        or utc(row.created_at) < utc(plan.created_at)
        or row.challenge_version_id != plan.challenge_version_id
        or "sha256:" + row.challenge_manifest_digest
        != manifest["challengeManifestDigest"]
        or row.profile_id != plan.profile_id
        or "sha256:" + row.manifest_digest != manifest["profileDigest"]
        or row.candidate_bytes != candidate["bytes"]
        or "sha256:" + row.candidate_sha256 != candidate["sha256"]
        or "sha256:" + row.candidate_digest != candidate["candidateDigest"]
    ):
        raise integrity()


def _slot_runs(session, plan, manifest, store):
    rows = list(
        session.scalars(
            select(LabExecutionRun)
            .where(
                LabExecutionRun.organisation_id == plan.organisation_id,
                LabExecutionRun.request_id.in_(
                    [s["requestId"] for s in manifest["slots"]]
                ),
            )
            .limit(5)
        )
    )
    if len({r.request_id for r in rows}) != len(rows):
        raise integrity()
    by_request = {r.request_id: r for r in rows}
    result = []
    for slot in manifest["slots"]:
        run = by_request.get(slot["requestId"])
        if run is not None:
            _bound(run, plan, manifest, slot)
        result.append(
            {
                "slotId": slot["slotId"],
                "status": "not_run" if run is None else run.status,
                "run": None if run is None else jobs.dto(session, run, store),
            }
        )
    return result


def _bounded(value):
    if len(JSONResponse(value).body) > MAX_RESPONSE_BYTES:
        raise core.LabError(409, "LAB_BUDGET_EXCEEDED")
    return value


def _detail(session, row, store):
    manifest = verified(session, row, store)
    slots = _slot_runs(session, row, manifest, store)
    at = instant_text(clock(session))
    return _bounded(
        {
            "schemaVersion": "lab-candidate-plan-v1",
            "organisationId": row.organisation_id,
            "planId": row.id,
            "requestId": row.request_id,
            "createdAt": manifest["createdAt"],
            "createdBy": manifest["createdBy"],
            "manifestDigest": "sha256:" + row.manifest_digest,
            "manifest": manifest,
            "observedAt": at,
            "limitations": list(schemas.LIMITATIONS),
            "slots": slots,
        }
    )


def detail(session, actor, identifier, store):
    challenges.scope(actor)
    return _detail(session, _row(session, actor.organisation_id, identifier), store)


def create(session, actor, body, store):
    _creator(session, actor)
    request = body.model_dump(mode="json")
    request_digest = core.digest(request)[7:]
    existing = session.scalar(
        select(LabCandidatePlan).where(
            LabCandidatePlan.organisation_id == actor.organisation_id,
            LabCandidatePlan.request_id == body.requestId,
        )
    )
    if existing is not None:
        if existing.request_digest != request_digest:
            raise core.LabError(409, "LAB_CANDIDATE_PLAN_REQUEST_CONFLICT")
        return _detail(session, existing, store), False
    challenge, _ = challenges.verified(
        session, actor.organisation_id, body.challengeVersionId, store
    )
    profile, _ = profiles.verified(session, actor.organisation_id, body.profileId)
    if challenge.withdrawn_at is not None:
        raise core.LabError(409, "LAB_CHALLENGE_WITHDRAWN")
    at = clock(session)
    start = at.replace(hour=0, minute=0, second=0, microsecond=0)
    total, daily = session.execute(
        select(
            func.count(),
            func.count().filter(
                LabCandidatePlan.created_at >= start,
                LabCandidatePlan.created_at < start + timedelta(days=1),
            ),
        )
        .select_from(LabCandidatePlan)
        .where(LabCandidatePlan.organisation_id == actor.organisation_id)
    ).one()
    if total >= 1024 or daily >= 32:
        raise core.LabError(409, "LAB_CANDIDATE_PLAN_QUOTA_EXCEEDED")
    identifier = new_id()
    assignments = [(1, "baseline"), (1, "variant")]
    if body.replications == 2:
        assignments += [(2, "variant"), (2, "baseline")]
    slots = [
        {
            "slotId": new_id(),
            "requestId": new_id(),
            "ordinal": i + 1,
            "variantKey": key,
            "replication": replication,
        }
        for i, (replication, key) in enumerate(assignments)
    ]
    if (
        session.scalar(
            select(LabExecutionRun.id)
            .where(
                LabExecutionRun.organisation_id == actor.organisation_id,
                LabExecutionRun.request_id.in_([s["requestId"] for s in slots]),
            )
            .limit(1)
        )
        is not None
    ):
        raise core.LabError(409, "LAB_STATE_CONFLICT")
    manifest = schemas.Manifest(
        schemaVersion="lab-candidate-plan-manifest-v1",
        organisationId=actor.organisation_id,
        planId=identifier,
        requestId=body.requestId,
        createdAt=instant_text(at),
        createdBy=schemas.ActorRef(actorType="user", actorId=actor.actor_id),
        authority="prospective_provided_candidate",
        challengeVersionId=challenge.id,
        challengeManifestDigest="sha256:" + challenge.manifest_digest,
        profileId=profile.id,
        profileDigest="sha256:" + profile.manifest_digest,
        scoringVersion="lab-case-counts-v1",
        replications=body.replications,
        variants=body.variants,
        assignedOrder="counterbalanced_rotation_v1",
        slots=[schemas.Slot.model_validate(slot) for slot in slots],
        unsupported=schemas.Unsupported(),
    ).model_dump(mode="json")
    row = LabCandidatePlan(
        id=identifier,
        organisation_id=actor.organisation_id,
        request_id=body.requestId,
        request_digest=request_digest,
        manifest=manifest,
        manifest_digest=core.digest(manifest)[7:],
        created_at=at,
        created_by_user_id=actor.actor_id,
        challenge_version_id=challenge.id,
        profile_id=profile.id,
    )
    session.add(row)
    session.flush()
    session.add_all(
        [
            LabCandidatePlanSlot(
                id=s["slotId"],
                organisation_id=actor.organisation_id,
                plan_id=identifier,
                request_id=s["requestId"],
                ordinal=s["ordinal"],
                variant_key=s["variantKey"],
                replication=s["replication"],
            )
            for s in slots
        ]
    )
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="lab.candidate_plan_created",
        target_type="lab_candidate_plan",
        target_id=identifier,
        request_id=body.requestId,
        payload={
            "manifestDigest": "sha256:" + row.manifest_digest,
            "slotCount": len(slots),
        },
        now=at,
    )
    session.flush()
    return _detail(session, row, store), True


def listing(session, actor, store, limit, offset):
    challenges.scope(actor)
    rows = list(
        session.scalars(
            select(LabCandidatePlan)
            .where(
                LabCandidatePlan.organisation_id == actor.organisation_id,
            )
            .order_by(LabCandidatePlan.created_at.desc(), LabCandidatePlan.id)
            .limit(limit + 1)
            .offset(offset)
        )
    )
    # Catalogue is verified manifest metadata; run/evidence expansion belongs to detail.
    items = []
    for row in rows[:limit]:
        manifest = verified(session, row, store)
        items.append(
            {
                "planId": row.id,
                "requestId": row.request_id,
                "createdAt": manifest["createdAt"],
                "createdBy": manifest["createdBy"],
                "manifestDigest": "sha256:" + row.manifest_digest,
                "challengeVersionId": row.challenge_version_id,
                "profileId": row.profile_id,
                "replications": manifest["replications"],
                "slotCount": len(manifest["slots"]),
            }
        )
    return _bounded(
        {
            "schemaVersion": "lab-candidate-plan-list-v1",
            "organisationId": actor.organisation_id,
            "items": items,
            "nextOffset": offset + limit if len(rows) > limit else None,
        }
    )


def reserved_admission(session, actor, body, existing, store) -> datetime | None:
    slot_row = session.scalar(
        select(LabCandidatePlanSlot).where(
            LabCandidatePlanSlot.organisation_id == actor.organisation_id,
            LabCandidatePlanSlot.request_id == body.requestId,
        )
    )
    if slot_row is None:
        # The manifest is authoritative even if an immutable projection row
        # was lost. Tenant quotas cap this SQL-only scan to 1024 plan records;
        # no source/manifests are materialized for ordinary run requests.
        retained = session.scalar(
            select(LabCandidatePlan.id)
            .where(
                LabCandidatePlan.organisation_id == actor.organisation_id,
                or_(
                    *(
                        LabCandidatePlan.manifest["slots"][index][
                            "requestId"
                        ].as_string()
                        == body.requestId
                        for index in range(4)
                    )
                ),
            )
            .limit(1)
        )
        if retained is not None:
            raise integrity()
        return None
    row = _row(session, actor.organisation_id, slot_row.plan_id)
    manifest = verified(session, row, store)
    slot = next(s for s in manifest["slots"] if s["slotId"] == slot_row.id)
    candidate = _variant(manifest, slot)
    raw = body.candidate.contentUTF8.encode("utf-8")
    sha, identity = candidate_identity(raw)
    if (
        body.challengeVersionId != row.challenge_version_id
        or body.profileId != row.profile_id
        or len(raw) != candidate["bytes"]
        or sha != candidate["sha256"]
        or identity != candidate["candidateDigest"]
    ):
        raise core.LabError(409, "LAB_CANDIDATE_PLAN_SLOT_CONFLICT")
    if existing is not None:
        _bound(existing, row, manifest, slot)
        return None
    _creator(session, actor)
    slots = _slot_runs(session, row, manifest, store)
    for declared, state in zip(manifest["slots"], slots, strict=True):
        if declared["ordinal"] >= slot["ordinal"]:
            break
        if state["status"] not in {"completed", "failed", "cancelled"}:
            raise core.LabError(409, "LAB_CANDIDATE_PLAN_ORDER_CONFLICT")
    return utc(row.created_at)
