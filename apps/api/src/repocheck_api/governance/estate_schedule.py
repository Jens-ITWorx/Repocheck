"""CAS administration of opt-in per-Collector evaluation schedules."""

from datetime import timedelta

from sqlalchemy import select

from repocheck_api.models import EstateJob, EstateSchedule, new_id
from repocheck_api.runtime.service import _collector, require_human

from .policy import PolicyError, _audit, _lock_organisation
from .policy_core import instant_text


def read_schedule(session, actor, collector_id):
    require_human(actor)
    _collector(session, actor.organisation_id, collector_id)
    row = session.scalar(
        select(EstateSchedule).where(
            EstateSchedule.organisation_id == actor.organisation_id,
            EstateSchedule.collector_id == collector_id,
        )
    )
    return dto(row, collector_id)


def dto(row, collector_id):
    return {
        "schemaVersion": "estate-schedule-v1",
        "collectorId": collector_id,
        "scheduleId": None if row is None else row.id,
        "revision": 0 if row is None else row.revision,
        "enabled": False if row is None else row.enabled,
        "intervalSeconds": 3600 if row is None else row.interval_seconds,
        "nextDueAt": None
        if row is None or row.next_due_at is None
        else instant_text(row.next_due_at),
        "updatedAt": None if row is None else instant_text(row.updated_at),
        "updatedBy": None
        if row is None
        else {"actorType": "user", "actorId": row.updated_by_user_id},
    }


def update_schedule(session, actor, collector_id, body, request_id):
    from .estate_jobs import cancel_job, clock

    require_human(actor, admin=True)
    _lock_organisation(session, actor.organisation_id)
    _collector(session, actor.organisation_id, collector_id)
    row = session.scalar(
        select(EstateSchedule)
        .where(
            EstateSchedule.organisation_id == actor.organisation_id,
            EstateSchedule.collector_id == collector_id,
        )
        .with_for_update()
    )
    revision = 0 if row is None else row.revision
    if revision != body.expectedRevision:
        raise PolicyError(409, "ESTATE_SCHEDULE_REVISION_CONFLICT")
    at = clock(session)
    if row is None:
        row = EstateSchedule(
            id=new_id(),
            organisation_id=actor.organisation_id,
            collector_id=collector_id,
            revision=0,
            enabled=False,
            interval_seconds=3600,
            updated_at=at,
            updated_by_user_id=actor.actor_id,
        )
        session.add(row)
        session.flush()
    pending = session.scalar(
        select(EstateJob)
        .where(
            EstateJob.organisation_id == actor.organisation_id,
            EstateJob.schedule_id == row.id,
            EstateJob.active_slot == 1,
        )
        .with_for_update()
    )
    if pending:
        cancel_job(
            session,
            pending,
            at,
            "schedule_changed" if body.enabled else "schedule_disabled",
            actor=actor,
        )
    row.revision += 1
    row.enabled, row.interval_seconds = body.enabled, body.intervalSeconds
    row.next_due_at = (
        at + timedelta(seconds=body.intervalSeconds) if body.enabled else None
    )
    row.updated_at, row.updated_by_user_id = at, actor.actor_id
    session.flush()
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="estate.schedule_updated",
        target_type="estate_schedule",
        target_id=row.id,
        request_id=request_id,
        payload={
            "collectorId": collector_id,
            "revision": row.revision,
            "enabled": row.enabled,
            "intervalSeconds": row.interval_seconds,
        },
        now=at,
    )
    return dto(row, collector_id)
