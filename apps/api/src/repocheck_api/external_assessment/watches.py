"""Repository watches: scheduled, ordinary external assessments of one branch.

A watch never fetches or scans anything itself. When it is due, the worker
queues a regular external assessment through ``jobs.enqueue`` (same bounded
queue, profile check, executor claim path and evidence binding as a human
request). Decisions are deterministic and recorded on the watch:

- ``running``: the previous assessment is still queued, leased or processing;
- ``unchanged``: the branch head equals the SHA of the last completed
  assessment and that result is younger than ``interval × REFRESH_MULTIPLIER``;
- ``profile_unavailable`` / ``provider_not_allowed`` / ``queue_full``: nothing
  queued, with the reason kept for the operator;
- ``enqueued`` / ``manual``: an assessment was queued by schedule or "scan now".

Results stay assessment-source findings: a watch links an inventory repository
for navigation only and creates no revision, branch head or owned lineage.
"""

from __future__ import annotations

import re
import sys
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ExternalAssessmentJob,
    Project,
    ProjectArchive,
    Repository,
    RepositoryWatch,
    Scan,
    new_id,
)
from repocheck_api.runtime.service import _lock_org, utc
from repocheck_api.scan_provenance.service import create_repository
from repocheck_api.settings import Settings
from sqlalchemy import exists, select
from sqlalchemy.orm import Session, sessionmaker

from . import jobs, profiles
from .common import AssessmentError, scope
from .sources import provider_for
from .watch_resolver import resolve_branch

PASS_BUDGET = 10
REFRESH_MULTIPLIER = 7
QUEUE_RETRY = timedelta(hours=1)
_SHA = re.compile(r"[0-9a-f]{40}\Z")


def _watch(session: Session, org: str, watch_id: str, *, lock=False):
    query = select(RepositoryWatch).where(
        RepositoryWatch.organisation_id == org, RepositoryWatch.id == watch_id
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = session.scalar(query)
    if row is None:
        raise AssessmentError(404, "WATCH_NOT_FOUND")
    return row


def _job(session: Session, watch: RepositoryWatch) -> ExternalAssessmentJob | None:
    if watch.last_assessment_id is None:
        return None
    return session.scalar(
        select(ExternalAssessmentJob).where(
            ExternalAssessmentJob.organisation_id == watch.organisation_id,
            ExternalAssessmentJob.id == watch.last_assessment_id,
        )
    )


def _scan(session: Session, job: ExternalAssessmentJob) -> Scan | None:
    if job.scan_id is None:
        return None
    return session.scalar(
        select(Scan).where(
            Scan.organisation_id == job.organisation_id, Scan.id == job.scan_id
        )
    )


def running(session: Session, job: ExternalAssessmentJob | None, instant) -> bool:
    """Queued/leased and unexpired, or accepted but not yet processed."""
    if job is None:
        return False
    if job.scan_id is None:
        return job.status in {"queued", "leased"} and utc(job.expires_at) > instant
    scan = _scan(session, job)
    return scan is not None and scan.status not in {"completed", "failed"}


def observe(session: Session, watch: RepositoryWatch) -> None:
    """Record the SHA of the last assessment once its scan completed."""
    job = _job(session, watch)
    scan = None if job is None else _scan(session, job)
    if job is None or scan is None or scan.status != "completed":
        return
    attempt = jobs._latest(session, job)
    source = None if attempt is None else attempt.source
    try:
        sha = source["fetchManifest"]["resolvedSha"]  # type: ignore[index]
    except KeyError, TypeError:
        return
    if isinstance(sha, str) and _SHA.fullmatch(sha):
        watch.last_completed_sha = sha
        watch.last_completed_at = utc(scan.completed_at or job.updated_at)


def _assessment(session, job, settings, store) -> dict[str, Any] | None:
    if job is None:
        return None
    try:
        value = jobs.dto(session, job, settings, store)
    except AssessmentError:
        return {
            "jobId": job.id,
            "status": "unavailable",
            "resolvedSha": None,
            "scanId": job.scan_id,
            "errorCode": "EXTERNAL_INTEGRITY_ERROR",
            "createdAt": instant_text(job.created_at),
        }
    return {
        key: value[key]
        for key in (
            "jobId",
            "status",
            "resolvedSha",
            "scanId",
            "errorCode",
            "createdAt",
        )
    }


def dto(session, watch: RepositoryWatch, settings: Settings, store) -> dict[str, Any]:
    state = (
        "paused"
        if not watch.enabled
        else "scheduled"
        if settings.external_assessment_dispatch_enabled
        else "dispatch_disabled"
    )
    return {
        "schemaVersion": "repository-watch-v1",
        "watchId": watch.id,
        "projectId": watch.project_id,
        "repositoryId": watch.repository_id,
        "profileId": watch.profile_id,
        "provider": watch.provider,
        "repositoryUrl": watch.repository_url,
        "branch": watch.branch,
        "intervalSeconds": watch.interval_seconds,
        "enabled": watch.enabled,
        "state": state,
        "revision": watch.revision,
        "nextDueAt": None
        if watch.next_due_at is None
        else instant_text(watch.next_due_at),
        "lastCheckedAt": None
        if watch.last_checked_at is None
        else instant_text(watch.last_checked_at),
        "lastDecision": watch.last_decision,
        "lastResolvedSha": watch.last_resolved_sha,
        "lastCompletedSha": watch.last_completed_sha,
        "lastCompletedAt": None
        if watch.last_completed_at is None
        else instant_text(watch.last_completed_at),
        "lastAssessment": _assessment(session, _job(session, watch), settings, store),
        "createdBy": {"actorType": "user", "actorId": watch.created_by_user_id},
        "createdAt": instant_text(watch.created_at),
        "updatedAt": instant_text(watch.updated_at),
    }


def _audit_watch(session, actor, watch, action, request_id, at, payload=None):
    _audit(
        session,
        organisation_id=watch.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action=action,
        target_type="repository_watch",
        target_id=watch.id,
        request_id=request_id,
        payload={"projectId": watch.project_id, **(payload or {})},
        now=at,
    )


def _repository(session, actor, project_id, url) -> Repository:
    """Reuse the inventory record with this exact key, or register it (admin)."""
    row = session.scalar(
        select(Repository).where(
            Repository.organisation_id == actor.organisation_id,
            Repository.project_id == project_id,
            Repository.canonical_key == url,
        )
    )
    if row is not None:
        return row
    if actor.role != "administrator":
        # Inventory registration stays an administrator capability (inventory:write).
        raise AssessmentError(403, "WATCH_REPOSITORY_REGISTRATION_DENIED")
    session.info.setdefault("request_id", str(uuid4()))
    return create_repository(
        session, actor, project_id=project_id, canonical_key=url, display_uri=url
    )


def create(session, actor: Actor, body, settings, store, request_id):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    provider = provider_for(body.repositoryUrl, settings)
    project = session.scalar(
        select(Project).where(
            Project.organisation_id == actor.organisation_id,
            Project.id == body.projectId,
        )
    )
    if project is None:
        raise AssessmentError(404, "WATCH_PROJECT_NOT_FOUND")
    if session.get(ProjectArchive, (actor.organisation_id, project.id)) is not None:
        raise AssessmentError(409, "WATCH_PROJECT_ARCHIVED")
    profiles.verified(session, actor.organisation_id, body.profileId, active=True)
    duplicate = session.scalar(
        select(RepositoryWatch.id).where(
            RepositoryWatch.organisation_id == actor.organisation_id,
            RepositoryWatch.repository_url == body.repositoryUrl,
            RepositoryWatch.branch == body.branch,
        )
    )
    if duplicate is not None:
        raise AssessmentError(409, "WATCH_EXISTS")
    repository = _repository(session, actor, project.id, body.repositoryUrl)
    at = jobs.now(session)
    watch = RepositoryWatch(
        id=new_id(),
        organisation_id=actor.organisation_id,
        project_id=project.id,
        repository_id=repository.id,
        profile_id=body.profileId,
        provider=provider,
        repository_url=body.repositoryUrl,
        branch=body.branch,
        interval_seconds=body.intervalSeconds,
        enabled=True,
        revision=1,
        # The first assessment is due on the next worker pass.
        next_due_at=at,
        created_by_user_id=actor.actor_id,
        created_at=at,
        updated_at=at,
    )
    session.add(watch)
    session.flush()
    _audit_watch(
        session,
        actor,
        watch,
        "external.watch_created",
        request_id,
        at,
        {
            "repositoryId": repository.id,
            "provider": provider,
            "intervalSeconds": watch.interval_seconds,
            "profileId": watch.profile_id,
        },
    )
    return dto(session, watch, settings, store)


def list_watches(session, actor, settings, store, limit, offset, project_id=None):
    scope(actor)
    query = select(RepositoryWatch).where(
        RepositoryWatch.organisation_id == actor.organisation_id
    )
    if project_id is not None:
        query = query.where(RepositoryWatch.project_id == project_id)
    rows = session.scalars(
        query.order_by(RepositoryWatch.created_at.desc(), RepositoryWatch.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "schemaVersion": "repository-watch-list-v1",
        "items": [dto(session, row, settings, store) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def detail(session, actor, watch_id, settings, store):
    scope(actor)
    return dto(
        session, _watch(session, actor.organisation_id, watch_id), settings, store
    )


def update(session, actor, watch_id, body, settings, store, request_id):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    watch = _watch(session, actor.organisation_id, watch_id, lock=True)
    at = jobs.now(session)
    changes: dict[str, object] = {}
    if body.branch is not None and body.branch != watch.branch:
        clash = session.scalar(
            select(RepositoryWatch.id).where(
                RepositoryWatch.organisation_id == watch.organisation_id,
                RepositoryWatch.repository_url == watch.repository_url,
                RepositoryWatch.branch == body.branch,
            )
        )
        if clash is not None:
            raise AssessmentError(409, "WATCH_EXISTS")
        watch.branch = body.branch
        # A different branch has no comparable completed SHA.
        watch.last_resolved_sha = None
        watch.last_completed_sha = watch.last_completed_at = None
        changes["branch"] = True
    if (
        body.intervalSeconds is not None
        and body.intervalSeconds != watch.interval_seconds
    ):
        watch.interval_seconds = body.intervalSeconds
        changes["intervalSeconds"] = body.intervalSeconds
    if body.enabled is not None and body.enabled != watch.enabled:
        watch.enabled = body.enabled
        changes["enabled"] = body.enabled
    if not changes:
        return dto(session, watch, settings, store)
    if not watch.enabled:
        watch.next_due_at = None
    elif (
        "branch" in changes
        or changes.get("enabled") is True
        or watch.next_due_at is None
    ):
        watch.next_due_at = at
    else:
        watch.next_due_at = min(
            utc(watch.next_due_at), at + timedelta(seconds=watch.interval_seconds)
        )
    watch.revision += 1
    watch.updated_at = at
    session.flush()
    _audit_watch(
        session, actor, watch, "external.watch_updated", request_id, at, changes
    )
    return dto(session, watch, settings, store)


def remove(session, actor, watch_id, settings, store, request_id):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    watch = _watch(session, actor.organisation_id, watch_id, lock=True)
    at = jobs.now(session)
    _audit_watch(
        session,
        actor,
        watch,
        "external.watch_removed",
        request_id,
        at,
        {"repositoryId": watch.repository_id},
    )
    # Assessments it queued stay ordinary retained external assessments.
    session.delete(watch)
    session.flush()
    return {"schemaVersion": "repository-watch-removed-v1", "watchId": watch_id}


def _request_digest(watch: RepositoryWatch, requested_ref: str) -> str:
    return digest(
        {
            "schemaVersion": "repository-watch-assessment-v1",
            "watchId": watch.id,
            "repositoryUrl": watch.repository_url,
            "requestedRef": requested_ref,
            "profileId": watch.profile_id,
        }
    )


def scan_now(session, actor, watch_id, settings, store, request_id):
    scope(actor, write=True)
    _lock_org(session, actor.organisation_id)
    watch = _watch(session, actor.organisation_id, watch_id, lock=True)
    at = jobs.now(session)
    observe(session, watch)
    if running(session, _job(session, watch), at):
        raise AssessmentError(409, "WATCH_ASSESSMENT_RUNNING")
    provider_for(watch.repository_url, settings)
    requested_ref = "branch:" + watch.branch
    job = jobs.enqueue(
        session,
        organisation_id=watch.organisation_id,
        profile_id=watch.profile_id,
        repository_url=watch.repository_url,
        requested_ref=requested_ref,
        key=f"watch-manual:{watch.id}:{uuid4()}",
        request_digest=_request_digest(watch, requested_ref),
        actor_type="user",
        actor_id=actor.actor_id,
        request_id=request_id,
        audit_payload={"watchId": watch.id},
    )
    watch.last_assessment_id = job.id
    watch.last_decision = "manual"
    watch.last_checked_at = watch.updated_at = at
    if watch.enabled:
        watch.next_due_at = at + timedelta(seconds=watch.interval_seconds)
    session.flush()
    _audit_watch(
        session,
        actor,
        watch,
        "external.watch_scan_requested",
        request_id,
        at,
        {"jobId": job.id},
    )
    return dto(session, watch, settings, store)


# --- Scheduler --------------------------------------------------------------


def decide(
    session: Session,
    watch: RepositoryWatch,
    sha: str | None,
    instant: datetime,
    settings: Settings,
) -> str:
    """One deterministic scheduling decision; the caller holds the watch lock."""
    observe(session, watch)
    due = utc(watch.next_due_at) if watch.next_due_at is not None else instant
    watch.last_checked_at = instant
    watch.next_due_at = instant + timedelta(seconds=watch.interval_seconds)
    if sha is not None:
        watch.last_resolved_sha = sha
    decision = _decision(session, watch, sha, instant, due, settings)
    watch.last_decision = decision
    session.flush()
    return decision


def _decision(session, watch, sha, instant, due, settings) -> str:
    if running(session, _job(session, watch), instant):
        return "running"
    try:
        provider_for(watch.repository_url, settings)
    except AssessmentError:
        return "provider_not_allowed"
    if (
        sha is not None
        and sha == watch.last_completed_sha
        and watch.last_completed_at is not None
        and utc(watch.last_completed_at)
        + timedelta(seconds=watch.interval_seconds * REFRESH_MULTIPLIER)
        > instant
    ):
        return "unchanged"
    # An exact SHA pins the assessment; without one the executor resolves the branch.
    requested_ref = sha if sha is not None else "branch:" + watch.branch
    try:
        job = jobs.enqueue(
            session,
            organisation_id=watch.organisation_id,
            profile_id=watch.profile_id,
            repository_url=watch.repository_url,
            requested_ref=requested_ref,
            # One assessment per watch revision and due slot, even across retries.
            key=f"watch:{watch.id}:{watch.revision}:{instant_text(due)}",
            request_digest=_request_digest(watch, requested_ref),
            actor_type="system",
            actor_id=watch.id,
            request_id=new_id(),
            audit_payload={"watchId": watch.id},
        )
    except AssessmentError as error:
        if error.code in {"EXTERNAL_PROFILE_UNAVAILABLE", "EXTERNAL_PROFILE_NOT_FOUND"}:
            return "profile_unavailable"
        if error.code == "EXTERNAL_QUEUE_FULL":
            watch.next_due_at = instant + min(
                QUEUE_RETRY, timedelta(seconds=watch.interval_seconds)
            )
            return "queue_full"
        raise
    watch.last_assessment_id = job.id
    return "enqueued"


def run_watches(
    sessions: sessionmaker[Session],
    settings: Settings,
    *,
    now: datetime | None = None,
    resolver=resolve_branch,
    budget: int = PASS_BUDGET,
) -> dict[str, int | bool]:
    """One bounded pass over due watches; each watch decides in its own transaction.

    Branch lookups happen outside any transaction, so no row lock is held
    across network I/O. A second worker that snapshot the same watch finds
    ``next_due_at`` already advanced and leaves it alone.
    """
    result: dict[str, int | bool] = {
        "due": 0,
        "enqueued": 0,
        "skipped": 0,
        "paused": not settings.external_assessment_dispatch_enabled,
    }
    if not settings.external_assessment_dispatch_enabled:
        return result
    if type(budget) is not int or not 1 <= budget <= PASS_BUDGET:
        raise ValueError("watch pass budget out of range")
    with sessions() as session:
        instant = utc(now) if now is not None else jobs.now(session)
        due = session.execute(
            select(
                RepositoryWatch.id,
                RepositoryWatch.organisation_id,
                RepositoryWatch.revision,
                RepositoryWatch.repository_url,
                RepositoryWatch.branch,
            )
            .where(
                RepositoryWatch.enabled.is_(True),
                RepositoryWatch.next_due_at <= instant,
                ~exists().where(
                    ProjectArchive.organisation_id == RepositoryWatch.organisation_id,
                    ProjectArchive.project_id == RepositoryWatch.project_id,
                ),
            )
            .order_by(RepositoryWatch.next_due_at, RepositoryWatch.id)
            .limit(budget)
        ).all()
    result["due"] = len(due)
    for watch_id, organisation_id, revision, url, branch in due:
        sha = resolver(url, branch, settings)
        sha = sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None
        try:
            with sessions() as session, session.begin():
                _lock_org(session, organisation_id)
                watch = session.scalar(
                    select(RepositoryWatch)
                    .where(
                        RepositoryWatch.organisation_id == organisation_id,
                        RepositoryWatch.id == watch_id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if (
                    watch is None
                    or not watch.enabled
                    or watch.revision != revision
                    or watch.branch != branch
                    or watch.next_due_at is None
                    or utc(watch.next_due_at) > instant
                ):
                    continue
                decision = decide(session, watch, sha, instant, settings)
            result["enqueued" if decision == "enqueued" else "skipped"] += 1
        except Exception:
            # Fixed text only: driver errors can carry connection URLs.
            print("vulnweave-worker: repository watch unavailable", file=sys.stderr)
    return result
