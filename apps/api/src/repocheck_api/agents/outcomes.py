"""Independent, evidence-only verification of agent task outcomes (A03).

An outcome compares the newest retained scan of the linked pull request's
*current* head with the scan at the task's base revision, using the same
retained comparison as everywhere else. The agent supplies nothing: no claim,
no result, no evidence. Each attempt is stored, including failed and
inconclusive ones, and nothing here merges, releases or resolves a Finding.
"""

from __future__ import annotations

from datetime import datetime
from typing import cast

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy import PolicyError, _comparison
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AgentTask,
    AgentTaskOutcome,
    AuditEvent,
    GiteaPullRequest,
    IssuedScanRun,
    PolicyCheck,
    RepositoryRevision,
    Scan,
    ServiceIdentity,
    new_id,
)

from .tasks import TASK_ROLES, AgentTaskError, _task

MAX_LISTED = 100


def _scans_at(
    session: Session, task: AgentTask, revision: str
) -> list[tuple[Scan, IssuedScanRun]]:
    """Repository scans of the task's repository at exactly ``revision``, newest first."""
    rows = session.execute(
        select(Scan, IssuedScanRun)
        .join(
            IssuedScanRun,
            (IssuedScanRun.organisation_id == Scan.organisation_id)
            & (IssuedScanRun.id == Scan.issued_run_id),
        )
        .join(
            RepositoryRevision,
            (RepositoryRevision.organisation_id == IssuedScanRun.organisation_id)
            & (RepositoryRevision.id == IssuedScanRun.repository_revision_id),
        )
        .where(
            Scan.organisation_id == task.organisation_id,
            IssuedScanRun.repository_id == task.repository_id,
            RepositoryRevision.repository_id == task.repository_id,
            RepositoryRevision.revision == revision,
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(20)
    ).all()
    return [(scan, run) for scan, run in rows]


def _require_verifier(session: Session, actor: Actor, task: AgentTask) -> None:
    if actor.actor_type == "user":
        if actor.role not in TASK_ROLES:
            raise AgentTaskError(403, "TASK_ACCESS_DENIED")
        return
    if "policy:evaluate" not in actor.scopes:
        raise AgentTaskError(403, "TASK_ACCESS_DENIED")
    identity = session.scalar(
        select(ServiceIdentity).where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.id == actor.actor_id,
        )
    )
    # An agent never verifies work, least of all its own.
    if (
        identity is None
        or identity.kind == "agent"
        or actor.actor_id == task.agent_identity_id
    ):
        raise AgentTaskError(403, "OUTCOME_SELF_VERIFICATION")


def _decide(
    session: Session, task: AgentTask
) -> tuple[
    str, str | None, str | None, str | None, str | None, dict[str, object], str | None
]:
    """result, reason, head, target scan, baseline scan, delta, policy check."""
    delta: dict[str, object] = {"schemaVersion": "agent-outcome-delta-v1"}
    pull = (
        None
        if task.pull_request_id is None
        else session.get(GiteaPullRequest, task.pull_request_id)
    )
    if pull is None:
        return "inconclusive", "pull_request_not_linked", None, None, None, delta, None
    head = pull.head_sha
    check = session.scalar(
        select(PolicyCheck).where(
            PolicyCheck.organisation_id == task.organisation_id,
            PolicyCheck.pull_request_id == pull.id,
            PolicyCheck.head_sha == head,
        )
    )
    check_id = None if check is None else check.id
    delta["policyCheck"] = (
        None if check is None else {"status": check.status, "decision": check.decision}
    )
    head_scans = _scans_at(session, task, head)
    if not head_scans:
        # Includes a stale head: an older head's scan never answers for this one.
        return "inconclusive", "head_not_scanned", head, None, None, delta, check_id
    newest, newest_run = head_scans[0]
    if newest.status == "failed":
        return (
            "inconclusive",
            "head_scan_failed",
            head,
            newest.id,
            None,
            delta,
            check_id,
        )
    completed = [(scan, run) for scan, run in head_scans if scan.status == "completed"]
    if not completed:
        return "inconclusive", "head_not_scanned", head, None, None, delta, check_id
    target, target_run = completed[0]
    if task.agent_identity_id in (
        target_run.report_uploader_service_identity_id,
        target_run.receipt_producer_service_identity_id,
    ):
        return (
            "inconclusive",
            "evidence_not_independent",
            head,
            target.id,
            None,
            delta,
            check_id,
        )
    baselines = [
        (scan, run)
        for scan, run in _scans_at(session, task, task.base_revision)
        if scan.status == "completed"
    ]
    same_profile = [
        item
        for item in baselines
        if item[1].scan_profile_id == target_run.scan_profile_id
    ]
    candidates = same_profile or baselines
    chosen = candidates[0] if candidates else None
    if chosen is None:
        return (
            "inconclusive",
            "baseline_not_scanned",
            head,
            target.id,
            None,
            delta,
            check_id,
        )
    baseline = chosen[0]
    try:
        status, reasons, items = _comparison(
            session, task.organisation_id, baseline.id, target.id
        )
    except PolicyError:
        raise AgentTaskError(500, "TASK_INTEGRITY_ERROR") from None
    by_class: dict[str, list[str]] = {}
    for item in items:
        by_class.setdefault(cast(str, item["classification"]), []).append(
            cast(str, item["findingId"])
        )
    introduced = sorted(by_class.get("new", []) + by_class.get("regressed", []))
    resolved = sorted(by_class.get("resolved", []))
    remaining = by_class.get("unchanged", []) + by_class.get("changed", [])
    own = next((item for item in items if item["findingId"] == task.finding_id), None)
    delta.update(
        comparisonStatus=status,
        comparisonReasons=reasons,
        taskFinding=None if own is None else own["classification"],
        resolved=resolved[:MAX_LISTED],
        resolvedCount=len(resolved),
        introduced=introduced[:MAX_LISTED],
        introducedCount=len(introduced),
        remainingCount=len(remaining),
        unprovenCount=len(by_class.get("observed_only", [])),
    )
    if own is None:
        return (
            "inconclusive",
            "finding_not_in_baseline",
            head,
            target.id,
            baseline.id,
            delta,
            check_id,
        )
    classification = own["classification"]
    if classification == "resolved":
        return "fixed", None, head, target.id, baseline.id, delta, check_id
    if classification in ("unchanged", "changed"):
        return "not_fixed", None, head, target.id, baseline.id, delta, check_id
    # Partial coverage, unproven order or scope: absence proves nothing.
    return (
        "inconclusive",
        "comparison_not_authoritative",
        head,
        target.id,
        baseline.id,
        delta,
        check_id,
    )


def outcome_dto(row: AgentTaskOutcome) -> dict[str, object]:
    if digest(row.delta) != row.delta_digest:
        raise AgentTaskError(500, "TASK_INTEGRITY_ERROR")
    return {
        "outcomeId": row.id,
        "taskId": row.task_id,
        "sequence": row.sequence,
        "result": row.result,
        "reason": row.reason,
        "headSha": row.head_sha,
        "targetScanId": row.target_scan_id,
        "baselineScanId": row.baseline_scan_id,
        "delta": row.delta,
        "policyCheckId": row.policy_check_id,
        "recordedBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "recordedAt": instant_text(row.recorded_at),
    }


def record_outcome(
    session: Session, *, actor: Actor, task_id: str, request_id: str, now: datetime
) -> dict[str, object]:
    task = _task(session, actor.organisation_id, task_id, lock=True)
    _require_verifier(session, actor, task)
    result, reason, head, target, baseline, delta, check_id = _decide(session, task)
    sequence = (
        session.scalar(
            select(func.max(AgentTaskOutcome.sequence)).where(
                AgentTaskOutcome.organisation_id == task.organisation_id,
                AgentTaskOutcome.task_id == task.id,
            )
        )
        or 0
    ) + 1
    audit = AuditEvent(
        id=new_id(),
        organisation_id=task.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="agent_task.outcome_recorded",
        target_type="agent_task",
        target_id=task.id,
        request_id=request_id,
        payload={
            "sequence": sequence,
            "result": result,
            "reason": reason,
            "headSha": head,
        },
        occurred_at=now,
    )
    session.add(audit)
    session.flush()
    row = AgentTaskOutcome(
        id=new_id(),
        organisation_id=task.organisation_id,
        task_id=task.id,
        sequence=sequence,
        head_sha=head,
        target_scan_id=target,
        baseline_scan_id=baseline,
        result=result,
        reason=reason,
        delta=delta,
        delta_digest=digest(delta),
        policy_check_id=check_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        audit_event_id=audit.id,
        recorded_at=now,
    )
    session.add(row)
    session.flush()
    return outcome_dto(row)


def list_outcomes(
    session: Session, *, organisation_id: str, task_id: str
) -> dict[str, object]:
    task = _task(session, organisation_id, task_id)
    rows = session.scalars(
        select(AgentTaskOutcome)
        .where(
            AgentTaskOutcome.organisation_id == organisation_id,
            AgentTaskOutcome.task_id == task.id,
        )
        .order_by(AgentTaskOutcome.sequence.desc())
        .limit(50)
    ).all()
    return {"taskId": task.id, "items": [outcome_dto(row) for row in rows]}


def latest_outcome(session: Session, task: AgentTask) -> dict[str, object] | None:
    row = session.scalar(
        select(AgentTaskOutcome)
        .where(
            AgentTaskOutcome.organisation_id == task.organisation_id,
            AgentTaskOutcome.task_id == task.id,
        )
        .order_by(AgentTaskOutcome.sequence.desc())
        .limit(1)
    )
    if row is None:
        return None
    return {
        "result": row.result,
        "reason": row.reason,
        "headSha": row.head_sha,
        "recordedAt": instant_text(row.recorded_at),
    }
