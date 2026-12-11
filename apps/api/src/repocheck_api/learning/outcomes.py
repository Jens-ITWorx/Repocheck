"""Lesson outcomes: attribution and descriptive recurrence (L04).

Everything here is recomputed on read from events Repocheck already keeps:
retrievals and their use-references, the task each retrieval served, the
task's attribution (provider, model, harness) and its evidence-only outcomes
(A03), Findings and their regression events. Nothing is stored, so a changed
rule changes every figure consistently and nothing can drift.

The figures describe what happened alongside a lesson. They are never a causal
claim: tasks are not randomised, lessons change version, and small numbers
are flagged instead of turned into percentages. No agent text is stored or
shown; there is no reasoning to keep.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.models import (
    AgentTask,
    AgentTaskOutcome,
    Finding,
    FindingEvent,
    FindingRemediation,
    FindingScanAssessment,
    Lesson,
    LessonCandidate,
    LessonRetrieval,
    LessonTaskRetrieval,
    LessonUse,
    LessonVersion,
)

from .candidates import MAX_FINDINGS_SCANNED, _pattern, feedback_counts
from .service import LessonError

METRICS_VERSION = "lesson-outcomes-v1"
SCENE_SCHEMA = "1"
# Below this many observations a group is reported as counts only.
MIN_SAMPLE = 10
MAX_WINDOW = timedelta(days=90)
SHORT_WINDOW = timedelta(days=30)
MAX_TASKS = 50
VERSION_TASK_PAGE_SIZE = 25
MAX_GROUPS = 20
MAX_SCENE_FINDINGS = 40
NOTICE = (
    "Descriptive figures from production activity. Tasks were not randomised and "
    "lesson versions change, so an association here is not evidence that a lesson "
    "caused or prevented anything; controlled comparisons belong in Agent Lab."
)
_APPROVED = ("active", "superseded", "deprecated")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _lesson(session: Session, organisation_id: str, lesson_id: str) -> Lesson:
    lesson = session.scalar(
        select(Lesson).where(
            Lesson.organisation_id == organisation_id, Lesson.id == lesson_id
        )
    )
    if lesson is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    return lesson


def _versions(session: Session, lesson: Lesson) -> list[LessonVersion]:
    return list(
        session.scalars(
            select(LessonVersion)
            .where(
                LessonVersion.organisation_id == lesson.organisation_id,
                LessonVersion.lesson_id == lesson.id,
            )
            .order_by(LessonVersion.version)
        ).all()
    )


def _candidate(session: Session, lesson: Lesson) -> LessonCandidate | None:
    return session.scalar(
        select(LessonCandidate).where(
            LessonCandidate.organisation_id == lesson.organisation_id,
            LessonCandidate.lesson_id == lesson.id,
            LessonCandidate.status == "promoted",
        )
    )


def _evidence_findings(
    session: Session, organisation_id: str, versions: list[LessonVersion]
) -> list[str]:
    """Findings a lesson's evidence names, directly or through a remediation."""
    direct: list[str] = []
    remediations: list[str] = []
    for version in versions:
        for item in version.evidence:
            target = direct if item.get("kind") == "finding" else remediations
            if (
                item.get("kind") in ("finding", "remediation")
                and item["id"] not in target
            ):
                target.append(item["id"])
    if remediations:
        for finding_id in session.scalars(
            select(FindingRemediation.finding_id).where(
                FindingRemediation.organisation_id == organisation_id,
                FindingRemediation.id.in_(remediations),
            )
        ):
            if finding_id not in direct:
                direct.append(finding_id)
    return direct


def _patterns(
    session: Session,
    lesson: Lesson,
    versions: list[LessonVersion],
    candidate: LessonCandidate | None,
) -> list[dict[str, str]]:
    patterns: dict[str, str] = {}
    if candidate is not None:
        patterns[candidate.pattern_key] = "candidate"
    ids = _evidence_findings(session, lesson.organisation_id, versions)
    if ids:
        for finding in session.scalars(
            select(Finding).where(
                Finding.organisation_id == lesson.organisation_id, Finding.id.in_(ids)
            )
        ):
            key = _pattern(finding)
            if key is not None:
                patterns.setdefault(key, "evidence")
    return [
        {"patternKey": key, "source": source}
        for key, source in sorted(patterns.items())
    ]


def _pattern_findings(
    session: Session, organisation_id: str, keys: set[str]
) -> list[Finding]:
    if not keys:
        return []
    types = {key.split(":", 1)[0] for key in keys}
    return [
        finding
        for finding in session.scalars(
            select(Finding)
            .where(
                Finding.organisation_id == organisation_id,
                Finding.finding_type.in_(types),
            )
            .order_by(Finding.id)
            .limit(MAX_FINDINGS_SCANNED)
        )
        if _pattern(finding) in keys
    ]


def _activated_at(versions: list[LessonVersion]) -> datetime | None:
    moments = [
        _utc(cast(datetime, row.reviewed_at))
        for row in versions
        if row.status in _APPROVED and row.reviewed_at is not None
    ]
    return min(moments) if moments else None


def _recurrence(
    session: Session,
    organisation_id: str,
    findings: list[Finding],
    patterns: list[dict[str, str]],
    activated: datetime | None,
    now: datetime,
) -> dict[str, object]:
    """New and regressed Findings of the lesson's patterns in two equal windows."""
    if not patterns:
        return {"status": "not_measurable", "reason": "no_pattern"}
    if activated is None:
        return {"status": "not_measurable", "reason": "never_active"}
    window = min(max(now - activated, timedelta(0)), MAX_WINDOW)
    before_start, after_end = activated - window, activated + window

    def bucket(moment: datetime) -> str | None:
        if before_start <= moment < activated:
            return "before"
        if activated <= moment < after_end:
            return "after"
        return None

    counts = {
        "before": {"newFindings": 0, "regressions": 0},
        "after": {"newFindings": 0, "regressions": 0},
    }
    for finding in findings:
        side = bucket(_utc(finding.first_seen_at))
        if side is not None:
            counts[side]["newFindings"] += 1
    ids = [finding.id for finding in findings]
    for chunk in range(0, len(ids), 500):
        # Evidence time of the regressing scan, like first_seen_at.
        for observed in session.scalars(
            select(FindingScanAssessment.observed_at)
            .join(
                FindingEvent,
                (FindingEvent.organisation_id == FindingScanAssessment.organisation_id)
                & (FindingEvent.assessment_id == FindingScanAssessment.id),
            )
            .where(
                FindingEvent.organisation_id == organisation_id,
                FindingEvent.event_kind == "regressed",
                FindingEvent.finding_id.in_(ids[chunk : chunk + 500]),
            )
        ):
            side = bucket(_utc(observed))
            if side is not None:
                counts[side]["regressions"] += 1
    total = sum(value for side in counts.values() for value in side.values())
    return {
        "status": "measured",
        "activatedAt": instant_text(activated),
        "windowDays": window.days,
        "windowStart": instant_text(before_start),
        "windowEnd": instant_text(after_end),
        "before": counts["before"],
        "after": counts["after"],
        "smallSample": total < MIN_SAMPLE,
    }


def _reintroduced(
    outcome: AgentTaskOutcome | None, keys: set[str], patterns_of: dict[str, str]
) -> bool | None:
    """Whether the task's verified head introduced a Finding of the lesson's pattern."""
    if outcome is None or outcome.result == "inconclusive" or not keys:
        return None
    introduced = cast(list[str], outcome.delta.get("introduced", []))
    if any(patterns_of.get(finding_id) in keys for finding_id in introduced):
        return True
    # A capped list without a match cannot prove the pattern stayed out.
    if cast(int, outcome.delta.get("introducedCount", 0)) > len(introduced):
        return None
    return False


def _uses(
    session: Session, organisation_id: str, version_ids: list[str]
) -> list[tuple[str, str, str, str | None, str | None]]:
    """(version, retrieval, actor type, task, purpose) for every use of a version."""
    rows = session.execute(
        select(
            LessonUse.lesson_version_id,
            LessonUse.retrieval_id,
            LessonRetrieval.actor_type,
            LessonTaskRetrieval.task_id,
            LessonTaskRetrieval.purpose,
        )
        .join(
            LessonRetrieval,
            (LessonRetrieval.organisation_id == LessonUse.organisation_id)
            & (LessonRetrieval.id == LessonUse.retrieval_id),
        )
        .outerjoin(
            LessonTaskRetrieval,
            (LessonTaskRetrieval.organisation_id == LessonUse.organisation_id)
            & (LessonTaskRetrieval.retrieval_id == LessonUse.retrieval_id),
        )
        .where(
            LessonUse.organisation_id == organisation_id,
            LessonUse.lesson_version_id.in_(version_ids),
        )
    ).tuples()
    return [
        (version, retrieval, actor_type, task, purpose)
        for version, retrieval, actor_type, task, purpose in rows
    ]


def _latest_outcomes(
    session: Session, organisation_id: str, task_ids: list[str]
) -> dict[str, AgentTaskOutcome]:
    latest: dict[str, AgentTaskOutcome] = {}
    if not task_ids:
        return latest
    for row in session.scalars(
        select(AgentTaskOutcome)
        .where(
            AgentTaskOutcome.organisation_id == organisation_id,
            AgentTaskOutcome.task_id.in_(task_ids),
        )
        .order_by(AgentTaskOutcome.sequence)
    ):
        # A delta that no longer matches its digest is never counted.
        if digest(row.delta) != row.delta_digest:
            raise LessonError(500, "LESSON_INTEGRITY_ERROR")
        latest[row.task_id] = row
    return latest


@dataclass(frozen=True, slots=True)
class _Facts:
    lesson: Lesson
    versions: list[LessonVersion]
    candidate: LessonCandidate | None
    patterns: list[dict[str, str]]
    keys: set[str]
    findings: list[Finding]
    uses: list[tuple[str, str, str, str | None, str | None]]
    tasks: dict[str, AgentTask]
    outcomes: dict[str, AgentTaskOutcome]
    patterns_of: dict[str, str]


def _gather(session: Session, organisation_id: str, lesson_id: str) -> _Facts:
    lesson = _lesson(session, organisation_id, lesson_id)
    versions = _versions(session, lesson)
    candidate = _candidate(session, lesson)
    patterns = _patterns(session, lesson, versions, candidate)
    keys = {item["patternKey"] for item in patterns}
    findings = _pattern_findings(session, organisation_id, keys)
    uses = _uses(session, organisation_id, [row.id for row in versions])
    task_ids = sorted({task for _, _, _, task, _ in uses if task is not None})
    tasks = {
        row.id: row
        for row in session.scalars(
            select(AgentTask).where(
                AgentTask.organisation_id == organisation_id,
                AgentTask.id.in_(task_ids),
            )
        )
    }
    outcomes = _latest_outcomes(session, organisation_id, task_ids)
    introduced = {
        finding_id
        for outcome in outcomes.values()
        for finding_id in cast(list[str], outcome.delta.get("introduced", []))
    }
    patterns_of: dict[str, str] = {}
    if introduced:
        for finding in session.scalars(
            select(Finding).where(
                Finding.organisation_id == organisation_id,
                Finding.id.in_(sorted(introduced)),
            )
        ):
            key = _pattern(finding)
            if key is not None:
                patterns_of[finding.id] = key
    return _Facts(
        lesson,
        versions,
        candidate,
        patterns,
        keys,
        findings,
        uses,
        tasks,
        outcomes,
        patterns_of,
    )


def lesson_version_tasks(
    session: Session,
    *,
    organisation_id: str,
    lesson_id: str,
    version: int,
    before: str | None = None,
) -> dict[str, object]:
    version_id = session.scalar(
        select(LessonVersion.id).where(
            LessonVersion.organisation_id == organisation_id,
            LessonVersion.lesson_id == lesson_id,
            LessonVersion.version == version,
        )
    )
    if version_id is None:
        raise LessonError(404, "LESSON_NOT_FOUND")

    attributed = (
        select(LessonTaskRetrieval.task_id)
        .join(
            LessonUse,
            (LessonUse.organisation_id == LessonTaskRetrieval.organisation_id)
            & (LessonUse.retrieval_id == LessonTaskRetrieval.retrieval_id),
        )
        .where(
            LessonTaskRetrieval.organisation_id == organisation_id,
            LessonUse.lesson_version_id == version_id,
        )
    )
    tasks = select(AgentTask.id, AgentTask.finding_id, AgentTask.created_at).where(
        AgentTask.organisation_id == organisation_id,
        AgentTask.id.in_(attributed),
    )
    if before is not None:
        anchor = session.execute(tasks.where(AgentTask.id == before)).one_or_none()
        if anchor is None:
            raise LessonError(404, "LESSON_NOT_FOUND")
        tasks = tasks.where(
            or_(
                AgentTask.created_at < anchor.created_at,
                and_(AgentTask.created_at == anchor.created_at, AgentTask.id < before),
            )
        )
    rows = session.execute(
        tasks.order_by(AgentTask.created_at.desc(), AgentTask.id.desc()).limit(
            VERSION_TASK_PAGE_SIZE + 1
        )
    ).all()
    page = rows[:VERSION_TASK_PAGE_SIZE]
    purposes: dict[str, list[str]] = defaultdict(list)
    for task_id, purpose in session.execute(
        attributed.add_columns(LessonTaskRetrieval.purpose)
        .where(LessonTaskRetrieval.task_id.in_([row.id for row in page]))
        .distinct()
        .order_by(LessonTaskRetrieval.purpose.desc())
    ):
        purposes[task_id].append(purpose)
    return {
        "schemaVersion": "lesson-version-tasks-v1",
        "lessonId": lesson_id,
        "version": version,
        "before": before,
        "items": [
            {
                "taskId": row.id,
                "findingId": row.finding_id,
                "createdAt": instant_text(row.created_at),
                "purposes": purposes[row.id],
            }
            for row in page
        ],
        "nextBefore": page[-1].id if len(rows) > VERSION_TASK_PAGE_SIZE else None,
    }


def lesson_outcomes(
    session: Session, *, organisation_id: str, lesson_id: str, now: datetime
) -> dict[str, object]:
    now = _utc(now)
    facts = _gather(session, organisation_id, lesson_id)
    lesson, versions, patterns, keys = (
        facts.lesson,
        facts.versions,
        facts.patterns,
        facts.keys,
    )
    uses, tasks, outcomes, patterns_of = (
        facts.uses,
        facts.tasks,
        facts.outcomes,
        facts.patterns_of,
    )
    feedback = feedback_counts(session, organisation_id, [row.id for row in versions])
    number = {row.id: row.version for row in versions}

    # A task counts once per version, however many retrievals served it.
    version_tasks: dict[str, dict[str, str]] = defaultdict(dict)
    use_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for version_id, _, actor_type, task_id, purpose in uses:
        counter = use_counts[version_id]
        counter["total"] += 1
        if task_id is None:
            counter[
                "unattributedService" if actor_type == "service" else "unattributedUser"
            ] += 1
        else:
            counter[cast(str, purpose)] += 1
            version_tasks[version_id].setdefault(task_id, cast(str, purpose))

    def task_row(task: AgentTask) -> dict[str, object]:
        outcome = outcomes.get(task.id)
        return {
            "result": None if outcome is None else outcome.result,
            "reason": None if outcome is None else outcome.reason,
            "patternReintroduced": _reintroduced(outcome, keys, patterns_of),
            "attribution": None
            if task.started_at is None
            else {
                "provider": task.provider,
                "model": task.model,
                "harness": task.harness,
                "harnessVersion": task.harness_version,
            },
        }

    caveats = {"not_causal", "selection_not_randomised"}
    items = []
    listed: list[dict[str, object]] = []
    for row in versions:
        counter = use_counts.get(row.id, Counter())
        served = version_tasks.get(row.id, {})
        results: Counter[str] = Counter()
        groups: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
        reintroduced = 0
        for task_id, purpose in sorted(served.items()):
            task = tasks[task_id]
            summary = task_row(task)
            results[
                cast(str, summary["result"]) if summary["result"] else "no_outcome"
            ] += 1
            if summary["patternReintroduced"] is True:
                reintroduced += 1
            attribution = cast(dict[str, str] | None, summary["attribution"])
            if attribution is None:
                results["not_started"] += 1
            else:
                group = groups[
                    (
                        attribution["provider"],
                        attribution["model"],
                        attribution["harness"],
                    )
                ]
                group["tasks"] += 1
                group[cast(str, summary["result"]) or "no_outcome"] += 1
            listed.append(
                {
                    "taskId": task.id,
                    "findingId": task.finding_id,
                    "version": row.version,
                    "purpose": purpose,
                    "createdAt": instant_text(task.created_at),
                    **summary,
                }
            )
        if counter["unattributedUser"] or counter["unattributedService"]:
            caveats.add("attribution_incomplete")
        if results["not_started"] or results["no_outcome"] or results["inconclusive"]:
            caveats.add("attribution_incomplete")
        if served and len(served) < MIN_SAMPLE:
            caveats.add("small_sample")
        ordered = sorted(groups.items(), key=lambda item: (-item[1]["tasks"], item[0]))
        items.append(
            {
                "version": row.version,
                "status": row.status,
                "activatedAt": None
                if row.status not in _APPROVED or row.reviewed_at is None
                else instant_text(row.reviewed_at),
                "uses": {
                    "total": counter["total"],
                    "taskPreparation": counter["task_preparation"],
                    "agentRequest": counter["agent_request"],
                    "unattributedUser": counter["unattributedUser"],
                    "unattributedService": counter["unattributedService"],
                },
                "tasks": {
                    "total": len(served),
                    "notStarted": results["not_started"],
                    "fixed": results["fixed"],
                    "notFixed": results["not_fixed"],
                    "inconclusive": results["inconclusive"],
                    "noOutcome": results["no_outcome"],
                    "patternReintroduced": reintroduced,
                    "smallSample": 0 < len(served) < MIN_SAMPLE,
                },
                "byAttribution": [
                    {
                        "provider": provider,
                        "model": model,
                        "harness": harness,
                        "tasks": group["tasks"],
                        "fixed": group["fixed"],
                        "notFixed": group["not_fixed"],
                        "inconclusive": group["inconclusive"],
                        "noOutcome": group["no_outcome"],
                        "smallSample": group["tasks"] < MIN_SAMPLE,
                    }
                    for (provider, model, harness), group in ordered[:MAX_GROUPS]
                ],
                "groupsTruncated": len(ordered) > MAX_GROUPS,
                "feedback": feedback.get(row.id, {}),
            }
        )
    served_versions = {number[version_id] for version_id, *_ in uses}
    if len(served_versions) > 1:
        caveats.add("lesson_version_changed")
    activated = _activated_at(versions)
    recurrence = _recurrence(
        session, organisation_id, facts.findings, patterns, activated, now
    )
    if recurrence["status"] == "not_measurable":
        caveats.add("recurrence_not_measurable")
    else:
        if recurrence["smallSample"]:
            caveats.add("small_sample")
        if cast(int, recurrence["windowDays"]) * timedelta(days=1) < SHORT_WINDOW:
            caveats.add("short_window")
    listed.sort(
        key=lambda item: (cast(str, item["createdAt"]), cast(str, item["taskId"])),
        reverse=True,
    )
    return {
        "schemaVersion": METRICS_VERSION,
        "lessonId": lesson.id,
        "key": lesson.key,
        "asOf": instant_text(now),
        "interpretation": "descriptive",
        "notice": NOTICE,
        "patterns": patterns,
        "versions": items,
        "recurrence": recurrence,
        # Only a controlled experiment could show prevention; production never does.
        "prevented": None,
        "tasks": listed[:MAX_TASKS],
        "tasksTruncated": len(listed) > MAX_TASKS,
        "caveats": sorted(caveats),
    }


def _state(outcome: AgentTaskOutcome | None, task: AgentTask) -> str:
    if task.status == "cancelled":
        return "historical"
    if outcome is None or outcome.result == "inconclusive":
        return "verifying" if task.started_at is not None else "normal"
    return "verified" if outcome.result == "fixed" else "warning"


_VERSION_STATE = {
    "proposed": "verifying",
    "active": "active",
    "superseded": "historical",
    "deprecated": "historical",
    "rejected": "historical",
}
_FINDING_STATE = {"active": "active", "resolved": "resolved"}


def convergence_scene(
    session: Session, *, organisation_id: str, lesson_id: str, now: datetime
) -> dict[str, object]:
    """Learning Convergence projection: history -> candidate -> lesson -> uses.

    Scene-contract shaped (schema 1). It carries entity references and states
    only; layout and motion stay with the client, and no fact exists only as a
    position: the same nodes and edges render as an accessible list.
    """
    now = _utc(now)
    facts = _gather(session, organisation_id, lesson_id)
    lesson, versions, candidate, findings = (
        facts.lesson,
        facts.versions,
        facts.candidate,
        facts.findings,
    )
    uses, tasks, outcomes = facts.uses, facts.tasks, facts.outcomes
    nodes: dict[str, dict[str, object]] = {}
    edges: dict[str, dict[str, object]] = {}

    def node(
        node_id: str,
        *,
        kind: str,
        ref: tuple[str, str],
        label: str,
        cluster: str,
        state: str,
        href: str | None,
        flags: list[str] | None = None,
        metrics: dict[str, object] | None = None,
    ) -> None:
        nodes[node_id] = {
            "id": node_id,
            "entityRef": {"type": ref[0], "id": ref[1]},
            "kind": kind,
            "label": label,
            "clusterId": cluster,
            "semanticState": state,
            "riskBand": None,
            "detailHref": href,
            "metrics": metrics or {},
            "flags": flags or [],
        }

    def edge(source: str, target: str, kind: str) -> None:
        if source in nodes and target in nodes:
            edge_id = f"edge:{kind}:{source}:{target}"
            edges[edge_id] = {
                "id": edge_id,
                "source": source,
                "target": target,
                "kind": kind,
            }

    evidence = set(_evidence_findings(session, organisation_id, versions))
    # Evidence first, then the most recent recurrences, within a fixed bound.
    shown = sorted(
        findings,
        key=lambda row: (
            row.id not in evidence,
            -_utc(row.first_seen_at).timestamp(),
            row.id,
        ),
    )
    extra = [
        row
        for row in session.scalars(
            select(Finding).where(
                Finding.organisation_id == organisation_id,
                Finding.id.in_(sorted(evidence - {row.id for row in findings})),
            )
        )
    ]
    selected = (extra + shown)[:MAX_SCENE_FINDINGS]
    for row in selected:
        node(
            f"node:finding:{row.id}",
            kind="finding",
            ref=("finding", row.id),
            label=_pattern(row) or row.finding_type,
            cluster="cluster:history",
            state=_FINDING_STATE.get(row.state, "historical"),
            href=f"/findings/{row.id}",
            flags=["evidence"] if row.id in evidence else [],
        )
    candidate_node = None
    if candidate is not None:
        candidate_node = f"node:lesson_candidate:{candidate.id}"
        node(
            candidate_node,
            kind="lesson",
            ref=("lesson_candidate", candidate.id),
            label=f"Candidate {candidate.pattern_key}"[:160],
            cluster="cluster:knowledge",
            state="historical",
            href=None,
            flags=["candidate", *candidate.flags],
            metrics={"confidence": candidate.confidence},
        )
        for item in candidate.evidence:
            if item["kind"] == "finding":
                edge(candidate_node, f"node:finding:{item['id']}", "derived_from")
    previous = None
    version_nodes: dict[str, str] = {}
    for version in versions:
        node_id = f"node:lesson_version:{version.id}"
        version_nodes[version.id] = node_id
        node(
            node_id,
            kind="lesson",
            ref=("lesson", lesson.id),
            label=f"{lesson.key} v{version.version}",
            cluster="cluster:knowledge",
            state=_VERSION_STATE[version.status],
            href=f"/lessons/{lesson.id}",
            # The state already says active or proposed; only name the endings.
            flags=[version.status]
            if version.status in ("rejected", "superseded", "deprecated")
            else [],
            metrics={"version": version.version, "confidence": version.confidence},
        )
        if candidate_node is not None:
            edge(node_id, candidate_node, "derived_from")
        else:
            for item in version.evidence:
                if item.get("kind") == "finding":
                    edge(node_id, f"node:finding:{item['id']}", "derived_from")
        if previous is not None:
            edge(node_id, previous, "supersedes")
        previous = node_id
    task_versions: dict[str, set[str]] = defaultdict(set)
    for version_id, _, _, task_id, _ in uses:
        if task_id is not None:
            task_versions[task_id].add(version_id)
    ordered = sorted(
        tasks.values(), key=lambda row: (_utc(row.created_at), row.id), reverse=True
    )
    for task in ordered[:MAX_TASKS]:
        outcome = outcomes.get(task.id)
        node_id = f"node:agent_run:{task.id}"
        node(
            node_id,
            kind="agent_run",
            ref=("agent_task", task.id),
            label=(task.model or "not started")[:128],
            cluster="cluster:uses",
            state=_state(outcome, task),
            href=f"/findings/{task.finding_id}",
            metrics={
                "result": None if outcome is None else outcome.result,
                "harness": task.harness,
            },
        )
        for version_id in sorted(task_versions[task.id]):
            edge(version_nodes[version_id], node_id, "supplied_to")
        edge(node_id, f"node:finding:{task.finding_id}", "remediates")
    clusters = [
        {
            "id": "cluster:history",
            "kind": "aggregate",
            "label": "Historical findings",
            "entityRef": None,
        },
        {
            "id": "cluster:knowledge",
            "kind": "aggregate",
            "label": "Candidate and lesson",
            "entityRef": None,
        },
        {
            "id": "cluster:uses",
            "kind": "aggregate",
            "label": "Later agent tasks",
            "entityRef": None,
        },
    ]
    truncated = []
    if len(findings) + len(extra) > len(selected):
        truncated.append("findings")
    if len(tasks) > MAX_TASKS:
        truncated.append("agent_tasks")
    return {
        "schemaVersion": SCENE_SCHEMA,
        "sceneType": "learning_convergence",
        "sceneId": f"learning_convergence:{lesson.id}",
        "generatedAt": instant_text(now),
        "source": "canonical",
        "scope": {"organisationId": organisation_id, "lessonId": lesson.id},
        "patterns": sorted(facts.keys),
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "clusters": clusters,
        "events": [],
        "summary": {
            "loadedNodeCount": len(nodes),
            "loadedEdgeCount": len(edges),
            "partial": bool(truncated),
            "truncatedDomains": truncated,
            "notice": NOTICE,
        },
    }
