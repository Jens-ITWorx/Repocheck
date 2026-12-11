"""Candidate lessons from proven patterns, and lesson feedback (L03).

A *pattern* is one rule (Finding type plus scanner rule id) across the
organisation. A candidate is suggested only when the pattern recurs and fixes
for it were verified by evidence (T03 verifications, A03 ``fixed`` outcomes).
Its text is built from structured fields only; scanner and agent text never
becomes an instruction. Guards keep bad learning out:

- false positives dominating a pattern: no candidate;
- a verified fix that later regressed, or accepted-risk exceptions as common
  as fixes (a workaround, not a standard): flagged, confidence capped at low.

Promotion creates a *proposed* lesson that still needs L01 review by someone
other than the promoter. Nothing here activates a lesson or changes policy.
Feedback is recorded and counted; it never edits a lesson.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AgentTask,
    AgentTaskOutcome,
    AuditEvent,
    Finding,
    FindingEvent,
    FindingException,
    FindingRemediation,
    FindingRemediationVerification,
    FindingScanAssessment,
    Lesson,
    LessonCandidate,
    LessonFeedback,
    LessonRetrieval,
    LessonUse,
    LessonVersion,
    Repository,
    new_id,
)

from .service import (
    LESSON_ROLES,
    LessonError,
    build_content,
    create_lesson,
)

GENERATOR_VERSION = "candidates-v1"
MIN_VERIFIED_FIXES = 1
MAX_FINDINGS_SCANNED = 50_000
MAX_EVIDENCE = 20
LIST_LIMIT = 100
FEEDBACK_KINDS = ("relevant", "irrelevant", "ambiguous", "conflict", "false_positive")
DISMISS_REASONS = (
    "false_positive",
    "not_generalisable",
    "temporary_workaround",
    "duplicate",
    "contradicts_policy",
)
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\Z")
# Package URL type -> applicability tag a curator will usually want.
_ECOSYSTEM_TAGS = {
    "pypi": "python",
    "npm": "javascript",
    "maven": "java",
    "golang": "go",
    "cargo": "rust",
    "gem": "ruby",
    "nuget": "dotnet",
    "composer": "php",
    "deb": "debian",
    "apk": "alpine",
    "rpm": "rpm",
    "docker": "docker",
}
_PURL_TYPE = re.compile(r"(?:purl:)?pkg:([a-z0-9.+-]+)/")


def _audit(
    session: Session,
    *,
    organisation_id: str,
    actor: Actor,
    action: str,
    target_id: str,
    payload: dict[str, object],
    now: datetime,
) -> None:
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            action=action,
            target_type="lesson_candidate",
            target_id=target_id,
            request_id=None,
            payload=payload,
            occurred_at=now,
        )
    )


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _pattern(finding: Finding) -> str | None:
    identity = (
        finding.identity_snapshot if isinstance(finding.identity_snapshot, dict) else {}
    )
    rule = identity.get("ruleId")
    if type(rule) is not str or not _RULE.fullmatch(rule):
        return None
    return f"{finding.finding_type}:{rule}"


def _ecosystem(finding: Finding) -> str | None:
    identity = (
        finding.identity_snapshot if isinstance(finding.identity_snapshot, dict) else {}
    )
    component = identity.get("componentIdentity")
    if type(component) is not str:
        return None
    match = _PURL_TYPE.match(component)
    return None if match is None else _ECOSYSTEM_TAGS.get(match.group(1))


def compute_signals(
    session: Session, organisation_id: str
) -> dict[str, dict[str, object]]:
    """Deterministic per-pattern signals over the organisation's Findings."""
    findings = session.scalars(
        select(Finding)
        .where(Finding.organisation_id == organisation_id)
        .order_by(Finding.id)
        .limit(MAX_FINDINGS_SCANNED)
    ).all()
    projects = dict(
        session.execute(
            select(Repository.id, Repository.project_id).where(
                Repository.organisation_id == organisation_id
            )
        )
        .tuples()
        .all()
    )
    verified_remediations: dict[str, list[str]] = defaultdict(list)
    first_verified: dict[str, datetime] = {}
    # Order by evidence time (the assessments' observed_at), never by the wall
    # clock of whoever recorded a row: those have different precision.
    for remediation_id, finding_id, verified_at in session.execute(
        select(
            FindingRemediation.id,
            FindingRemediation.finding_id,
            FindingScanAssessment.observed_at,
        )
        .join(
            FindingRemediationVerification,
            (
                FindingRemediationVerification.organisation_id
                == FindingRemediation.organisation_id
            )
            & (FindingRemediationVerification.remediation_id == FindingRemediation.id),
        )
        .join(
            FindingScanAssessment,
            (
                FindingScanAssessment.organisation_id
                == FindingRemediationVerification.organisation_id
            )
            & (
                FindingScanAssessment.id == FindingRemediationVerification.assessment_id
            ),
        )
        .where(
            FindingRemediation.organisation_id == organisation_id,
            FindingRemediationVerification.result == "verified",
        )
    ).tuples():
        if remediation_id not in verified_remediations[finding_id]:
            verified_remediations[finding_id].append(remediation_id)
        moment = _utc(verified_at)
        if finding_id not in first_verified or moment < first_verified[finding_id]:
            first_verified[finding_id] = moment
    # A fix that later regressed is a workaround or a wrong lesson, not a standard.
    regressed: set[str] = set()
    for finding_id, observed in session.execute(
        select(FindingEvent.finding_id, FindingScanAssessment.observed_at)
        .join(
            FindingScanAssessment,
            (FindingScanAssessment.organisation_id == FindingEvent.organisation_id)
            & (FindingScanAssessment.id == FindingEvent.assessment_id),
        )
        .where(
            FindingEvent.organisation_id == organisation_id,
            FindingEvent.event_kind == "regressed",
            FindingEvent.finding_id.in_(list(first_verified)),
        )
    ).tuples():
        if _utc(observed) > first_verified[finding_id]:
            regressed.add(finding_id)
    agent_fixes: dict[str, int] = defaultdict(int)
    for finding_id in session.scalars(
        select(AgentTask.finding_id)
        .join(
            AgentTaskOutcome,
            (AgentTaskOutcome.organisation_id == AgentTask.organisation_id)
            & (AgentTaskOutcome.task_id == AgentTask.id),
        )
        .where(
            AgentTask.organisation_id == organisation_id,
            AgentTaskOutcome.result == "fixed",
        )
        .distinct()
    ):
        agent_fixes[finding_id] += 1
    exceptions: dict[str, set[str]] = defaultdict(set)
    for finding_id, kind in session.execute(
        select(FindingException.finding_id, FindingException.kind).where(
            FindingException.organisation_id == organisation_id,
            # Approved at some point: active now or expired after approval.
            FindingException.status == "active",
        )
    ).tuples():
        exceptions[finding_id].add(kind)

    patterns: dict[str, dict[str, object]] = {}
    for finding in findings:
        key = _pattern(finding)
        if key is None:
            continue
        entry = patterns.setdefault(
            key,
            {
                "findingType": finding.finding_type,
                "ruleId": key.split(":", 1)[1],
                "findings": 0,
                "repositories": set(),
                "projects": set(),
                "verifiedFixes": 0,
                "agentVerifiedFixes": 0,
                "regressedAfterFix": 0,
                "falsePositiveExceptions": 0,
                "acceptedRiskExceptions": 0,
                "ecosystems": set(),
                "evidence": [],
            },
        )
        entry["findings"] = cast(int, entry["findings"]) + 1
        if finding.repository_id:
            cast(set[str], entry["repositories"]).add(finding.repository_id)
            project = projects.get(finding.repository_id)
            if project:
                cast(set[str], entry["projects"]).add(project)
        ecosystem = _ecosystem(finding)
        if ecosystem:
            cast(set[str], entry["ecosystems"]).add(ecosystem)
        fixes = verified_remediations.get(finding.id, [])
        entry["verifiedFixes"] = cast(int, entry["verifiedFixes"]) + len(fixes)
        entry["agentVerifiedFixes"] = cast(
            int, entry["agentVerifiedFixes"]
        ) + agent_fixes.get(finding.id, 0)
        if finding.id in regressed:
            entry["regressedAfterFix"] = cast(int, entry["regressedAfterFix"]) + 1
        kinds = exceptions.get(finding.id, set())
        if "false_positive" in kinds:
            entry["falsePositiveExceptions"] = (
                cast(int, entry["falsePositiveExceptions"]) + 1
            )
        if "accepted_risk" in kinds:
            entry["acceptedRiskExceptions"] = (
                cast(int, entry["acceptedRiskExceptions"]) + 1
            )
        evidence = cast(list[dict[str, str]], entry["evidence"])
        for remediation_id in fixes:
            if len(evidence) < MAX_EVIDENCE:
                evidence.append({"kind": "remediation", "id": remediation_id})
        if len(evidence) < MAX_EVIDENCE and (fixes or agent_fixes.get(finding.id)):
            evidence.append({"kind": "finding", "id": finding.id})
    return patterns


def _assess(entry: dict[str, object]) -> tuple[bool, str, list[str]]:
    """Whether a pattern is proven enough, its confidence and its warning flags."""
    findings = cast(int, entry["findings"])
    fixes = cast(int, entry["verifiedFixes"]) + cast(int, entry["agentVerifiedFixes"])
    repositories = len(cast(set[str], entry["repositories"]))
    false_positives = cast(int, entry["falsePositiveExceptions"])
    accepted = cast(int, entry["acceptedRiskExceptions"])
    regressed = cast(int, entry["regressedAfterFix"])
    if fixes < MIN_VERIFIED_FIXES or (fixes < 2 and repositories < 2):
        return False, "low", []
    if false_positives * 2 >= findings:
        # Wrong evidence never becomes a lesson.
        return False, "low", ["false_positive_dominant"]
    flags: list[str] = []
    if regressed:
        flags.append("regressed_after_fix")
    if accepted and accepted >= fixes:
        flags.append("workaround_common")
    if flags:
        return True, "low", flags
    if fixes >= 3 and repositories >= 2:
        return True, "high", flags
    return True, "medium", flags


def _suggestion(entry: dict[str, object]) -> dict[str, object]:
    rule = cast(str, entry["ruleId"])
    kind = cast(str, entry["findingType"])
    fixes = cast(int, entry["verifiedFixes"]) + cast(int, entry["agentVerifiedFixes"])
    repositories = len(cast(set[str], entry["repositories"]))
    return {
        "title": f"Recurring {kind} {rule}"[:120],
        "problem": (
            f"{rule} was found {entry['findings']} times across {repositories} "
            f"repositor{'y' if repositories == 1 else 'ies'}; {fixes} fix"
            f"{'' if fixes == 1 else 'es'} were verified by a rescan."
        )[:2000],
        "instruction": (
            "Apply the change proven in the linked verified fixes, then confirm it "
            "with a rescan at the fix revision."
        ),
        "suggestedTags": sorted(cast(set[str], entry["ecosystems"])) or [kind],
    }


def _public_signals(entry: dict[str, object]) -> dict[str, object]:
    return {
        "findingType": entry["findingType"],
        "ruleId": entry["ruleId"],
        "findings": entry["findings"],
        "repositories": len(cast(set[str], entry["repositories"])),
        "projects": len(cast(set[str], entry["projects"])),
        "verifiedFixes": entry["verifiedFixes"],
        "agentVerifiedFixes": entry["agentVerifiedFixes"],
        "regressedAfterFix": entry["regressedAfterFix"],
        "falsePositiveExceptions": entry["falsePositiveExceptions"],
        "acceptedRiskExceptions": entry["acceptedRiskExceptions"],
    }


def generate_candidates(
    session: Session, *, organisation_id: str, now: datetime
) -> dict[str, int]:
    """Create or refresh open candidates; decided patterns are left alone."""
    counts = {"created": 0, "refreshed": 0, "unchanged": 0, "skipped": 0}
    for key, entry in sorted(compute_signals(session, organisation_id).items()):
        proven, confidence, flags = _assess(entry)
        if not proven:
            counts["skipped"] += 1
            continue
        existing = session.scalars(
            select(LessonCandidate).where(
                LessonCandidate.organisation_id == organisation_id,
                LessonCandidate.pattern_key == key,
                LessonCandidate.status != "superseded",
            )
        ).all()
        if any(row.status in ("promoted", "dismissed") for row in existing):
            counts["skipped"] += 1
            continue
        signals = _public_signals(entry)
        current = next((row for row in existing if row.status == "open"), None)
        if current is not None and current.signals == signals:
            counts["unchanged"] += 1
            continue
        if current is not None:
            current.status = "superseded"
        session.add(
            LessonCandidate(
                id=new_id(),
                organisation_id=organisation_id,
                pattern_key=key,
                generator_version=GENERATOR_VERSION,
                signals=signals,
                suggestion=_suggestion(entry),
                evidence=cast(list[dict[str, str]], entry["evidence"]),
                flags=flags,
                confidence=confidence,
                status="open",
                generated_at=now,
            )
        )
        counts["refreshed" if current is not None else "created"] += 1
    session.flush()
    return counts


def candidate_dto(row: LessonCandidate) -> dict[str, object]:
    return {
        "candidateId": row.id,
        "patternKey": row.pattern_key,
        "generatorVersion": row.generator_version,
        "status": row.status,
        "confidence": row.confidence,
        "flags": list(row.flags),
        "signals": row.signals,
        "suggestion": row.suggestion,
        "evidence": list(row.evidence),
        "generatedAt": row.generated_at.isoformat(),
        "decidedAt": None if row.decided_at is None else row.decided_at.isoformat(),
        "dismissReason": row.dismiss_reason,
        "lessonId": row.lesson_id,
    }


def list_candidates(
    session: Session, *, organisation_id: str, status: str | None
) -> dict[str, object]:
    query = select(LessonCandidate).where(
        LessonCandidate.organisation_id == organisation_id
    )
    if status is not None:
        query = query.where(LessonCandidate.status == status)
    rows = session.scalars(
        query.order_by(
            LessonCandidate.generated_at.desc(), LessonCandidate.id.desc()
        ).limit(LIST_LIMIT)
    ).all()
    return {"items": [candidate_dto(row) for row in rows]}


def _open_candidate(
    session: Session, organisation_id: str, candidate_id: str
) -> LessonCandidate:
    row = session.scalar(
        select(LessonCandidate)
        .where(
            LessonCandidate.organisation_id == organisation_id,
            LessonCandidate.id == candidate_id,
        )
        .with_for_update()
    )
    if row is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    if row.status != "open":
        raise LessonError(409, "CANDIDATE_NOT_OPEN")
    return row


def promote_candidate(
    session: Session,
    *,
    actor: Actor,
    candidate_id: str,
    key: str,
    applies_to: list[str],
    project_id: str | None,
    title: str | None,
    instruction: str | None,
    now: datetime,
) -> dict[str, object]:
    """A human turns a candidate into a *proposed* lesson; review stays with L01."""
    if actor.actor_type != "user" or actor.role not in LESSON_ROLES:
        raise LessonError(403, "LESSON_ACCESS_DENIED")
    row = _open_candidate(session, actor.organisation_id, candidate_id)
    suggestion = row.suggestion
    content = build_content(
        title=title or cast(str, suggestion["title"]),
        problem=cast(str, suggestion["problem"]),
        instruction=instruction or cast(str, suggestion["instruction"]),
        applies_to=applies_to,
        exceptions=[],
        evidence=[(item["kind"], item["id"]) for item in row.evidence],
        contradicts=[],
        confidence=row.confidence,
    )
    lesson = create_lesson(
        session,
        organisation_id=actor.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        actor_role=actor.role,
        key=key,
        project_id=project_id,
        content=content,
        request_id=f"candidate:{row.id}",
        now=now,
    )
    row.status = "promoted"
    row.lesson_id = cast(str, lesson["lessonId"])
    row.decided_by_user_id, row.decided_at = actor.actor_id, now
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor=actor,
        action="lesson_candidate.promoted",
        target_id=row.id,
        payload={"lessonId": row.lesson_id, "patternKey": row.pattern_key},
        now=now,
    )
    session.flush()
    return {"candidate": candidate_dto(row), "lesson": lesson}


def dismiss_candidate(
    session: Session, *, actor: Actor, candidate_id: str, reason: str, now: datetime
) -> dict[str, object]:
    if actor.actor_type != "user" or actor.role not in LESSON_ROLES:
        raise LessonError(403, "LESSON_ACCESS_DENIED")
    if reason not in DISMISS_REASONS:
        raise LessonError(400, "LESSON_INVALID_REQUEST")
    row = _open_candidate(session, actor.organisation_id, candidate_id)
    row.status, row.dismiss_reason = "dismissed", reason
    row.decided_by_user_id, row.decided_at = actor.actor_id, now
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor=actor,
        action="lesson_candidate.dismissed",
        target_id=row.id,
        payload={"reason": reason, "patternKey": row.pattern_key},
        now=now,
    )
    session.flush()
    return candidate_dto(row)


def record_feedback(
    session: Session,
    *,
    actor: Actor,
    lesson_key: str,
    version: int,
    kind: str,
    retrieval_id: str | None,
    now: datetime,
) -> dict[str, object]:
    """Store one feedback signal. Agents may only rate lessons they received."""
    if kind not in FEEDBACK_KINDS:
        raise LessonError(400, "LESSON_INVALID_REQUEST")
    row = session.execute(
        select(LessonVersion)
        .join(
            Lesson,
            (Lesson.organisation_id == LessonVersion.organisation_id)
            & (Lesson.id == LessonVersion.lesson_id),
        )
        .where(
            Lesson.organisation_id == actor.organisation_id,
            Lesson.key == lesson_key,
            LessonVersion.version == version,
        )
    ).scalar_one_or_none()
    if row is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    if actor.actor_type == "service" or retrieval_id is not None:
        if retrieval_id is None:
            raise LessonError(400, "LESSON_INVALID_REQUEST")
        received = session.scalar(
            select(LessonUse.rank)
            .join(
                LessonRetrieval,
                (LessonRetrieval.organisation_id == LessonUse.organisation_id)
                & (LessonRetrieval.id == LessonUse.retrieval_id),
            )
            .where(
                LessonUse.organisation_id == actor.organisation_id,
                LessonUse.retrieval_id == retrieval_id,
                LessonUse.lesson_version_id == row.id,
                LessonRetrieval.actor_type == actor.actor_type,
                LessonRetrieval.actor_id == actor.actor_id,
            )
        )
        if received is None:
            raise LessonError(409, "FEEDBACK_NOT_RECEIVED")
    retrieval_key = retrieval_id or "direct"
    duplicate = session.scalar(
        select(LessonFeedback.id).where(
            LessonFeedback.organisation_id == actor.organisation_id,
            LessonFeedback.lesson_version_id == row.id,
            LessonFeedback.actor_type == actor.actor_type,
            LessonFeedback.actor_id == actor.actor_id,
            LessonFeedback.retrieval_key == retrieval_key,
        )
    )
    if duplicate is not None:
        raise LessonError(409, "FEEDBACK_ALREADY_GIVEN")
    session.add(
        LessonFeedback(
            id=new_id(),
            organisation_id=actor.organisation_id,
            lesson_version_id=row.id,
            kind=kind,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            retrieval_key=retrieval_key,
            created_at=now,
        )
    )
    session.flush()
    return {"lessonKey": lesson_key, "version": version, "kind": kind, "recorded": True}


def feedback_counts(
    session: Session, organisation_id: str, version_ids: list[str]
) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = defaultdict(dict)
    for version_id, kind in session.execute(
        select(LessonFeedback.lesson_version_id, LessonFeedback.kind).where(
            LessonFeedback.organisation_id == organisation_id,
            LessonFeedback.lesson_version_id.in_(version_ids),
        )
    ).tuples():
        counts[version_id][kind] = counts[version_id].get(kind, 0) + 1
    return counts
