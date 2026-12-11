"""Curated security lessons: versions, review, deprecation and retrieval (L01).

A lesson is a recommendation, never policy. Its content is versioned and
immutable; only a version's review state changes. A version becomes active
only after review by someone other than its author and only with evidence
references. Retrieval is deterministic (scope and tag overlap), bounded, and
recorded with the exact versions it returned, so a later deprecation never
erases which guidance was used.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.learning.semantic import (
    MAX_QUERY,
    Embedder,
    SemanticUnavailable,
    meaning_bar,
    similarities,
)
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingRemediation,
    Lesson,
    LessonRetrieval,
    LessonUse,
    LessonVersion,
    PolicyEvaluation,
    Project,
    Scan,
    new_id,
)

LESSON_ROLES = frozenset({"security_analyst", "administrator"})
CONTEXT_SCHEMA = "lesson-context-v1"
NOTICE = (
    "Lessons are reviewed recommendations, not policy. Required policy comes "
    "only from policy decisions."
)
DEPRECATION_REASONS = (
    "practice_changed",
    "incorrect",
    "temporary_workaround",
    "superseded_by_policy",
)
MAX_TAGS = 20
MAX_QUERY_TAGS = 20
MAX_RESULTS = 10
# A query's similarity (0..1) weighs like two matching tags.
SEMANTIC_WEIGHT = 2.0
LIST_LIMIT = 200
_KEY = re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+\Z")
_TAG = re.compile(r"[a-z0-9][a-z0-9.+_-]{0,39}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_EVIDENCE_KINDS: dict[str, Any] = {
    "finding": Finding,
    "remediation": FindingRemediation,
    "policy_evaluation": PolicyEvaluation,
    "scan": Scan,
}
_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


class LessonError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class LessonContent:
    title: str
    problem: str
    instruction: str
    applies_to: tuple[str, ...]
    exceptions: tuple[str, ...]
    evidence: tuple[tuple[str, str], ...]
    contradicts: tuple[str, ...]
    confidence: str

    def as_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "problem": self.problem,
            "instruction": self.instruction,
            "appliesTo": list(self.applies_to),
            "exceptions": list(self.exceptions),
            "evidence": [{"kind": kind, "id": ref} for kind, ref in self.evidence],
            "contradicts": list(self.contradicts),
            "confidence": self.confidence,
        }


def _invalid() -> LessonError:
    return LessonError(400, "LESSON_INVALID_REQUEST")


def _text(value: str, limit: int) -> str:
    stripped = value.strip()
    if not 1 <= len(stripped) <= limit or not all(
        char.isprintable() or char == "\n" for char in stripped
    ):
        raise _invalid()
    return stripped


def normalise_tags(
    values: list[str] | tuple[str, ...], maximum: int
) -> tuple[str, ...]:
    tags = tuple(sorted({value.strip().lower() for value in values}))
    if not 1 <= len(tags) <= maximum or not all(_TAG.fullmatch(tag) for tag in tags):
        raise _invalid()
    return tags


def build_content(
    *,
    title: str,
    problem: str,
    instruction: str,
    applies_to: list[str],
    exceptions: list[str],
    evidence: list[tuple[str, str]],
    contradicts: list[str],
    confidence: str,
) -> LessonContent:
    if confidence not in _CONFIDENCE_RANK or len(exceptions) > 5 or len(evidence) > 20:
        raise _invalid()
    if len(contradicts) > 10 or any(not _KEY.fullmatch(key) for key in contradicts):
        raise _invalid()
    refs = tuple(sorted(set(evidence)))
    if any(
        kind not in _EVIDENCE_KINDS or not _UUID.fullmatch(ref) for kind, ref in refs
    ):
        raise _invalid()
    return LessonContent(
        title=_text(title, 120),
        problem=_text(problem, 2000),
        instruction=_text(instruction, 1000),
        applies_to=normalise_tags(applies_to, MAX_TAGS),
        exceptions=tuple(_text(item, 300) for item in exceptions),
        evidence=refs,
        contradicts=tuple(sorted(set(contradicts))),
        confidence=confidence,
    )


def _require_curator(actor_type: str, actor_role: str | None) -> None:
    if actor_type != "user" or actor_role not in LESSON_ROLES:
        raise LessonError(403, "LESSON_ACCESS_DENIED")


def _audit(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    action: str,
    target_id: str,
    request_id: str,
    payload: dict[str, object],
    now: datetime,
) -> None:
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=organisation_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type="lesson",
            target_id=target_id,
            request_id=request_id,
            # Lesson text lives in its version; the audit keeps identifiers only.
            payload=payload,
            occurred_at=now,
        )
    )
    session.flush()


def _check_references(
    session: Session, organisation_id: str, lesson_key: str, content: LessonContent
) -> None:
    for kind, ref in content.evidence:
        model = _EVIDENCE_KINDS[kind]
        exists = session.scalar(
            select(func.count())
            .select_from(model)
            .where(
                model.organisation_id == organisation_id,
                model.id == ref,
            )
        )
        if not exists:
            raise LessonError(400, "LESSON_EVIDENCE_INVALID")
    for key in content.contradicts:
        if key == lesson_key or not session.scalar(
            select(func.count())
            .select_from(Lesson)
            .where(Lesson.organisation_id == organisation_id, Lesson.key == key)
        ):
            raise LessonError(400, "LESSON_CONTRADICTION_INVALID")


def _new_version(
    session: Session,
    lesson: Lesson,
    number: int,
    content: LessonContent,
    actor_id: str,
    now: datetime,
) -> LessonVersion:
    row = LessonVersion(
        id=new_id(),
        organisation_id=lesson.organisation_id,
        lesson_id=lesson.id,
        version=number,
        title=content.title,
        problem=content.problem,
        instruction=content.instruction,
        applies_to=list(content.applies_to),
        exceptions=list(content.exceptions),
        evidence=[{"kind": kind, "id": ref} for kind, ref in content.evidence],
        contradicts=list(content.contradicts),
        confidence=content.confidence,
        content_digest=digest(content.as_dict()),
        status="proposed",
        author_user_id=actor_id,
        created_at=now,
        status_changed_at=now,
    )
    session.add(row)
    session.flush()
    return row


def create_lesson(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    key: str,
    project_id: str | None,
    content: LessonContent,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    _require_curator(actor_type, actor_role)
    if not _KEY.fullmatch(key) or len(key) > 64:
        raise _invalid()
    if project_id is not None and not session.scalar(
        select(func.count())
        .select_from(Project)
        .where(Project.organisation_id == organisation_id, Project.id == project_id)
    ):
        raise LessonError(404, "LESSON_NOT_FOUND")
    if session.scalar(
        select(func.count())
        .select_from(Lesson)
        .where(Lesson.organisation_id == organisation_id, Lesson.key == key)
    ):
        raise LessonError(409, "LESSON_KEY_EXISTS")
    _check_references(session, organisation_id, key, content)
    lesson = Lesson(
        id=new_id(),
        organisation_id=organisation_id,
        key=key,
        project_id=project_id,
        created_by_user_id=actor_id,
        created_at=now,
    )
    session.add(lesson)
    session.flush()
    version = _new_version(session, lesson, 1, content, actor_id, now)
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lesson.proposed",
        target_id=lesson.id,
        request_id=request_id,
        payload={"key": key, "version": 1, "contentDigest": version.content_digest},
        now=now,
    )
    return get_lesson(session, organisation_id=organisation_id, lesson_id=lesson.id)


def _lesson(
    session: Session, organisation_id: str, lesson_id: str, *, lock: bool = False
) -> Lesson:
    query = select(Lesson).where(
        Lesson.organisation_id == organisation_id, Lesson.id == lesson_id
    )
    if lock:
        query = query.with_for_update()
    row = session.scalar(query)
    if row is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    return row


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


def propose_version(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    lesson_id: str,
    expected_version: int,
    content: LessonContent,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    _require_curator(actor_type, actor_role)
    lesson = _lesson(session, organisation_id, lesson_id, lock=True)
    versions = _versions(session, lesson)
    if versions[-1].version != expected_version:
        raise LessonError(409, "LESSON_VERSION_CONFLICT")
    if any(row.status == "proposed" for row in versions):
        raise LessonError(409, "LESSON_REVIEW_PENDING")
    _check_references(session, organisation_id, lesson.key, content)
    version = _new_version(
        session, lesson, expected_version + 1, content, actor_id, now
    )
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lesson.proposed",
        target_id=lesson.id,
        request_id=request_id,
        payload={
            "key": lesson.key,
            "version": version.version,
            "contentDigest": version.content_digest,
        },
        now=now,
    )
    return get_lesson(session, organisation_id=organisation_id, lesson_id=lesson.id)


def review_version(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    lesson_id: str,
    version: int,
    approve: bool,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    """Approve (activate) or reject one proposed version; never by its author."""
    _require_curator(actor_type, actor_role)
    lesson = _lesson(session, organisation_id, lesson_id, lock=True)
    versions = _versions(session, lesson)
    target = next((row for row in versions if row.version == version), None)
    if target is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    if target.status != "proposed":
        raise LessonError(409, "LESSON_NOT_PROPOSED")
    if target.author_user_id == actor_id:
        raise LessonError(403, "LESSON_SELF_REVIEW")
    if approve and not target.evidence:
        # A lesson without evidence stays a proposal; it is never promoted.
        raise LessonError(409, "LESSON_EVIDENCE_REQUIRED")
    if approve:
        for row in versions:
            if row.status == "active":
                row.status, row.status_changed_at = "superseded", now
    target.status = "active" if approve else "rejected"
    target.reviewed_by_user_id = actor_id
    target.reviewed_at = now
    target.status_changed_at = now
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lesson.approved" if approve else "lesson.rejected",
        target_id=lesson.id,
        request_id=request_id,
        payload={"key": lesson.key, "version": version},
        now=now,
    )
    return get_lesson(session, organisation_id=organisation_id, lesson_id=lesson.id)


def deprecate_lesson(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    lesson_id: str,
    reason: str,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    _require_curator(actor_type, actor_role)
    if reason not in DEPRECATION_REASONS:
        raise _invalid()
    lesson = _lesson(session, organisation_id, lesson_id, lock=True)
    active = next(
        (row for row in _versions(session, lesson) if row.status == "active"), None
    )
    if active is None:
        raise LessonError(409, "LESSON_NOT_ACTIVE")
    active.status, active.status_changed_at = "deprecated", now
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lesson.deprecated",
        target_id=lesson.id,
        request_id=request_id,
        payload={"key": lesson.key, "version": active.version, "reason": reason},
        now=now,
    )
    return get_lesson(session, organisation_id=organisation_id, lesson_id=lesson.id)


def _version_dto(
    row: LessonVersion, uses: int, feedback: dict[str, int] | None = None
) -> dict[str, object]:
    return {
        "version": row.version,
        "status": row.status,
        "title": row.title,
        "problem": row.problem,
        "instruction": row.instruction,
        "appliesTo": list(row.applies_to),
        "exceptions": list(row.exceptions),
        "evidence": list(row.evidence),
        "contradicts": list(row.contradicts),
        "confidence": row.confidence,
        "contentDigest": f"sha256:{row.content_digest}",
        "authorUserId": row.author_user_id,
        "createdAt": instant_text(row.created_at),
        "reviewedByUserId": row.reviewed_by_user_id,
        "reviewedAt": None
        if row.reviewed_at is None
        else instant_text(row.reviewed_at),
        "statusChangedAt": instant_text(row.status_changed_at),
        "uses": uses,
        "feedback": dict(sorted((feedback or {}).items())),
    }


def _verify(row: LessonVersion) -> None:
    content = LessonContent(
        title=row.title,
        problem=row.problem,
        instruction=row.instruction,
        applies_to=tuple(row.applies_to),
        exceptions=tuple(row.exceptions),
        evidence=tuple((item["kind"], item["id"]) for item in row.evidence),
        contradicts=tuple(row.contradicts),
        confidence=row.confidence,
    )
    if digest(content.as_dict()) != row.content_digest:
        raise LessonError(500, "LESSON_INTEGRITY_ERROR")


def _version_details(
    session: Session, organisation_id: str, versions: list[LessonVersion]
) -> list[dict[str, object]]:
    version_ids = [row.id for row in versions]
    uses = dict(
        session.execute(
            select(LessonUse.lesson_version_id, func.count())
            .where(
                LessonUse.organisation_id == organisation_id,
                LessonUse.lesson_version_id.in_(version_ids),
            )
            .group_by(LessonUse.lesson_version_id)
        )
        .tuples()
        .all()
    )
    for row in versions:
        _verify(row)
    from .candidates import feedback_counts

    feedback = feedback_counts(session, organisation_id, version_ids)
    return [
        _version_dto(row, uses.get(row.id, 0), feedback.get(row.id)) for row in versions
    ]


def _lesson_identity(lesson: Lesson) -> dict[str, object]:
    return {
        "lessonId": lesson.id,
        "key": lesson.key,
        "projectId": lesson.project_id,
        "scope": "organisation" if lesson.project_id is None else "project",
        "createdAt": instant_text(lesson.created_at),
    }


def get_lesson(
    session: Session, *, organisation_id: str, lesson_id: str
) -> dict[str, object]:
    lesson = _lesson(session, organisation_id, lesson_id)
    versions = _versions(session, lesson)
    active = next((row for row in versions if row.status == "active"), None)
    return {
        **_lesson_identity(lesson),
        "activeVersion": None if active is None else active.version,
        "versions": _version_details(session, organisation_id, versions),
    }


def get_lesson_version(
    session: Session, *, organisation_id: str, lesson_id: str, version: int
) -> dict[str, object]:
    lesson = _lesson(session, organisation_id, lesson_id)
    row = session.scalars(
        select(LessonVersion).where(
            LessonVersion.organisation_id == organisation_id,
            LessonVersion.lesson_id == lesson.id,
            LessonVersion.version == version,
        )
    ).one_or_none()
    if row is None:
        raise LessonError(404, "LESSON_NOT_FOUND")
    return {
        "schemaVersion": "lesson-version-detail-v1",
        **_lesson_identity(lesson),
        "version": _version_details(session, organisation_id, [row])[0],
    }


def list_lessons(
    session: Session, *, organisation_id: str, project_id: str | None
) -> dict[str, object]:
    query = select(Lesson).where(Lesson.organisation_id == organisation_id)
    if project_id is not None:
        query = query.where(
            (Lesson.project_id.is_(None)) | (Lesson.project_id == project_id)
        )
    lessons = session.scalars(query.order_by(Lesson.key).limit(LIST_LIMIT + 1)).all()
    items = []
    for lesson in lessons[:LIST_LIMIT]:
        versions = _versions(session, lesson)
        active = next((row for row in versions if row.status == "active"), None)
        latest = versions[-1]
        items.append(
            {
                "lessonId": lesson.id,
                "key": lesson.key,
                "scope": "organisation" if lesson.project_id is None else "project",
                "projectId": lesson.project_id,
                "title": (active or latest).title,
                "appliesTo": list((active or latest).applies_to),
                "activeVersion": None if active is None else active.version,
                "latestVersion": latest.version,
                "latestStatus": latest.status,
                "pendingReview": latest.status == "proposed",
            }
        )
    return {"items": items, "truncated": len(lessons) > LIST_LIMIT}


def search_lessons(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    project_id: str | None,
    tags: tuple[str, ...],
    limit: int,
    now: datetime,
    query: str | None = None,
    embedder: Embedder | None = None,
) -> dict[str, object]:
    """Retrieval: scope, then tag overlap plus (with a query) meaning, confidence, review time.

    Without a query the order is the deterministic tag order of L01. With one,
    the local embedder adds a similarity; a lesson without a matching tag must
    reach the query's ``meaning_bar``. An unreachable embedder falls back to tags.
    """
    if not 1 <= limit <= MAX_RESULTS:
        raise _invalid()
    query = None if query is None else " ".join(query.split())[:MAX_QUERY] or None
    if not tags and query is None:
        raise _invalid()
    if project_id is not None and not session.scalar(
        select(func.count())
        .select_from(Project)
        .where(Project.organisation_id == organisation_id, Project.id == project_id)
    ):
        raise LessonError(404, "LESSON_NOT_FOUND")
    scope: ColumnElement[bool] = Lesson.project_id.is_(None)
    if project_id is not None:
        scope = scope | (Lesson.project_id == project_id)
    rows = session.execute(
        select(Lesson, LessonVersion)
        .join(
            LessonVersion,
            (LessonVersion.organisation_id == Lesson.organisation_id)
            & (LessonVersion.lesson_id == Lesson.id),
        )
        .where(
            Lesson.organisation_id == organisation_id,
            LessonVersion.status == "active",
            scope,
        )
        .limit(5000)
    ).all()
    wanted = set(tags)
    semantic: str = "not_requested"
    model: str | None = None
    scores: dict[str, float] = {}
    if query is not None:
        semantic = "unavailable"
        if embedder is not None:
            try:
                model, scores = similarities(
                    session,
                    organisation_id=organisation_id,
                    embedder=embedder,
                    query=query,
                    version_ids=[version.id for _, version in rows],
                )
                semantic = "used"
            except SemanticUnavailable:
                scores = {}
    bar = meaning_bar(scores)
    candidates = []
    for lesson, version in rows:
        matched = sorted(wanted & set(version.applies_to))
        similarity = scores.get(version.id)
        if matched or (similarity is not None and similarity >= bar):
            _verify(version)
            candidates.append((lesson, version, matched, similarity))
    candidates.sort(
        key=lambda item: (
            -(len(item[2]) + SEMANTIC_WEIGHT * (item[3] or 0.0)),
            _CONFIDENCE_RANK[item[1].confidence],
            # Project lessons are more specific than organisation lessons.
            item[0].project_id is None,
            -cast(datetime, item[1].reviewed_at).timestamp(),
            item[0].key,
        )
    )
    selected = candidates[:limit]
    keys = {lesson.key for lesson, _, _, _ in selected}
    retrieval = LessonRetrieval(
        id=new_id(),
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        project_id=project_id,
        tags=list(tags),
        # Query text is never stored; its digest makes the retrieval comparable.
        query_digest=digest(
            {"projectId": project_id, "tags": list(tags), "limit": limit}
            if query is None
            else {
                "projectId": project_id,
                "tags": list(tags),
                "limit": limit,
                "query": hashlib.sha256(query.encode()).hexdigest(),
            }
        ),
        retrieved_at=now,
    )
    session.add(retrieval)
    session.flush()
    lessons = []
    for rank, (lesson, version, matched, similarity) in enumerate(selected, start=1):
        session.add(
            LessonUse(
                organisation_id=organisation_id,
                retrieval_id=retrieval.id,
                lesson_version_id=version.id,
                rank=rank,
            )
        )
        declared = set(version.contradicts)
        conflicts = sorted(
            (declared & keys)
            | {
                other.key
                for other, other_version, _, _ in selected
                if lesson.key in other_version.contradicts
            }
        )
        lessons.append(
            {
                "key": lesson.key,
                "version": version.version,
                "title": version.title,
                "scope": "organisation" if lesson.project_id is None else "project",
                "appliesTo": list(version.applies_to),
                "matchedTags": matched,
                "matchedBy": (["tags"] if matched else [])
                + (["meaning"] if similarity is not None and similarity >= bar else []),
                "similarity": None if similarity is None else round(similarity, 4),
                "instruction": version.instruction,
                "exceptions": list(version.exceptions),
                "evidenceCount": len(version.evidence),
                "confidence": version.confidence,
                "conflictsWith": conflicts,
            }
        )
    session.flush()
    return {
        "schemaVersion": CONTEXT_SCHEMA,
        "category": "recommended_lesson",
        "notice": NOTICE,
        "retrievalId": retrieval.id,
        "semantic": {"status": semantic, "model": model},
        "lessons": lessons,
        "truncated": len(candidates) > limit,
    }
