"""Curated lessons: authoring, review, deprecation and retrieval (L01)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal, cast

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.learning.service import LessonContent

router = APIRouter(tags=["lessons"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 32 * 1024
_PATH = re.compile(
    r"/api/v1/(?:lessons(?:/[^/]+){0,2}|lesson-candidates(?:/[^/]+){0,2})\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class LessonApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "LESSON_AUTHENTICATION_REQUIRED": "Authentication required.",
    "LESSON_ACCESS_DENIED": "Lesson access is not permitted.",
    "LESSON_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "LESSON_INVALID_REQUEST": "The lesson request is invalid.",
    "LESSON_KEY_EXISTS": "A lesson with this key already exists.",
    "LESSON_EVIDENCE_INVALID": "Evidence must reference findings, remediations, scans or policy decisions of this organisation.",
    "LESSON_CONTRADICTION_INVALID": "Contradicted lessons must be other existing lessons.",
    "LESSON_EVIDENCE_REQUIRED": "A lesson needs evidence before it can become active.",
    "LESSON_SELF_REVIEW": "The author cannot review their own lesson version.",
    "LESSON_REVIEW_PENDING": "This lesson already has a version waiting for review.",
    "LESSON_VERSION_CONFLICT": "The lesson changed; reload and try again.",
    "LESSON_NOT_PROPOSED": "Only a proposed version can be reviewed.",
    "LESSON_NOT_ACTIVE": "Only an active lesson can be deprecated.",
    "LESSON_RETRIEVAL_PAUSED": "Lesson retrieval is temporarily paused.",
    "LESSON_NOT_FOUND": "The requested resource was not found.",
    "LESSON_INTEGRITY_ERROR": "Lesson data could not be verified.",
    "LESSON_INTERNAL_ERROR": "The lesson request could not be completed.",
    "LESSON_METHOD_NOT_ALLOWED": "The lesson endpoint does not support this method.",
    "CANDIDATE_NOT_OPEN": "This candidate was already promoted, dismissed or replaced.",
    "CANDIDATES_PAUSED": "Candidate generation is temporarily paused.",
    "FEEDBACK_NOT_RECEIVED": "Feedback is only accepted for lessons this identity received in that retrieval.",
    "FEEDBACK_ALREADY_GIVEN": "Feedback for this lesson version was already given.",
}

_MAX_LESSON_VERSION = 2_147_483_647


def is_lesson_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "lesson_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.lesson_request_id = request_id
    return str(request_id)


def lesson_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, LessonApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "LESSON_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "LESSON_NOT_FOUND"
            if status_code == 404
            else "LESSON_INVALID_REQUEST"
        )
    else:
        code, status_code = "LESSON_INTERNAL_ERROR", 500
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": _MESSAGES[code],
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceRef(_Dto):
    kind: Literal["finding", "remediation", "policy_evaluation", "scan"]
    id: str = Field(min_length=36, max_length=36)


class LessonContentBody(_Dto):
    title: str = Field(min_length=1, max_length=120)
    problem: str = Field(min_length=1, max_length=2000)
    instruction: str = Field(min_length=1, max_length=1000)
    appliesTo: list[str] = Field(min_length=1, max_length=20)
    exceptions: list[str] = Field(default_factory=list, max_length=5)
    evidence: list[EvidenceRef] = Field(default_factory=list, max_length=20)
    contradicts: list[str] = Field(default_factory=list, max_length=10)
    confidence: Literal["low", "medium", "high"]


class LessonCreateBody(_Dto):
    schemaVersion: Literal["lesson-create-v1"]
    key: str = Field(min_length=3, max_length=64)
    projectId: str | None = Field(default=None, min_length=36, max_length=36)
    content: LessonContentBody


class LessonVersionBody(_Dto):
    schemaVersion: Literal["lesson-version-v1"]
    expectedVersion: int = Field(strict=True, ge=1)
    content: LessonContentBody


class LessonReviewBody(_Dto):
    schemaVersion: Literal["lesson-review-v1"]
    version: int = Field(strict=True, ge=1)
    decision: Literal["approve", "reject"]


class LessonDeprecateBody(_Dto):
    schemaVersion: Literal["lesson-deprecate-v1"]
    reason: Literal[
        "practice_changed", "incorrect", "temporary_workaround", "superseded_by_policy"
    ]


class LessonSearchBody(_Dto):
    schemaVersion: Literal["lesson-search-v1"]
    projectId: str | None = Field(default=None, min_length=36, max_length=36)
    tags: list[str] = Field(default_factory=list, max_length=20)
    # Free text matched by meaning with the local embedder (L02); never stored.
    query: str | None = Field(default=None, min_length=1, max_length=500)
    limit: int = Field(default=5, strict=True, ge=1, le=10)


def lesson_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise LessonApiError(401, "LESSON_AUTHENTICATION_REQUIRED") from None
        raise LessonApiError(403, "LESSON_ACCESS_DENIED") from None
    except Exception:
        raise LessonApiError(503, "LESSON_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "lessons:read" in actor.scopes
    ):
        raise LessonApiError(403, "LESSON_ACCESS_DENIED")


def _uuid(value: str | None) -> str | None:
    if value is not None and not _UUID.fullmatch(value):
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    return value


def _version_number(value: str | None) -> int | None:
    if value is None:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value) or int(value) > _MAX_LESSON_VERSION:
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    return int(value)


def _query(request: Request, allowed: frozenset[str]) -> dict[str, str]:
    items = request.query_params.multi_items()
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys) or not set(keys) <= allowed:
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    return dict(items)


def _run(
    request: Request, operation: Callable[[Session], dict[str, object]]
) -> dict[str, object]:
    from repocheck_api.learning.service import LessonError

    try:
        with request.app.state.session_factory() as session, session.begin():
            return operation(session)
    except LessonError as exc:
        raise LessonApiError(exc.status_code, exc.code) from None


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise LessonApiError(400, "LESSON_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise LessonApiError(400, "LESSON_INVALID_REQUEST") from None


def _content(body: LessonContentBody) -> LessonContent:
    from repocheck_api.learning.service import LessonError, build_content

    try:
        return build_content(
            title=body.title,
            problem=body.problem,
            instruction=body.instruction,
            applies_to=body.appliesTo,
            exceptions=body.exceptions,
            evidence=[(item.kind, item.id) for item in body.evidence],
            contradicts=body.contradicts,
            confidence=body.confidence,
        )
    except LessonError as exc:
        raise LessonApiError(exc.status_code, exc.code) from None


def _headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


@router.get("/api/v1/lessons")
def lessons(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _require_read(actor)
    project = _uuid(_query(request, frozenset({"projectId"})).get("projectId"))
    from repocheck_api.learning.service import list_lessons

    _headers(request, response)
    return _run(
        request,
        lambda session: list_lessons(
            session, organisation_id=actor.organisation_id, project_id=project
        ),
    )


@router.get("/api/v1/lessons/catalogue")
def lesson_catalogue(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"scope", "projectId", "limit", "cursor"}))
    project = _uuid(values.get("projectId"))
    raw_limit = values.get("limit", "25")
    if (
        not re.fullmatch(r"[1-9][0-9]{0,2}", raw_limit)
        or not 1 <= int(raw_limit) <= 100
    ):
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    from repocheck_api.learning.catalogue import list_catalogue

    _headers(request, response)
    return _run(
        request,
        lambda session: list_catalogue(
            session,
            organisation_id=actor.organisation_id,
            scope=values.get("scope", "all"),
            project_id=project,
            limit=int(raw_limit),
            cursor=values.get("cursor"),
        ),
    )


@router.post("/api/v1/lessons/search")
async def search(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _require_read(actor)
    if not request.app.state.settings.lesson_retrieval_enabled:
        raise LessonApiError(503, "LESSON_RETRIEVAL_PAUSED")
    _query(request, frozenset())
    body = await _body(request, LessonSearchBody)
    from repocheck_api.learning.semantic import embedder_from_settings
    from repocheck_api.learning.service import (
        LessonError,
        normalise_tags,
        search_lessons,
    )

    if not body.tags and body.query is None:
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")

    try:
        tags = normalise_tags(body.tags, 20) if body.tags else ()
    except LessonError as exc:
        raise LessonApiError(exc.status_code, exc.code) from None
    project = _uuid(body.projectId)
    _headers(request, response)
    return _run(
        request,
        lambda session: search_lessons(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            project_id=project,
            tags=tags,
            limit=body.limit,
            query=body.query,
            embedder=embedder_from_settings(request.app.state.settings),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lessons", status_code=201)
async def create(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _query(request, frozenset())
    body = await _body(request, LessonCreateBody)
    content = _content(body.content)
    project = _uuid(body.projectId)
    from repocheck_api.learning.service import create_lesson

    _headers(request, response)
    return _run(
        request,
        lambda session: create_lesson(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            key=body.key,
            project_id=project,
            content=content,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.get(
    "/api/v1/lessons/{lesson_id}",
    openapi_extra={
        "parameters": [
            {
                "name": "version",
                "in": "query",
                "required": False,
                "description": "Read one exact retained lesson version.",
                "schema": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_LESSON_VERSION,
                },
            }
        ]
    },
)
def lesson(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _require_read(actor)
    version = _version_number(_query(request, frozenset({"version"})).get("version"))
    selected = _uuid(lesson_id)
    from repocheck_api.learning.service import get_lesson, get_lesson_version

    _headers(request, response)
    if version is not None:
        return _run(
            request,
            lambda session: get_lesson_version(
                session,
                organisation_id=actor.organisation_id,
                lesson_id=str(selected),
                version=version,
            ),
        )
    return _run(
        request,
        lambda session: get_lesson(
            session, organisation_id=actor.organisation_id, lesson_id=str(selected)
        ),
    )


@router.get(
    "/api/v1/lessons/{lesson_id}/outcomes",
    openapi_extra={
        "parameters": [
            {
                "name": "version",
                "in": "query",
                "description": "List the tasks attributed to this retained version.",
                "schema": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_LESSON_VERSION,
                },
            },
            {
                "name": "before",
                "in": "query",
                "description": "Continuation from the last task on a version page. Requires version.",
                "schema": {"type": "string", "format": "uuid"},
            },
        ]
    },
)
def outcomes(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _require_read(actor)
    params = _query(request, frozenset({"version", "before"}))
    version = _version_number(params.get("version"))
    before = _uuid(params.get("before"))
    if before is not None and version is None:
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    selected = _uuid(lesson_id)
    from repocheck_api.learning.outcomes import lesson_outcomes, lesson_version_tasks

    _headers(request, response)
    if version is not None:
        return _run(
            request,
            lambda session: lesson_version_tasks(
                session,
                organisation_id=actor.organisation_id,
                lesson_id=str(selected),
                version=version,
                before=before,
            ),
        )
    return _run(
        request,
        lambda session: lesson_outcomes(
            session,
            organisation_id=actor.organisation_id,
            lesson_id=str(selected),
            now=datetime.now(UTC),
        ),
    )


@router.get("/api/v1/lessons/{lesson_id}/convergence")
def convergence(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(lesson_id)
    from repocheck_api.learning.outcomes import convergence_scene

    _headers(request, response)
    return _run(
        request,
        lambda session: convergence_scene(
            session,
            organisation_id=actor.organisation_id,
            lesson_id=str(selected),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lessons/{lesson_id}/versions", status_code=201)
async def new_version(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _query(request, frozenset())
    selected = str(_uuid(lesson_id))
    body = await _body(request, LessonVersionBody)
    content = _content(body.content)
    from repocheck_api.learning.service import propose_version

    _headers(request, response)
    return _run(
        request,
        lambda session: propose_version(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            lesson_id=selected,
            expected_version=body.expectedVersion,
            content=content,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lessons/{lesson_id}/review")
async def review(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _query(request, frozenset())
    selected = str(_uuid(lesson_id))
    body = await _body(request, LessonReviewBody)
    from repocheck_api.learning.service import review_version

    _headers(request, response)
    return _run(
        request,
        lambda session: review_version(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            lesson_id=selected,
            version=body.version,
            approve=body.decision == "approve",
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lessons/{lesson_id}/deprecate")
async def deprecate(
    lesson_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _query(request, frozenset())
    selected = str(_uuid(lesson_id))
    body = await _body(request, LessonDeprecateBody)
    from repocheck_api.learning.service import deprecate_lesson

    _headers(request, response)
    return _run(
        request,
        lambda session: deprecate_lesson(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            lesson_id=selected,
            reason=body.reason,
            request_id=_request_id(request),
            now=datetime.now(UTC),
        ),
    )


class CandidateGenerateBody(_Dto):
    schemaVersion: Literal["lesson-candidate-generate-v1"]


class CandidatePromoteBody(_Dto):
    schemaVersion: Literal["lesson-candidate-promote-v1"]
    key: str = Field(min_length=3, max_length=64)
    appliesTo: list[str] = Field(min_length=1, max_length=20)
    projectId: str | None = Field(default=None, min_length=36, max_length=36)
    title: str | None = Field(default=None, min_length=1, max_length=120)
    instruction: str | None = Field(default=None, min_length=1, max_length=1000)


class CandidateDismissBody(_Dto):
    schemaVersion: Literal["lesson-candidate-dismiss-v1"]
    reason: Literal[
        "false_positive",
        "not_generalisable",
        "temporary_workaround",
        "duplicate",
        "contradicts_policy",
    ]


class LessonFeedbackBody(_Dto):
    schemaVersion: Literal["lesson-feedback-v1"]
    key: str = Field(min_length=3, max_length=64)
    version: int = Field(strict=True, ge=1)
    kind: Literal["relevant", "irrelevant", "ambiguous", "conflict", "false_positive"]
    retrievalId: str | None = Field(default=None, min_length=36, max_length=36)


def _curator(actor: Actor) -> None:
    from repocheck_api.learning.service import LESSON_ROLES

    if actor.actor_type != "user" or actor.role not in LESSON_ROLES:
        raise LessonApiError(403, "LESSON_ACCESS_DENIED")


@router.get("/api/v1/lesson-candidates")
def candidates(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _require_read(actor)
    status = _query(request, frozenset({"status"})).get("status")
    if status is not None and status not in (
        "open",
        "promoted",
        "dismissed",
        "superseded",
    ):
        raise LessonApiError(400, "LESSON_INVALID_REQUEST")
    from repocheck_api.learning.candidates import list_candidates

    _headers(request, response)
    return _run(
        request,
        lambda session: list_candidates(
            session, organisation_id=actor.organisation_id, status=status
        ),
    )


@router.post("/api/v1/lesson-candidates/generate")
async def generate(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _curator(actor)
    if not request.app.state.settings.lesson_candidates_enabled:
        raise LessonApiError(503, "CANDIDATES_PAUSED")
    _query(request, frozenset())
    await _body(request, CandidateGenerateBody)
    from repocheck_api.learning.candidates import generate_candidates

    _headers(request, response)
    return _run(
        request,
        lambda session: cast(
            dict[str, object],
            generate_candidates(
                session, organisation_id=actor.organisation_id, now=datetime.now(UTC)
            ),
        ),
    )


@router.post("/api/v1/lesson-candidates/{candidate_id}/promote", status_code=201)
async def promote(
    candidate_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _curator(actor)
    _query(request, frozenset())
    selected = str(_uuid(candidate_id))
    body = await _body(request, CandidatePromoteBody)
    project = _uuid(body.projectId)
    from repocheck_api.learning.candidates import promote_candidate

    _headers(request, response)
    return _run(
        request,
        lambda session: promote_candidate(
            session,
            actor=actor,
            candidate_id=selected,
            key=body.key,
            applies_to=body.appliesTo,
            project_id=project,
            title=body.title,
            instruction=body.instruction,
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lesson-candidates/{candidate_id}/dismiss")
async def dismiss(
    candidate_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(lesson_actor),
) -> dict[str, object]:
    _curator(actor)
    _query(request, frozenset())
    selected = str(_uuid(candidate_id))
    body = await _body(request, CandidateDismissBody)
    from repocheck_api.learning.candidates import dismiss_candidate

    _headers(request, response)
    return _run(
        request,
        lambda session: dismiss_candidate(
            session,
            actor=actor,
            candidate_id=selected,
            reason=body.reason,
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/lessons/feedback", status_code=201)
async def feedback(
    request: Request, response: Response, actor: Actor = Depends(lesson_actor)
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    body = await _body(request, LessonFeedbackBody)
    retrieval = _uuid(body.retrievalId)
    from repocheck_api.learning.candidates import record_feedback

    _headers(request, response)
    return _run(
        request,
        lambda session: record_feedback(
            session,
            actor=actor,
            lesson_key=body.key,
            version=body.version,
            kind=body.kind,
            retrieval_id=retrieval,
            now=datetime.now(UTC),
        ),
    )


__all__ = ["LessonApiError", "is_lesson_path", "lesson_error_handler", "router"]
