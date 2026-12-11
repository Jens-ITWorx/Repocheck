"""Semantic lesson search with a local embedder (L02).

The embedder runs inside the deployment (``services/embedder``); lesson text
and queries never leave it. Vectors are derived data: computed from a lesson
version's immutable content, stored per model, and recomputed when the model
or the content changes. Query text is never stored, only its digest.

Retrieval stays a recommendation and stays explainable: every lesson says
whether it matched by tags, by meaning, or both, with its similarity. When the
embedder is unreachable or switched off, search falls back to the
deterministic tag retrieval of L01 and says so.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Protocol, cast

import httpx
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from repocheck_api.models import Lesson, LessonEmbedding, LessonVersion

REQUEST_SCHEMA = "embed-request-v1"
RESPONSE_SCHEMA = "embed-response-v1"
BATCH = 16
MAX_TEXT = 4000
MAX_QUERY = 500
# bge-small similarities sit high even for unrelated text, so no absolute bar
# separates relevant from unrelated. A lesson that matched no tag is offered on
# meaning alone only when it clears the floor and is close to the best match
# (calibrated on security lesson/query pairs; see docs/security-lessons.md).
MIN_SIMILARITY = 0.60
RELATIVE_MARGIN = 0.05


def meaning_bar(scores: dict[str, float]) -> float:
    """The similarity a lesson needs to match on meaning for this query."""
    best = max(scores.values(), default=1.0)
    return max(MIN_SIMILARITY, best - RELATIVE_MARGIN)


TIMEOUT_SECONDS = 10.0


class SemanticUnavailable(Exception):
    """The embedder could not give a verified answer; callers fall back."""


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> tuple[str, list[list[float]]]: ...


class HttpEmbedder:
    def __init__(self, url: str, token: str | None = None) -> None:
        self.url = url.rstrip("/") + "/v1/embed"
        self.token = token

    def embed(self, texts: list[str]) -> tuple[str, list[list[float]]]:
        headers = {"content-type": "application/json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        try:
            response = httpx.post(
                self.url,
                json={"schemaVersion": REQUEST_SCHEMA, "texts": texts},
                headers=headers,
                timeout=TIMEOUT_SECONDS,
                follow_redirects=False,
            )
            payload = response.json() if response.status_code == 200 else None
        except httpx.HTTPError, ValueError:
            raise SemanticUnavailable() from None
        return validate_response(payload, len(texts))


def validate_response(payload: object, expected: int) -> tuple[str, list[list[float]]]:
    if not isinstance(payload, dict) or payload.get("schemaVersion") != RESPONSE_SCHEMA:
        raise SemanticUnavailable()
    model, dimensions, vectors = (
        payload.get("model"),
        payload.get("dimensions"),
        payload.get("vectors"),
    )
    if (
        type(model) is not str
        or not 1 <= len(model) <= 80
        or type(dimensions) is not int
        or not 1 <= dimensions <= 4096
        or not isinstance(vectors, list)
        or len(vectors) != expected
    ):
        raise SemanticUnavailable()
    checked: list[list[float]] = []
    for vector in vectors:
        if (
            not isinstance(vector, list)
            or len(vector) != dimensions
            or not all(
                type(value) in (int, float) and math.isfinite(value) for value in vector
            )
        ):
            raise SemanticUnavailable()
        checked.append([float(value) for value in vector])
    return model, checked


def embedder_from_settings(settings: object) -> Embedder | None:
    if not getattr(settings, "semantic_search_enabled", False):
        return None
    url = getattr(settings, "embedder_url", None)
    if not url:
        return None
    secret = getattr(settings, "embedder_token", None)
    return HttpEmbedder(url, None if secret is None else secret.get_secret_value())


def version_text(version: LessonVersion) -> str:
    tags = ", ".join(version.applies_to)
    return f"{version.title}\n{version.problem}\n{version.instruction}\nApplies to: {tags}"[
        :MAX_TEXT
    ]


def cosine(left: list[float], right: list[float]) -> float:
    dot = sum(a * b for a, b in zip(left, right, strict=True))
    norm = math.sqrt(sum(a * a for a in left)) * math.sqrt(sum(b * b for b in right))
    return 0.0 if norm == 0 else dot / norm


def _has_vector_column(session: Session) -> bool:
    if session.get_bind().dialect.name != "postgresql":
        return False
    return bool(
        session.execute(
            text(
                "SELECT 1 FROM information_schema.columns WHERE table_name = "
                "'lesson_embeddings' AND column_name = 'embedding_v'"
            )
        ).first()
    )


def refresh_embeddings(
    session: Session,
    *,
    organisation_id: str,
    embedder: Embedder,
    now: datetime,
    limit: int = 200,
) -> dict[str, int]:
    """Embed active versions whose vector is missing or from other content/model."""
    rows = (
        session.execute(
            select(LessonVersion)
            .join(
                Lesson,
                (Lesson.organisation_id == LessonVersion.organisation_id)
                & (Lesson.id == LessonVersion.lesson_id),
            )
            .where(
                LessonVersion.organisation_id == organisation_id,
                LessonVersion.status == "active",
            )
            .order_by(LessonVersion.id)
            .limit(5000)
        )
        .scalars()
        .all()
    )
    if not rows:
        return {"embedded": 0, "current": 0}
    probe_model, _ = embedder.embed(["model probe"])
    existing = {
        (version_id, digest)
        for version_id, digest in session.execute(
            select(
                LessonEmbedding.lesson_version_id, LessonEmbedding.content_digest
            ).where(
                LessonEmbedding.organisation_id == organisation_id,
                LessonEmbedding.model == probe_model,
            )
        ).tuples()
    }
    stale = [row for row in rows if (row.id, row.content_digest) not in existing][
        :limit
    ]
    vector_column = _has_vector_column(session)
    for start in range(0, len(stale), BATCH):
        batch = stale[start : start + BATCH]
        model, vectors = embedder.embed([version_text(row) for row in batch])
        if model != probe_model:
            raise SemanticUnavailable()
        for row, vector in zip(batch, vectors, strict=True):
            session.execute(
                delete(LessonEmbedding).where(
                    LessonEmbedding.organisation_id == organisation_id,
                    LessonEmbedding.lesson_version_id == row.id,
                    LessonEmbedding.model == model,
                )
            )
            session.add(
                LessonEmbedding(
                    organisation_id=organisation_id,
                    lesson_version_id=row.id,
                    model=model,
                    dimensions=len(vector),
                    content_digest=row.content_digest,
                    embedding=vector,
                    created_at=now,
                )
            )
            session.flush()
            if vector_column and len(vector) == 384:
                session.execute(
                    text(
                        "UPDATE lesson_embeddings SET embedding_v = CAST(:vector AS vector) "
                        "WHERE organisation_id = :org AND lesson_version_id = :version AND model = :model"
                    ),
                    {
                        "vector": "[" + ",".join(repr(value) for value in vector) + "]",
                        "org": organisation_id,
                        "version": row.id,
                        "model": model,
                    },
                )
    return {"embedded": len(stale), "current": len(rows) - len(stale)}


def similarities(
    session: Session,
    *,
    organisation_id: str,
    embedder: Embedder,
    query: str,
    version_ids: list[str],
) -> tuple[str, dict[str, float]]:
    """Cosine similarity of the query to each version that has a current vector."""
    model, [vector] = embedder.embed([query[:MAX_QUERY]])
    if not version_ids:
        return model, {}
    if _has_vector_column(session) and len(vector) == 384:
        rows = session.execute(
            text(
                "SELECT lesson_version_id, 1 - (embedding_v <=> CAST(:vector AS vector)) "
                "FROM lesson_embeddings WHERE organisation_id = :org AND model = :model "
                "AND embedding_v IS NOT NULL AND lesson_version_id = ANY(:ids)"
            ),
            {
                "vector": "[" + ",".join(repr(value) for value in vector) + "]",
                "org": organisation_id,
                "model": model,
                "ids": version_ids,
            },
        ).tuples()
        return model, {str(key): float(value) for key, value in rows}
    scores: dict[str, float] = {}
    for version_id, stored in session.execute(
        select(LessonEmbedding.lesson_version_id, LessonEmbedding.embedding).where(
            LessonEmbedding.organisation_id == organisation_id,
            LessonEmbedding.model == model,
            LessonEmbedding.lesson_version_id.in_(version_ids),
        )
    ).tuples():
        candidate = cast(list[float], stored)
        if len(candidate) == len(vector):
            scores[version_id] = cosine(candidate, vector)
    return model, scores
