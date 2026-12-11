"""One bounded upload purpose; no generic browser evidence ingestion."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from . import artifact_evidence as service
from .artifact_evidence_router import (
    BASE,
    _headers,
    _query,
    _request_id,
    _run,
    artifact_evidence_actor,
)
from .artifact_evidence_upload import upload_record

MAX_BODY_BYTES = 2 * 1024 * 1024 + 8192
router = APIRouter(tags=["artifact-evidence-upload"])


@router.post(BASE + "/uploads", status_code=201)
async def upload(
    request: Request, response: Response, actor=Depends(artifact_evidence_actor)
):
    _query(request, frozenset())
    if not request.app.state.settings.provenance_ingest_enabled:
        raise service.ArtifactEvidenceError(503, "ARTIFACT_EVIDENCE_INGEST_PAUSED")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise service._invalid()
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BODY_BYTES:
            raise service.ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
        data.extend(chunk)
    try:

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        body = json.loads(
            bytes(data).decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        service._depth(body)
        if (
            type(body) is not dict
            or set(body)
            != {"schemaVersion", "requestId", "provenanceId", "statementUTF8"}
            or body["schemaVersion"] != "artifact-evidence-upload-v1"
            or type(body["statementUTF8"]) is not str
            or any(
                type(body[key]) is not str or service.UUID.fullmatch(body[key]) is None
                for key in ("requestId", "provenanceId")
            )
        ):
            raise ValueError
    except ValueError, UnicodeError, RecursionError:
        raise service._invalid() from None
    from repocheck_api.scans.router import _resolve_store

    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session: upload_record(
            session,
            actor,
            body["provenanceId"],
            body["requestId"],
            body["statementUTF8"],
            lambda: _resolve_store(request.app),
            _request_id(request),
        ),
        write=True,
    )
