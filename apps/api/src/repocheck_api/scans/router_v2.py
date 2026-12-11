from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from repocheck_api.evidence import EvidenceError
from repocheck_api.identity.auth import Actor
from repocheck_api.scans import ScanError
from repocheck_api.scans.multipart import MultipartRequestError, parse_scan_multipart
from repocheck_api.scans.router import (
    ScanApiError,
    ScanIngestResponse,
    _idempotency_key,
    _request_id,
    _resolve_store,
    scan_actor,
)
from repocheck_api.scans.schemas import MAX_REPORT_BYTES
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2Error, parse_envelope_v2

router = APIRouter(prefix="/api/v2/scans", tags=["scans-v2"])


def _require_v2_ingest_permission(actor: Actor, request_id: str) -> None:
    if actor.actor_type == "service" and "scans:ingest" in actor.scopes:
        return
    raise ScanApiError(
        "SCAN_INGEST_FORBIDDEN",
        "The actor may not ingest scans.",
        status.HTTP_403_FORBIDDEN,
        request_id,
    )


def _ingest_v2(
    request: Request,
    actor: Actor,
    envelope: Any,
    report: Any,
    idempotency_key: str,
    request_id: str,
) -> Any:
    from repocheck_api.scans.service_v2 import ingest_scan_v2

    with request.app.state.session_factory() as session:
        return ingest_scan_v2(
            session,
            actor,
            envelope,
            report,
            idempotency_key=idempotency_key,
            request_id=request_id,
            max_bytes=min(
                request.app.state.settings.evidence_max_bytes,
                MAX_REPORT_BYTES,
            ),
            secret_hmac_key_hex=request.app.state.settings.scan_secret_hmac_key_hex,
            secret_hmac_key_id=request.app.state.settings.scan_secret_hmac_key_id,
            store_factory=lambda: _resolve_store(request.app),
        )


@router.post(
    "/ingest",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanIngestResponse,
    responses={
        200: {
            "model": ScanIngestResponse,
            "description": "Exact idempotent replay or run execution reuse.",
        },
        400: {"description": "Invalid or incomplete multipart request."},
        401: {"description": "Authentication required."},
        403: {"description": "Ingest permission denied."},
        409: {"description": "Idempotency or run execution conflict."},
        413: {"description": "Upload exceeds a byte limit."},
        415: {"description": "Unsupported multipart request media type."},
        422: {"description": "Invalid v2 metadata, run, receipt, or report."},
        503: {"description": "Storage or persistence unavailable."},
    },
    openapi_extra={
        "parameters": [
            {
                "name": "Idempotency-Key",
                "in": "header",
                "required": True,
                "schema": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "pattern": "^[\\x20-\\x7e]{1,200}$",
                },
                "description": "Printable ASCII key scoped to the caller and organization.",
            }
        ],
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["metadata", "report"],
                        "properties": {
                            "metadata": {
                                "type": "string",
                                "description": "UTF-8 JSON ingest envelope v2.",
                            },
                            "report": {"type": "string", "format": "binary"},
                        },
                    },
                    "encoding": {
                        "metadata": {"contentType": "application/json; charset=utf-8"},
                        "report": {"contentType": "application/octet-stream"},
                    },
                }
            },
        },
    },
)
async def ingest_scan_request_v2(
    request: Request,
    actor: Annotated[Actor, Depends(scan_actor)],
) -> JSONResponse:
    request_id = _request_id(request)
    _require_v2_ingest_permission(actor, request_id)
    idempotency_key = _idempotency_key(request, request_id)
    max_report_bytes = min(
        request.app.state.settings.evidence_max_bytes,
        MAX_REPORT_BYTES,
    )
    parsed = None
    try:
        try:
            parsed = await parse_scan_multipart(
                request,
                max_report_bytes=max_report_bytes,
            )
        except MultipartRequestError as exc:
            raise ScanApiError(
                exc.code,
                exc.message,
                exc.status_code,
                request_id,
            ) from None

        try:
            envelope = parse_envelope_v2(parsed.metadata)
        except IngestEnvelopeV2Error as exc:
            raise ScanApiError(
                exc.code,
                exc.message,
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                request_id,
            ) from None

        await parsed.report.seek(0)
        try:
            result = await run_in_threadpool(
                _ingest_v2,
                request,
                actor,
                envelope,
                parsed.report.file,
                idempotency_key,
                request_id,
            )
        except (EvidenceError, ScanError) as exc:
            raise ScanApiError(
                exc.code,
                exc.message,
                exc.status_code,
                request_id,
            ) from None
        except Exception:
            raise ScanApiError(
                "SCAN_INGEST_FAILED",
                "The scan request could not be completed.",
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                request_id,
            ) from None

        response = ScanIngestResponse(
            scanId=result.scan.id,
            state=result.scan.status,
            reportDigest=result.scan.report_digest,
            deduplicated=result.deduplicated,
        )
        response_status = (
            status.HTTP_200_OK if result.deduplicated else status.HTTP_201_CREATED
        )
        return JSONResponse(
            status_code=response_status,
            content=response.model_dump(mode="json", by_alias=True),
            headers={"X-Request-ID": request_id},
        )
    finally:
        if parsed is not None:
            await parsed.close()


__all__ = ["router"]
