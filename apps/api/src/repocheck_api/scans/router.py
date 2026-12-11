from __future__ import annotations

import re
import threading
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from repocheck_api.evidence import EvidenceError
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.scans import ScanError
from repocheck_api.scans.multipart import MultipartRequestError, parse_scan_multipart
from repocheck_api.scans.schemas import (
    MAX_REPORT_BYTES,
    IngestEnvelopeError,
    parse_envelope,
)

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])

_INGEST_ROLES = frozenset(
    {"developer", "security_analyst", "project_owner", "administrator"}
)
_READ_ROLES = _INGEST_ROLES | {"viewer"}
_READ_SCOPES = frozenset({"scans:read", "evidence:read"})
_IDEMPOTENCY_KEY = re.compile(r"^[\x20-\x7e]{1,200}$")
_REQUEST_ID_STATE_KEY = "scan_request_id"


class ScanApiError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        status_code: int,
        request_id: str,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.request_id = request_id


class _StrictResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")


class ScanIngestResponse(_StrictResponse):
    scan_id: str = Field(alias="scanId")
    state: Literal["accepted", "processing", "completed", "failed"]
    report_digest: str = Field(alias="reportDigest")
    deduplicated: bool


class _ScanErrorBody(_StrictResponse):
    code: str
    message: str
    request_id: str = Field(alias="requestId")
    details: dict[str, object]


class _ScanErrorEnvelope(_StrictResponse):
    error: _ScanErrorBody


class ScanSourceResponse(_StrictResponse):
    kind: str
    scanner_version: str = Field(alias="scannerVersion")
    adapter_hint: str | None = Field(alias="adapterHint")
    report_format: str = Field(alias="reportFormat")
    report_digest: str = Field(alias="reportDigest")


class ScanTargetResponse(_StrictResponse):
    type: str
    identity: str


class ScanErrorResponse(_StrictResponse):
    stage: str | None
    code: str | None
    summary: str | None
    adapter_version: str | None = Field(alias="adapterVersion")


class RuntimeObservationResponse(_StrictResponse):
    collector_id: str = Field(alias="collectorId")
    snapshot_id: str = Field(alias="snapshotId")
    config_digest: str = Field(alias="configDigest")
    manifest_digest: str = Field(alias="manifestDigest")


class ScanMetadataResponse(_StrictResponse):
    scan_id: str = Field(alias="scanId")
    evidence_id: str = Field(alias="evidenceId")
    state: Literal["accepted", "processing", "completed", "failed"]
    stage: str | None
    created_at: str = Field(alias="createdAt")
    source_started_at: str | None = Field(alias="sourceStartedAt")
    source_completed_at: str | None = Field(alias="sourceCompletedAt")
    started_at: str | None = Field(alias="startedAt")
    completed_at: str | None = Field(alias="completedAt")
    source: ScanSourceResponse
    target: ScanTargetResponse
    scope_fingerprint: str = Field(alias="scopeFingerprint")
    scope_fingerprint_version: str = Field(alias="scopeFingerprintVersion")
    error: ScanErrorResponse
    runtime_observation: RuntimeObservationResponse | None = Field(
        default=None, alias="runtimeObservation"
    )
    runtime_job_id: str | None = Field(default=None, alias="runtimeJobId")


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, _REQUEST_ID_STATE_KEY, None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        setattr(request.state, _REQUEST_ID_STATE_KEY, request_id)
    return request_id


def _is_scan_path(path: str) -> bool:
    return path == "/api/v1/scans" or path.startswith("/api/v1/scans/")


def scan_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, ScanApiError):
        status_code = exc.status_code
        code = exc.code
        message = exc.message
        request_id = exc.request_id
    else:
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        code = "SCAN_INTERNAL_ERROR"
        message = "The scan request could not be completed."
        request_id = _request_id(request)
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id},
    )


async def scan_http_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    if not isinstance(exc, StarletteHTTPException):
        return scan_error_handler(request, exc)
    if not _is_scan_path(request.url.path):
        from fastapi.exception_handlers import http_exception_handler

        return await http_exception_handler(request, exc)

    code_by_status = {
        status.HTTP_401_UNAUTHORIZED: (
            "SCAN_AUTHENTICATION_REQUIRED",
            "Authentication required.",
        ),
        status.HTTP_403_FORBIDDEN: (
            "SCAN_ACCESS_DENIED",
            "Scan access is not permitted.",
        ),
        status.HTTP_404_NOT_FOUND: ("SCAN_NOT_FOUND", "The scan was not found."),
        status.HTTP_405_METHOD_NOT_ALLOWED: (
            "SCAN_METHOD_NOT_ALLOWED",
            "The scan endpoint does not support this method.",
        ),
    }
    code, message = code_by_status.get(
        exc.status_code,
        ("SCAN_REQUEST_REJECTED", "The scan request could not be completed."),
    )
    request_id = _request_id(request)
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id},
    )


async def scan_unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    if not _is_scan_path(request.url.path):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    return scan_error_handler(request, exc)


def scan_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        request_id = _request_id(request)
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise ScanApiError(
                "SCAN_AUTHENTICATION_REQUIRED",
                "Authentication required.",
                status.HTTP_401_UNAUTHORIZED,
                request_id,
            ) from None
        raise ScanApiError(
            "SCAN_ACCESS_DENIED",
            "Scan access is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        ) from None
    except Exception:  # noqa: BLE001 - do not expose identity backend errors
        raise ScanApiError(
            "SCAN_AUTHENTICATION_UNAVAILABLE",
            "Authentication could not be completed.",
            status.HTTP_503_SERVICE_UNAVAILABLE,
            _request_id(request),
        ) from None


def _require_ingest_permission(actor: Actor, request_id: str) -> None:
    if actor.actor_type == "user":
        allowed = actor.role in _INGEST_ROLES
    else:
        allowed = actor.actor_type == "service" and "scans:ingest" in actor.scopes
    if not allowed:
        raise ScanApiError(
            "SCAN_INGEST_FORBIDDEN",
            "Scan ingestion is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


def _require_read_permission(actor: Actor, request_id: str) -> bool:
    if actor.actor_type == "user" and actor.role in _READ_ROLES:
        return True
    if actor.actor_type == "service":
        if _READ_SCOPES.intersection(actor.scopes):
            return True
        if "scans:ingest" in actor.scopes:
            return False
    raise ScanApiError(
        "SCAN_READ_FORBIDDEN",
        "Scan metadata access is not permitted.",
        status.HTTP_403_FORBIDDEN,
        request_id,
    )


def _resolve_store(app: Any) -> Any:
    store = app.state.evidence_store
    if store is not None:
        return store
    lock: threading.Lock = app.state.evidence_store_lock
    with lock:
        store = app.state.evidence_store
        if store is None:
            from repocheck_api.evidence.storage import from_settings

            store = from_settings(app.state.settings)
            app.state.evidence_store = store
    return store


def _ingest(
    request: Request,
    actor: Actor,
    envelope: Any,
    report: Any,
    idempotency_key: str,
    request_id: str,
) -> Any:
    from repocheck_api.scans.service import ingest_scan

    store = _resolve_store(request.app)
    with request.app.state.session_factory() as session:
        return ingest_scan(
            session,
            store,
            actor,
            envelope,
            report,
            idempotency_key=idempotency_key,
            request_id=request_id,
            max_bytes=min(
                request.app.state.settings.evidence_max_bytes,
                MAX_REPORT_BYTES,
            ),
            secret_hmac_key_hex=(request.app.state.settings.scan_secret_hmac_key_hex),
            secret_hmac_key_id=request.app.state.settings.scan_secret_hmac_key_id,
        )


def _format_utc(value: datetime) -> str:
    normalized = (
        value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    )
    return normalized.isoformat().replace("+00:00", "Z")


def _format_optional_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _format_utc(value)


def _scan_metadata_response(
    scan: Any, origin: tuple[dict[str, str], str | None] | None = None
) -> ScanMetadataResponse:
    result = ScanMetadataResponse(
        scanId=scan.id,
        evidenceId=scan.evidence_id,
        state=scan.status,
        stage=scan.error_stage,
        createdAt=_format_utc(scan.created_at),
        sourceStartedAt=_format_optional_utc(scan.source_started_at),
        sourceCompletedAt=_format_optional_utc(scan.source_completed_at),
        startedAt=_format_optional_utc(scan.started_at),
        completedAt=_format_optional_utc(scan.completed_at),
        source=ScanSourceResponse(
            kind=scan.source_kind,
            scannerVersion=scan.scanner_version,
            adapterHint=scan.adapter_hint,
            reportFormat=scan.report_format,
            reportDigest=scan.report_digest,
        ),
        target=ScanTargetResponse(type=scan.target_type, identity=scan.target_identity),
        scopeFingerprint=scan.scope_fingerprint,
        scopeFingerprintVersion=scan.scope_fingerprint_version,
        error=ScanErrorResponse(
            stage=scan.error_stage,
            code=scan.error_code,
            summary=scan.safe_error_summary,
            adapterVersion=scan.adapter_version,
        ),
    )
    if origin is not None:
        observation, job_id = origin
        result.runtime_observation = RuntimeObservationResponse.model_validate(
            observation
        )
        if job_id is not None:
            result.runtime_job_id = job_id
    return result


def _idempotency_key(request: Request, request_id: str) -> str:
    values = [
        value
        for name, value in request.scope.get("headers", [])
        if name.lower() == b"idempotency-key"
    ]
    if len(values) != 1:
        raise ScanApiError(
            "SCAN_INVALID_IDEMPOTENCY_KEY",
            "A valid Idempotency-Key header is required.",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            request_id,
        )
    try:
        key = values[0].decode("ascii", errors="strict")
    except UnicodeDecodeError:
        key = ""
    if not _IDEMPOTENCY_KEY.fullmatch(key):
        raise ScanApiError(
            "SCAN_INVALID_IDEMPOTENCY_KEY",
            "A valid Idempotency-Key header is required.",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            request_id,
        )
    return key


@router.post(
    "/ingest",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanIngestResponse,
    responses={
        200: {
            "model": ScanIngestResponse,
            "description": "Idempotent replay or execution reuse.",
        },
        400: {"model": _ScanErrorEnvelope, "description": "Invalid multipart request."},
        401: {"model": _ScanErrorEnvelope, "description": "Authentication required."},
        403: {"model": _ScanErrorEnvelope, "description": "Ingest permission denied."},
        409: {
            "model": _ScanErrorEnvelope,
            "description": "Idempotency or execution conflict.",
        },
        413: {
            "model": _ScanErrorEnvelope,
            "description": "Upload exceeds a byte limit.",
        },
        415: {
            "model": _ScanErrorEnvelope,
            "description": "Unsupported request media type.",
        },
        422: {
            "model": _ScanErrorEnvelope,
            "description": "Invalid metadata or report.",
        },
        503: {
            "model": _ScanErrorEnvelope,
            "description": "Evidence storage or persistence unavailable.",
        },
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
                                "description": "UTF-8 JSON ingest envelope v1.",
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
async def ingest_scan_request(
    request: Request,
    actor: Annotated[Actor, Depends(scan_actor)],
) -> JSONResponse:
    request_id = _request_id(request)
    _require_ingest_permission(actor, request_id)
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
                exc.code, exc.message, exc.status_code, request_id
            ) from None

        try:
            envelope = parse_envelope(parsed.metadata)
        except IngestEnvelopeError as exc:
            raise ScanApiError(
                exc.code,
                exc.message,
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                request_id,
            ) from None

        await parsed.report.seek(0)
        try:
            result = await run_in_threadpool(
                _ingest,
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


@router.get(
    "/{scan_id}", response_model=ScanMetadataResponse, response_model_exclude_unset=True
)
def scan_metadata(
    scan_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(scan_actor)],
    response: Response,
) -> ScanMetadataResponse:
    request_id = _request_id(request)
    response.headers["X-Request-ID"] = request_id
    may_read_any = _require_read_permission(actor, request_id)

    try:
        from repocheck_api.models import Scan
        from repocheck_api.runtime.read_model import verified_scan_origin
        from repocheck_api.runtime.service import READ_ROLES as COLLECTOR_READ_ROLES

        with request.app.state.session_factory() as session:
            scan = session.scalar(
                select(Scan).where(
                    Scan.id == scan_id,
                    Scan.organisation_id == actor.organisation_id,
                )
            )
            if scan is None:
                raise ScanApiError(
                    "SCAN_NOT_FOUND",
                    "The scan was not found.",
                    status.HTTP_404_NOT_FOUND,
                    request_id,
                )
            if not may_read_any and scan.source_identity != _service_source_identity(
                actor
            ):
                raise ScanApiError(
                    "SCAN_NOT_FOUND",
                    "The scan was not found.",
                    status.HTTP_404_NOT_FOUND,
                    request_id,
                )
            origin = (
                verified_scan_origin(session, scan)
                if actor.actor_type == "user" and actor.role in COLLECTOR_READ_ROLES
                else None
            )
            return _scan_metadata_response(scan, origin)
    except ScanApiError:
        raise
    except Exception:  # noqa: BLE001 - stable response for persistence failures
        raise ScanApiError(
            "SCAN_READ_FAILED",
            "The scan request could not be completed.",
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None


def _service_source_identity(actor: Actor) -> str:
    try:
        canonical_actor_id = str(uuid.UUID(actor.actor_id))
    except TypeError, ValueError, AttributeError:
        return "service:invalid"
    return f"service:{canonical_actor_id}"


__all__ = [
    "ScanApiError",
    "router",
    "scan_error_handler",
    "scan_http_exception_handler",
    "scan_unhandled_exception_handler",
]
