from __future__ import annotations

import re
import tempfile
import threading
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from typing import IO, Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect
from starlette.responses import Response

from repocheck_api.evidence import (
    ALLOWED_CONTENT_TYPES,
    ALLOWED_EVIDENCE_CLASSES,
    EvidenceError,
)
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import EvidenceObject

router = APIRouter(prefix="/api/v1/evidence", tags=["evidence"])

_UPLOAD_ROLES = frozenset(
    {"developer", "security_analyst", "project_owner", "administrator"}
)
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_WRITE_SCOPES = frozenset({"evidence:write", "scans:ingest"})
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_SPOOL_MEMORY_BYTES = 1024 * 1024


class EvidenceApiError(Exception):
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


class EvidenceUploadResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    evidence_id: str = Field(alias="evidenceId")
    sha256: str
    size_bytes: int = Field(alias="sizeBytes")
    deduplicated: bool


class EvidenceMetadataResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    evidence_id: str = Field(alias="evidenceId")
    sha256: str
    size_bytes: int = Field(alias="sizeBytes")
    content_type: str = Field(alias="contentType")
    evidence_class: str = Field(alias="evidenceClass")
    source_identity: str = Field(alias="sourceIdentity")
    created_at: str = Field(alias="createdAt")
    retention_until: str | None = Field(alias="retentionUntil")
    immutable: bool


class EvidenceRawAvailabilityResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_version: Literal["evidence-raw-availability-v1"] = Field(
        alias="schemaVersion"
    )
    organisation_id: str = Field(alias="organisationId")
    evidence_id: str = Field(alias="evidenceId")
    raw_availability: Literal["not_checked", "retiring", "retired"] = Field(
        alias="rawAvailability"
    )


def evidence_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, EvidenceApiError):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "EVIDENCE_INTERNAL_ERROR",
                    "message": "The evidence request could not be completed.",
                    "requestId": _request_id(request),
                    "details": {},
                }
            },
            headers={"Cache-Control": "no-store", "X-Request-ID": _request_id(request)},
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "requestId": exc.request_id,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": exc.request_id},
    )


def _is_evidence_path(path: str) -> bool:
    return path == "/api/v1/evidence" or path.startswith("/api/v1/evidence/")


async def evidence_http_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    if not isinstance(exc, StarletteHTTPException):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    if not _is_evidence_path(request.url.path):
        from fastapi.exception_handlers import http_exception_handler

        return await http_exception_handler(request, exc)

    if exc.status_code == status.HTTP_404_NOT_FOUND:
        code = "EVIDENCE_NOT_FOUND"
        message = "Evidence metadata was not found."
    elif exc.status_code == status.HTTP_405_METHOD_NOT_ALLOWED:
        code = "EVIDENCE_METHOD_NOT_ALLOWED"
        message = "The evidence endpoint does not support this method."
    else:
        code = "EVIDENCE_REQUEST_REJECTED"
        message = "The evidence request could not be completed."
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "requestId": _request_id(request),
                "details": {},
            }
        },
    )


async def evidence_unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    if not _is_evidence_path(request.url.path):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"},
        )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": "EVIDENCE_INTERNAL_ERROR",
                "message": "The evidence request could not be completed.",
                "requestId": _request_id(request),
                "details": {},
            }
        },
    )


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "evidence_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.evidence_request_id = request_id
    return request_id


def evidence_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        request_id = _request_id(request)
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise EvidenceApiError(
                "EVIDENCE_AUTHENTICATION_REQUIRED",
                "Authentication required.",
                status.HTTP_401_UNAUTHORIZED,
                request_id,
            ) from None
        raise EvidenceApiError(
            "EVIDENCE_ACCESS_DENIED",
            "Evidence access is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        ) from None
    except Exception:  # noqa: BLE001 - prevent auth backend details from escaping
        raise EvidenceApiError(
            "EVIDENCE_AUTHENTICATION_UNAVAILABLE",
            "Authentication could not be completed.",
            status.HTTP_503_SERVICE_UNAVAILABLE,
            _request_id(request),
        ) from None


def _require_upload_permission(actor: Actor, request_id: str) -> None:
    if actor.actor_type == "user":
        allowed = actor.role in _UPLOAD_ROLES
    else:
        allowed = actor.actor_type == "service" and bool(
            _WRITE_SCOPES.intersection(actor.scopes)
        )
    if not allowed:
        raise EvidenceApiError(
            "EVIDENCE_ACCESS_DENIED",
            "Evidence upload is not permitted.",
            status.HTTP_403_FORBIDDEN,
            request_id,
        )


def _require_metadata_permission(actor: Actor, request_id: str) -> bool:
    if actor.actor_type == "user" and actor.role in _READ_ROLES:
        return True
    if actor.actor_type == "service":
        if "evidence:read" in actor.scopes:
            return True
        if "scans:ingest" in actor.scopes:
            return False
    raise EvidenceApiError(
        "EVIDENCE_ACCESS_DENIED",
        "Evidence metadata access is not permitted.",
        status.HTTP_403_FORBIDDEN,
        request_id,
    )


def _error_from_service(error: EvidenceError, request_id: str) -> EvidenceApiError:
    return EvidenceApiError(
        error.code,
        error.message,
        error.status_code,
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
    payload: IO[bytes],
    *,
    sha256: str,
    content_type: str,
    evidence_class: str,
    request_id: str,
    max_bytes: int,
) -> tuple[EvidenceObject, bool]:
    from repocheck_api.evidence.service import ingest_evidence

    try:
        store = _resolve_store(request.app)
        with request.app.state.session_factory() as session:
            return ingest_evidence(
                session,
                store,
                actor,
                payload,
                sha256=sha256,
                content_type=content_type,
                evidence_class=evidence_class,
                request_id=request_id,
                max_bytes=max_bytes,
            )
    except EvidenceError:
        raise
    except Exception:  # noqa: BLE001 - convert unexpected storage failures safely
        raise EvidenceApiError(
            "EVIDENCE_INTERNAL_ERROR",
            "The evidence request could not be completed.",
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    else:
        value = value.astimezone(UTC)
    return value.isoformat().replace("+00:00", "Z")


def _metadata_response(item: EvidenceObject) -> EvidenceMetadataResponse:
    created_at = _format_utc(item.created_at)
    return EvidenceMetadataResponse(
        evidenceId=item.id,
        sha256=item.sha256,
        sizeBytes=item.size_bytes,
        contentType=item.content_type,
        evidenceClass=item.evidence_class,
        sourceIdentity=item.source_identity,
        createdAt=created_at,
        retentionUntil=(
            None if item.retention_until is None else _format_utc(item.retention_until)
        ),
        immutable=item.immutable,
    )


@router.post("", response_model=EvidenceUploadResponse, status_code=201)
async def upload_evidence(
    request: Request,
    actor: Annotated[Actor, Depends(evidence_actor)],
) -> JSONResponse:
    request_id = _request_id(request)
    _require_upload_permission(actor, request_id)

    max_bytes = request.app.state.settings.evidence_max_bytes
    raw_digest = request.headers.get("x-evidence-sha256")
    if raw_digest is None or not _SHA256_PATTERN.fullmatch(raw_digest):
        raise EvidenceApiError(
            "EVIDENCE_INVALID_DIGEST",
            "A valid X-Evidence-SHA256 header is required.",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            request_id,
        )
    sha256 = raw_digest.lower()

    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not re.fullmatch(r"[0-9]+", content_length):
            raise EvidenceApiError(
                "EVIDENCE_INVALID_CONTENT_LENGTH",
                "Content-Length must be a non-negative integer.",
                status.HTTP_400_BAD_REQUEST,
                request_id,
            )
        declared_size = content_length.lstrip("0") or "0"
        max_bytes_text = str(max_bytes)
        if len(declared_size) > len(max_bytes_text) or (
            len(declared_size) == len(max_bytes_text) and declared_size > max_bytes_text
        ):
            raise EvidenceApiError(
                "EVIDENCE_TOO_LARGE",
                "The evidence upload exceeds the configured size limit.",
                status.HTTP_413_CONTENT_TOO_LARGE,
                request_id,
            )

    content_type = request.headers.get("content-type", "").strip().lower()
    evidence_class = request.headers.get("x-evidence-class", "raw_scan_report")
    if content_type not in ALLOWED_CONTENT_TYPES:
        raise EvidenceApiError(
            "EVIDENCE_UNSUPPORTED_CONTENT_TYPE",
            "The evidence content type is not supported.",
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            request_id,
        )
    if evidence_class not in ALLOWED_EVIDENCE_CLASSES:
        raise EvidenceApiError(
            "EVIDENCE_UNSUPPORTED_CLASS",
            "The evidence class is not supported.",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            request_id,
        )
    spool = tempfile.SpooledTemporaryFile(  # noqa: SIM115 - closed in finally
        max_size=min(_SPOOL_MEMORY_BYTES, max_bytes),
        mode="w+b",
    )
    size_bytes = 0
    try:
        try:
            async for chunk in request.stream():
                size_bytes += len(chunk)
                if size_bytes > max_bytes:
                    raise EvidenceApiError(
                        "EVIDENCE_TOO_LARGE",
                        "The evidence upload exceeds the configured size limit.",
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        request_id,
                    )
                spool.write(chunk)
        except ClientDisconnect:
            raise EvidenceApiError(
                "EVIDENCE_UPLOAD_INTERRUPTED",
                "The evidence upload was interrupted.",
                status.HTTP_400_BAD_REQUEST,
                request_id,
            ) from None
        spool.seek(0)

        try:
            item, deduplicated = await run_in_threadpool(
                _ingest,
                request,
                actor,
                spool,
                sha256=sha256,
                content_type=content_type,
                evidence_class=evidence_class,
                request_id=request_id,
                max_bytes=max_bytes,
            )
        except EvidenceError as exc:
            raise _error_from_service(exc, request_id) from None

        response = EvidenceUploadResponse(
            evidenceId=item.id,
            sha256=item.sha256,
            sizeBytes=item.size_bytes,
            deduplicated=deduplicated,
        )
        status_code = status.HTTP_200_OK if deduplicated else status.HTTP_201_CREATED
        return JSONResponse(
            status_code=status_code,
            content=response.model_dump(by_alias=True),
            headers={"X-Request-ID": request_id},
        )
    finally:
        with suppress(Exception):
            spool.close()


@router.get(
    "/{evidence_id}/availability", response_model=EvidenceRawAvailabilityResponse
)
def evidence_raw_availability(
    evidence_id: str,
    request: Request,
    response: Response,
    actor: Annotated[Actor, Depends(evidence_actor)],
) -> EvidenceRawAvailabilityResponse:
    # Keep metadata ownership checks, including restricted scanner identities
    # and the older withdrawn-orphan response semantics.
    evidence_metadata(evidence_id, request, actor)
    from .blob_retention import raw_state

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)
    try:
        with request.app.state.session_factory() as session:
            return EvidenceRawAvailabilityResponse.model_validate(
                raw_state(session, actor.organisation_id, evidence_id)
            )
    except EvidenceError as exc:
        raise EvidenceApiError(
            exc.code,
            "Raw evidence availability could not be checked.",
            exc.status_code,
            _request_id(request),
        ) from None
    except Exception:
        raise EvidenceApiError(
            "EVIDENCE_RAW_RETENTION_INTEGRITY",
            "Raw evidence availability could not be checked.",
            503,
            _request_id(request),
        ) from None


@router.get("/{evidence_id}/metadata", response_model=EvidenceMetadataResponse)
def evidence_metadata(
    evidence_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(evidence_actor)],
) -> EvidenceMetadataResponse:
    request_id = _request_id(request)
    may_read_any = _require_metadata_permission(actor, request_id)

    try:
        with request.app.state.session_factory() as session:
            item = session.scalar(
                select(EvidenceObject).where(
                    EvidenceObject.id == evidence_id,
                    EvidenceObject.organisation_id == actor.organisation_id,
                )
            )
            if item is None:
                # Retired orphan metadata lives in the audit-bound ledger. Keep
                # the original read boundary and expose no private ledger data.
                if re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    evidence_id,
                ):
                    from .disposal import DisposalError, retired_metadata

                    try:
                        retired = retired_metadata(
                            session,
                            organisation_id=actor.organisation_id,
                            evidence_id=evidence_id,
                        )
                    except DisposalError:
                        raise EvidenceApiError(
                            "EVIDENCE_METADATA_INTEGRITY",
                            "Retained retirement metadata could not be verified.",
                            503,
                            request_id,
                        ) from None
                    if retired is not None and (
                        may_read_any
                        or retired["source_identity"] == f"service:{actor.actor_id}"
                    ):
                        raise EvidenceApiError(
                            "EVIDENCE_RETIRED",
                            "This unreferenced report was retired under its retention policy.",
                            410,
                            request_id,
                        )
                raise EvidenceApiError(
                    "EVIDENCE_NOT_FOUND",
                    "Evidence metadata was not found.",
                    status.HTTP_404_NOT_FOUND,
                    request_id,
                )
            if not may_read_any and item.source_identity != (
                f"service:{actor.actor_id}"
            ):
                raise EvidenceApiError(
                    "EVIDENCE_NOT_FOUND",
                    "Evidence metadata was not found.",
                    status.HTTP_404_NOT_FOUND,
                    request_id,
                )
            return _metadata_response(item)
    except EvidenceApiError:
        raise
    except Exception:  # noqa: BLE001 - keep DB errors in the stable API envelope
        raise EvidenceApiError(
            "EVIDENCE_INTERNAL_ERROR",
            "The evidence request could not be completed.",
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            request_id,
        ) from None
