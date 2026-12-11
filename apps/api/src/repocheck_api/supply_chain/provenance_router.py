"""Provenance statement registration and reads (E01)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["provenance"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_WRITE_ROLES = frozenset({"security_analyst", "administrator"})
_PATH = re.compile(r"/api/v1/provenance(?:/[^/]+){0,3}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class ProvenanceApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "EVIDENCE_RAW_RETIRING": "The referenced raw evidence is being retired.",
    "EVIDENCE_RAW_RETIRED": "The referenced raw evidence has been retired.",
    "EVIDENCE_RAW_RETENTION_INTEGRITY": "Raw evidence retirement metadata could not be verified.",
    "PROVENANCE_AUTHENTICATION_REQUIRED": "Authentication required.",
    "PROVENANCE_ACCESS_DENIED": "Provenance access is not permitted.",
    "PROVENANCE_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "PROVENANCE_INVALID_REQUEST": "The provenance request is invalid.",
    "PROVENANCE_INVALID": "The evidence is not a well-formed in-toto statement or DSSE envelope.",
    "PROVENANCE_UNSUPPORTED": "This statement or predicate type is not supported; the evidence is kept unchanged.",
    "PROVENANCE_LIMIT_EXCEEDED": "The provenance document exceeds the supported size or nesting.",
    "PROVENANCE_EVIDENCE_INVALID": "Provenance must be retained evidence of class provenance or attestation.",
    "PROVENANCE_EVIDENCE_UNAVAILABLE": "The evidence could not be read and verified.",
    "PROVENANCE_SUBJECT_MISMATCH": "The statement's subjects do not include this artifact digest.",
    "PROVENANCE_ALREADY_REGISTERED": "This evidence is already registered for this artifact digest.",
    "PROVENANCE_INGEST_PAUSED": "Provenance ingest is temporarily paused.",
    "PROVENANCE_NOT_FOUND": "The requested resource was not found.",
    "PROVENANCE_INTERNAL_ERROR": "The provenance request could not be completed.",
    "PROVENANCE_METHOD_NOT_ALLOWED": "The provenance endpoint does not support this method.",
    "PROVENANCE_TRUST_KEY_INVALID": "The public key must be one PEM-encoded P-256 or Ed25519 public key.",
    "PROVENANCE_TRUST_ROOT_EXISTS": "A trust root with this key or name already exists.",
}


def is_provenance_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "provenance_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.provenance_request_id = request_id
    return str(request_id)


def provenance_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, ProvenanceApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "PROVENANCE_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "PROVENANCE_NOT_FOUND"
            if status_code == 404
            else "PROVENANCE_INVALID_REQUEST"
        )
    else:
        code, status_code = "PROVENANCE_INTERNAL_ERROR", 500
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": _MESSAGES.get(
                    code, "The provenance request could not be completed."
                ),
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


class TrustRootBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["provenance-trust-root-v1"]
    name: str = Field(min_length=1, max_length=120)
    publicKeyPem: str = Field(min_length=1, max_length=4096)
    builderIds: list[str] = Field(default_factory=list, max_length=20)
    validUntil: datetime | None = None


class SchemaOnlyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["provenance-trust-root-revoke-v1", "provenance-verify-v1"]


class ProvenanceRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["provenance-registration-v1"]
    evidenceId: str = Field(min_length=36, max_length=36)
    artifactDigest: str = Field(min_length=71, max_length=71)


def provenance_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise ProvenanceApiError(
                401, "PROVENANCE_AUTHENTICATION_REQUIRED"
            ) from None
        raise ProvenanceApiError(403, "PROVENANCE_ACCESS_DENIED") from None
    except Exception:
        raise ProvenanceApiError(503, "PROVENANCE_AUTHENTICATION_UNAVAILABLE") from None


def _require(actor: Actor, *, write: bool) -> None:
    roles = _WRITE_ROLES if write else _READ_ROLES
    scope = "provenance:ingest" if write else "provenance:read"
    if not (
        actor.actor_type == "user"
        and actor.role in roles
        or actor.actor_type == "service"
        and scope in actor.scopes
    ):
        raise ProvenanceApiError(403, "PROVENANCE_ACCESS_DENIED")


def _run(
    request: Request, operation: Callable[[Session], dict[str, object]]
) -> dict[str, object]:
    from repocheck_api.supply_chain.provenance import ProvenanceServiceError

    try:
        with request.app.state.session_factory() as session, session.begin():
            return operation(session)
    except ProvenanceServiceError as exc:
        raise ProvenanceApiError(exc.status_code, exc.code) from None


def _headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


@router.post("/api/v1/provenance", status_code=201)
async def register(
    request: Request, response: Response, actor: Actor = Depends(provenance_actor)
) -> dict[str, object]:
    _require(actor, write=True)
    if not request.app.state.settings.provenance_ingest_enabled:
        raise ProvenanceApiError(503, "PROVENANCE_INGEST_PAUSED")
    if request.query_params.multi_items():
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 4096:
            raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        registration = ProvenanceRegistration.model_validate(
            json.loads(body, object_pairs_hook=unique)
        )
    except ValueError, ValidationError, RecursionError:
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST") from None
    if not _UUID.fullmatch(registration.evidenceId) or not _DIGEST.fullmatch(
        registration.artifactDigest
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.scans.router import _resolve_store
    from repocheck_api.supply_chain.provenance import register_provenance

    reader = _resolve_store(request.app)
    _headers(request, response)
    return _run(
        request,
        lambda session: register_provenance(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            evidence_id=registration.evidenceId,
            artifact_digest=registration.artifactDigest,
            reader=reader,
            now=datetime.now(UTC),
        ),
    )


@router.get("/api/v1/provenance")
def listing(
    request: Request, response: Response, actor: Actor = Depends(provenance_actor)
) -> dict[str, object]:
    _require(actor, write=False)
    items = request.query_params.multi_items()
    if len(items) > 1 or any(key != "artifactDigest" for key, _ in items):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    digest = dict(items).get("artifactDigest")
    if digest is not None and not _DIGEST.fullmatch(digest):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.supply_chain.provenance import list_provenance

    _headers(request, response)
    return _run(
        request,
        lambda session: list_provenance(
            session, organisation_id=actor.organisation_id, artifact_digest=digest
        ),
    )


@router.get("/api/v1/provenance/catalogue")
def catalogue(
    request: Request, response: Response, actor: Actor = Depends(provenance_actor)
) -> dict[str, object]:
    _require(actor, write=False)
    items = request.query_params.multi_items()
    query = dict(items)
    if len(items) != len(query) or query.keys() - {"artifactDigest", "limit", "cursor"}:
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    digest = query.get("artifactDigest")
    limit = query.get("limit", "25")
    if (digest is not None and not _DIGEST.fullmatch(digest)) or not re.fullmatch(
        r"(?:[1-9][0-9]?|100)", limit
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.supply_chain.provenance import list_provenance_catalogue

    _headers(request, response)
    return _run(
        request,
        lambda session: list_provenance_catalogue(
            session,
            organisation_id=actor.organisation_id,
            artifact_digest=digest,
            limit=int(limit),
            cursor=query.get("cursor"),
        ),
    )


async def _json_body[T: BaseModel](request: Request, model: type[T]) -> T:
    if request.query_params.multi_items():
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 16 * 1024:
            raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique))
    except ValueError, ValidationError, RecursionError:
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST") from None


@router.get("/api/v1/provenance/trust-roots")
def trust_roots(
    request: Request, response: Response, actor: Actor = Depends(provenance_actor)
) -> dict[str, object]:
    _require(actor, write=False)
    if request.query_params.multi_items():
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.supply_chain.verification import list_trust_roots

    _headers(request, response)
    return _run(
        request,
        lambda session: list_trust_roots(
            session, organisation_id=actor.organisation_id, now=datetime.now(UTC)
        ),
    )


@router.post("/api/v1/provenance/trust-roots", status_code=201)
async def add_trust_root(
    request: Request, response: Response, actor: Actor = Depends(provenance_actor)
) -> dict[str, object]:
    body = await _json_body(request, TrustRootBody)
    from repocheck_api.supply_chain.verification import add_trust_root as add

    _headers(request, response)
    return _run(
        request,
        lambda session: add(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            name=body.name,
            public_key_pem=body.publicKeyPem,
            builder_ids=body.builderIds,
            valid_until=body.validUntil,
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/provenance/trust-roots/{trust_root_id}/revoke")
async def revoke_trust_root(
    trust_root_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(provenance_actor),
) -> dict[str, object]:
    if not _UUID.fullmatch(trust_root_id):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    body = await _json_body(request, SchemaOnlyBody)
    if body.schemaVersion != "provenance-trust-root-revoke-v1":
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.supply_chain.verification import revoke_trust_root as revoke

    _headers(request, response)
    return _run(
        request,
        lambda session: revoke(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            trust_root_id=trust_root_id,
            now=datetime.now(UTC),
        ),
    )


@router.post("/api/v1/provenance/{provenance_id}/verifications", status_code=201)
async def verify(
    provenance_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(provenance_actor),
) -> dict[str, object]:
    _require(actor, write=True)
    if not _UUID.fullmatch(provenance_id):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    body = await _json_body(request, SchemaOnlyBody)
    if body.schemaVersion != "provenance-verify-v1":
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.scans.router import _resolve_store
    from repocheck_api.supply_chain.verification import verify_statement

    reader = _resolve_store(request.app)
    _headers(request, response)
    return _run(
        request,
        lambda session: verify_statement(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            provenance_id=provenance_id,
            reader=reader,
            now=datetime.now(UTC),
        ),
    )


@router.get("/api/v1/provenance/{provenance_id}/verifications")
def history(
    provenance_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(provenance_actor),
) -> dict[str, object]:
    from repocheck_api.supply_chain.verification import (
        MAX_VERIFICATION_SEQUENCE,
        verification_history,
    )

    _require(actor, write=False)
    items = request.query_params.multi_items()
    if (
        not _UUID.fullmatch(provenance_id)
        or len(items) > 1
        or any(key != "beforeSequence" for key, _ in items)
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    raw = request.query_params.get("beforeSequence")
    before = None
    if raw is not None:
        if (
            not re.fullmatch(r"[1-9][0-9]{0,9}", raw)
            or int(raw) > MAX_VERIFICATION_SEQUENCE
        ):
            raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
        before = int(raw)
    _headers(request, response)
    return _run(
        request,
        lambda session: verification_history(
            session,
            organisation_id=actor.organisation_id,
            statement_id=provenance_id,
            before_sequence=before,
        ),
    )


@router.get("/api/v1/provenance/{provenance_id}")
def detail(
    provenance_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(provenance_actor),
) -> dict[str, object]:
    _require(actor, write=False)
    items = request.query_params.multi_items()
    if (
        not _UUID.fullmatch(provenance_id)
        or len(items) > 1
        or any(key != "verificationId" for key, _ in items)
    ):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    verification_id = request.query_params.get("verificationId")
    if verification_id is not None and not _UUID.fullmatch(verification_id):
        raise ProvenanceApiError(400, "PROVENANCE_INVALID_REQUEST")
    from repocheck_api.supply_chain.provenance import get_provenance

    _headers(request, response)
    return _run(
        request,
        lambda session: get_provenance(
            session,
            organisation_id=actor.organisation_id,
            provenance_id=provenance_id,
            verification_id=verification_id,
        ),
    )


__all__ = [
    "ProvenanceApiError",
    "is_provenance_path",
    "provenance_error_handler",
    "router",
]
