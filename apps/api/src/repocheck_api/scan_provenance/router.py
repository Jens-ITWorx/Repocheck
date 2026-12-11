from __future__ import annotations

import json
import re
import uuid
from datetime import UTC
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
)
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import (
    IssuedScanRun,
    Project,
    Repository,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    RepositoryRevision,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
)
from repocheck_api.scan_provenance.core import (
    ScanProfileV1,
    ScanProvenanceError,
    TrustedRunReceiptV1,
)
from repocheck_api.scan_provenance.service import (
    ProvenanceError,
    accept_scan_run_receipt,
    add_inventory_verifier,
    advance_repository_branch_head,
    cancel_scan_run,
    create_project,
    create_repository,
    create_repository_branch,
    create_scan_profile,
    create_scan_profile_trust,
    get_repository_branch_head,
    get_scan_run_status,
    issue_scan_run,
    list_pull_request_scan_targets,
    register_repository_revision,
    retire_scan_profile,
    revoke_inventory_verifier,
    revoke_scan_profile_trust,
    set_repository_branch_tracking,
)

router = APIRouter(prefix="/api/v2", tags=["scan-provenance"])
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_BODY = 1_048_576


class _StrictBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, populate_by_name=True, hide_input_in_errors=True
    )


def _uuid(value: str | None) -> str | None:
    if value is None:
        return None
    if _UUID_RE.fullmatch(value) is None:
        raise ValueError("invalid id")
    try:
        if str(UUID(value)) != value:
            raise ValueError("invalid id")
    except ValueError, TypeError, AttributeError:
        raise ValueError("invalid id") from None
    return value


class ProjectBody(_StrictBody):
    slug: StrictStr = Field(
        min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*$"
    )
    name: StrictStr = Field(min_length=1, max_length=200)


class RepositoryBody(_StrictBody):
    project_id: StrictStr = Field(alias="projectId", min_length=36, max_length=36)
    canonical_key: StrictStr = Field(alias="canonicalKey", min_length=1, max_length=512)
    display_uri: StrictStr | None = Field(
        default=None, alias="displayUri", max_length=1024
    )

    @field_validator("project_id")
    @classmethod
    def check_project_id(cls, value: str) -> str:
        return _uuid(value) or value


class RevisionBody(_StrictBody):
    object_format: Literal["sha1", "sha256"] = Field(alias="objectFormat")
    revision: StrictStr = Field(min_length=40, max_length=64)
    verification_source: StrictStr = Field(
        alias="verificationSource", min_length=1, max_length=120
    )
    verification_ref: StrictStr | None = Field(
        default=None, alias="verificationRef", max_length=256
    )
    verification_digest: StrictStr = Field(
        alias="verificationDigest", min_length=64, max_length=64
    )

    @field_validator("revision")
    @classmethod
    def check_revision(cls, value: str) -> str:
        if (len(value) == 40 and re.fullmatch(r"[0-9a-f]{40}", value)) or (
            len(value) == 64 and re.fullmatch(r"[0-9a-f]{64}", value)
        ):
            return value
        raise ValueError("invalid revision")

    @field_validator("verification_digest")
    @classmethod
    def check_verification_digest(cls, value: str) -> str:
        if _HEX64.fullmatch(value):
            return value
        raise ValueError("invalid digest")


class BranchBody(_StrictBody):
    canonical_ref: StrictStr = Field(alias="canonicalRef", min_length=1, max_length=256)
    is_tracked: StrictBool = Field(default=False, alias="isTracked")


class BranchTrackingBody(_StrictBody):
    is_tracked: StrictBool = Field(alias="isTracked")


class VerifierBody(_StrictBody):
    service_identity_id: StrictStr = Field(
        alias="serviceIdentityId", min_length=36, max_length=36
    )

    @field_validator("service_identity_id")
    @classmethod
    def check_id(cls, value: str) -> str:
        return _uuid(value) or value


class HeadBody(_StrictBody):
    expected_generation: Annotated[StrictInt, Field(ge=0)] = Field(
        alias="expectedGeneration"
    )
    revision_id: StrictStr = Field(alias="revisionId", min_length=36, max_length=36)
    verification_source: StrictStr = Field(
        alias="verificationSource", min_length=1, max_length=120
    )
    source_event_ref: StrictStr | None = Field(
        default=None, alias="sourceEventRef", max_length=256
    )
    proof_digest: StrictStr = Field(alias="proofDigest", min_length=64, max_length=64)

    @field_validator("revision_id")
    @classmethod
    def check_revision_id(cls, value: str) -> str:
        return _uuid(value) or value

    @field_validator("proof_digest")
    @classmethod
    def check_proof_digest(cls, value: str) -> str:
        if _HEX64.fullmatch(value):
            return value
        raise ValueError("invalid digest")


class ProfileBody(_StrictBody):
    profile_key: StrictStr = Field(alias="profileKey", min_length=1, max_length=120)
    profile_version: Annotated[StrictInt, Field(ge=1)] = Field(alias="profileVersion")
    profile: dict[str, Any]


class TrustBody(_StrictBody):
    scan_profile_id: StrictStr = Field(
        alias="scanProfileId", min_length=36, max_length=36
    )
    repository_id: StrictStr | None = Field(
        default=None, alias="repositoryId", min_length=36, max_length=36
    )
    scope_subject_type: Literal[
        "repository", "filesystem", "artifact", "image", "sbom"
    ] = Field(alias="scopeSubjectType")
    scope_subject_identity: StrictStr | None = Field(
        default=None, alias="scopeSubjectIdentity", max_length=256
    )
    issuer_service_identity_id: StrictStr = Field(
        alias="issuerServiceIdentityId", min_length=36, max_length=36
    )
    report_uploader_service_identity_id: StrictStr = Field(
        alias="reportUploaderServiceIdentityId", min_length=36, max_length=36
    )
    receipt_producer_service_identity_id: StrictStr = Field(
        alias="receiptProducerServiceIdentityId", min_length=36, max_length=36
    )

    @field_validator(
        "scan_profile_id",
        "repository_id",
        "issuer_service_identity_id",
        "report_uploader_service_identity_id",
        "receipt_producer_service_identity_id",
    )
    @classmethod
    def check_ids(cls, value: str | None) -> str | None:
        return _uuid(value)


class RunBody(_StrictBody):
    trust_id: StrictStr = Field(alias="trustId", min_length=36, max_length=36)
    branch_head_event_id: StrictStr | None = Field(
        default=None, alias="branchHeadEventId", min_length=36, max_length=36
    )
    subject_type: (
        Literal["repository", "image", "artifact", "filesystem", "sbom"] | None
    ) = Field(default=None, alias="subjectType")
    subject_identity: StrictStr | None = Field(
        default=None, alias="subjectIdentity", max_length=256
    )
    expires_in_seconds: Annotated[StrictInt, Field(ge=1, le=900)] = Field(
        default=900, alias="expiresInSeconds"
    )

    @field_validator("trust_id", "branch_head_event_id")
    @classmethod
    def check_ids(cls, value: str | None) -> str | None:
        return _uuid(value)


def _error(request: Request, status_code: int, code: str, message: str) -> JSONResponse:
    request_id = getattr(request.state, "provenance_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.provenance_request_id = request_id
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


def _preflight(actor: Actor, scope: str, *, service_only: bool = False) -> None:
    if actor.actor_type == "service" and scope in actor.scopes:
        return
    if (
        not service_only
        and actor.actor_type == "user"
        and actor.role == "administrator"
    ):
        return
    raise ProvenanceError(
        403, "PROVENANCE_FORBIDDEN", "The actor is not authorized for this operation."
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON value")


async def _read_bounded(request: Request) -> bytes:
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > _MAX_BODY:
            raise ProvenanceError(
                422, "PROVENANCE_INVALID", "The request body is invalid."
            )
        content.extend(chunk)
    return bytes(content)


def _decode_object(raw: bytes) -> dict[str, Any]:
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    if type(value) is not dict:
        raise ValueError("object required")
    return value


async def _body[BodyT: _StrictBody](request: Request, model: type[BodyT]) -> BodyT:
    try:
        raw = await _read_bounded(request)
        value = _decode_object(raw)
        return model.model_validate(value)
    except (
        UnicodeError,
        json.JSONDecodeError,
        ValueError,
        TypeError,
        ValidationError,
        RecursionError,
    ):
        raise ProvenanceError(
            422, "PROVENANCE_INVALID", "The request body is invalid."
        ) from None


def _call(request: Request, operation: Any) -> Any:
    factory = request.app.state.session_factory
    if getattr(request.state, "provenance_request_id", None) is None:
        request.state.provenance_request_id = str(uuid.uuid7())
    with factory() as session:
        session.info["request_id"] = request.state.provenance_request_id
        try:
            result = operation(session)
            session.commit()
            return result
        except ProvenanceError:
            session.rollback()
            raise
        except IntegrityError:
            session.rollback()
            raise ProvenanceError(
                409,
                "PROVENANCE_CONFLICT",
                "The provenance record conflicts with existing data.",
            ) from None
        except SQLAlchemyError:
            session.rollback()
            raise ProvenanceError(
                503,
                "PROVENANCE_UNAVAILABLE",
                "The provenance request could not be completed.",
            ) from None
        except Exception:
            session.rollback()
            raise ProvenanceError(
                500,
                "PROVENANCE_INTERNAL_ERROR",
                "The provenance request could not be completed.",
            ) from None


def _created_at(row: Any) -> str | None:
    value = (
        getattr(row, "created_at", None)
        or getattr(row, "accepted_at", None)
        or getattr(row, "issued_at", None)
    )
    if value is None:
        return None
    value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _project(row: Project) -> dict[str, Any]:
    return {
        "projectId": row.id,
        "organisationId": row.organisation_id,
        "slug": row.slug,
        "name": row.name,
        "createdAt": _created_at(row),
    }


def _repository(row: Repository) -> dict[str, Any]:
    return {
        "repositoryId": row.id,
        "organisationId": row.organisation_id,
        "projectId": row.project_id,
        "canonicalKey": row.canonical_key,
        "displayUri": row.display_uri,
        "createdAt": _created_at(row),
    }


def _revision(row: RepositoryRevision) -> dict[str, Any]:
    return {
        "revisionId": row.id,
        "repositoryId": row.repository_id,
        "objectFormat": row.object_format,
        "revision": row.revision,
        "verificationSource": row.verification_source,
        "verificationRef": row.verification_ref,
        "verificationDigest": row.verification_digest,
        "verifiedAt": row.verified_at.isoformat().replace("+00:00", "Z"),
    }


def _branch(row: RepositoryBranch) -> dict[str, Any]:
    return {
        "branchId": row.id,
        "repositoryId": row.repository_id,
        "canonicalRef": row.canonical_ref,
        "headGeneration": row.head_generation,
        "headRevisionId": row.head_revision_id,
        "isTracked": row.is_tracked,
        "createdAt": _created_at(row),
    }


def _head(row: RepositoryBranchHeadEvent) -> dict[str, Any]:
    return {
        "branchHeadEventId": row.id,
        "repositoryId": row.repository_id,
        "branchId": row.branch_id,
        "revisionId": row.revision_id,
        "generation": row.generation,
        "expectedGeneration": row.expected_generation,
        "verifierServiceIdentityId": row.verifier_service_identity_id,
        "verificationSource": row.verification_source,
        "sourceEventRef": row.source_event_ref,
        "proofDigest": row.proof_digest,
        "acceptedAt": _created_at(row),
    }


def _profile(row: ScanProfile) -> dict[str, Any]:
    return {
        "scanProfileId": row.id,
        "organisationId": row.organisation_id,
        "profileKey": row.profile_key,
        "profileVersion": row.profile_version,
        "profileDigest": row.profile_digest,
        "profile": row.profile_snapshot,
        "retiredAt": row.retired_at.isoformat().replace("+00:00", "Z")
        if row.retired_at
        else None,
        "createdAt": _created_at(row),
    }


def _trust(row: ScanProfileTrust) -> dict[str, Any]:
    return {
        "trustId": row.id,
        "scanProfileId": row.scan_profile_id,
        "repositoryId": row.repository_id,
        "scopeSubjectType": row.scope_subject_type,
        "scopeSubjectIdentity": row.scope_subject_identity,
        "issuerServiceIdentityId": row.issuer_service_identity_id,
        "reportUploaderServiceIdentityId": row.report_uploader_service_identity_id,
        "receiptProducerServiceIdentityId": row.receipt_producer_service_identity_id,
        "revokedAt": row.revoked_at.isoformat().replace("+00:00", "Z")
        if row.revoked_at
        else None,
        "createdAt": _created_at(row),
    }


def _run(row: IssuedScanRun) -> dict[str, Any]:
    return {
        "scanRunId": row.id,
        "organisationId": row.organisation_id,
        "profileDigest": row.profile_digest,
        "runDigest": row.run_digest,
        "trustId": row.trust_id,
        "issuerServiceIdentityId": row.issuer_service_identity_id,
        "reportUploaderServiceIdentityId": row.report_uploader_service_identity_id,
        "receiptProducerServiceIdentityId": row.receipt_producer_service_identity_id,
        "subjectType": row.subject_type,
        "subjectIdentity": row.subject_identity,
        "repositoryId": row.repository_id,
        "revisionId": row.repository_revision_id,
        "branchId": row.branch_id,
        "branchHeadEventId": row.branch_head_event_id,
        "branchGeneration": row.branch_generation,
        "assessmentSequence": row.assessment_sequence,
        "run": row.run_snapshot,
        "expiresAt": row.expires_at.isoformat().replace("+00:00", "Z"),
        "cancelledAt": row.cancelled_at.isoformat().replace("+00:00", "Z")
        if row.cancelled_at
        else None,
    }


def _receipt(row: ScanRunReceipt) -> dict[str, Any]:
    return {
        "receiptId": row.id,
        "scanRunId": row.issued_scan_run_id,
        "receiptProducerServiceIdentityId": row.receipt_producer_service_identity_id,
        "profileDigest": row.profile_digest,
        "subjectType": row.subject_type,
        "subjectIdentity": row.subject_identity,
        "reportDigest": row.report_digest,
        "reportSizeBytes": row.report_size_bytes,
        "outcome": row.outcome,
        "receiptDigest": row.receipt_digest,
        "receipt": row.receipt_snapshot,
        "acceptedAt": _created_at(row),
    }


def _ok(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=body)


@router.post("/projects", status_code=201)
async def post_project(
    request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write")
        body = await _body(request, ProjectBody)
        row = _call(
            request,
            lambda session: create_project(
                session, actor, slug=body.slug, name=body.name
            ),
        )
        return _ok(_project(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories", status_code=201)
async def post_repository(
    request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write")
        body = await _body(request, RepositoryBody)
        row = _call(
            request,
            lambda session: create_repository(
                session,
                actor,
                project_id=body.project_id,
                canonical_key=body.canonical_key,
                display_uri=body.display_uri,
            ),
        )
        return _ok(_repository(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/revisions", status_code=201)
async def post_revision(
    repository_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write", service_only=True)
        body = await _body(request, RevisionBody)
        row = _call(
            request,
            lambda session: register_repository_revision(
                session,
                actor,
                repository_id=repository_id,
                object_format=body.object_format,
                revision=body.revision,
                verification_source=body.verification_source,
                verification_ref=body.verification_ref,
                verification_digest=body.verification_digest,
            ),
        )
        return _ok(_revision(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/branches", status_code=201)
async def post_branch(
    repository_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write", service_only=True)
        body = await _body(request, BranchBody)
        row = _call(
            request,
            lambda session: create_repository_branch(
                session,
                actor,
                repository_id=repository_id,
                canonical_ref=body.canonical_ref,
                is_tracked=body.is_tracked,
            ),
        )
        return _ok(_branch(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/branches/{branch_id}/tracking")
async def post_branch_tracking(
    repository_id: str,
    branch_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write")
        body = await _body(request, BranchTrackingBody)
        row = _call(
            request,
            lambda session: set_repository_branch_tracking(
                session,
                actor,
                repository_id=repository_id,
                branch_id=branch_id,
                is_tracked=body.is_tracked,
            ),
        )
        return _ok(_branch(row))
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/inventory-verifiers", status_code=201)
async def post_verifier(
    repository_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write")
        body = await _body(request, VerifierBody)
        row = _call(
            request,
            lambda session: add_inventory_verifier(
                session,
                actor,
                repository_id=repository_id,
                service_identity_id=body.service_identity_id,
            ),
        )
        return _ok(
            {
                "verifierGrantId": row.id,
                "repositoryId": row.repository_id,
                "serviceIdentityId": row.service_identity_id,
                "createdAt": _created_at(row),
            },
            201,
        )
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/inventory-verifiers/{grant_id}/revoke")
async def post_revoke_verifier(
    repository_id: str,
    grant_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write")
        row = _call(
            request,
            lambda session: revoke_inventory_verifier(
                session,
                actor,
                repository_id=repository_id,
                grant_id=grant_id,
            ),
        )
        return _ok(
            {
                "verifierGrantId": row.id,
                "repositoryId": row.repository_id,
                "serviceIdentityId": row.service_identity_id,
                "revokedAt": (
                    row.revoked_at.replace(tzinfo=UTC)
                    if row.revoked_at.tzinfo is None
                    else row.revoked_at.astimezone(UTC)
                )
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z")
                if row.revoked_at
                else None,
            }
        )
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.get("/repositories/{repository_id}/branches/{branch_id}/head")
def get_branch_head(
    repository_id: str,
    branch_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        row = _call(
            request,
            lambda session: get_repository_branch_head(
                session, actor, repository_id=repository_id, branch_id=branch_id
            ),
        )
        return JSONResponse(
            {"head": _head(row) if row is not None else None},
            headers={"Cache-Control": "no-store"},
        )
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.get("/repositories/{repository_id}/pull-request-scan-targets")
def get_pull_request_scan_targets(
    repository_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "scan-runs:write", service_only=True)
        targets = _call(
            request,
            lambda session: list_pull_request_scan_targets(
                session, actor, repository_id=repository_id
            ),
        )
        return JSONResponse(targets, headers={"Cache-Control": "no-store"})
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/repositories/{repository_id}/branches/{branch_id}/head", status_code=201)
async def post_branch_head(
    repository_id: str,
    branch_id: str,
    request: Request,
    actor: Annotated[Actor, Depends(current_actor)],
) -> JSONResponse:
    try:
        _preflight(actor, "inventory:write", service_only=True)
        body = await _body(request, HeadBody)
        row = _call(
            request,
            lambda session: advance_repository_branch_head(
                session,
                actor,
                repository_id=repository_id,
                branch_id=branch_id,
                expected_generation=body.expected_generation,
                revision_id=body.revision_id,
                verification_source=body.verification_source,
                source_event_ref=body.source_event_ref,
                proof_digest=body.proof_digest,
            ),
        )
        return _ok(_head(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-profiles", status_code=201)
async def post_profile(
    request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-profiles:write")
        body = await _body(request, ProfileBody)
        try:
            profile = ScanProfileV1.model_validate(body.profile)
        except ValidationError, ScanProvenanceError, ValueError, TypeError:
            raise ProvenanceError(
                422, "PROVENANCE_INVALID", "The scan profile is invalid."
            ) from None
        row = _call(
            request,
            lambda session: create_scan_profile(
                session,
                actor,
                profile_key=body.profile_key,
                profile_version=body.profile_version,
                profile=profile,
            ),
        )
        return _ok(_profile(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-profile-trust", status_code=201)
async def post_trust(
    request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-profiles:write")
        body = await _body(request, TrustBody)
        row = _call(
            request,
            lambda session: create_scan_profile_trust(
                session,
                actor,
                scan_profile_id=body.scan_profile_id,
                repository_id=body.repository_id,
                scope_subject_type=body.scope_subject_type,
                scope_subject_identity=body.scope_subject_identity,
                issuer_service_identity_id=body.issuer_service_identity_id,
                report_uploader_service_identity_id=body.report_uploader_service_identity_id,
                receipt_producer_service_identity_id=body.receipt_producer_service_identity_id,
            ),
        )
        return _ok(_trust(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-runs", status_code=201)
async def post_run(
    request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-runs:write", service_only=True)
        body = await _body(request, RunBody)
        row = _call(
            request,
            lambda session: issue_scan_run(
                session,
                actor,
                trust_id=body.trust_id,
                branch_head_event_id=body.branch_head_event_id,
                subject_type=body.subject_type,
                subject_identity=body.subject_identity,
                expires_in_seconds=body.expires_in_seconds,
            ),
        )
        return _ok(_run(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.get("/scan-runs/{run_id}/status")
def get_run_status(
    run_id: str, request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        status = _call(
            request, lambda session: get_scan_run_status(session, actor, run_id=run_id)
        )
        return JSONResponse(status, headers={"Cache-Control": "no-store"})
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-runs/{run_id}/receipt", status_code=201)
async def post_receipt(
    run_id: str, request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-receipts:write", service_only=True)
        try:
            raw = await _read_bounded(request)
            decoded = _decode_object(raw)
            receipt = TrustedRunReceiptV1.model_validate(decoded)
        except (
            UnicodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            ValidationError,
            RecursionError,
            ScanProvenanceError,
        ):
            raise ProvenanceError(
                422, "PROVENANCE_INVALID", "The receipt body is invalid."
            ) from None
        row = _call(
            request,
            lambda session: accept_scan_run_receipt(
                session, actor, run_id=run_id, receipt=receipt
            ),
        )
        return _ok(_receipt(row), 201)
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-profiles/{profile_id}/retire")
async def post_retire_profile(
    profile_id: str, request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-profiles:write")
        row = _call(
            request,
            lambda session: retire_scan_profile(session, actor, profile_id=profile_id),
        )
        return _ok(_profile(row))
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-profile-trust/{trust_id}/revoke")
async def post_revoke_trust(
    trust_id: str, request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-profiles:write")
        row = _call(
            request,
            lambda session: revoke_scan_profile_trust(
                session, actor, trust_id=trust_id
            ),
        )
        return _ok(_trust(row))
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


@router.post("/scan-runs/{run_id}/cancel")
async def post_cancel_run(
    run_id: str, request: Request, actor: Annotated[Actor, Depends(current_actor)]
) -> JSONResponse:
    try:
        _preflight(actor, "scan-runs:write")
        row = _call(
            request, lambda session: cancel_scan_run(session, actor, run_id=run_id)
        )
        return _ok(_run(row))
    except ProvenanceError as exc:
        return _error(request, exc.status_code, exc.code, exc.message)


__all__ = ["router"]
