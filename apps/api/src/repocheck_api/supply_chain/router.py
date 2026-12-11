"""SBOM registration and inventory reads (S01)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["supply-chain"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_WRITE_ROLES = frozenset({"security_analyst", "administrator"})
_BODY_LIMIT = 4096
_PATH = re.compile(
    r"/api/v1/(?:sboms(?:/[^/]+(?:/(?:components|versions|reprocess|paths))?)?"
    r"|components(?:/search|/[^/]+/impact)?)\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_INT = re.compile(r"(?:0|[1-9][0-9]{0,5})\Z")


class SbomApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "SBOM_AUTHENTICATION_REQUIRED": "Authentication required.",
    "SBOM_ACCESS_DENIED": "SBOM access is not permitted.",
    "SBOM_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "SBOM_INVALID_REQUEST": "The SBOM request is invalid.",
    "SBOM_SUBJECT_INVALID": "The subject must be a sha256 artifact digest or a verified repository commit.",
    "SBOM_EVIDENCE_INVALID": "The evidence is not an SBOM.",
    "SBOM_EVIDENCE_UNAVAILABLE": "The SBOM evidence could not be read and verified.",
    "SBOM_NOT_FOUND": "The requested resource was not found.",
    "SBOM_INVALID_JSON": "The SBOM is not valid JSON.",
    "SBOM_DUPLICATE_KEY": "The SBOM contains duplicate JSON keys.",
    "SBOM_INVALID_DOCUMENT": "The SBOM structure is invalid.",
    "SBOM_INVALID_COMPONENT": "A component in the SBOM is invalid.",
    "SBOM_NOT_CYCLONEDX": "The document is not a CycloneDX SBOM.",
    "SBOM_NOT_SPDX": "The document is not an SPDX SBOM.",
    "SBOM_UNSUPPORTED_FORMAT": "Supported formats are CycloneDX JSON and SPDX JSON.",
    "SBOM_UNSUPPORTED_VERSION": "Supported versions are CycloneDX 1.4-1.6 and SPDX 2.2-2.3.",
    "SBOM_ADAPTER_UNAVAILABLE": "No enabled adapter can read this SBOM format.",
    "SBOM_ALREADY_CURRENT": "This SBOM was already read with the current adapter version.",
    "SBOM_SUPERSEDED": "A newer projection of this SBOM exists; reprocess that one.",
    "SBOM_GRAPH_DISABLED": "Graph views are temporarily disabled; component lists remain available.",
    "SBOM_DUPLICATE_REF": "The SBOM reuses a bom-ref.",
    "SBOM_LIMIT_EXCEEDED": "The SBOM exceeds a size, count or nesting limit.",
    "SBOM_INGEST_PAUSED": "SBOM registration is temporarily paused.",
    "SBOM_INTERNAL_ERROR": "The SBOM request could not be completed.",
    "SBOM_METHOD_NOT_ALLOWED": "The SBOM endpoint does not support this method.",
}


def is_sbom_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "sbom_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.sbom_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def sbom_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, SbomApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "SBOM_METHOD_NOT_ALLOWED" if status_code == 405 else "SBOM_INVALID_REQUEST"
        )
    else:
        code, status_code = "SBOM_INTERNAL_ERROR", 500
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


class SbomSummary(_Dto):
    sbomId: str
    evidenceId: str
    subjectKind: Literal["artifact", "repository_revision"]
    subjectIdentity: str
    repositoryId: str | None
    format: Literal["cyclonedx-json", "spdx-json"]
    specVersion: Literal["1.4", "1.5", "1.6", "SPDX-2.2", "SPDX-2.3"]
    adapterVersion: str
    componentCount: int = Field(ge=0)
    dependencyCount: int = Field(ge=0)
    skippedCount: int = Field(ge=0)
    cycleCount: int = Field(ge=0)
    ignoredCount: int = Field(ge=0)
    supersedesSbomId: str | None
    warnings: list[str]
    createdAt: str


class SbomDetail(SbomSummary):
    serialNumber: str | None
    supersededBySbomId: str | None
    ecosystems: dict[str, int]


class SbomVersionItem(SbomSummary):
    current: bool


class SbomVersions(_Dto):
    sbomId: str
    items: list[SbomVersionItem]


class SbomReprocess(_Dto):
    schemaVersion: Literal["sbom-reprocess-v1"]


class SbomList(_Dto):
    items: list[SbomSummary]
    truncated: bool


class SbomComponentItem(_Dto):
    bomRef: str
    componentId: str
    purl: str | None
    ecosystem: str
    group: str | None
    name: str
    version: str | None
    isRoot: bool
    direct: bool | None
    scope: Literal["required", "optional", "excluded"] | None
    licenses: list[str]
    dependsOn: list[str]
    dependsOnCount: int = Field(ge=0)
    dependentCount: int = Field(ge=0)


class SbomComponentPage(_Dto):
    sbomId: str
    items: list[SbomComponentItem]
    offset: int = Field(ge=0)
    nextOffset: int | None


class ComponentUsageItem(_Dto):
    sbomId: str
    subjectKind: Literal["artifact", "repository_revision"]
    subjectIdentity: str
    bomRef: str
    direct: bool | None
    version: str | None
    registeredAt: str


class ComponentUsage(_Dto):
    purl: str
    items: list[ComponentUsageItem]
    truncated: bool


class SbomSubject(_Dto):
    artifactDigest: str | None = Field(default=None, max_length=71)
    repositoryId: str | None = Field(default=None, min_length=36, max_length=36)
    revision: str | None = Field(default=None, max_length=64)


class SbomRegistration(_Dto):
    schemaVersion: Literal["sbom-registration-v1"]
    evidenceId: str = Field(min_length=36, max_length=36)
    subject: SbomSubject


def sbom_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise SbomApiError(401, "SBOM_AUTHENTICATION_REQUIRED") from None
        raise SbomApiError(403, "SBOM_ACCESS_DENIED") from None
    except Exception:
        raise SbomApiError(503, "SBOM_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "sboms:read" in actor.scopes
    ):
        raise SbomApiError(403, "SBOM_ACCESS_DENIED")


def _require_write(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _WRITE_ROLES
        or actor.actor_type == "service"
        and "sboms:ingest" in actor.scopes
    ):
        raise SbomApiError(403, "SBOM_ACCESS_DENIED")


def _query(request: Request, allowed: frozenset[str]) -> dict[str, str]:
    pairs = request.query_params.multi_items()
    if len({key for key, _ in pairs}) != len(pairs) or any(
        key not in allowed or not value for key, value in pairs
    ):
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    return dict(pairs)


def _run(
    request: Request,
    operation: Callable[[Session], dict[str, object]],
    *,
    write: bool = False,
) -> dict[str, object]:
    from repocheck_api.supply_chain.service import SupplyChainError

    try:
        with request.app.state.session_factory() as session:
            if write:
                with session.begin():
                    return operation(session)
            return operation(session)
    except SupplyChainError as exc:
        raise SbomApiError(exc.status_code, exc.code) from None


@router.post(
    "/api/v1/sboms",
    response_model=SbomDetail,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": SbomRegistration.model_json_schema()}
            },
        }
    },
)
async def register(
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_write(actor)
    if not request.app.state.settings.sbom_ingest_enabled:
        raise SbomApiError(503, "SBOM_INGEST_PAUSED")
    _query(request, frozenset())
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise SbomApiError(400, "SBOM_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        registration = SbomRegistration.model_validate(
            json.loads(body, object_pairs_hook=unique_object)
        )
    except ValueError, ValidationError, RecursionError:
        raise SbomApiError(400, "SBOM_INVALID_REQUEST") from None

    from repocheck_api.scans.router import _resolve_store
    from repocheck_api.supply_chain.service import register_sbom

    reader = _resolve_store(request.app)
    created = True

    def operation(session: Session) -> dict[str, object]:
        nonlocal created
        result, created = register_sbom(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            evidence_id=registration.evidenceId,
            artifact_digest=registration.subject.artifactDigest,
            repository_id=registration.subject.repositoryId,
            revision=registration.subject.revision,
            reader=reader,
            request_id=_request_id(request),
            enabled_adapters=request.app.state.settings.sbom_adapters,
        )
        return result

    result = _run(request, operation, write=True)
    _response_headers(request, response)
    if not created:
        response.status_code = 200  # idempotent re-registration
    return result


@router.get("/api/v1/sboms", response_model=SbomList)
def sboms(
    request: Request, response: Response, actor: Actor = Depends(sbom_actor)
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.supply_chain.service import list_sboms

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_sboms(session, organisation_id=actor.organisation_id),
    )


class SbomCatalogue(_Dto):
    schemaVersion: Literal["sbom-catalogue-page-v1"]
    organisationId: str
    artifactDigest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    items: list[SbomSummary] = Field(max_length=100)
    nextCursor: str | None = Field(max_length=4096)


@router.get(
    "/api/v1/sboms/catalogue",
    response_model=SbomCatalogue,
    response_model_exclude_unset=True,
)
def sbom_catalogue(
    request: Request, response: Response, actor: Actor = Depends(sbom_actor)
) -> dict[str, object]:
    _require_read(actor)
    query = _query(request, frozenset({"limit", "cursor", "artifactDigest"}))
    raw_limit = query.get("limit", "25")
    if not _INT.fullmatch(raw_limit) or not 1 <= int(raw_limit) <= 100:
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    from repocheck_api.supply_chain.catalogue import list_catalogue

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_catalogue(
            session,
            organisation_id=actor.organisation_id,
            limit=int(raw_limit),
            cursor=query.get("cursor"),
            artifact_digest=query.get("artifactDigest"),
        ),
    )


@router.get("/api/v1/sboms/{sbom_id}", response_model=SbomDetail)
def sbom(
    sbom_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.supply_chain.service import sbom_detail

    _response_headers(request, response)
    return _run(
        request,
        lambda session: sbom_detail(
            session, organisation_id=actor.organisation_id, sbom_id=sbom_id
        ),
    )


@router.get("/api/v1/sboms/{sbom_id}/components", response_model=SbomComponentPage)
def sbom_components(
    sbom_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"offset", "limit"}))
    for key in values:
        if not _INT.fullmatch(values[key]):
            raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    from repocheck_api.supply_chain.service import list_sbom_components

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_sbom_components(
            session,
            organisation_id=actor.organisation_id,
            sbom_id=sbom_id,
            offset=int(values.get("offset", "0")),
            limit=int(values.get("limit", "100")),
        ),
    )


@router.get("/api/v1/components", response_model=ComponentUsage)
def components(
    request: Request, response: Response, actor: Actor = Depends(sbom_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"purl"}))
    if "purl" not in values:
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    from repocheck_api.supply_chain.service import component_usage

    _response_headers(request, response)
    return _run(
        request,
        lambda session: component_usage(
            session, organisation_id=actor.organisation_id, purl=values["purl"]
        ),
    )


@router.get("/api/v1/sboms/{sbom_id}/versions", response_model=SbomVersions)
def sbom_versions(
    sbom_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.supply_chain.service import sbom_versions as versions

    _response_headers(request, response)
    return _run(
        request,
        lambda session: versions(
            session, organisation_id=actor.organisation_id, sbom_id=sbom_id
        ),
    )


@router.post(
    "/api/v1/sboms/{sbom_id}/reprocess",
    response_model=SbomDetail,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": SbomReprocess.model_json_schema()}
            },
        }
    },
)
async def reprocess(
    sbom_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_write(actor)
    if not request.app.state.settings.sbom_ingest_enabled:
        raise SbomApiError(503, "SBOM_INGEST_PAUSED")
    _query(request, frozenset())
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    body = await request.body()
    try:
        if len(body) > _BODY_LIMIT:
            raise ValueError("Body too large")
        SbomReprocess.model_validate(json.loads(body))
    except ValueError, ValidationError, RecursionError:
        raise SbomApiError(400, "SBOM_INVALID_REQUEST") from None
    from repocheck_api.scans.router import _resolve_store
    from repocheck_api.supply_chain.service import reprocess_sbom

    reader = _resolve_store(request.app)
    _response_headers(request, response)
    return _run(
        request,
        lambda session: reprocess_sbom(
            session,
            organisation_id=actor.organisation_id,
            sbom_id=sbom_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            reader=reader,
            request_id=_request_id(request),
            enabled_adapters=request.app.state.settings.sbom_adapters,
        ),
        write=True,
    )


class GraphEvidence(_Dto):
    evidence: Literal["declared_in_sbom"]
    reachability: Literal["not_assessed"]


class GraphComponent(_Dto):
    componentId: str
    purl: str | None
    ecosystem: str
    group: str | None
    name: str
    version: str | None


class ImpactBuildProvenanceClaim(_Dto):
    provenanceId: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    evidenceId: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    artifactDigest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    statementDigest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    subjectBinding: Literal["statement_subject", "uploader_declared"]
    registeredAt: str
    buildStartedAt: str | None
    buildFinishedAt: str | None

    @field_validator("registeredAt", "buildStartedAt", "buildFinishedAt")
    @classmethod
    def valid_utc(cls, value: str | None) -> str | None:
        if value is not None:
            if (
                re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
                    value,
                )
                is None
            ):
                raise ValueError("Expected a canonical UTC timestamp")
            datetime.fromisoformat(value)
        return value


class ImpactBuildProvenance(_Dto):
    state: Literal["not_authorized", "unknown", "retained"]
    evidence: Literal["provenance_claims"]
    signatureTrust: Literal["not_assessed"]
    execution: Literal["not_assessed"]
    items: list[ImpactBuildProvenanceClaim] = Field(max_length=20)
    truncated: bool

    @model_validator(mode="after")
    def consistent_state(self) -> ImpactBuildProvenance:
        if (self.state == "retained") != bool(self.items):
            raise ValueError("Inconsistent provenance state")
        if self.state == "not_authorized" and self.truncated:
            raise ValueError("Unauthorized provenance has no coverage assessment")
        return self


class ImpactSubject(_Dto):
    sbomId: str
    subjectKind: Literal["artifact", "repository_revision"]
    subjectIdentity: str
    repositoryId: str | None
    repositoryName: str | None
    projectId: str | None
    projectName: str | None
    bomRef: str
    isRoot: bool
    direct: bool | None
    registeredAt: str
    builds: None
    deployments: None
    buildProvenance: ImpactBuildProvenance

    @model_validator(mode="after")
    def bound_provenance(self) -> ImpactSubject:
        if self.buildProvenance.items and (
            self.subjectKind != "artifact"
            or any(
                item.artifactDigest != self.subjectIdentity
                for item in self.buildProvenance.items
            )
        ):
            raise ValueError("Provenance must bind the exact artifact subject")
        return self


class ImpactProject(_Dto):
    projectId: str
    projectName: str
    subjects: int = Field(ge=0)


class ComponentImpact(GraphEvidence):
    component: GraphComponent
    projectFilter: str | None
    sbomFilter: str | None = None
    subjects: list[ImpactSubject]
    projects: list[ImpactProject]
    unscopedSubjects: int = Field(ge=0)
    truncated: bool

    @model_validator(mode="after")
    def bounded_claim_entries(self) -> ComponentImpact:
        if sum(len(subject.buildProvenance.items) for subject in self.subjects) > 500:
            raise ValueError("Provenance response budget exceeded")
        return self


class SharedComponent(GraphComponent):
    subjects: int = Field(ge=1)


class SharedComponents(GraphEvidence):
    items: list[SharedComponent]
    offset: int = Field(ge=0)
    nextOffset: int | None


class PathStep(_Dto):
    bomRef: str
    name: str
    version: str | None
    purl: str | None


class DependencyPaths(GraphEvidence):
    sbomId: str
    target: PathStep
    startsFrom: Literal["root", "entry_points"]
    paths: list[list[PathStep]]
    truncated: bool
    truncationReason: Literal["limit", "depth", "budget"] | None
    maxDepth: int


def _graph_enabled(request: Request) -> None:
    if not request.app.state.settings.sbom_graph_enabled:
        raise SbomApiError(503, "SBOM_GRAPH_DISABLED")


def _bounded_int(values: dict[str, str], key: str, default: int) -> int:
    value = values.get(key)
    if value is None:
        return default
    if not _INT.fullmatch(value):
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    return int(value)


@router.get("/api/v1/components/search", response_model=SharedComponents)
def component_search(
    request: Request, response: Response, actor: Actor = Depends(sbom_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"q", "offset", "limit"}))
    from repocheck_api.supply_chain.graph import shared_components

    _response_headers(request, response)
    return _run(
        request,
        lambda session: shared_components(
            session,
            organisation_id=actor.organisation_id,
            query=values.get("q"),
            offset=_bounded_int(values, "offset", 0),
            limit=_bounded_int(values, "limit", 25),
        ),
    )


@router.get(
    "/api/v1/components/{component_id}/impact",
    response_model=ComponentImpact,
    response_model_exclude_unset=True,
    openapi_extra={
        "parameters": [
            {
                "name": "projectId",
                "in": "query",
                "schema": {"type": "string", "format": "uuid"},
            },
            {
                "name": "sbomId",
                "in": "query",
                "schema": {"type": "string", "format": "uuid"},
            },
        ]
    },
)
def component_impact(
    component_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_read(actor)
    _graph_enabled(request)
    values = _query(request, frozenset({"projectId", "sbomId"}))
    project_id = values.get("projectId")
    sbom_id = values.get("sbomId")
    if any(not _UUID.fullmatch(value) for value in values.values()):
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    from repocheck_api.supply_chain.graph import component_impact as impact
    from repocheck_api.supply_chain.provenance_router import ProvenanceApiError
    from repocheck_api.supply_chain.provenance_router import (
        _require as require_provenance,
    )

    try:
        require_provenance(actor, write=False)
        include_build_provenance = True
    except ProvenanceApiError:
        include_build_provenance = False

    _response_headers(request, response)
    return _run(
        request,
        lambda session: impact(
            session,
            organisation_id=actor.organisation_id,
            component_id=component_id,
            project_id=project_id,
            sbom_id=sbom_id,
            include_build_provenance=include_build_provenance,
        ),
    )


@router.get("/api/v1/sboms/{sbom_id}/paths", response_model=DependencyPaths)
def sbom_paths(
    sbom_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(sbom_actor),
) -> dict[str, object]:
    _require_read(actor)
    _graph_enabled(request)
    values = _query(request, frozenset({"to", "maxDepth", "limit"}))
    target = values.get("to")
    if target is None or len(target) > 512:
        raise SbomApiError(400, "SBOM_INVALID_REQUEST")
    from repocheck_api.supply_chain.graph import dependency_paths

    _response_headers(request, response)
    return _run(
        request,
        lambda session: dependency_paths(
            session,
            organisation_id=actor.organisation_id,
            sbom_id=sbom_id,
            bom_ref=target,
            max_depth=_bounded_int(values, "maxDepth", 16),
            limit=_bounded_int(values, "limit", 10),
        ),
    )


__all__ = ["SbomApiError", "is_sbom_path", "router", "sbom_error_handler"]
