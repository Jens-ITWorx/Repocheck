"""Bounded reads only; existing V2 services own tracking and verifier mutations."""

from __future__ import annotations

import re
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

from .common import BrowseError, PageRequest
from .repository_admin import RepositoryAdminError, list_branches, list_verifiers
from .router import BrowseApiError, _require_findings_read

router = APIRouter(prefix="/api/v1", tags=["repository-administration"])
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
Id = Annotated[str, Field(pattern="^" + UUID + "$")]


def is_repository_admin_path(path: str) -> bool:
    return (
        re.fullmatch(
            r"/api/v1/(?:repositories/[^/]+/branches|admin/repositories/[^/]+/inventory-verifiers)",
            path,
        )
        is not None
    )


def repository_admin_error_handler(request: Request, exc: Exception):
    if isinstance(exc, RepositoryAdminError):
        error = exc
    elif isinstance(exc, StarletteHTTPException):
        error = RepositoryAdminError(
            "REPOSITORY_ADMIN_METHOD_NOT_ALLOWED"
            if exc.status_code == 405
            else "REPOSITORY_ADMIN_NOT_FOUND"
            if exc.status_code == 404
            else "REPOSITORY_ADMIN_INVALID_REQUEST"
        )
    else:
        error = RepositoryAdminError("REPOSITORY_ADMIN_UNAVAILABLE")
    identifier = str(uuid4())
    return JSONResponse(
        status_code=error.status_code,
        content={
            "error": {
                "code": error.code,
                "message": error.message,
                "requestId": identifier,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store", "X-Request-ID": identifier},
    )


def repository_admin_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        raise RepositoryAdminError(
            "REPOSITORY_ADMIN_AUTHENTICATION_REQUIRED"
            if exc.status_code == 401
            else "REPOSITORY_ADMIN_ACCESS_DENIED"
        ) from None
    except Exception:
        raise RepositoryAdminError("REPOSITORY_ADMIN_UNAVAILABLE") from None


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class BranchHead(Dto):
    revisionId: Id
    commitSha: str = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
    objectFormat: Literal["sha1", "sha256"]
    verifiedAt: str

    @model_validator(mode="after")
    def digest_format(self):
        if len(self.commitSha) != (40 if self.objectFormat == "sha1" else 64):
            raise ValueError("Invalid retained revision format")
        return self


class Branch(Dto):
    branchId: Id
    canonicalRef: str = Field(min_length=1, max_length=256)
    isTracked: bool
    headGeneration: int = Field(ge=0, le=9007199254740991)
    head: BranchHead | None
    createdAt: str

    @model_validator(mode="after")
    def head_pair(self):
        if (self.headGeneration == 0) != (self.head is None):
            raise ValueError("Invalid retained head pair")
        return self


class BranchList(Dto):
    schemaVersion: Literal["repository-branches-v1"]
    organisationId: Id
    repositoryId: Id
    projectId: Id
    items: list[Branch] = Field(max_length=50)
    nextCursor: str | None = Field(max_length=4096)


class Verifier(Dto):
    verifierGrantId: Id
    serviceIdentityId: Id
    createdAt: str
    revokedAt: str | None


class VerifierList(Dto):
    schemaVersion: Literal["repository-verifiers-v1"]
    organisationId: Id
    repositoryId: Id
    projectId: Id
    items: list[Verifier] = Field(max_length=50)
    offset: int = Field(ge=0, le=100000)
    nextOffset: int | None = Field(ge=0, le=100050)


def _values(request, allowed):
    pairs = request.query_params.multi_items()
    if (
        len({name for name, _ in pairs}) != len(pairs)
        or not set(request.query_params) <= allowed
    ):
        raise RepositoryAdminError("REPOSITORY_ADMIN_INVALID_REQUEST")
    return dict(pairs)


def _integer(value, minimum, maximum):
    if (
        re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", value) is None
        or not minimum <= int(value) <= maximum
    ):
        raise RepositoryAdminError("REPOSITORY_ADMIN_INVALID_REQUEST")
    return int(value)


def _run(request, response, actor, repository_id, operation):
    if re.fullmatch(UUID, repository_id) is None:
        raise RepositoryAdminError("REPOSITORY_ADMIN_NOT_FOUND")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = str(uuid4())
    try:
        with request.app.state.session_factory() as session:
            return operation(session)
    except RepositoryAdminError:
        raise
    except BrowseError as exc:
        raise RepositoryAdminError(
            "REPOSITORY_ADMIN_INVALID_REQUEST"
            if exc.status_code == 400
            else "REPOSITORY_ADMIN_INTEGRITY_FAILED"
        ) from None
    except Exception:
        raise RepositoryAdminError("REPOSITORY_ADMIN_UNAVAILABLE") from None


@router.get("/repositories/{repository_id}/branches", response_model=BranchList)
def branches(
    repository_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(repository_admin_actor),
):
    try:
        _require_findings_read(actor, str(uuid4()))
    except BrowseApiError:
        raise RepositoryAdminError("REPOSITORY_ADMIN_ACCESS_DENIED") from None
    values = _values(request, {"limit", "cursor"})
    try:
        page = PageRequest(
            limit=_integer(values.get("limit", "50"), 1, 50),
            cursor=values.get("cursor"),
        )
    except BrowseError:
        raise RepositoryAdminError("REPOSITORY_ADMIN_INVALID_REQUEST") from None
    return _run(
        request,
        response,
        actor,
        repository_id,
        lambda session: list_branches(
            session,
            organisation_id=actor.organisation_id,
            repository_id=repository_id,
            page=page,
        ),
    )


@router.get(
    "/admin/repositories/{repository_id}/inventory-verifiers",
    response_model=VerifierList,
)
def verifiers(
    repository_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(repository_admin_actor),
):
    if actor.actor_type != "user" or actor.role != "administrator":
        raise RepositoryAdminError("REPOSITORY_ADMIN_ACCESS_DENIED")
    values = _values(request, {"limit", "offset"})
    limit, offset = (
        _integer(values.get("limit", "25"), 1, 50),
        _integer(values.get("offset", "0"), 0, 100000),
    )
    return _run(
        request,
        response,
        actor,
        repository_id,
        lambda session: list_verifiers(
            session,
            organisation_id=actor.organisation_id,
            repository_id=repository_id,
            limit=limit,
            offset=offset,
        ),
    )
