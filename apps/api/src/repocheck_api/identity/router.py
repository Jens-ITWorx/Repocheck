from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from repocheck_api.identity.access import SCOPES
from repocheck_api.identity.auth import (
    Actor,
    administrator_actor,
    current_actor,
    hash_service_token,
)
from repocheck_api.models import (
    ApiToken,
    AuditEvent,
    Organisation,
    ServiceIdentity,
)

router = APIRouter(prefix="/api/v1", tags=["identity"])


class ActorResponse(BaseModel):
    actor_type: str
    actor_id: str
    organisation_id: str
    role: str | None
    scopes: list[str]


class OrganisationResponse(BaseModel):
    id: str
    slug: str
    name: str
    mode: str


class ServiceIdentityCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(pattern="^(ci|collector|agent|integration)$")
    scopes: list[str] = Field(default_factory=list, max_length=100)


class ServiceIdentityCreated(BaseModel):
    id: str
    organisation_id: str
    name: str
    kind: str
    scopes: list[str]
    token: str


@router.get("/me", response_model=ActorResponse)
def me(actor: Actor = Depends(current_actor)) -> ActorResponse:
    return ActorResponse(
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        organisation_id=actor.organisation_id,
        role=actor.role,
        scopes=list(actor.scopes),
    )


@router.get(
    "/organisations/{organisation_id}",
    response_model=OrganisationResponse,
)
def organisation(
    organisation_id: str,
    request: Request,
    actor: Actor = Depends(current_actor),
) -> OrganisationResponse:
    if actor.organisation_id != organisation_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organisation scope denied",
        )

    with request.app.state.session_factory() as session:
        item = session.get(Organisation, organisation_id)
        if item is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Organisation not found",
            )

        return OrganisationResponse(
            id=item.id,
            slug=item.slug,
            name=item.name,
            mode=item.mode,
        )


@router.post(
    "/admin/service-identities",
    response_model=ServiceIdentityCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_service_identity(
    body: ServiceIdentityCreate,
    request: Request,
    actor: Actor = Depends(administrator_actor),
) -> ServiceIdentityCreated:
    # Kept for existing automation, so cross-kind combinations stay allowed, but
    # a misspelled or invented scope never becomes a silently stored token right.
    if not set(body.scopes) <= set(SCOPES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unknown scope",
        )
    token = "vw_" + secrets.token_urlsafe(32)

    with request.app.state.session_factory() as session:
        existing = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == actor.organisation_id,
                ServiceIdentity.name == body.name,
            )
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Service identity name already exists",
            )

        identity = ServiceIdentity(
            organisation_id=actor.organisation_id,
            name=body.name,
            kind=body.kind,
        )
        session.add(identity)
        session.flush()

        api_token = ApiToken(
            service_identity_id=identity.id,
            token_hash=hash_service_token(token),
            scopes=sorted(set(body.scopes)),
        )
        session.add(api_token)
        session.add(
            AuditEvent(
                organisation_id=actor.organisation_id,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="service_identity.created",
                target_type="service_identity",
                target_id=identity.id,
                payload={
                    "kind": identity.kind,
                    "scopes": api_token.scopes,
                },
            )
        )
        session.commit()

        return ServiceIdentityCreated(
            id=identity.id,
            organisation_id=identity.organisation_id,
            name=identity.name,
            kind=identity.kind,
            scopes=list(api_token.scopes),
            token=token,
        )
