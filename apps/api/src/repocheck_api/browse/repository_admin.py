"""Tenant-bound metadata reads for existing repository administration actions."""

from __future__ import annotations

import re

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from repocheck_api.models import (
    Repository,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    RepositoryInventoryVerifier,
    RepositoryRevision,
)

from .common import (
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from .inventory import _after_position
from .visibility import repository_is_visible

MESSAGES = {
    "REPOSITORY_ADMIN_INVALID_REQUEST": (
        400,
        "The repository administration request is invalid.",
    ),
    "REPOSITORY_ADMIN_AUTHENTICATION_REQUIRED": (401, "Authentication required."),
    "REPOSITORY_ADMIN_ACCESS_DENIED": (
        403,
        "Repository administration access is not permitted.",
    ),
    "REPOSITORY_ADMIN_NOT_FOUND": (404, "The requested repository was not found."),
    "REPOSITORY_ADMIN_METHOD_NOT_ALLOWED": (
        405,
        "This repository action does not support the method.",
    ),
    "REPOSITORY_ADMIN_INTEGRITY_FAILED": (
        503,
        "Repository administration metadata could not be verified.",
    ),
    "REPOSITORY_ADMIN_UNAVAILABLE": (
        503,
        "Repository administration is temporarily unavailable.",
    ),
}


class RepositoryAdminError(Exception):
    def __init__(self, code: str):
        self.code = code
        self.status_code, self.message = MESSAGES[code]
        super().__init__(code)


def _repository(
    session: Session, organisation_id: str, repository_id: str
) -> Repository:
    row = session.scalar(
        select(Repository).where(
            Repository.organisation_id == organisation_id,
            Repository.id == repository_id,
            repository_is_visible(),
        )
    )
    if row is None:
        raise RepositoryAdminError("REPOSITORY_ADMIN_NOT_FOUND")
    return row


def list_branches(
    session: Session, *, organisation_id: str, repository_id: str, page: PageRequest
):
    repository = _repository(session, organisation_id, repository_id)
    resource, filters = "repository-branches-v1", {"repositoryId": repository_id}
    position = decode_cursor(
        page, organisation_id=organisation_id, resource=resource, filters=filters
    )
    created_key = timestamp_order_key(session, RepositoryBranch.created_at)
    query = (
        select(
            RepositoryBranch,
            RepositoryRevision.id.label("head_id"),
            RepositoryRevision.revision.label("commit_sha"),
            RepositoryRevision.object_format.label("object_format"),
            RepositoryRevision.verified_at.label("verified_at"),
            RepositoryBranchHeadEvent.id.label("event_id"),
        )
        .outerjoin(
            RepositoryRevision,
            and_(
                RepositoryRevision.organisation_id == RepositoryBranch.organisation_id,
                RepositoryRevision.repository_id == RepositoryBranch.repository_id,
                RepositoryRevision.id == RepositoryBranch.head_revision_id,
            ),
        )
        .outerjoin(
            RepositoryBranchHeadEvent,
            and_(
                RepositoryBranchHeadEvent.organisation_id
                == RepositoryBranch.organisation_id,
                RepositoryBranchHeadEvent.repository_id
                == RepositoryBranch.repository_id,
                RepositoryBranchHeadEvent.branch_id == RepositoryBranch.id,
                RepositoryBranchHeadEvent.generation
                == RepositoryBranch.head_generation,
                RepositoryBranchHeadEvent.revision_id
                == RepositoryBranch.head_revision_id,
            ),
        )
        .where(
            RepositoryBranch.organisation_id == organisation_id,
            RepositoryBranch.repository_id == repository_id,
        )
    )
    if position is not None:
        query = query.where(_after_position(created_key, RepositoryBranch.id, position))
    rows = session.execute(
        query.order_by(created_key.desc(), RepositoryBranch.id.desc()).limit(
            page.limit + 1
        )
    ).all()
    items = []
    for row in rows[: page.limit]:
        branch = row[0]
        head = None
        if branch.head_generation > 0:
            if (
                row.head_id != branch.head_revision_id
                or row.event_id is None
                or row.object_format not in {"sha1", "sha256"}
                or not isinstance(row.commit_sha, str)
                or re.fullmatch(
                    r"[0-9a-f]{40}" if row.object_format == "sha1" else r"[0-9a-f]{64}",
                    row.commit_sha,
                )
                is None
            ):
                raise RepositoryAdminError("REPOSITORY_ADMIN_INTEGRITY_FAILED")
            head = {
                "revisionId": row.head_id,
                "commitSha": row.commit_sha,
                "objectFormat": row.object_format,
                "verifiedAt": utc_text(row.verified_at),
            }
        elif branch.head_generation != 0 or branch.head_revision_id is not None:
            raise RepositoryAdminError("REPOSITORY_ADMIN_INTEGRITY_FAILED")
        items.append(
            {
                "branchId": branch.id,
                "canonicalRef": branch.canonical_ref,
                "isTracked": branch.is_tracked,
                "headGeneration": branch.head_generation,
                "head": head,
                "createdAt": utc_text(branch.created_at),
            }
        )
    cursor = None
    if len(rows) > page.limit:
        last = rows[page.limit - 1][0]
        cursor = encode_cursor(
            page,
            organisation_id=organisation_id,
            resource=resource,
            filters=filters,
            sort_value=utc_text(last.created_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "repository-branches-v1",
        "organisationId": organisation_id,
        "repositoryId": repository_id,
        "projectId": repository.project_id,
        "items": items,
        "nextCursor": cursor,
    }


def list_verifiers(
    session: Session,
    *,
    organisation_id: str,
    repository_id: str,
    limit: int,
    offset: int,
):
    repository = _repository(session, organisation_id, repository_id)
    rows = list(
        session.scalars(
            select(RepositoryInventoryVerifier)
            .where(
                RepositoryInventoryVerifier.organisation_id == organisation_id,
                RepositoryInventoryVerifier.repository_id == repository_id,
            )
            .order_by(
                RepositoryInventoryVerifier.created_at.desc(),
                RepositoryInventoryVerifier.id.desc(),
            )
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "repository-verifiers-v1",
        "organisationId": organisation_id,
        "repositoryId": repository_id,
        "projectId": repository.project_id,
        "items": [
            {
                "verifierGrantId": row.id,
                "serviceIdentityId": row.service_identity_id,
                "createdAt": utc_text(row.created_at),
                "revokedAt": None
                if row.revoked_at is None
                else utc_text(row.revoked_at),
            }
            for row in rows[:limit]
        ],
        "offset": offset,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
