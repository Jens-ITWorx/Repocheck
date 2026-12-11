"""Bounded current-reading catalogue; legacy lists remain unchanged."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.models import Sbom

from .service import _DIGEST, SupplyChainError, _current_filter, _summary


def list_catalogue(
    session: Session,
    *,
    organisation_id: str,
    limit: int = 25,
    cursor: str | None = None,
    artifact_digest: str | None = None,
) -> dict[str, object]:
    try:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
        if artifact_digest is not None and not _DIGEST.fullmatch(artifact_digest):
            raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
        filters = (
            {"artifactDigest": artifact_digest} if artifact_digest is not None else {}
        )
        page = PageRequest(limit=limit, cursor=cursor)
        position = decode_cursor(
            page,
            organisation_id=organisation_id,
            resource="sbom_catalogue",
            filters=filters,
        )
        created = timestamp_order_key(session, Sbom.created_at)
        query = select(Sbom).where(
            Sbom.organisation_id == organisation_id, _current_filter()
        )
        if artifact_digest is not None:
            query = query.where(
                Sbom.subject_kind == "artifact",
                Sbom.subject_identity == artifact_digest,
            )
        if position is not None:
            instant = datetime.fromisoformat(position[0].replace("Z", "+00:00"))
            query = query.where(
                or_(created < instant, and_(created == instant, Sbom.id < position[1]))
            )
        rows = session.scalars(
            query.order_by(created.desc(), Sbom.id.desc()).limit(limit + 1)
        ).all()
        next_cursor = None
        if len(rows) > limit:
            anchor = rows[limit - 1]
            next_cursor = encode_cursor(
                page,
                organisation_id=organisation_id,
                resource="sbom_catalogue",
                filters=filters,
                sort_value=utc_text(anchor.created_at),
                item_id=anchor.id,
            )
        return {
            "schemaVersion": "sbom-catalogue-page-v1",
            "organisationId": organisation_id,
            **filters,
            "items": [_summary(row) for row in rows[:limit]],
            "nextCursor": next_cursor,
        }
    except BrowseError:
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST") from None
