"""Register and read provenance statements for artifact digests (E01).

Registration reads retained evidence (class ``provenance`` or
``attestation``), parses it with the allowlisted parser and binds it to one
artifact digest:

- ``statement_subject``: the digest is one of the statement's subjects;
- ``uploader_declared``: the statement names no subjects (BuildKit stores
  image attestations this way and relies on the attestation manifest), so the
  binding is only as good as the uploader's claim.

A statement whose subjects do not include the digest is refused. Nothing is
verified here; signatures and trust decisions are E02 (``verification.py``).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
)
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    EvidenceObject,
    ProvenanceStatement,
    ProvenanceVerification,
    new_id,
)

from .provenance_parser import (
    MAX_BYTES,
    PARSER_VERSION,
    ProvenanceError,
    parse_provenance,
)
from .service import VerifiedReader

LIST_LIMIT = 100


class ProvenanceServiceError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def _read(reader: VerifiedReader, evidence: EvidenceObject) -> bytes:
    try:
        stream = reader.get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            max_bytes=MAX_BYTES,
        )
        try:
            data = stream.read()  # type: ignore[attr-defined]
        finally:
            close = getattr(stream, "close", None)
            if close is not None:
                close()
    except Exception:
        raise ProvenanceServiceError(503, "PROVENANCE_EVIDENCE_UNAVAILABLE") from None
    if not isinstance(data, bytes) or len(data) != evidence.size_bytes:
        raise ProvenanceServiceError(503, "PROVENANCE_EVIDENCE_UNAVAILABLE")
    return data


def statement_dto(row: ProvenanceStatement, *, detail: bool) -> dict[str, object]:
    payload: dict[str, object] = {
        "provenanceId": row.id,
        "artifactDigest": row.artifact_digest,
        "evidenceId": row.evidence_id,
        "subjectBinding": row.subject_binding,
        "envelope": row.envelope,
        "predicateType": row.predicate_type,
        "parserVersion": row.parser_version,
        "statementSha256": f"sha256:{row.statement_sha256}",
        "builderId": row.builder_id,
        "buildType": row.build_type,
        "buildStartedAt": None
        if row.build_started_at is None
        else instant_text(row.build_started_at),
        "buildFinishedAt": None
        if row.build_finished_at is None
        else instant_text(row.build_finished_at),
        "subjectCount": row.subject_count,
        "materialCount": row.material_count,
        "verification": row.verification,
        "createdAt": instant_text(row.created_at),
    }
    if detail:
        payload["invocationId"] = row.invocation_id
        payload["subjects"] = row.subjects
        payload["materials"] = row.materials
        payload["materialsTruncated"] = row.materials_truncated
    return payload


def register_provenance(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    evidence_id: str,
    artifact_digest: str,
    reader: VerifiedReader,
    now: datetime,
) -> dict[str, object]:
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == organisation_id,
            EvidenceObject.id == evidence_id,
        )
    )
    if evidence is None:
        raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
    if evidence.evidence_class not in ("provenance", "attestation"):
        raise ProvenanceServiceError(400, "PROVENANCE_EVIDENCE_INVALID")
    if evidence.size_bytes > MAX_BYTES:
        raise ProvenanceServiceError(400, "PROVENANCE_LIMIT_EXCEEDED")
    existing = session.scalar(
        select(ProvenanceStatement).where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.evidence_id == evidence.id,
            ProvenanceStatement.artifact_digest == artifact_digest,
        )
    )
    if existing is not None:
        # Replaying the same registration changes nothing.
        raise ProvenanceServiceError(409, "PROVENANCE_ALREADY_REGISTERED")
    try:
        parsed = parse_provenance(_read(reader, evidence))
    except ProvenanceError as exc:
        status = 422 if exc.code == "PROVENANCE_UNSUPPORTED" else 400
        raise ProvenanceServiceError(status, exc.code) from None
    hex_digest = artifact_digest.removeprefix("sha256:")
    if parsed.subject_count == 0:
        binding = "uploader_declared"
    elif any(subject.sha256 == hex_digest for subject in parsed.subjects):
        binding = "statement_subject"
    else:
        raise ProvenanceServiceError(409, "PROVENANCE_SUBJECT_MISMATCH")
    row = ProvenanceStatement(
        id=new_id(),
        organisation_id=organisation_id,
        evidence_id=evidence.id,
        artifact_digest=artifact_digest,
        subject_binding=binding,
        envelope=parsed.envelope,
        statement_type=parsed.statement_type,
        predicate_type=parsed.predicate_type,
        parser_version=PARSER_VERSION,
        statement_sha256=parsed.statement_sha256,
        builder_id=parsed.builder_id,
        build_type=parsed.build_type,
        invocation_id=parsed.invocation_id,
        build_started_at=parsed.started_on,
        build_finished_at=parsed.finished_on,
        subjects=[
            {"name": item.name, "digest": f"sha256:{item.sha256}"}
            for item in parsed.subjects
        ],
        subject_count=parsed.subject_count,
        materials=[
            {
                "uri": item.uri,
                "digest": None if item.sha256 is None else f"sha256:{item.sha256}",
            }
            for item in parsed.materials
        ],
        material_count=len(parsed.materials),
        materials_truncated=parsed.materials_truncated,
        verification="unverified",
        registered_by_actor_type=actor_type,
        registered_by_actor_id=actor_id,
        created_at=now,
    )
    session.add(row)
    session.flush()
    return statement_dto(row, detail=True)


def list_provenance(
    session: Session, *, organisation_id: str, artifact_digest: str | None
) -> dict[str, object]:
    query = select(ProvenanceStatement).where(
        ProvenanceStatement.organisation_id == organisation_id
    )
    if artifact_digest is not None:
        query = query.where(ProvenanceStatement.artifact_digest == artifact_digest)
    rows = session.scalars(
        query.order_by(
            ProvenanceStatement.created_at.desc(), ProvenanceStatement.id.desc()
        ).limit(LIST_LIMIT + 1)
    ).all()
    return {
        **({"artifactDigest": artifact_digest} if artifact_digest is not None else {}),
        "items": _list_items(session, organisation_id, rows[:LIST_LIMIT]),
        "truncated": len(rows) > LIST_LIMIT,
    }


def _list_items(
    session: Session, organisation_id: str, rows: Sequence[ProvenanceStatement]
) -> list[dict[str, object]]:
    from .verification import latest_results

    latest = latest_results(session, organisation_id, [row.id for row in rows])
    return [
        {**statement_dto(row, detail=False), "latestVerification": latest.get(row.id)}
        for row in rows
    ]


def list_provenance_catalogue(
    session: Session,
    *,
    organisation_id: str,
    artifact_digest: str | None,
    limit: int,
    cursor: str | None,
) -> dict[str, object]:
    filters = {"artifactDigest": artifact_digest} if artifact_digest is not None else {}
    resource = "provenance_catalogue"
    try:
        page = PageRequest(limit=limit, cursor=cursor)
        position = decode_cursor(
            page, organisation_id=organisation_id, resource=resource, filters=filters
        )
        created = timestamp_order_key(session, ProvenanceStatement.created_at)
        query = select(ProvenanceStatement).where(
            ProvenanceStatement.organisation_id == organisation_id
        )
        if artifact_digest is not None:
            query = query.where(ProvenanceStatement.artifact_digest == artifact_digest)
        if position is not None:
            sort_value, item_id = position
            instant = datetime.fromisoformat(sort_value)
            query = query.where(
                or_(
                    created < instant,
                    and_(created == instant, ProvenanceStatement.id < item_id),
                )
            )
        rows = session.scalars(
            query.order_by(created.desc(), ProvenanceStatement.id.desc()).limit(
                page.limit + 1
            )
        ).all()
        kept = rows[: page.limit]
        next_cursor = None
        if len(rows) > page.limit:
            anchor = kept[-1]
            next_cursor = encode_cursor(
                page,
                organisation_id=organisation_id,
                resource=resource,
                filters=filters,
                sort_value=instant_text(anchor.created_at),
                item_id=anchor.id,
            )
    except BrowseError:
        raise ProvenanceServiceError(400, "PROVENANCE_INVALID_REQUEST") from None
    return {
        "schemaVersion": "provenance-catalogue-page-v1",
        "organisationId": organisation_id,
        **filters,
        "items": _list_items(session, organisation_id, kept),
        "nextCursor": next_cursor,
    }


def get_provenance(
    session: Session,
    *,
    organisation_id: str,
    provenance_id: str,
    verification_id: str | None = None,
) -> dict[str, object]:
    row = session.scalar(
        select(ProvenanceStatement).where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.id == provenance_id,
        )
    )
    if row is None:
        raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
    from .verification import verification_dto, verifications

    statement = statement_dto(row, detail=True)
    if verification_id is not None:
        selected = session.scalar(
            select(ProvenanceVerification).where(
                ProvenanceVerification.organisation_id == organisation_id,
                ProvenanceVerification.statement_id == row.id,
                ProvenanceVerification.id == verification_id,
            )
        )
        if selected is None:
            raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
        return {**statement, "selectedVerification": verification_dto(selected)}
    history = verifications(session, organisation_id, row.id)
    return {
        **statement,
        "latestVerification": history[0] if history else None,
        "verifications": history,
    }
