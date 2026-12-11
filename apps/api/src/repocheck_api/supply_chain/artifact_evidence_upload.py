"""Atomic narrow statement upload; authenticated claims confer no new trust."""

from __future__ import annotations

import hashlib
from io import BytesIO

from sqlalchemy import select

from repocheck_api.evidence import EvidenceError
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy import _lock_organisation
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.models import ArtifactEvidenceRecord, EvidenceObject

from . import artifact_evidence as service


def upload_record(
    session, actor, provenance_id, request_id, statement_utf8, reader, request_audit_id
):
    for identifier in (provenance_id, request_id):
        if type(identifier) is not str or service.UUID.fullmatch(identifier) is None:
            raise service._invalid()
    if type(statement_utf8) is not str:
        raise service._invalid()
    try:
        raw = statement_utf8.encode("utf-8")
    except UnicodeError:
        raise service._invalid() from None
    if not 1 <= len(raw) <= service.MAX_BYTES:
        raise service.ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
    service.require_access(session, actor, write=True)
    _lock_organisation(session, actor.organisation_id)
    service.require_access(session, actor, write=True)
    raw_sha = hashlib.sha256(raw).hexdigest()
    existing = session.scalar(
        select(ArtifactEvidenceRecord).where(
            ArtifactEvidenceRecord.organisation_id == actor.organisation_id,
            ArtifactEvidenceRecord.request_id == request_id,
        )
    )
    if existing is not None:
        row, retained = service.verified_record(
            session, actor.organisation_id, existing.id
        )
        evidence = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == actor.organisation_id,
                EvidenceObject.id == row.evidence_id,
            )
        )
        if (
            row.provenance_id != provenance_id
            or evidence is None
            or evidence.sha256 != raw_sha
            or evidence.size_bytes != len(raw)
        ):
            raise service.ArtifactEvidenceError(409, "ARTIFACT_EVIDENCE_CONFLICT")
        document = service.parse_statement(raw, at=service._utc(row.created_at))
        encoded = canonical_json(document)
        if (
            hashlib.sha256(encoded.encode()).hexdigest() != row.statement_digest
            or encoded != row.statement_json
        ):
            raise service.ArtifactEvidenceError(409, "ARTIFACT_EVIDENCE_CONFLICT")
        # All replay checks use retained SQL metadata. Even constructing a
        # storage client is unnecessary and forbidden on this exact retry path.
        return service._detail(session, row, retained)
    at = service._clock(session)
    document = service.parse_statement(raw, at=at)
    encoded = canonical_json(document)
    if len(encoded.encode("utf-8")) > service.MAX_BYTES:
        raise service.ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
    service._target_refs(session, actor.organisation_id, provenance_id, document)
    collision = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == actor.organisation_id,
            EvidenceObject.sha256 == raw_sha,
        )
    )
    if collision is not None and (
        collision.evidence_class != "attestation"
        or collision.content_type != "application/json"
        or collision.size_bytes != len(raw)
        or collision.immutable is not True
        or collision.object_key != f"{actor.organisation_id}/{raw_sha[:2]}/{raw_sha}"
    ):
        raise service.ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_OBJECT_INVALID")
    try:
        store = reader() if callable(reader) else reader
        evidence, _ = ingest_evidence(
            session,
            store,
            actor,
            BytesIO(raw),
            sha256=raw_sha,
            content_type="application/json",
            evidence_class="attestation",
            request_id=request_audit_id,
            max_bytes=service.MAX_BYTES,
        )
    except EvidenceError as exc:
        if exc.status_code in {400, 415, 422}:
            raise service._invalid() from None
        raise service.ArtifactEvidenceError(
            exc.status_code if exc.status_code in {409, 410, 413} else 503,
            "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED"
            if exc.status_code == 413
            else "ARTIFACT_EVIDENCE_OBJECT_UNAVAILABLE",
        ) from None
    except Exception:
        raise service.ArtifactEvidenceError(
            503, "ARTIFACT_EVIDENCE_OBJECT_UNAVAILABLE"
        ) from None
    return service.register_record(
        session, actor, evidence.id, provenance_id, request_id, store, request_audit_id
    )
