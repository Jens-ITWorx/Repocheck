"""Retained, attributable artifact/test claims; never execution authority."""

from __future__ import annotations

import hashlib
import json
import re
from contextlib import closing
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from repocheck_api.evidence import EvidenceError
from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.governance.policy_core import canonical_json, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ArtifactEvidenceRecord,
    AuditEvent,
    EvidenceObject,
    OrganisationMembership,
    ProvenanceStatement,
    RepositoryRevision,
    ServiceIdentity,
    User,
    new_id,
)

MAX_BYTES = 1048576
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
READ_ROLES = frozenset(
    {"viewer", "developer", "project_owner", "security_analyst", "administrator"}
)
WRITE_ROLES = frozenset({"security_analyst", "administrator"})
OUTCOMES = ("passed", "failed", "error", "skipped")
GAPS = [
    {"section": "source", "reason": "source_artifact_link_not_independently_verified"},
    {"section": "tests", "reason": "test_execution_not_independently_verified"},
]


class ArtifactEvidenceError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code, self.code = status_code, code
        super().__init__(code)


def _invalid():
    return ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_INVALID")


def _integrity():
    return ArtifactEvidenceError(503, "ARTIFACT_EVIDENCE_INTEGRITY_FAILED")


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _clock(session):
    value = (
        session.scalar(select(func.clock_timestamp()))
        if session.get_bind().dialect.name == "postgresql"
        else datetime.now(UTC)
    )
    if not isinstance(value, datetime):
        raise _integrity()
    return _utc(value)


def _time(value):
    if type(value) is not str or len(value) > 64:
        raise _invalid()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise _invalid() from None
    offset = parsed.utcoffset()
    if (
        parsed.tzinfo is None
        or offset is None
        or offset.total_seconds() != 0
        or "T" not in value
    ):
        raise _invalid()
    return parsed.astimezone(UTC)


def _depth(value, level=0):
    if level > 32:
        raise ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)


def parse_statement(data: bytes, *, at: datetime) -> dict[str, Any]:
    if type(data) is not bytes or len(data) > MAX_BYTES:
        raise ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")

    def unique(pairs):
        if len({key for key, _ in pairs}) != len(pairs):
            raise _invalid()
        return dict(pairs)

    try:
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(_invalid()),
        )
    except UnicodeError, ValueError, RecursionError:
        raise _invalid() from None
    _depth(value)
    fields = {
        "schemaVersion",
        "artifactDigest",
        "repositoryId",
        "repositoryRevisionId",
        "provenanceId",
        "executionId",
        "startedAt",
        "finishedAt",
        "suiteVersionDigest",
        "cases",
    }
    if (
        type(value) is not dict
        or set(value) != fields
        or value["schemaVersion"] != "artifact-test-evidence-v1"
    ):
        raise _invalid()
    for key in ("repositoryId", "repositoryRevisionId", "provenanceId", "executionId"):
        if type(value[key]) is not str or UUID.fullmatch(value[key]) is None:
            raise _invalid()
    for key in ("artifactDigest", "suiteVersionDigest"):
        if type(value[key]) is not str or DIGEST.fullmatch(value[key]) is None:
            raise _invalid()
    start, finish = _time(value["startedAt"]), _time(value["finishedAt"])
    if start > finish or finish > _utc(at):
        raise _invalid()
    cases = value["cases"]
    if type(cases) is not list or len(cases) > 10000:
        raise _invalid()
    seen = set()
    for case in cases:
        if type(case) is not dict or set(case) != {"caseId", "outcome"}:
            raise _invalid()
        identifier = case["caseId"]
        if (
            type(identifier) is not str
            or CASE_ID.fullmatch(identifier) is None
            or identifier in seen
            or type(case["outcome"]) is not str
            or case["outcome"] not in OUTCOMES
        ):
            raise _invalid()
        seen.add(identifier)
    return value


def require_access(session, actor: Actor, *, write: bool):
    roles = WRITE_ROLES if write else READ_ROLES
    if actor.actor_type == "user" and actor.role in roles:
        membership = session.scalar(
            select(OrganisationMembership)
            .where(
                OrganisationMembership.organisation_id == actor.organisation_id,
                OrganisationMembership.user_id == actor.actor_id,
            )
            .execution_options(populate_existing=True)
        )
        user = session.get(User, actor.actor_id, populate_existing=True)
        if (
            membership is not None
            and user is not None
            and user.disabled_at is None
            and membership.role == actor.role
        ):
            return
    if (
        actor.actor_type == "service"
        and ("provenance:ingest" if write else "provenance:read") in actor.scopes
    ):
        identity = session.scalar(
            select(ServiceIdentity)
            .where(
                ServiceIdentity.organisation_id == actor.organisation_id,
                ServiceIdentity.id == actor.actor_id,
            )
            .execution_options(populate_existing=True)
        )
        if (
            identity is not None
            and identity.disabled_at is None
            and (identity.kind == "ci" if write else identity.kind != "agent")
        ):
            return
    raise ArtifactEvidenceError(403, "ARTIFACT_EVIDENCE_ACCESS_DENIED")


def _refs(session, org, evidence_id, provenance_id, document):
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == org, EvidenceObject.id == evidence_id
        )
    )
    if evidence is None:
        raise ArtifactEvidenceError(404, "ARTIFACT_EVIDENCE_NOT_FOUND")
    provenance, revision = _target_refs(
        session, org, provenance_id, document, evidence=evidence
    )
    return evidence, provenance, revision


def _target_refs(
    session, org, provenance_id, document, *, evidence: EvidenceObject | None = None
) -> tuple[ProvenanceStatement, RepositoryRevision]:
    """Check typed source/provenance targets before an upload writes any bytes.

    The existing registration path supplies its evidence so the original
    presence/class/binding validation order and metadata tuple remain unchanged.
    """
    provenance = session.scalar(
        select(ProvenanceStatement).where(
            ProvenanceStatement.organisation_id == org,
            ProvenanceStatement.id == provenance_id,
        )
    )
    revision = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == org,
            RepositoryRevision.id == document["repositoryRevisionId"],
            RepositoryRevision.repository_id == document["repositoryId"],
        )
    )
    if provenance is None or revision is None:
        raise ArtifactEvidenceError(404, "ARTIFACT_EVIDENCE_NOT_FOUND")
    if evidence is not None and (
        evidence.evidence_class != "attestation"
        or evidence.content_type != "application/json"
        or evidence.size_bytes > MAX_BYTES
    ):
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_OBJECT_INVALID")
    artifact = document["artifactDigest"]
    if (
        document["provenanceId"] != provenance_id
        or provenance.artifact_digest != artifact
        or provenance.subject_binding != "statement_subject"
        or not any(item.get("digest") == artifact for item in provenance.subjects)
    ):
        raise ArtifactEvidenceError(409, "ARTIFACT_EVIDENCE_BINDING_MISMATCH")
    if (
        revision.object_format not in {"sha1", "sha256"}
        or not re.fullmatch(
            r"[0-9a-f]{40}" if revision.object_format == "sha1" else r"[0-9a-f]{64}",
            revision.revision,
        )
        or not re.fullmatch(r"[0-9a-f]{64}", revision.verification_digest)
    ):
        raise _integrity()
    return provenance, revision


def _columns(row, exclude=frozenset()):
    return {
        column.name: instant_text(value)
        if isinstance(value := getattr(row, column.name), datetime)
        else value
        for column in row.__table__.columns
        if column.name not in exclude
    }


def _metadata_digest(row, refs):
    evidence, provenance, revision = refs
    # Pin immutable reference facts as well as IDs. Retention deadlines may be
    # extended separately and do not rewrite an already registered claim.
    evidence_metadata = {
        key: getattr(evidence, key)
        for key in (
            "id",
            "organisation_id",
            "sha256",
            "object_key",
            "content_type",
            "size_bytes",
            "evidence_class",
            "immutable",
        )
    }
    metadata = {
        "record": _columns(row, {"metadata_digest"}),
        "source": _columns(revision),
        "provenance": _columns(provenance),
        "evidence": evidence_metadata,
    }
    return hashlib.sha256(canonical_json(metadata).encode()).hexdigest()


def _raw(reader, evidence):
    try:
        if callable(reader):
            reader = reader()
        if (
            evidence.object_key
            != f"{evidence.organisation_id}/{evidence.sha256[:2]}/{evidence.sha256}"
        ):
            raise ValueError
        with closing(
            reader.get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
                max_bytes=MAX_BYTES,
            )
        ) as stream:
            data = stream.read(MAX_BYTES + 1)
        if (
            type(data) is not bytes
            or len(data) != evidence.size_bytes
            or hashlib.sha256(data).hexdigest() != evidence.sha256
        ):
            raise ValueError
        return data
    except Exception:
        raise ArtifactEvidenceError(
            503, "ARTIFACT_EVIDENCE_OBJECT_UNAVAILABLE"
        ) from None


def _counts(document):
    result = {key: 0 for key in OUTCOMES}
    for case in document["cases"]:
        result[case["outcome"]] += 1
    return {"total": len(document["cases"]), **result}


def _audit_payload(row):
    return {
        "artifactDigest": row.artifact_digest,
        "statementDigest": "sha256:" + row.statement_digest,
        "metadataDigest": "sha256:" + row.metadata_digest,
        "evidenceId": row.evidence_id,
        "provenanceId": row.provenance_id,
    }


def verified_record(session, organisation_id, record_id):
    row = session.scalar(
        select(ArtifactEvidenceRecord).where(
            ArtifactEvidenceRecord.organisation_id == organisation_id,
            ArtifactEvidenceRecord.id == record_id,
        )
    )
    if row is None:
        raise ArtifactEvidenceError(404, "ARTIFACT_EVIDENCE_NOT_FOUND")
    try:
        document = parse_statement(
            row.statement_json.encode("utf-8"), at=_utc(row.created_at)
        )
        if (
            canonical_json(document) != row.statement_json
            or hashlib.sha256(row.statement_json.encode()).hexdigest()
            != row.statement_digest
        ):
            raise _integrity()
        if (
            document["artifactDigest"],
            document["repositoryId"],
            document["repositoryRevisionId"],
            document["provenanceId"],
        ) != (
            row.artifact_digest,
            row.repository_id,
            row.repository_revision_id,
            row.provenance_id,
        ):
            raise _integrity()
        refs = _refs(
            session, organisation_id, row.evidence_id, row.provenance_id, document
        )
        if _metadata_digest(row, refs) != row.metadata_digest:
            raise _integrity()
        audits = list(
            session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.organisation_id == organisation_id,
                    AuditEvent.action == "artifact_evidence.registered",
                    AuditEvent.target_type == "artifact_evidence_record",
                    AuditEvent.target_id == row.id,
                )
                .limit(2)
            )
        )
        if (
            len(audits) != 1
            or audits[0].actor_type != row.created_by_actor_type
            or audits[0].actor_id != row.created_by_actor_id
            or _utc(audits[0].occurred_at) != _utc(row.created_at)
            or audits[0].payload != _audit_payload(row)
        ):
            raise _integrity()
        return row, document
    except ArtifactEvidenceError as exc:
        if exc.code == "ARTIFACT_EVIDENCE_INTEGRITY_FAILED":
            raise
        raise _integrity() from None
    except ValueError, TypeError, KeyError, AttributeError, RecursionError:
        raise _integrity() from None


def _detail(session, row, document):
    revision = session.get(RepositoryRevision, row.repository_revision_id)
    return {
        "schemaVersion": "artifact-evidence-v1",
        "recordId": row.id,
        "organisationId": row.organisation_id,
        "artifactDigest": row.artifact_digest,
        "evidenceId": row.evidence_id,
        "provenanceId": row.provenance_id,
        "repositoryId": row.repository_id,
        "repositoryRevisionId": row.repository_revision_id,
        "commitSha": revision.revision,
        "executionId": document["executionId"],
        "startedAt": instant_text(_time(document["startedAt"])),
        "finishedAt": instant_text(_time(document["finishedAt"])),
        "suiteVersionDigest": document["suiteVersionDigest"],
        "counts": _counts(document),
        "authority": "authenticated_registration_claim",
        "statementDigest": "sha256:" + row.statement_digest,
        "metadataDigest": "sha256:" + row.metadata_digest,
        "createdBy": {
            "actorType": row.created_by_actor_type,
            "actorId": row.created_by_actor_id,
        },
        "createdAt": instant_text(row.created_at),
        "gaps": [dict(item) for item in GAPS],
    }


def get_record(session, organisation_id, record_id):
    row, document = verified_record(session, organisation_id, record_id)
    return _detail(session, row, document)


def list_records(
    session,
    organisation_id,
    artifact_digest=None,
    limit=25,
    offset=0,
    *,
    provenance_id=None,
):
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or type(offset) is not int
        or not 0 <= offset <= 100000
        or (
            artifact_digest is not None
            and (
                type(artifact_digest) is not str
                or DIGEST.fullmatch(artifact_digest) is None
            )
        )
    ):
        raise _invalid()
    query = select(ArtifactEvidenceRecord).where(
        ArtifactEvidenceRecord.organisation_id == organisation_id
    )
    if artifact_digest is not None:
        query = query.where(ArtifactEvidenceRecord.artifact_digest == artifact_digest)
    if provenance_id is not None:
        if type(provenance_id) is not str or UUID.fullmatch(provenance_id) is None:
            raise _invalid()
        query = query.where(ArtifactEvidenceRecord.provenance_id == provenance_id)
    rows = list(
        session.scalars(
            query.order_by(
                ArtifactEvidenceRecord.created_at.desc(),
                ArtifactEvidenceRecord.id.desc(),
            )
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "artifact-evidence-list-v1",
        **({"provenanceId": provenance_id} if provenance_id is not None else {}),
        "items": [get_record(session, organisation_id, row.id) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def register_record(
    session, actor, evidence_id, provenance_id, request_id, reader, request_audit_id
):
    for identifier in (evidence_id, provenance_id, request_id):
        if type(identifier) is not str or UUID.fullmatch(identifier) is None:
            raise _invalid()
    require_access(session, actor, write=True)
    _lock_organisation(session, actor.organisation_id)
    require_access(session, actor, write=True)
    existing = session.scalar(
        select(ArtifactEvidenceRecord).where(
            ArtifactEvidenceRecord.organisation_id == actor.organisation_id,
            ArtifactEvidenceRecord.request_id == request_id,
        )
    )
    if existing is not None:
        if (
            existing.evidence_id != evidence_id
            or existing.provenance_id != provenance_id
        ):
            raise ArtifactEvidenceError(409, "ARTIFACT_EVIDENCE_CONFLICT")
        return get_record(session, actor.organisation_id, existing.id)
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == actor.organisation_id,
            EvidenceObject.id == evidence_id,
        )
    )
    if evidence is None:
        raise ArtifactEvidenceError(404, "ARTIFACT_EVIDENCE_NOT_FOUND")
    if (
        evidence.evidence_class != "attestation"
        or evidence.content_type != "application/json"
        or evidence.size_bytes > MAX_BYTES
    ):
        raise ArtifactEvidenceError(400, "ARTIFACT_EVIDENCE_OBJECT_INVALID")
    from repocheck_api.evidence.blob_retention import require_raw_admission

    try:
        require_raw_admission(session, actor.organisation_id, evidence.id)
    except EvidenceError as exc:
        raise ArtifactEvidenceError(exc.status_code, exc.code) from None
    at = _clock(session)
    document = parse_statement(_raw(reader, evidence), at=at)
    refs = _refs(session, actor.organisation_id, evidence_id, provenance_id, document)
    encoded = canonical_json(document)
    if len(encoded.encode()) > MAX_BYTES:
        raise ArtifactEvidenceError(413, "ARTIFACT_EVIDENCE_LIMIT_EXCEEDED")
    row = ArtifactEvidenceRecord(
        id=new_id(),
        organisation_id=actor.organisation_id,
        request_id=request_id,
        evidence_id=evidence_id,
        provenance_id=provenance_id,
        repository_id=document["repositoryId"],
        repository_revision_id=document["repositoryRevisionId"],
        artifact_digest=document["artifactDigest"],
        statement_json=encoded,
        statement_digest=hashlib.sha256(encoded.encode()).hexdigest(),
        metadata_digest="0" * 64,
        created_by_actor_type=actor.actor_type,
        created_by_actor_id=actor.actor_id,
        created_at=at,
    )
    row.metadata_digest = _metadata_digest(row, refs)
    session.add(row)
    session.flush()
    _audit(
        session,
        organisation_id=row.organisation_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="artifact_evidence.registered",
        target_type="artifact_evidence_record",
        target_id=row.id,
        request_id=request_audit_id,
        payload=_audit_payload(row),
        now=at,
    )
    return get_record(session, actor.organisation_id, row.id)
