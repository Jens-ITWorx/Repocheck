"""Additive Passport verification snapshots; raw objects are checked only at issue."""

from __future__ import annotations

import hashlib
import json
from contextlib import closing
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    ProvenanceStatement,
    SecurityPassportEvidenceSnapshot,
    SecurityPassportSnapshotEvidencePin,
    new_id,
)
from repocheck_api.supply_chain.provenance_parser import (
    PARSER_VERSION,
    ProvenanceError,
    parse_provenance,
)

from .service import (
    PassportError,
    _evidence,
    _integrity,
    _missing,
    _require_raw,
    get_passport,
)

MAX_BYTES = 2 * 1048576
MAX_RAW_BYTES = 16 * 1048576


def _clock(session):
    value = (
        session.scalar(select(func.clock_timestamp()))
        if session.get_bind().dialect.name == "postgresql"
        else datetime.now(UTC)
    )
    if not isinstance(value, datetime):
        raise _integrity()
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _canonical(value):
    encoded = canonical_json(value).encode("utf-8")
    if len(encoded) > MAX_BYTES:
        raise PassportError(409, "PASSPORT_SNAPSHOT_TOO_LARGE")
    return encoded


def _string_digest(value):
    return (
        None
        if value is None
        else "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
    )


def _normal_metadata(row):
    # Registration identity/time is retained too, but only parser-derived fields
    # can be re-derived from a statement. This private digest is never exported.
    return {
        column.name: instant_text(value)
        if isinstance(value := getattr(row, column.name), datetime)
        else value
        for column in row.__table__.columns
    }


def _parsed_metadata(parsed, artifact):
    if parsed.subject_count == 0:
        binding = "uploader_declared"
    elif any("sha256:" + subject.sha256 == artifact for subject in parsed.subjects):
        binding = "statement_subject"
    else:
        raise _integrity()
    return {
        "artifact_digest": artifact,
        "subject_binding": binding,
        "envelope": parsed.envelope,
        "statement_type": parsed.statement_type,
        "predicate_type": parsed.predicate_type,
        "parser_version": PARSER_VERSION,
        "statement_sha256": parsed.statement_sha256,
        "builder_id": parsed.builder_id,
        "build_type": parsed.build_type,
        "invocation_id": parsed.invocation_id,
        "build_started_at": None
        if parsed.started_on is None
        else instant_text(parsed.started_on),
        "build_finished_at": None
        if parsed.finished_on is None
        else instant_text(parsed.finished_on),
        "subjects": [
            {"name": s.name, "digest": "sha256:" + s.sha256} for s in parsed.subjects
        ],
        "subject_count": parsed.subject_count,
        "materials": [
            {"uri": m.uri, "digest": None if m.sha256 is None else "sha256:" + m.sha256}
            for m in parsed.materials
        ],
        "material_count": len(parsed.materials),
        "materials_truncated": parsed.materials_truncated,
        "verification": "unverified",
    }


def _statement(session, parent):
    section = parent["manifest"]["sections"]["provenance"]
    if section["state"] != "retained":
        return None
    row = session.scalar(
        select(ProvenanceStatement).where(
            ProvenanceStatement.organisation_id == parent["manifest"]["organisationId"],
            ProvenanceStatement.id == section["provenanceId"],
        )
    )
    if row is None:
        raise _missing()
    if (
        type(row.subjects) is not list
        or len(row.subjects) > 200
        or type(row.materials) is not list
        or len(row.materials) > 500
        or type(row.material_count) is not int
        or row.material_count != len(row.materials)
        or type(row.subject_count) is not int
        or row.subject_count < len(row.subjects)
        or type(row.materials_truncated) is not bool
    ):
        raise _integrity()
    if len(canonical_json(_normal_metadata(row)).encode("utf-8")) > 2 * 1048576:
        raise _integrity()
    trust = parent["manifest"]["evaluation"]["input"].get("trust")
    if (
        not isinstance(trust, dict)
        or row.artifact_digest != parent["artifactDigest"]
        or row.evidence_id != section["evidence"]["evidenceId"]
        or "sha256:" + row.statement_sha256 != section["statementDigest"]
        or row.parser_version != PARSER_VERSION
        or trust.get("builderId") != row.builder_id
    ):
        raise _integrity()
    return row


def _refs(parent):
    refs = parent["manifest"]["evidenceReferences"]
    if (
        not isinstance(refs, list)
        or len(refs) > 3
        or refs != sorted(refs, key=lambda ref: ref["evidenceId"])
        or len({ref["evidenceId"] for ref in refs}) != len(refs)
    ):
        raise _integrity()
    if any(
        set(ref) != {"evidenceId", "digest", "sizeBytes", "evidenceClass"}
        or type(ref["sizeBytes"]) is not int
        or ref["sizeBytes"] < 0
        for ref in refs
    ):
        raise _integrity()
    if sum(ref["sizeBytes"] for ref in refs) > MAX_RAW_BYTES:
        raise PassportError(409, "PASSPORT_SNAPSHOT_TOO_LARGE")
    return refs


def _verify_raw(session, org, refs, reader, statement):
    # Check every new raw dependency before constructing the storage client.
    for ref in refs:
        _require_raw(session, org, ref["evidenceId"])
    provenance_bytes = None
    try:
        if refs and callable(reader):
            reader = reader()
    except Exception:
        raise PassportError(503, "PASSPORT_SNAPSHOT_EVIDENCE_UNAVAILABLE") from None
    for ref in refs:
        row = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == ref["evidenceId"],
            )
        )
        if row is None:
            raise _missing()
        if (
            _evidence(session, org, row.id) != ref
            or row.object_key != f"{org}/{row.sha256[:2]}/{row.sha256}"
        ):
            raise _integrity()
        count = 0
        sha = hashlib.sha256()
        parts = []
        try:
            with closing(
                reader.get_verified(
                    row.object_key,
                    sha256=row.sha256,
                    size_bytes=row.size_bytes,
                    max_bytes=min(MAX_RAW_BYTES, row.size_bytes),
                )
            ) as stream:
                while True:
                    block = stream.read(min(65536, row.size_bytes - count + 1))
                    if not isinstance(block, bytes):
                        raise ValueError
                    if not block:
                        break
                    count += len(block)
                    if count > row.size_bytes:
                        raise ValueError
                    sha.update(block)
                    if statement is not None and statement.evidence_id == row.id:
                        parts.append(block)
            if count != row.size_bytes or sha.hexdigest() != row.sha256:
                raise ValueError
        except Exception:
            raise PassportError(503, "PASSPORT_SNAPSHOT_EVIDENCE_UNAVAILABLE") from None
        if statement is not None and statement.evidence_id == row.id:
            provenance_bytes = b"".join(parts)
    if statement is not None:
        if provenance_bytes is None:
            raise _integrity()
        try:
            parsed = parse_provenance(provenance_bytes)
        except ProvenanceError as exc:
            if exc.code == "PROVENANCE_LIMIT_EXCEEDED":
                raise PassportError(409, "PASSPORT_SNAPSHOT_TOO_LARGE") from None
            raise _integrity() from None
        expected = _parsed_metadata(parsed, statement.artifact_digest)
        metadata = _normal_metadata(statement)
        if canonical_json({key: metadata[key] for key in expected}) != canonical_json(
            expected
        ):
            raise _integrity()


def _project(parent, statement):
    provenance = None
    build: dict[str, Any] = {"state": "unknown"}
    materials: dict[str, Any] = {"state": "unknown"}
    gaps = [
        {"section": "source", "reason": "not_retained_source_binding"},
        {"section": "tests", "reason": "no_retained_attributable_test_model"},
    ]
    if not parent["manifest"]["evidenceReferences"]:
        gaps.append(
            {"section": "evidence", "reason": "no_retained_evidence_references"}
        )
    if statement is None:
        gaps.extend(
            {"section": name, "reason": "no_retained_provenance"}
            for name in ("provenance", "build", "materials")
        )
    else:
        trust = dict(parent["manifest"]["evaluation"]["input"]["trust"])
        trust["builderIdDigest"] = _string_digest(trust.pop("builderId"))
        provenance = {
            "provenanceId": statement.id,
            "statementDigest": "sha256:" + statement.statement_sha256,
            "evidenceId": statement.evidence_id,
            "subjectBinding": statement.subject_binding,
            "predicateType": statement.predicate_type,
            "parserVersion": statement.parser_version,
            "trust": trust,
        }
        build = {
            "state": "retained",
            "authority": "provenance_claims",
            "builderIdDigest": _string_digest(statement.builder_id),
            "buildTypeDigest": _string_digest(statement.build_type),
            "invocationIdDigest": _string_digest(statement.invocation_id),
            "startedAt": None
            if statement.build_started_at is None
            else instant_text(statement.build_started_at),
            "finishedAt": None
            if statement.build_finished_at is None
            else instant_text(statement.build_finished_at),
        }
        materials = {
            "state": "retained",
            "authority": "provenance_claims",
            "count": statement.material_count,
            "truncated": statement.materials_truncated,
            "items": [
                {"uriDigest": _string_digest(item["uri"]), "sha256": item["digest"]}
                for item in statement.materials
            ],
        }
        if statement.materials_truncated:
            gaps.append(
                {"section": "materials", "reason": "provenance_materials_truncated"}
            )
        if trust["verificationResult"] != "trusted":
            gaps.append(
                {"section": "trust", "reason": "retained_signature_not_trusted"}
            )
    return provenance, build, materials, gaps


def _manifest(row, parent, statement):
    provenance, build, materials, gaps = _project(parent, statement)
    return {
        "schemaVersion": "security-passport-evidence-manifest-v1",
        "organisationId": row.organisation_id,
        "artifactDigest": row.artifact_digest,
        "passport": {
            "passportId": parent["passportId"],
            "manifestDigest": parent["manifestDigest"],
            "evaluationId": parent["evaluationId"],
        },
        "issuance": {
            "snapshotId": row.id,
            "createdAt": instant_text(row.created_at),
            "createdBy": {"actorType": "user", "actorId": row.created_by_user_id},
        },
        "rawEvidenceAvailability": {
            "state": "verified_at_issue",
            "verifiedAt": instant_text(row.created_at),
        },
        "evidenceReferences": _refs(parent),
        "provenance": provenance,
        "build": build,
        "materials": materials,
        "gaps": gaps,
    }


def _verified(session, row):
    try:
        if len(row.manifest_json.encode("utf-8")) > MAX_BYTES:
            raise _integrity()
        manifest = json.loads(row.manifest_json)
        if (
            canonical_json(manifest) != row.manifest_json
            or hashlib.sha256(row.manifest_json.encode()).hexdigest()
            != row.manifest_digest
        ):
            raise _integrity()
        parent = get_passport(
            session, organisation_id=row.organisation_id, passport_id=row.passport_id
        )
        if (
            parent["manifestDigest"] != "sha256:" + row.passport_manifest_digest
            or parent["artifactDigest"] != row.artifact_digest
        ):
            raise _integrity()
        statement = _statement(session, parent)
        if (None if statement is None else statement.id) != row.provenance_id or (
            None if statement is None else digest(_normal_metadata(statement))
        ) != row.provenance_metadata_digest:
            raise _integrity()
        if _canonical(_manifest(row, parent, statement)).decode() != row.manifest_json:
            raise _integrity()
        pins = set(
            session.scalars(
                select(SecurityPassportSnapshotEvidencePin.evidence_id).where(
                    SecurityPassportSnapshotEvidencePin.organisation_id
                    == row.organisation_id,
                    SecurityPassportSnapshotEvidencePin.snapshot_id == row.id,
                )
            )
        )
        if pins != {ref["evidenceId"] for ref in _refs(parent)}:
            raise _integrity()
        audits = list(
            session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.organisation_id == row.organisation_id,
                    AuditEvent.action == "passport.evidence_snapshot_created",
                    AuditEvent.target_id == row.id,
                )
                .limit(2)
            )
        )
        if len(audits) != 1:
            raise _integrity()
        audit = audits[0]
        if (
            audit.request_id != row.request_id
            or audit.target_type != "security_passport_evidence_snapshot"
            or audit.actor_type != "user"
            or audit.actor_id != row.created_by_user_id
            or instant_text(audit.occurred_at) != instant_text(row.created_at)
            or audit.payload
            != {
                "passportId": row.passport_id,
                "manifestDigest": "sha256:" + row.manifest_digest,
                "verifiedEvidenceCount": len(pins),
            }
        ):
            raise _integrity()
        return manifest
    except PassportError:
        raise
    except ValueError, TypeError, KeyError, AttributeError, RecursionError:
        raise _integrity() from None


def _detail(session, row):
    manifest = _verified(session, row)
    result = {
        "schemaVersion": "security-passport-evidence-snapshot-v1",
        "snapshotId": row.id,
        "passportId": row.passport_id,
        "organisationId": row.organisation_id,
        "artifactDigest": row.artifact_digest,
        "passportManifestDigest": "sha256:" + row.passport_manifest_digest,
        "createdAt": instant_text(row.created_at),
        "createdBy": {"actorType": "user", "actorId": row.created_by_user_id},
        "manifestDigest": "sha256:" + row.manifest_digest,
        "manifest": manifest,
    }
    _canonical(result)
    return result


def _quota(session, org, passport, at):
    start = at.replace(hour=0, minute=0, second=0, microsecond=0)
    daily = session.scalar(
        select(func.count())
        .select_from(SecurityPassportEvidenceSnapshot)
        .where(
            SecurityPassportEvidenceSnapshot.organisation_id == org,
            SecurityPassportEvidenceSnapshot.created_at >= start,
            SecurityPassportEvidenceSnapshot.created_at < start + timedelta(days=1),
        )
    )
    count = session.scalar(
        select(func.count())
        .select_from(SecurityPassportEvidenceSnapshot)
        .where(
            SecurityPassportEvidenceSnapshot.organisation_id == org,
            SecurityPassportEvidenceSnapshot.passport_id == passport,
        )
    )
    if daily >= 32 or count >= 32:
        raise PassportError(409, "PASSPORT_SNAPSHOT_QUOTA_EXCEEDED")


def create_snapshot(session, actor, passport_id, request_id, reader):
    if actor.actor_type != "user" or actor.role not in {
        "security_analyst",
        "administrator",
    }:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    _lock_organisation(session, actor.organisation_id)
    existing = session.scalar(
        select(SecurityPassportEvidenceSnapshot).where(
            SecurityPassportEvidenceSnapshot.organisation_id == actor.organisation_id,
            SecurityPassportEvidenceSnapshot.request_id == request_id,
        )
    )
    if existing is not None:
        if existing.passport_id != passport_id:
            raise PassportError(409, "PASSPORT_SNAPSHOT_CONFLICT")
        return _detail(session, existing)
    parent = get_passport(
        session, organisation_id=actor.organisation_id, passport_id=passport_id
    )
    _quota(session, actor.organisation_id, passport_id, _clock(session))
    refs = _refs(parent)
    statement = _statement(session, parent)
    _verify_raw(session, actor.organisation_id, refs, reader, statement)
    at = _clock(session)
    _quota(session, actor.organisation_id, passport_id, at)
    row = SecurityPassportEvidenceSnapshot(
        id=new_id(),
        organisation_id=actor.organisation_id,
        passport_id=passport_id,
        passport_manifest_digest=parent["manifestDigest"][7:],
        request_id=request_id,
        artifact_digest=parent["artifactDigest"],
        provenance_id=None if statement is None else statement.id,
        provenance_metadata_digest=None
        if statement is None
        else digest(_normal_metadata(statement)),
        created_at=at,
        created_by_user_id=actor.actor_id,
        manifest_json="",
        manifest_digest="0" * 64,
    )
    encoded = _canonical(_manifest(row, parent, statement))
    row.manifest_json = encoded.decode()
    row.manifest_digest = hashlib.sha256(encoded).hexdigest()
    # All bytes/parser/canonical bounds precede persistence and the audit.
    session.add(row)
    session.flush()
    for ref in refs:
        session.add(
            SecurityPassportSnapshotEvidencePin(
                organisation_id=row.organisation_id,
                snapshot_id=row.id,
                evidence_id=ref["evidenceId"],
            )
        )
    _audit(
        session,
        organisation_id=row.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="passport.evidence_snapshot_created",
        target_type="security_passport_evidence_snapshot",
        target_id=row.id,
        request_id=request_id,
        payload={
            "passportId": passport_id,
            "manifestDigest": "sha256:" + row.manifest_digest,
            "verifiedEvidenceCount": len(refs),
        },
        now=at,
    )
    session.flush()
    return _detail(session, row)


def get_snapshot(session, *, organisation_id, passport_id, snapshot_id):
    row = session.scalar(
        select(SecurityPassportEvidenceSnapshot).where(
            SecurityPassportEvidenceSnapshot.organisation_id == organisation_id,
            SecurityPassportEvidenceSnapshot.passport_id == passport_id,
            SecurityPassportEvidenceSnapshot.id == snapshot_id,
        )
    )
    if row is None:
        raise PassportError(404, "PASSPORT_NOT_FOUND")
    return _detail(session, row)


def list_snapshots(session, *, organisation_id, passport_id, limit=25, offset=0):
    get_passport(session, organisation_id=organisation_id, passport_id=passport_id)
    rows = list(
        session.scalars(
            select(SecurityPassportEvidenceSnapshot)
            .where(
                SecurityPassportEvidenceSnapshot.organisation_id == organisation_id,
                SecurityPassportEvidenceSnapshot.passport_id == passport_id,
            )
            .order_by(
                SecurityPassportEvidenceSnapshot.created_at.desc(),
                SecurityPassportEvidenceSnapshot.id,
            )
            .offset(offset)
            .limit(limit + 1)
        )
    )
    items = []
    for row in rows[:limit]:
        manifest = _verified(session, row)
        items.append(
            {
                "snapshotId": row.id,
                "passportId": row.passport_id,
                "artifactDigest": row.artifact_digest,
                "createdAt": instant_text(row.created_at),
                "manifestDigest": "sha256:" + row.manifest_digest,
                "verifiedEvidenceCount": len(manifest["evidenceReferences"]),
                "gapCount": len(manifest["gaps"]),
            }
        )
    result = {
        "schemaVersion": "security-passport-evidence-snapshot-list-v1",
        "organisationId": organisation_id,
        "items": items,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
    _canonical(result)
    return result
