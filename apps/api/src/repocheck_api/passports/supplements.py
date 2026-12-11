"""Immutable, attributable additions to a historical Passport; no policy authority."""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from sqlalchemy import func, select

from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.project_access import current_membership
from repocheck_api.models import (
    AuditEvent,
    SecurityPassportSupplement,
    SecurityPassportSupplementEvidencePin,
    new_id,
)
from repocheck_api.supply_chain.artifact_evidence import get_record, verified_record

from .evidence_snapshots import _canonical, _clock, _verify_raw
from .service import PassportError, _evidence, _integrity, get_passport


def _inputs(session, organisation_id, passport_id, record_id):
    parent = get_passport(
        session, organisation_id=organisation_id, passport_id=passport_id
    )
    record, _statement = verified_record(session, organisation_id, record_id)
    section = parent["manifest"]["sections"]["provenance"]
    if (
        record.artifact_digest != parent["artifactDigest"]
        or section["state"] != "retained"
        or section["provenanceId"] != record.provenance_id
    ):
        raise PassportError(409, "PASSPORT_SUPPLEMENT_BINDING_MISMATCH")
    return parent, record


def _manifest(session, row, parent, record):
    return {
        "schemaVersion": "security-passport-supplement-manifest-v1",
        "organisationId": row.organisation_id,
        "artifactDigest": row.artifact_digest,
        "passport": {
            "passportId": parent["passportId"],
            "manifestDigest": parent["manifestDigest"],
            "evaluationId": parent["evaluationId"],
        },
        "issuance": {
            "supplementId": row.id,
            "createdAt": instant_text(row.created_at),
            "createdBy": {"actorType": "user", "actorId": row.created_by_user_id},
        },
        "artifactEvidence": get_record(
            session, organisation_id=row.organisation_id, record_id=record.id
        ),
        "evidenceReferences": [
            _evidence(session, row.organisation_id, record.evidence_id)
        ],
        "rawEvidenceAvailability": {
            "state": "verified_at_issue",
            "verifiedAt": instant_text(row.created_at),
        },
        "authority": "authenticated_registration_claim",
        "gaps": [
            {
                "section": "source",
                "reason": "source_artifact_link_not_independently_verified",
            },
            {"section": "tests", "reason": "test_execution_not_independently_verified"},
        ],
    }


def _audit_payload(row):
    return {
        "passportId": row.passport_id,
        "artifactEvidenceId": row.artifact_evidence_id,
        "manifestDigest": "sha256:" + row.manifest_digest,
    }


def _detail(session, row):
    try:
        parent, record = _inputs(
            session, row.organisation_id, row.passport_id, row.artifact_evidence_id
        )
        if (
            row.passport_manifest_digest != parent["manifestDigest"][7:]
            or row.artifact_evidence_metadata_digest != record.metadata_digest
            or row.artifact_digest != parent["artifactDigest"]
            or len(row.manifest_json.encode("utf-8")) > 2 * 1048576
            or hashlib.sha256(row.manifest_json.encode("utf-8")).hexdigest()
            != row.manifest_digest
        ):
            raise _integrity()
        manifest = json.loads(row.manifest_json)
        if (
            _canonical(manifest).decode() != row.manifest_json
            or _canonical(_manifest(session, row, parent, record)).decode()
            != row.manifest_json
        ):
            raise _integrity()
        pins = set(
            session.scalars(
                select(SecurityPassportSupplementEvidencePin.evidence_id).where(
                    SecurityPassportSupplementEvidencePin.organisation_id
                    == row.organisation_id,
                    SecurityPassportSupplementEvidencePin.supplement_id == row.id,
                )
            )
        )
        if pins != {record.evidence_id}:
            raise _integrity()
        audits = list(
            session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.organisation_id == row.organisation_id,
                    AuditEvent.action == "passport.supplement_created",
                    AuditEvent.target_id == row.id,
                )
                .limit(2)
            )
        )
        if len(audits) != 1:
            raise _integrity()
        audit = audits[0]
        if (
            audit.actor_type != "user"
            or audit.actor_id != row.created_by_user_id
            or audit.target_type != "security_passport_supplement"
            or audit.request_id != row.request_id
            or instant_text(audit.occurred_at) != instant_text(row.created_at)
            or audit.payload != _audit_payload(row)
        ):
            raise _integrity()
        result = {
            "schemaVersion": "security-passport-supplement-v1",
            "supplementId": row.id,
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
    except PassportError:
        raise
    except ValueError, TypeError, KeyError, AttributeError, RecursionError:
        raise _integrity() from None


def _quota(session, organisation_id, passport_id, at):
    start = at.replace(hour=0, minute=0, second=0, microsecond=0)
    daily = session.scalar(
        select(func.count())
        .select_from(SecurityPassportSupplement)
        .where(
            SecurityPassportSupplement.organisation_id == organisation_id,
            SecurityPassportSupplement.created_at >= start,
            SecurityPassportSupplement.created_at < start + timedelta(days=1),
        )
    )
    parent = session.scalar(
        select(func.count())
        .select_from(SecurityPassportSupplement)
        .where(
            SecurityPassportSupplement.organisation_id == organisation_id,
            SecurityPassportSupplement.passport_id == passport_id,
        )
    )
    if daily >= 32 or parent >= 32:
        raise PassportError(409, "PASSPORT_SUPPLEMENT_QUOTA_EXCEEDED")


def create_supplement(session, actor, passport_id, record_id, request_id, reader):
    if actor.actor_type != "user" or actor.role not in {
        "administrator",
        "security_analyst",
    }:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    _lock_organisation(session, actor.organisation_id)
    if current_membership(session, actor) is None:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    existing = session.scalar(
        select(SecurityPassportSupplement).where(
            SecurityPassportSupplement.organisation_id == actor.organisation_id,
            SecurityPassportSupplement.request_id == request_id,
        )
    )
    if existing is not None:
        if (
            existing.passport_id != passport_id
            or existing.artifact_evidence_id != record_id
        ):
            raise PassportError(409, "PASSPORT_SUPPLEMENT_CONFLICT")
        return _detail(session, existing)
    parent, record = _inputs(session, actor.organisation_id, passport_id, record_id)
    _quota(session, actor.organisation_id, passport_id, _clock(session))
    _verify_raw(
        session,
        actor.organisation_id,
        [_evidence(session, actor.organisation_id, record.evidence_id)],
        reader,
        None,
    )
    at = _clock(session)
    _quota(session, actor.organisation_id, passport_id, at)
    # A provider/role ceiling can be revoked while waiting for I/O or the mutex.
    if current_membership(session, actor) is None:
        raise PassportError(403, "PASSPORT_ACCESS_DENIED")
    row = SecurityPassportSupplement(
        id=new_id(),
        organisation_id=actor.organisation_id,
        request_id=request_id,
        passport_id=passport_id,
        passport_manifest_digest=parent["manifestDigest"][7:],
        artifact_evidence_id=record.id,
        artifact_evidence_metadata_digest=record.metadata_digest,
        artifact_digest=parent["artifactDigest"],
        created_by_user_id=actor.actor_id,
        created_at=at,
        manifest_json="",
        manifest_digest="0" * 64,
    )
    row.manifest_json = _canonical(_manifest(session, row, parent, record)).decode()
    row.manifest_digest = hashlib.sha256(row.manifest_json.encode("utf-8")).hexdigest()
    session.add(row)
    session.flush()
    session.add(
        SecurityPassportSupplementEvidencePin(
            organisation_id=row.organisation_id,
            supplement_id=row.id,
            evidence_id=record.evidence_id,
        )
    )
    _audit(
        session,
        organisation_id=row.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="passport.supplement_created",
        target_type="security_passport_supplement",
        target_id=row.id,
        request_id=request_id,
        payload=_audit_payload(row),
        now=at,
    )
    session.flush()
    return _detail(session, row)


def get_supplement(session, *, organisation_id, passport_id, supplement_id):
    row = session.scalar(
        select(SecurityPassportSupplement).where(
            SecurityPassportSupplement.organisation_id == organisation_id,
            SecurityPassportSupplement.passport_id == passport_id,
            SecurityPassportSupplement.id == supplement_id,
        )
    )
    if row is None:
        raise PassportError(404, "PASSPORT_NOT_FOUND")
    return _detail(session, row)


def list_supplements(session, *, organisation_id, passport_id, limit=25, offset=0):
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or type(offset) is not int
        or not 0 <= offset <= 100000
    ):
        raise PassportError(400, "PASSPORT_INVALID_REQUEST")
    get_passport(session, organisation_id=organisation_id, passport_id=passport_id)
    rows = list(
        session.scalars(
            select(SecurityPassportSupplement)
            .where(
                SecurityPassportSupplement.organisation_id == organisation_id,
                SecurityPassportSupplement.passport_id == passport_id,
            )
            .order_by(
                SecurityPassportSupplement.created_at.desc(),
                SecurityPassportSupplement.id,
            )
            .offset(offset)
            .limit(limit + 1)
        )
    )
    items = []
    for row in rows[:limit]:
        value = _detail(session, row)
        items.append(
            {
                key: value[key]
                for key in (
                    "supplementId",
                    "passportId",
                    "artifactDigest",
                    "createdAt",
                    "manifestDigest",
                )
            }
        )
    return {
        "schemaVersion": "security-passport-supplement-list-v1",
        "organisationId": organisation_id,
        "items": items,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
