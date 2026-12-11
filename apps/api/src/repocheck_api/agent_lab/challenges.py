"""Immutable, tenant-bound challenge registration and metadata-only browse."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from io import BytesIO

from sqlalchemy import select

from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import EvidenceObject, LabChallengeVersion, new_id

from . import core, schemas
from .core import LabError

READ_ROLES = frozenset({"project_owner", "security_analyst", "administrator"})
READINESS = {"status": "unqualified", "reason": "LAB_EXECUTOR_UNQUALIFIED"}


def scope(actor, *, admin=False):
    if actor.actor_type != "user" or actor.role not in (
        {"administrator"} if admin else READ_ROLES
    ):
        raise LabError(403, "LAB_ACCESS_DENIED")


def _integrity():
    return LabError(503, "LAB_CHALLENGE_INTEGRITY_ERROR")


def _definition(manifest):
    value = dict(manifest)
    for key in (
        "startingTreeDigest",
        "sourceEvidenceRef",
        "sourceFiles",
        "sourceFileCount",
        "sourceBytes",
    ):
        value.pop(key)
    value["schemaVersion"] = "lab-challenge-definition-v1"
    return value


def _request_digest(definition, bundle):
    return core.digest({"definition": definition, "sourceBundle": bundle})[7:]


def verified(session, org, identifier, store):
    row = session.scalar(
        select(LabChallengeVersion).where(
            LabChallengeVersion.organisation_id == org,
            LabChallengeVersion.id == identifier,
        )
    )
    if row is None:
        raise LabError(404, "LAB_CHALLENGE_NOT_FOUND")
    try:
        manifest = schemas.Manifest.model_validate(row.manifest).model_dump(mode="json")
        ref = manifest["sourceEvidenceRef"]
        evidence = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == row.source_evidence_id,
            )
        )
        if (
            manifest != row.manifest
            or core.digest(manifest)[7:] != row.manifest_digest
            or manifest["challengeKey"] != row.challenge_key
            or manifest["version"] != row.version
            or manifest["startingTreeDigest"][7:] != row.starting_tree_digest
            or ref["evidenceId"] != row.source_evidence_id
            or evidence is None
            or not evidence.immutable
            or evidence.evidence_class != "export"
            or evidence.content_type != "application/json"
            or ref["sha256"] != "sha256:" + evidence.sha256
            or ref["sizeBytes"] != evidence.size_bytes
            or evidence.object_key != f"{org}/{evidence.sha256[:2]}/{evidence.sha256}"
        ):
            raise _integrity()
        try:
            with store().get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
                max_bytes=core.MAX_SOURCE_BYTES,
            ) as source:
                raw = source.read(core.MAX_SOURCE_BYTES + 1)
        except Exception:
            raise LabError(503, "LAB_EVIDENCE_UNAVAILABLE") from None
        if (
            len(raw) != evidence.size_bytes
            or hashlib.sha256(raw).hexdigest() != evidence.sha256
        ):
            raise _integrity()
        bundle = schemas.SourceBundle.model_validate_json(raw).model_dump(mode="json")
        normalized, tree, tree_digest = core.source_projection(bundle)
        if (
            core.canonical(normalized) != raw
            or tree_digest != manifest["startingTreeDigest"]
            or tree["files"] != manifest["sourceFiles"]
            or tree["fileCount"] != manifest["sourceFileCount"]
            or tree["sourceBytes"] != manifest["sourceBytes"]
            or _request_digest(_definition(manifest), normalized) != row.request_digest
        ):
            raise _integrity()
        return row, manifest
    except LabError:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        raise _integrity() from None


def dto(row, manifest):
    result = {
        "schemaVersion": "lab-challenge-v1",
        "challengeVersionId": row.id,
        "organisationId": row.organisation_id,
        "registeredAt": instant_text(row.registered_at),
        "registeredBy": {"actorType": "user", "actorId": row.registered_by_user_id},
        "withdrawnAt": None
        if row.withdrawn_at is None
        else instant_text(row.withdrawn_at),
        "manifestDigest": "sha256:" + row.manifest_digest,
        "manifest": manifest,
        "readiness": dict(READINESS),
    }
    if len(core.canonical(result)) > core.MAX_DETAIL_BYTES:
        raise LabError(409, "LAB_BUDGET_EXCEEDED")
    return schemas.Challenge.model_validate(result).model_dump(mode="json")


def register(session, actor, body, store, request_id):
    scope(actor, admin=True)
    definition = body.definition.model_dump(mode="json")
    bundle, tree, tree_digest = core.source_projection(
        body.sourceBundle.model_dump(mode="json")
    )
    request_digest = _request_digest(definition, bundle)
    existing = session.scalar(
        select(LabChallengeVersion).where(
            LabChallengeVersion.organisation_id == actor.organisation_id,
            LabChallengeVersion.challenge_key == definition["challengeKey"],
            LabChallengeVersion.version == definition["version"],
        )
    )
    if existing is not None:
        row, manifest = verified(session, actor.organisation_id, existing.id, store)
        if row.request_digest != request_digest:
            raise LabError(409, "LAB_CHALLENGE_VERSION_CONFLICT")
        return dto(row, manifest)
    raw = core.canonical(bundle)
    evidence, _ = ingest_evidence(
        session,
        store(),
        actor,
        BytesIO(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        content_type="application/json",
        evidence_class="export",
        request_id=request_id,
        max_bytes=core.MAX_SOURCE_BYTES,
    )
    manifest = {
        **definition,
        "schemaVersion": "lab-challenge-manifest-v1",
        "startingTreeDigest": tree_digest,
        "sourceEvidenceRef": {
            "evidenceId": evidence.id,
            "sha256": "sha256:" + evidence.sha256,
            "sizeBytes": evidence.size_bytes,
            "evidenceClass": "export",
        },
        "sourceFiles": tree["files"],
        "sourceFileCount": tree["fileCount"],
        "sourceBytes": tree["sourceBytes"],
    }
    manifest = schemas.Manifest.model_validate(manifest).model_dump(mode="json")
    row = LabChallengeVersion(
        id=new_id(),
        organisation_id=actor.organisation_id,
        challenge_key=definition["challengeKey"],
        version=definition["version"],
        manifest=manifest,
        manifest_digest=core.digest(manifest)[7:],
        request_digest=request_digest,
        starting_tree_digest=tree_digest[7:],
        source_evidence_id=evidence.id,
        registered_at=datetime.now(UTC),
        registered_by_user_id=actor.actor_id,
    )
    session.add(row)
    session.flush()
    # Verify both metadata and exact stored bytes before issuing the first ACK.
    row, manifest = verified(session, actor.organisation_id, row.id, store)
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="lab.challenge_registered",
        target_type="lab_challenge_version",
        target_id=row.id,
        request_id=request_id,
        payload={"manifestDigest": "sha256:" + row.manifest_digest},
        now=row.registered_at,
    )
    return dto(row, manifest)


def detail(session, actor, identifier, store):
    scope(actor)
    return dto(*verified(session, actor.organisation_id, identifier, store))


def listing(session, actor, store, limit, offset):
    scope(actor)
    rows = session.scalars(
        select(LabChallengeVersion)
        .where(LabChallengeVersion.organisation_id == actor.organisation_id)
        .order_by(
            LabChallengeVersion.registered_at.desc(), LabChallengeVersion.id.desc()
        )
        .offset(offset)
        .limit(limit + 1)
    ).all()
    items = []
    for candidate in rows[:limit]:
        row, manifest = verified(session, actor.organisation_id, candidate.id, store)
        items.append(
            {
                "challengeVersionId": row.id,
                "challengeKey": row.challenge_key,
                "version": row.version,
                "title": manifest["title"],
                "manifestDigest": "sha256:" + row.manifest_digest,
                "startingTreeDigest": manifest["startingTreeDigest"],
                "sourceFileCount": manifest["sourceFileCount"],
                "sourceBytes": manifest["sourceBytes"],
                "functionalCaseCount": len(manifest["functionalSuite"]["caseIds"]),
                "securityCaseCount": len(manifest["securitySuite"]["caseIds"]),
                "registeredAt": instant_text(row.registered_at),
                "withdrawnAt": None
                if row.withdrawn_at is None
                else instant_text(row.withdrawn_at),
                "readiness": dict(READINESS),
            }
        )
    return {
        "schemaVersion": "lab-challenge-list-v1",
        "items": items,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def withdraw(session, actor, identifier, store, request_id):
    scope(actor, admin=True)
    row, manifest = verified(session, actor.organisation_id, identifier, store)
    if row.withdrawn_at is None:
        row.withdrawn_at = datetime.now(UTC)
        row.withdrawn_by_user_id = actor.actor_id
        session.flush()
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="lab.challenge_withdrawn",
            target_type="lab_challenge_version",
            target_id=row.id,
            request_id=request_id,
            payload={"manifestDigest": "sha256:" + row.manifest_digest},
            now=row.withdrawn_at,
        )
    return dto(row, manifest)
