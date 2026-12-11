"""Separate purpose trust and immutable native execution evidence; no self-approval."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import stat
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from repocheck_api.governance.policy import _lock_organisation
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    LabExecutionProfile,
    LabExecutionQualification,
    LabExecutionQualificationPin,
    ServiceIdentity,
    new_id,
)

from . import execution_profiles as profiles
from . import execution_schemas as schemas
from .challenges import scope
from .core import LabError
from .execution_core import audit, canonical, clock, digest, integrity, read_bytes, utc

DOMAIN = b"Repocheck Lab native qualification v1\n"


def signing_bytes(payload):
    return DOMAIN + canonical(payload)


def load_trusted_keys(settings):
    path = settings.lab_qualification_keys_path
    if path is None or not path.is_absolute() or os.name != "posix":
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED")
    try:
        # Public keys need write protection; readable public material is safe.
        for part in [path, *path.parents]:
            item = part.lstat()
            if (
                stat.S_ISLNK(item.st_mode)
                or item.st_uid not in {0, getattr(os, "geteuid", lambda: -1)()}
                or item.st_mode & 0o022
                and not (
                    part != path and item.st_uid == 0 and item.st_mode & stat.S_ISVTX
                )
            ):
                raise ValueError
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_size > 65536:
                raise ValueError
            raw = os.read(descriptor, 65537)
            after = path.lstat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise ValueError
        finally:
            os.close(descriptor)

        def unique(pairs):
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        value = json.loads(raw, object_pairs_hook=unique)
        if (
            set(value) != {"schemaVersion", "keys"}
            or value["schemaVersion"] != "lab-qualification-trust-v1"
            or not isinstance(value["keys"], list)
            or len(value["keys"]) > 32
        ):
            raise ValueError
        keys = {}
        for key in value["keys"]:
            if (
                set(key) != {"keyId", "algorithm", "publicKey", "purpose", "revoked"}
                or key["keyId"] in keys
                or key["algorithm"] != "ed25519"
                or key["purpose"] != "lab-native-execution-qualification-v1"
                or type(key["revoked"]) is not bool
            ):
                raise ValueError
            if not key["revoked"]:
                data = base64.urlsafe_b64decode(key["publicKey"] + "=")
                if len(data) != 32:
                    raise ValueError
                keys[key["keyId"]] = data
        return keys
    except OSError, ValueError, TypeError, KeyError, RecursionError:
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED") from None


def verify_envelope(
    session, org, envelope, settings, store, *, active=True, at=None, retained_key=None
):
    at = at or clock(session)
    p = envelope.payload
    if (
        p.organisationId != org
        or p.executedAt > at + timedelta(minutes=5)
        or active
        and p.expiresAt <= at
    ):
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED")
    key = (
        base64.urlsafe_b64decode(retained_key + "=")
        if retained_key is not None
        else load_trusted_keys(settings).get(envelope.keyId)
    )
    if key is None:
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            base64.urlsafe_b64decode(envelope.signature + "=="),
            signing_bytes(p.model_dump(mode="json")),
        )
    except Exception:
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED") from None
    for ref in p.evidenceReferences:
        evidence, _ = read_bytes(
            session, store, org, ref.evidenceId, classes=("provenance", "attestation")
        )
        if (
            "sha256:" + evidence.sha256 != ref.sha256
            or evidence.size_bytes != ref.sizeBytes
        ):
            raise integrity()
    return p


def verified(session, row, settings, store, *, dispatch=False, at=None):
    try:
        envelope = schemas.Envelope.model_validate(row.envelope)
    except ValueError:
        raise integrity() from None
    if (
        digest(row.envelope)[7:] != row.envelope_digest
        or envelope.payload.qualificationId != row.id
        or envelope.payload.organisationId != row.organisation_id
        or utc(row.expires_at) != envelope.payload.expiresAt
    ):
        raise integrity()
    profile, manifest = profiles.verified(session, row.organisation_id, row.profile_id)
    p = verify_envelope(
        session,
        row.organisation_id,
        envelope,
        settings,
        store,
        active=dispatch,
        at=at,
        retained_key=None if dispatch else row.trusted_public_key,
    )
    if (
        any(
            getattr(p, k) != manifest[k]
            for k in (
                "executorArtifactDigest",
                "relayArtifactDigest",
                "evaluatorArtifactDigest",
                "isolationEnvironmentDigest",
                "isolationProfile",
            )
        )
        or p.profileDigest != "sha256:" + profile.manifest_digest
        or p.manifestDigest != p.profileDigest
    ):
        raise integrity()
    pins = set(
        session.scalars(
            select(LabExecutionQualificationPin.evidence_id).where(
                LabExecutionQualificationPin.organisation_id == row.organisation_id,
                LabExecutionQualificationPin.qualification_id == row.id,
            )
        )
    )
    if pins != {ref.evidenceId for ref in p.evidenceReferences}:
        raise integrity()
    identity = session.get(ServiceIdentity, row.service_identity_id)
    if (
        identity is None
        or identity.organisation_id != row.organisation_id
        or identity.kind != "integration"
    ):
        raise integrity()
    if dispatch and (
        not settings.lab_execution_enabled
        or row.revoked_at is not None
        or identity.disabled_at is not None
    ):
        raise LabError(409, "LAB_EXECUTOR_UNQUALIFIED")
    return profile, manifest, envelope


def active(session, row, settings, store):
    try:
        verified(session, row, settings, store, dispatch=True)
        return True
    except LabError as exc:
        if exc.status_code == 503:
            raise
        return False


def available(session, profile, settings, store):
    if not settings.lab_execution_enabled:
        return False
    rows = list(
        session.scalars(
            select(LabExecutionQualification)
            .where(
                LabExecutionQualification.organisation_id == profile.organisation_id,
                LabExecutionQualification.profile_id == profile.id,
                LabExecutionQualification.revoked_at.is_(None),
                LabExecutionQualification.expires_at > clock(session),
            )
            .order_by(LabExecutionQualification.id)
            .limit(257)
        )
    )
    if len(rows) > 256:
        raise LabError(409, "LAB_BUDGET_EXCEEDED")
    return any(active(session, row, settings, store) for row in rows)


def dto(session, row, settings, store):
    _, _, envelope = verified(session, row, settings, store)
    return {
        "schemaVersion": "lab-execution-qualification-v1",
        "qualificationId": row.id,
        "profileId": row.profile_id,
        "profileDigest": envelope.payload.profileDigest,
        "manifestDigest": envelope.payload.manifestDigest,
        "executedAt": instant_text(envelope.payload.executedAt),
        "expiresAt": instant_text(envelope.payload.expiresAt),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
        "active": active(session, row, settings, store),
    }


def import_qualification(session, actor, body, settings, store):
    scope(actor, admin=True)
    _lock_organisation(session, actor.organisation_id)
    envelope = body.envelope
    p = verify_envelope(session, actor.organisation_id, envelope, settings, store)
    profile = session.scalar(
        select(LabExecutionProfile).where(
            LabExecutionProfile.organisation_id == actor.organisation_id,
            LabExecutionProfile.manifest_digest == p.manifestDigest[7:],
        )
    )
    if profile is None:
        raise LabError(404, "LAB_EXECUTION_PROFILE_NOT_FOUND")
    encoded = envelope.model_dump(mode="json")
    sha = digest(encoded)[7:]
    row = session.get(LabExecutionQualification, p.qualificationId)
    token = None
    if row is not None:
        if row.organisation_id != actor.organisation_id or row.envelope_digest != sha:
            raise LabError(409, "LAB_QUALIFICATION_CONFLICT")
    else:
        token = "vwle_" + secrets.token_urlsafe(32)
        at = clock(session)
        identity = ServiceIdentity(
            id=new_id(),
            organisation_id=actor.organisation_id,
            name="lab-executor-" + p.qualificationId,
            kind="integration",
            created_at=at,
        )
        session.add(identity)
        session.flush()
        row = LabExecutionQualification(
            trusted_public_key=base64.urlsafe_b64encode(
                load_trusted_keys(settings)[envelope.keyId]
            )
            .decode()
            .rstrip("="),
            service_identity_id=identity.id,
            id=p.qualificationId,
            organisation_id=actor.organisation_id,
            profile_id=profile.id,
            envelope=encoded,
            envelope_digest=sha,
            credential_hash=hashlib.sha256(token.encode()).hexdigest(),
            imported_at=at,
            imported_by_user_id=actor.actor_id,
            expires_at=p.expiresAt,
        )
        session.add(row)
        session.flush()
        for ref in p.evidenceReferences:
            session.add(
                LabExecutionQualificationPin(
                    organisation_id=actor.organisation_id,
                    qualification_id=row.id,
                    evidence_id=ref.evidenceId,
                )
            )
        session.flush()
        verified(session, row, settings, store)
        audit(
            session,
            actor.organisation_id,
            actor,
            "execution_qualification_imported",
            row.id,
            {"manifestDigest": p.manifestDigest},
            at,
        )
    return {
        "schemaVersion": "lab-execution-qualification-imported-v1",
        "qualification": dto(session, row, settings, store),
        "executorCredential": token,
    }


def revoke(session, actor, identifier, settings, store):
    scope(actor, admin=True)
    row = session.scalar(
        select(LabExecutionQualification)
        .where(
            LabExecutionQualification.organisation_id == actor.organisation_id,
            LabExecutionQualification.id == identifier,
        )
        .with_for_update()
    )
    if row is None:
        raise LabError(404, "LAB_QUALIFICATION_NOT_FOUND")
    if row.revoked_at is None:
        row.revoked_at = clock(session)
        identity = session.get(ServiceIdentity, row.service_identity_id)
        if identity is not None:
            identity.disabled_at = row.revoked_at
        audit(
            session,
            actor.organisation_id,
            actor,
            "execution_qualification_revoked",
            row.id,
            {},
            row.revoked_at,
        )
    return dto(session, row, settings, store)


def listing(session, actor, settings, store, limit, offset):
    scope(actor)
    rows = list(
        session.scalars(
            select(LabExecutionQualification)
            .where(LabExecutionQualification.organisation_id == actor.organisation_id)
            .order_by(
                LabExecutionQualification.imported_at.desc(),
                LabExecutionQualification.id,
            )
            .offset(offset)
            .limit(limit + 1)
        )
    )
    return {
        "schemaVersion": "lab-execution-qualification-list-v1",
        "organisationId": actor.organisation_id,
        "items": [dto(session, row, settings, store) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def credential(session, token):
    if (
        not isinstance(token, str)
        or re.fullmatch(r"vwle_[A-Za-z0-9_-]{43}", token) is None
    ):
        raise LabError(401, "LAB_EXECUTOR_AUTHENTICATION_REQUIRED")
    row = session.scalar(
        select(LabExecutionQualification).where(
            LabExecutionQualification.credential_hash
            == hashlib.sha256(token.encode()).hexdigest()
        )
    )
    if row is None:
        raise LabError(401, "LAB_EXECUTOR_AUTHENTICATION_REQUIRED")
    return row
