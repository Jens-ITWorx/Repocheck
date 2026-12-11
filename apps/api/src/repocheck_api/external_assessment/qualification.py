"""Purpose-specific signed qualification, protected operator trust and evidence pins."""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from repocheck_api.evidence import EvidenceError
from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import (
    AssessmentQualification,
    AssessmentQualificationEvidencePin,
    EvidenceObject,
    ServiceIdentity,
)
from sqlalchemy import or_, select

from . import profiles
from .common import AssessmentError, integrity, scope
from .schemas import Envelope

DOMAIN = b"Repocheck external assessment native qualification v1\x00"


def signing_bytes(payload):
    return DOMAIN + canonical_json(payload).encode("utf-8")


def load_trusted_keys(settings):
    path = settings.external_assessment_qualification_keys_path
    if path is None or not path.is_absolute() or os.name != "posix":
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED")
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
            or value["schemaVersion"] != "assessment-qualification-trust-v1"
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
                or key["purpose"] != "external-assessment-native-qualification-v1"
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
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED") from None


def verify_envelope(session, org, envelope, settings, store, *, active=True):
    payload = envelope.payload
    now = datetime.now(UTC)
    if (
        payload.organisationId != org
        or payload.executedAt > now + timedelta(minutes=5)
        or active
        and payload.expiresAt <= now
    ):
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED")
    keys = load_trusted_keys(settings)
    key = keys.get(envelope.keyId)
    if key is None:
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            base64.urlsafe_b64decode(envelope.signature + "=="),
            signing_bytes(payload.model_dump(mode="json")),
        )
    except Exception:
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED") from None
    for ref in payload.evidenceReferences:
        from repocheck_api.evidence.blob_retention import require_raw_admission

        try:
            require_raw_admission(session, org, ref.evidenceId)
        except EvidenceError as exc:
            raise AssessmentError(exc.status_code, exc.code) from None
        evidence = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == ref.evidenceId,
            )
        )
        if (
            evidence is None
            or not evidence.immutable
            or evidence.evidence_class not in {"provenance", "attestation"}
            or "sha256:" + evidence.sha256 != ref.sha256
            or evidence.size_bytes != ref.sizeBytes
        ):
            raise integrity()
        try:
            with store.get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
                max_bytes=1048576,
            ) as source:
                raw = source.read(1048577)
            if len(raw) != evidence.size_bytes:
                raise ValueError
        except Exception:
            raise integrity() from None
    return payload


def verified(session, row, settings, store, *, dispatch=False):
    envelope = Envelope.model_validate(row.envelope)
    if (
        digest(row.envelope) != row.envelope_digest
        or envelope.payload.qualificationId != row.id
        or envelope.payload.organisationId != row.organisation_id
    ):
        raise integrity()
    profile, core, manifest = profiles.verified(
        session, row.organisation_id, row.profile_id, active=dispatch
    )
    p = verify_envelope(
        session, row.organisation_id, envelope, settings, store, active=dispatch
    )
    if (
        p.manifestDigest != "sha256:" + profile.manifest_digest
        or p.profileDigest != "sha256:" + core.profile_digest
        or p.executorArtifactDigest != manifest.executorArtifactDigest
        or p.isolationProfile != manifest.isolationProfile
    ):
        raise integrity()
    pins = set(
        session.scalars(
            select(AssessmentQualificationEvidencePin.evidence_id).where(
                AssessmentQualificationEvidencePin.organisation_id
                == row.organisation_id,
                AssessmentQualificationEvidencePin.qualification_id == row.id,
            )
        )
    )
    if pins != {ref.evidenceId for ref in p.evidenceReferences}:
        raise integrity()
    producer = session.get(ServiceIdentity, row.producer_id)
    issuer = session.get(ServiceIdentity, row.issuer_id)
    if (
        row.revoked_at is not None
        or producer is None
        or issuer is None
        or producer.organisation_id != row.organisation_id
        or issuer.organisation_id != row.organisation_id
        or producer.disabled_at is not None
        or issuer.disabled_at is not None
    ):
        raise AssessmentError(401, "EXTERNAL_EXECUTOR_REVOKED")
    if dispatch and (
        not settings.external_assessment_dispatch_enabled
        or settings.scan_secret_hmac_key_hex is None
        or settings.scan_secret_hmac_key_id is None
    ):
        raise AssessmentError(409, "EXTERNAL_EXECUTOR_UNQUALIFIED")
    return profile, core, manifest, envelope


AVAILABILITY_PAGE_SIZE = 32
MAX_AVAILABILITY_CANDIDATES = 256


def available(session, profile, settings, store):
    """Search the retained set; overflow is an explicit error, never absence."""
    if (
        profile.revoked_at is not None
        or not settings.external_assessment_dispatch_enabled
        or settings.scan_secret_hmac_key_hex is None
        or settings.scan_secret_hmac_key_id is None
    ):
        return False
    examined = 0
    after = None
    while True:
        query = select(AssessmentQualification).where(
            AssessmentQualification.organisation_id == profile.organisation_id,
            AssessmentQualification.profile_id == profile.id,
            AssessmentQualification.revoked_at.is_(None),
        )
        if after is not None:
            created_at, identifier = after
            query = query.where(
                or_(
                    AssessmentQualification.created_at < created_at,
                    (AssessmentQualification.created_at == created_at)
                    & (AssessmentQualification.id < identifier),
                )
            )
        rows = session.scalars(
            query.order_by(
                AssessmentQualification.created_at.desc(),
                AssessmentQualification.id.desc(),
            ).limit(AVAILABILITY_PAGE_SIZE + 1)
        ).all()
        for row in rows[:AVAILABILITY_PAGE_SIZE]:
            if examined >= MAX_AVAILABILITY_CANDIDATES:
                raise AssessmentError(409, "EXTERNAL_QUALIFICATION_BUDGET_EXCEEDED")
            examined += 1
            if execution_active(session, row, settings, store):
                return True
        if len(rows) <= AVAILABILITY_PAGE_SIZE:
            return False
        last = rows[AVAILABILITY_PAGE_SIZE - 1]
        after = last.created_at, last.id


def execution_active(session, row, settings, store) -> bool:
    """Whether this retained qualification can authorize execution right now."""
    try:
        verified(session, row, settings, store, dispatch=True)
        return True
    except AssessmentError:
        return False


def dto(row, *, active):
    envelope = Envelope.model_validate(row.envelope)
    p = envelope.payload
    return {
        "schemaVersion": "assessment-qualification-v1",
        "qualificationId": row.id,
        "profileId": row.profile_id,
        "keyId": envelope.keyId,
        "executedAt": instant_text(p.executedAt),
        "expiresAt": instant_text(p.expiresAt),
        "revokedAt": None if row.revoked_at is None else instant_text(row.revoked_at),
        "active": active,
    }


def import_qualification(session, actor, envelope, settings, store, request_id):
    scope(actor, admin=True)
    _lock_organisation(session, actor.organisation_id)
    p = verify_envelope(session, actor.organisation_id, envelope, settings, store)
    from repocheck_api.models import AssessmentProfile

    profile = session.scalar(
        select(AssessmentProfile).where(
            AssessmentProfile.organisation_id == actor.organisation_id,
            AssessmentProfile.manifest_digest
            == p.manifestDigest.removeprefix("sha256:"),
        )
    )
    if profile is None:
        raise AssessmentError(404, "EXTERNAL_PROFILE_NOT_FOUND")
    _, core, manifest = profiles.verified(
        session, actor.organisation_id, profile.id, active=True
    )
    if (
        p.profileDigest != "sha256:" + core.profile_digest
        or p.executorArtifactDigest != manifest.executorArtifactDigest
    ):
        raise integrity()
    raw = envelope.model_dump(mode="json")
    hashed = digest(raw)
    row = session.get(AssessmentQualification, p.qualificationId)
    token = None
    if row is not None:
        if (
            row.organisation_id != actor.organisation_id
            or row.envelope_digest != hashed
        ):
            raise AssessmentError(409, "EXTERNAL_QUALIFICATION_CONFLICT")
    else:
        namespace = UUID(p.qualificationId)
        producer_id = str(uuid5(namespace, "external-assessment-producer"))
        issuer_id = str(uuid5(namespace, "external-assessment-issuer"))
        if (
            session.get(ServiceIdentity, producer_id) is not None
            or session.get(ServiceIdentity, issuer_id) is not None
        ):
            raise integrity()
        session.add_all(
            [
                ServiceIdentity(
                    id=producer_id,
                    organisation_id=actor.organisation_id,
                    name="qualified-assessment-producer-" + p.qualificationId,
                    kind="integration",
                ),
                ServiceIdentity(
                    id=issuer_id,
                    organisation_id=actor.organisation_id,
                    name="qualified-assessment-issuer-" + p.qualificationId,
                    kind="integration",
                ),
            ]
        )
        session.flush()
        token = "vwae_" + secrets.token_urlsafe(32)
        row = AssessmentQualification(
            id=p.qualificationId,
            organisation_id=actor.organisation_id,
            profile_id=profile.id,
            producer_id=producer_id,
            issuer_id=issuer_id,
            envelope=raw,
            envelope_digest=hashed,
            token_hash=hash_service_token(token),
            created_at=datetime.now(UTC),
        )
        session.add(row)
        session.flush()
        for ref in p.evidenceReferences:
            session.add(
                AssessmentQualificationEvidencePin(
                    organisation_id=actor.organisation_id,
                    qualification_id=row.id,
                    evidence_id=ref.evidenceId,
                )
            )
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="external.qualification_imported",
            target_type="assessment_qualification",
            target_id=row.id,
            request_id=request_id,
            payload={"envelopeDigest": hashed},
            now=row.created_at,
        )
    result = {
        **dto(row, active=execution_active(session, row, settings, store)),
        "schemaVersion": "assessment-qualification-imported-v1",
        "executorCredential": token,
    }
    return result
