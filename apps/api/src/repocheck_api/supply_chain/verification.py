"""Provenance signatures and trust decisions (E02).

Deterministic and offline: a DSSE envelope's signatures are checked against
the organisation's own trust roots (public keys an administrator added). Two
questions stay separate:

- is a signature cryptographically valid for a known key (``signatureValid``);
- is that key trusted for this statement right now: not revoked, inside its
  validity window and, when the root names builders, for this builder.

Only both together give ``trusted``. Nothing falls back from unknown to
trusted: a bare statement is ``unverified``, anything else is ``untrusted``
with a reason. Every attempt is appended; revoking a key later never rewrites
an earlier decision, a new attempt shows the new state. Keyless signing
(Fulcio/Rekor) needs network transparency proof and is not a supported profile.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from repocheck_api.evidence import EvidenceError
from repocheck_api.governance.policy import _lock_organisation
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    ProvenanceStatement,
    ProvenanceTrustRoot,
    ProvenanceVerification,
    new_id,
)

from .provenance import ProvenanceServiceError, _read
from .provenance_parser import (
    DSSE_PAYLOAD_TYPE,
    MAX_BYTES,
    ProvenanceError,
    _strict_json,
)
from .service import VerifiedReader

VERIFIER_VERSION = "dsse-key-v1"
MAX_SIGNATURES = 16
MAX_BUILDERS = 20
MAX_PEM = 4096
MAX_ROOTS = 100
ADMIN_ROLE = "administrator"
HISTORY_PAGE_SIZE = 20
MAX_VERIFICATION_SEQUENCE = 2_147_483_647


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class _Key:
    algorithm: str
    key_id: str
    public: ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


def load_key(pem: str) -> _Key:
    """Accept one P-256 or Ed25519 public key; anything else is refused."""
    if not 0 < len(pem) <= MAX_PEM or "PRIVATE" in pem:
        raise ProvenanceServiceError(400, "PROVENANCE_TRUST_KEY_INVALID")
    try:
        public = serialization.load_pem_public_key(pem.encode("ascii"))
    except ValueError, UnicodeEncodeError, TypeError:
        raise ProvenanceServiceError(400, "PROVENANCE_TRUST_KEY_INVALID") from None
    if isinstance(public, ec.EllipticCurvePublicKey) and isinstance(
        public.curve, ec.SECP256R1
    ):
        algorithm = "ecdsa-p256-sha256"
    elif isinstance(public, ed25519.Ed25519PublicKey):
        algorithm = "ed25519"
    else:
        raise ProvenanceServiceError(400, "PROVENANCE_TRUST_KEY_INVALID")
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return _Key(algorithm, hashlib.sha256(der).hexdigest(), public)


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding."""
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _valid(key: _Key, signature: bytes, message: bytes) -> bool:
    try:
        if isinstance(key.public, ed25519.Ed25519PublicKey):
            key.public.verify(signature, message)
        else:
            # DER-encoded ECDSA signature over SHA-256, as cosign produces.
            key.public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature, ValueError:
        return False
    return True


def _b64(value: object) -> bytes | None:
    if type(value) is not str or not 0 < len(value) <= 8 * MAX_BYTES:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error, ValueError:
        return None


def _envelope(data: bytes) -> tuple[bytes, list[bytes]] | None:
    """(payload, signatures) of a DSSE envelope; None for a bare statement."""
    try:
        root = _strict_json(data)
    except ProvenanceError:
        raise ProvenanceServiceError(400, "PROVENANCE_INVALID") from None
    if type(root) is not dict or "payloadType" not in root:
        return None
    document = cast(dict[str, object], root)
    if document.get("payloadType") != DSSE_PAYLOAD_TYPE:
        raise ProvenanceServiceError(400, "PROVENANCE_INVALID")
    payload = _b64(document.get("payload"))
    raw = document.get("signatures", [])
    if payload is None or type(raw) is not list or len(raw) > MAX_SIGNATURES:
        raise ProvenanceServiceError(400, "PROVENANCE_INVALID")
    signatures = []
    for entry in cast(list[object], raw):
        decoded = _b64(entry.get("sig")) if type(entry) is dict else None
        if decoded is None or len(decoded) > 1024:
            raise ProvenanceServiceError(400, "PROVENANCE_INVALID")
        signatures.append(decoded)
    return payload, signatures


def _root_state(root: ProvenanceTrustRoot, now: datetime) -> str | None:
    """None when the root may vouch now; otherwise the reason it may not."""
    if root.revoked_at is not None:
        return "key_revoked"
    if _utc(root.valid_from) > now:
        return "key_not_yet_valid"
    if root.valid_until is not None and _utc(root.valid_until) <= now:
        return "key_expired"
    return None


def trust_root_dto(root: ProvenanceTrustRoot, now: datetime) -> dict[str, object]:
    return {
        "trustRootId": root.id,
        "name": root.name,
        "algorithm": root.algorithm,
        "keyId": f"sha256:{root.key_id}",
        "builderIds": list(root.builder_ids),
        "validFrom": instant_text(root.valid_from),
        "validUntil": None
        if root.valid_until is None
        else instant_text(root.valid_until),
        "createdAt": instant_text(root.created_at),
        "revokedAt": None if root.revoked_at is None else instant_text(root.revoked_at),
        "state": _root_state(root, now) or "active",
    }


def verification_dto(row: ProvenanceVerification) -> dict[str, object]:
    return {
        "verificationId": row.id,
        "sequence": row.sequence,
        "verifierVersion": row.verifier_version,
        "result": row.result,
        "reason": row.reason,
        "signatureCount": row.signature_count,
        "signatureValid": row.signature_valid,
        "trustRootId": row.trust_root_id,
        "keyId": None if row.key_id is None else f"sha256:{row.key_id}",
        "builderId": row.builder_id,
        "verifiedBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "verifiedAt": instant_text(row.verified_at),
    }


def _audit(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str,
    payload: dict[str, object],
    now: datetime,
) -> None:
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=organisation_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=None,
            payload=payload,
            occurred_at=now,
        )
    )


def list_trust_roots(
    session: Session, *, organisation_id: str, now: datetime
) -> dict[str, object]:
    rows = session.scalars(
        select(ProvenanceTrustRoot)
        .where(ProvenanceTrustRoot.organisation_id == organisation_id)
        .order_by(ProvenanceTrustRoot.created_at, ProvenanceTrustRoot.id)
        .limit(MAX_ROOTS)
    ).all()
    return {
        "verifierVersion": VERIFIER_VERSION,
        "supportedAlgorithms": ["ecdsa-p256-sha256", "ed25519"],
        "items": [trust_root_dto(row, _utc(now)) for row in rows],
    }


def add_trust_root(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    name: str,
    public_key_pem: str,
    builder_ids: list[str],
    valid_until: datetime | None,
    now: datetime,
) -> dict[str, object]:
    if actor_type != "user" or actor_role != ADMIN_ROLE:
        raise ProvenanceServiceError(403, "PROVENANCE_ACCESS_DENIED")
    now = _utc(now)
    cleaned = name.strip()
    builders = sorted(set(builder_ids))
    if (
        not 1 <= len(cleaned) <= 120
        or len(builders) > MAX_BUILDERS
        or not all(0 < len(item) <= 512 and item == item.strip() for item in builders)
        or (valid_until is not None and _utc(valid_until) <= now)
    ):
        raise ProvenanceServiceError(400, "PROVENANCE_INVALID_REQUEST")
    key = load_key(public_key_pem.strip() + "\n")
    taken = session.scalar(
        select(func.count())
        .select_from(ProvenanceTrustRoot)
        .where(
            ProvenanceTrustRoot.organisation_id == organisation_id,
            (ProvenanceTrustRoot.key_id == key.key_id)
            | (ProvenanceTrustRoot.name == cleaned),
        )
    )
    if taken:
        raise ProvenanceServiceError(409, "PROVENANCE_TRUST_ROOT_EXISTS")
    root = ProvenanceTrustRoot(
        id=new_id(),
        organisation_id=organisation_id,
        name=cleaned,
        algorithm=key.algorithm,
        key_id=key.key_id,
        public_key_pem=public_key_pem.strip() + "\n",
        builder_ids=builders,
        valid_from=now,
        valid_until=None if valid_until is None else _utc(valid_until),
        created_by_user_id=actor_id,
        created_at=now,
    )
    session.add(root)
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="provenance.trust_root_added",
        target_type="provenance_trust_root",
        target_id=root.id,
        payload={
            "keyId": key.key_id,
            "algorithm": key.algorithm,
            "builders": len(builders),
        },
        now=now,
    )
    return trust_root_dto(root, now)


def revoke_trust_root(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    trust_root_id: str,
    now: datetime,
) -> dict[str, object]:
    if actor_type != "user" or actor_role != ADMIN_ROLE:
        raise ProvenanceServiceError(403, "PROVENANCE_ACCESS_DENIED")
    now = _utc(now)
    root = session.scalar(
        select(ProvenanceTrustRoot)
        .where(
            ProvenanceTrustRoot.organisation_id == organisation_id,
            ProvenanceTrustRoot.id == trust_root_id,
        )
        .with_for_update()
    )
    if root is None:
        raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
    if root.revoked_at is None:
        root.revoked_at, root.revoked_by_user_id = now, actor_id
        _audit(
            session,
            organisation_id=organisation_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action="provenance.trust_root_revoked",
            target_type="provenance_trust_root",
            target_id=root.id,
            payload={"keyId": root.key_id},
            now=now,
        )
        session.flush()
    return trust_root_dto(root, now)


def _decide(
    statement: ProvenanceStatement,
    envelope: tuple[bytes, list[bytes]] | None,
    roots: list[ProvenanceTrustRoot],
    now: datetime,
) -> tuple[str, str, int, bool, ProvenanceTrustRoot | None]:
    """result, reason, signature count, signature valid, matching root."""
    if envelope is None:
        return "unverified", "not_signed", 0, False, None
    payload, signatures = envelope
    if hashlib.sha256(payload).hexdigest() != statement.statement_sha256:
        # The signed bytes are not the statement that was registered.
        return "untrusted", "statement_changed", len(signatures), False, None
    if not signatures:
        return "unverified", "no_signatures", 0, False, None
    message = pae(DSSE_PAYLOAD_TYPE, payload)
    valid = [
        root
        for root in roots
        if any(
            _valid(load_key(root.public_key_pem), sig, message) for sig in signatures
        )
    ]
    if not valid:
        return "untrusted", "no_trusted_key", len(signatures), False, None
    active = [root for root in valid if _root_state(root, now) is None]
    if not active:
        # Report the strongest reason: revoked before expired before not yet valid.
        order = ("key_revoked", "key_expired", "key_not_yet_valid")
        reasons = {cast(str, _root_state(root, now)) for root in valid}
        reason = next(item for item in order if item in reasons)
        chosen = next(root for root in valid if _root_state(root, now) == reason)
        return "untrusted", reason, len(signatures), True, chosen
    allowed = [
        root
        for root in active
        if not root.builder_ids or statement.builder_id in root.builder_ids
    ]
    if not allowed:
        return "untrusted", "builder_not_allowed", len(signatures), True, active[0]
    return "trusted", "trusted_key", len(signatures), True, allowed[0]


def verify_statement(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    provenance_id: str,
    reader: VerifiedReader,
    now: datetime,
) -> dict[str, object]:
    now = _utc(now)
    _lock_organisation(session, organisation_id)
    statement = session.scalar(
        select(ProvenanceStatement)
        .where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.id == provenance_id,
        )
        .with_for_update()
    )
    if statement is None:
        raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == organisation_id,
            EvidenceObject.id == statement.evidence_id,
        )
    )
    if evidence is None:
        raise ProvenanceServiceError(503, "PROVENANCE_EVIDENCE_UNAVAILABLE")
    from repocheck_api.evidence.blob_retention import require_raw_admission

    try:
        require_raw_admission(session, organisation_id, evidence.id)
    except EvidenceError as exc:
        raise ProvenanceServiceError(exc.status_code, exc.code) from None
    envelope = _envelope(_read(reader, evidence))
    roots = list(
        session.scalars(
            select(ProvenanceTrustRoot)
            .where(ProvenanceTrustRoot.organisation_id == organisation_id)
            .order_by(ProvenanceTrustRoot.created_at, ProvenanceTrustRoot.id)
            .limit(MAX_ROOTS)
        )
    )
    result, reason, count, valid, root = _decide(statement, envelope, roots, now)
    sequence = (
        session.scalar(
            select(func.max(ProvenanceVerification.sequence)).where(
                ProvenanceVerification.organisation_id == organisation_id,
                ProvenanceVerification.statement_id == statement.id,
            )
        )
        or 0
    ) + 1
    row = ProvenanceVerification(
        id=new_id(),
        organisation_id=organisation_id,
        statement_id=statement.id,
        sequence=sequence,
        verifier_version=VERIFIER_VERSION,
        result=result,
        reason=reason,
        signature_count=count,
        signature_valid=valid,
        trust_root_id=None if root is None else root.id,
        key_id=None if root is None else root.key_id,
        builder_id=statement.builder_id,
        actor_type=actor_type,
        actor_id=actor_id,
        verified_at=now,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="provenance.verified",
        target_type="provenance_statement",
        target_id=statement.id,
        payload={"result": result, "reason": reason, "sequence": sequence},
        now=now,
    )
    return verification_dto(row)


def verifications(
    session: Session,
    organisation_id: str,
    statement_id: str,
    limit: int = HISTORY_PAGE_SIZE,
    *,
    before_sequence: int | None = None,
) -> list[dict[str, object]]:
    query = select(ProvenanceVerification).where(
        ProvenanceVerification.organisation_id == organisation_id,
        ProvenanceVerification.statement_id == statement_id,
    )
    if before_sequence is not None:
        query = query.where(ProvenanceVerification.sequence < before_sequence)
    rows = session.scalars(
        query.order_by(ProvenanceVerification.sequence.desc()).limit(limit)
    ).all()
    return [verification_dto(row) for row in rows]


def verification_history(
    session: Session,
    *,
    organisation_id: str,
    statement_id: str,
    before_sequence: int | None,
) -> dict[str, object]:
    parent = session.scalar(
        select(ProvenanceStatement.id).where(
            ProvenanceStatement.id == statement_id,
            ProvenanceStatement.organisation_id == organisation_id,
        )
    )
    if parent is None:
        raise ProvenanceServiceError(404, "PROVENANCE_NOT_FOUND")
    rows = verifications(
        session,
        organisation_id,
        statement_id,
        HISTORY_PAGE_SIZE + 1,
        before_sequence=before_sequence,
    )
    items = rows[:HISTORY_PAGE_SIZE]
    return {
        "schemaVersion": "provenance-verification-history-v1",
        "organisationId": organisation_id,
        "provenanceId": statement_id,
        "beforeSequence": before_sequence,
        "items": items,
        "nextBeforeSequence": items[-1]["sequence"]
        if len(rows) > HISTORY_PAGE_SIZE
        else None,
    }


def latest_results(
    session: Session, organisation_id: str, statement_ids: list[str]
) -> dict[str, dict[str, object]]:
    if not statement_ids:
        return {}
    candidate = aliased(ProvenanceVerification)
    # The unique organisation/statement/sequence index supports a single
    # descending lookup per statement, including for long histories.
    latest_id = (
        select(candidate.id)
        .where(
            candidate.organisation_id == ProvenanceStatement.organisation_id,
            candidate.statement_id == ProvenanceStatement.id,
        )
        .order_by(candidate.sequence.desc())
        .limit(1)
        .correlate(ProvenanceStatement)
        .scalar_subquery()
    )
    rows = session.scalars(
        select(ProvenanceVerification)
        .select_from(ProvenanceStatement)
        .join(ProvenanceVerification, ProvenanceVerification.id == latest_id)
        .where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.id.in_(statement_ids),
        )
    )
    return {row.statement_id: verification_dto(row) for row in rows}
