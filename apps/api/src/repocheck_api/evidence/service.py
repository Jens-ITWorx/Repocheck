from __future__ import annotations

import re
from contextlib import nullcontext
from hashlib import sha256 as sha256_hash
from tempfile import SpooledTemporaryFile
from typing import IO, Literal
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from repocheck_api.db import postgres_transaction_aborted
from repocheck_api.evidence import (
    ALLOWED_CONTENT_TYPES,
    ALLOWED_EVIDENCE_CLASSES,
    MAX_EVIDENCE_BYTES,
    EvidenceError,
    EvidencePersistenceError,
    EvidenceStoreError,
)
from repocheck_api.evidence.json_preflight import ParsedJson
from repocheck_api.evidence.safety import validate_evidence_json
from repocheck_api.evidence.storage import EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceDisposal,
    EvidenceObject,
    Organisation,
)

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_CHUNK_SIZE = 64 * 1024
_SPOOL_MEMORY_LIMIT = 8 * 1024 * 1024
_JSON_CONTENT_TYPES = ALLOWED_CONTENT_TYPES - {"application/octet-stream"}


def ingest_evidence(
    session: Session,
    store: EvidenceStore,
    actor: Actor,
    payload: IO[bytes],
    *,
    sha256: str,
    content_type: str,
    evidence_class: str,
    request_id: str | None = None,
    max_bytes: int = MAX_EVIDENCE_BYTES,
    allow_opaque: bool = False,
    parsed: ParsedJson | None = None,
) -> tuple[EvidenceObject, bool]:
    """Validate, store and audit immutable evidence for the actor's org.

    ``parsed`` is the caller's strict parse of the same request's bytes. The
    JSON fence reuses it only when the spooled payload is byte-identical, and
    still runs its own encoding, secret-collection and Trivy checks.

    ``allow_opaque`` is for server-side retention of bounded, never-interpreted
    bytes (Agent Lab candidate source). Upload interfaces must leave it False:
    opaque uploads fail closed there.

    The caller controls the surrounding SQLAlchemy transaction when one is
    already active. With a clean session, this function owns and commits the
    evidence+audit transaction. Validated bytes are stored before evidence metadata
    is added. The tenant mutex fences the store+persist interval against explicit
    orphan disposal; no pending disposal can resurrect an old identity.
    """
    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise EvidenceError(
            "EVIDENCE_INVALID_DIGEST",
            "The evidence SHA-256 digest is invalid.",
            422,
        )

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise EvidenceError(
            "EVIDENCE_INVALID_SIZE_LIMIT",
            "The evidence size limit is invalid.",
            500,
        )
    effective_limit = min(max_bytes, MAX_EVIDENCE_BYTES)

    normalized_content_type = _normalize_content_type(content_type)
    if normalized_content_type not in ALLOWED_CONTENT_TYPES:
        raise EvidenceError(
            "EVIDENCE_UNSUPPORTED_CONTENT_TYPE",
            "The evidence content type is not supported.",
            415,
        )
    if evidence_class not in ALLOWED_EVIDENCE_CLASSES:
        raise EvidenceError(
            "EVIDENCE_UNSUPPORTED_CLASS",
            "The evidence class is not supported.",
            422,
        )
    if (
        evidence_class == "raw_scan_report"
        and normalized_content_type != "application/json"
    ):
        raise EvidenceError(
            "EVIDENCE_UNSUPPORTED_REPORT",
            "The raw scan report is not a supported Trivy JSON document.",
            422,
        )

    org_id, source_identity = _actor_storage_identity(actor)
    spool, size_bytes = _read_bounded_payload(payload, effective_limit)
    try:
        opaque = allow_opaque and normalized_content_type == "application/octet-stream"
        json_like = not opaque and (
            normalized_content_type in _JSON_CONTENT_TYPES
            or _spool_starts_like_json(spool)
        )
        if (
            normalized_content_type == "application/octet-stream"
            and not json_like
            and not opaque
        ):
            raise EvidenceError(
                "EVIDENCE_UNSUPPORTED_CONTENT_TYPE",
                "Opaque evidence payloads are not accepted by this upload interface.",
                415,
            )
        if evidence_class == "raw_scan_report" or json_like:
            report_bytes = _read_spool(spool, effective_limit)
            validate_evidence_json(
                report_bytes,
                normalized_content_type,
                require_trivy=evidence_class == "raw_scan_report",
                parsed=parsed,
            )

        # Raw scan report admission happens before this digest computation,
        # object-store write, database row or audit event.
        actual_sha256 = _hash_spool(spool)
        if actual_sha256 != sha256:
            raise EvidenceError(
                "EVIDENCE_DIGEST_MISMATCH",
                "The evidence payload does not match its declared digest.",
                422,
            )

        object_key = f"{org_id}/{actual_sha256[:2]}/{actual_sha256}"
        # Keep one lock order for uploads and disposal: organisation, then
        # evidence row/table. The surrounding caller transaction keeps its owner.
        try:
            with session.begin() if not session.in_transaction() else nullcontext():
                session.flush()
                organisation = session.scalar(
                    select(Organisation.id)
                    .where(Organisation.id == org_id)
                    .with_for_update(key_share=True)
                )
                if organisation is None:
                    raise EvidenceError(
                        "EVIDENCE_INVALID_ACTOR", "The evidence actor is invalid.", 403
                    )
                pending = session.scalar(
                    select(EvidenceDisposal)
                    .where(
                        EvidenceDisposal.organisation_id == org_id,
                        EvidenceDisposal.sha256 == actual_sha256,
                        or_(
                            EvidenceDisposal.status == "pending",
                            EvidenceDisposal.apply_started_at.is_not(None),
                        ),
                    )
                    .limit(1)
                )
                if pending is not None:
                    from .disposal import DisposalError, _verify_ledger

                    try:
                        _verify_ledger(session, pending)
                    except DisposalError:
                        raise EvidenceError(
                            "EVIDENCE_METADATA_INTEGRITY",
                            "Retained retirement metadata could not be verified.",
                            503,
                        ) from None
                    if pending.apply_started_at is not None:
                        raise EvidenceError(
                            "EVIDENCE_RETIRED",
                            "This report content was permanently retired. Submit a fresh scanner report.",
                            410,
                        )
                    raise EvidenceError(
                        "EVIDENCE_RETENTION_PENDING",
                        "Evidence retirement is awaiting completion.",
                        409,
                    )
                from .blob_retention import require_digest_admission

                require_digest_admission(session, org_id, actual_sha256)
                try:
                    store.put_if_absent(
                        object_key,
                        spool,
                        sha256=actual_sha256,
                        size_bytes=size_bytes,
                        content_type=normalized_content_type,
                    )
                except EvidenceError:
                    raise
                except Exception:
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_UNAVAILABLE",
                        "Evidence storage is unavailable.",
                        503,
                    ) from None
                return _persist_metadata(
                    session,
                    actor=actor,
                    organisation_id=org_id,
                    source_identity=source_identity,
                    sha256=actual_sha256,
                    object_key=object_key,
                    content_type=normalized_content_type,
                    size_bytes=size_bytes,
                    evidence_class=evidence_class,
                    request_id=request_id,
                )
        except SQLAlchemyError as error:
            raise EvidencePersistenceError(
                transaction_aborted=postgres_transaction_aborted(error),
            ) from None
    finally:
        spool.close()


def _normalize_content_type(content_type: str) -> str:
    if not isinstance(content_type, str):
        return ""
    # Parameters such as charset are not part of the accepted evidence types.
    if ";" in content_type:
        return ""
    return content_type.strip().lower()


def _actor_storage_identity(actor: Actor) -> tuple[str, str]:
    if actor.actor_type not in {"user", "service", "agent"}:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        )
    try:
        organisation_id = str(UUID(actor.organisation_id))
    except ValueError, AttributeError, TypeError:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        ) from None
    if organisation_id != actor.organisation_id:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        )
    try:
        actor_id = str(UUID(actor.actor_id))
    except ValueError, AttributeError, TypeError:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        ) from None
    if actor_id != actor.actor_id:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        )
    source_identity = f"{actor.actor_type}:{actor_id}"
    if len(source_identity) > 256:
        raise EvidenceError(
            "EVIDENCE_INVALID_ACTOR",
            "The evidence actor is invalid.",
            403,
        )
    return organisation_id, source_identity


def _read_bounded_payload(
    payload: IO[bytes],
    max_bytes: int,
) -> tuple[IO[bytes], int]:
    spool = SpooledTemporaryFile(max_size=_SPOOL_MEMORY_LIMIT, mode="w+b")
    total = 0
    try:
        while True:
            chunk = payload.read(min(_CHUNK_SIZE, max_bytes - total + 1))
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise EvidenceError(
                    "EVIDENCE_INVALID_PAYLOAD",
                    "The evidence payload is invalid.",
                    422,
                )
            total += len(chunk)
            if total > max_bytes:
                raise EvidenceError(
                    "EVIDENCE_TOO_LARGE",
                    "The evidence payload exceeds the configured size limit.",
                    413,
                )
            spool.write(chunk)
        spool.seek(0)
        return spool, total
    except EvidenceError:
        spool.close()
        raise
    except Exception:
        spool.close()
        raise EvidenceError(
            "EVIDENCE_INVALID_PAYLOAD",
            "The evidence payload is invalid.",
            422,
        ) from None


def _spool_starts_like_json(spool: IO[bytes]) -> bool:
    spool.seek(0)
    first_bytes = spool.read(4)
    spool.seek(0)
    if first_bytes.startswith(
        (
            b"\xef\xbb\xbf",
            b"\xff\xfe",
            b"\xfe\xff",
            b"\x00\x00\xfe\xff",
            b"\xff\xfe\x00\x00",
        )
    ):
        return True

    for unit_size, little_endian in ((4, True), (4, False), (2, True), (2, False)):
        if _spool_starts_like_encoded_json(spool, unit_size, little_endian):
            return True

    try:
        while True:
            chunk = spool.read(_CHUNK_SIZE)
            if not chunk:
                return False
            for byte in chunk:
                if byte in b" \t\r\n":
                    continue
                return byte in (ord("{"), ord("["))
    finally:
        spool.seek(0)


def _spool_starts_like_encoded_json(
    spool: IO[bytes],
    unit_size: int,
    little_endian: bool,
) -> bool:
    spool.seek(0)
    byteorder: Literal["little", "big"] = "little" if little_endian else "big"
    try:
        while True:
            unit = spool.read(unit_size)
            if len(unit) != unit_size:
                return False
            character = int.from_bytes(unit, byteorder=byteorder)
            if character in (ord(" "), ord("\t"), ord("\r"), ord("\n")):
                continue
            return character in (ord("{"), ord("["))
    finally:
        spool.seek(0)


def _read_spool(spool: IO[bytes], max_bytes: int) -> bytes:
    spool.seek(0)
    payload = spool.read(max_bytes + 1)
    spool.seek(0)
    if len(payload) > max_bytes:
        # The initial bounded reader should make this unreachable.
        raise EvidenceError(
            "EVIDENCE_TOO_LARGE",
            "The evidence payload exceeds the configured size limit.",
            413,
        )
    return payload


def _hash_spool(spool: IO[bytes]) -> str:
    digest = sha256_hash()
    spool.seek(0)
    while True:
        chunk = spool.read(_CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
    spool.seek(0)
    return digest.hexdigest()


def _persist_metadata(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    source_identity: str,
    sha256: str,
    object_key: str,
    content_type: str,
    size_bytes: int,
    evidence_class: str,
    request_id: str | None,
) -> tuple[EvidenceObject, bool]:
    owns_transaction = not session.in_transaction()
    try:
        if owns_transaction:
            with session.begin():
                existing = _find_existing(session, organisation_id, sha256)
                if existing is not None:
                    _verify_existing_metadata(existing, object_key, size_bytes)
                    return existing, True
                evidence = _add_metadata(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    source_identity=source_identity,
                    sha256=sha256,
                    object_key=object_key,
                    content_type=content_type,
                    size_bytes=size_bytes,
                    evidence_class=evidence_class,
                    request_id=request_id,
                )
                return evidence, False

        existing = _find_existing(session, organisation_id, sha256)
        if existing is not None:
            _verify_existing_metadata(existing, object_key, size_bytes)
            return existing, True

        with session.begin_nested():
            evidence = _add_metadata(
                session,
                actor=actor,
                organisation_id=organisation_id,
                source_identity=source_identity,
                sha256=sha256,
                object_key=object_key,
                content_type=content_type,
                size_bytes=size_bytes,
                evidence_class=evidence_class,
                request_id=request_id,
            )
        return evidence, False
    except IntegrityError:
        existing = _find_existing_after_conflict(session, organisation_id, sha256)
        if existing is not None:
            _verify_existing_metadata(existing, object_key, size_bytes)
            return existing, True
        raise EvidenceError(
            "EVIDENCE_CONFLICT",
            "Evidence metadata could not be created because of a conflict.",
            409,
        ) from None
    except EvidenceError:
        raise
    except SQLAlchemyError as error:
        if owns_transaction:
            session.rollback()
        raise EvidencePersistenceError(
            transaction_aborted=postgres_transaction_aborted(error),
        ) from None


def _find_existing(
    session: Session,
    organisation_id: str,
    sha256: str,
) -> EvidenceObject | None:
    return session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == organisation_id,
            EvidenceObject.sha256 == sha256,
        )
    )


def _find_existing_after_conflict(
    session: Session,
    organisation_id: str,
    sha256: str,
) -> EvidenceObject | None:
    try:
        return _find_existing(session, organisation_id, sha256)
    except SQLAlchemyError:
        return None


def _verify_existing_metadata(
    existing: EvidenceObject,
    expected_key: str,
    expected_size: int,
) -> None:
    if (
        existing.object_key != expected_key
        or existing.size_bytes != expected_size
        or existing.immutable is not True
    ):
        raise EvidenceError(
            "EVIDENCE_STORAGE_INTEGRITY",
            "Stored evidence metadata failed integrity verification.",
            503,
        )


def _add_metadata(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    source_identity: str,
    sha256: str,
    object_key: str,
    content_type: str,
    size_bytes: int,
    evidence_class: str,
    request_id: str | None,
) -> EvidenceObject:
    evidence = EvidenceObject(
        organisation_id=organisation_id,
        sha256=sha256,
        object_key=object_key,
        content_type=content_type,
        size_bytes=size_bytes,
        evidence_class=evidence_class,
        source_identity=source_identity,
        immutable=True,
    )
    session.add(evidence)
    session.flush()
    session.add(
        AuditEvent(
            organisation_id=organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            action="evidence.stored",
            target_type="evidence_object",
            target_id=evidence.id,
            request_id=request_id,
            payload={
                "sha256": sha256,
                "size_bytes": size_bytes,
                "content_type": content_type,
                "evidence_class": evidence_class,
            },
        )
    )
    session.flush()
    return evidence
