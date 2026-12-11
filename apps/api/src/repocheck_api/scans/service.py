from __future__ import annotations

import re
from hashlib import sha256 as sha256_hash
from tempfile import SpooledTemporaryFile
from typing import IO, cast
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from repocheck_api.adapters.sdk import SecretProjectionRecord
from repocheck_api.evidence import MAX_EVIDENCE_BYTES, EvidenceError
from repocheck_api.evidence.json_preflight import ParsedJson
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.evidence.storage import EvidenceStore
from repocheck_api.governance.policy import _lock_organisation
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
    new_id,
)
from repocheck_api.scans import ScanError, ScanIngestResult
from repocheck_api.scans.report import (
    EXECUTION_FINGERPRINT_VERSION,
    REQUEST_DIGEST_VERSION,
    SCOPE_FINGERPRINT_VERSION,
    scan_execution_fingerprint,
    scan_request_digest,
    scan_scope_fingerprint,
)
from repocheck_api.scans.schemas import IngestEnvelope
from repocheck_api.scans.secret_manifest import build_secret_manifest
from repocheck_api.scans.secret_projection import (
    SecretProjectionError,
    inspect_secret_projection,
    parse_projection_report,
    prepare_secret_projection,
)

IDEMPOTENCY_ENDPOINT = "POST:/api/v1/scans/ingest"
_IDEMPOTENCY_KEY_MAX_LENGTH = 200
_CHUNK_SIZE = 64 * 1024
_SPOOL_MEMORY_LIMIT = 8 * 1024 * 1024
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SECRET_KEY_HEX_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}){32,128}\Z")
_SECRET_KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_ALLOWED_USER_ROLES = frozenset(
    {"developer", "security_analyst", "project_owner", "administrator"}
)


def ingest_scan(
    session: Session,
    store: EvidenceStore,
    actor: Actor,
    envelope: IngestEnvelope,
    report: IO[bytes],
    *,
    idempotency_key: str,
    request_id: str | None = None,
    max_bytes: int = MAX_EVIDENCE_BYTES,
    secret_hmac_key_hex: SecretStr | None = None,
    secret_hmac_key_id: str | None = None,
) -> ScanIngestResult:
    """Validate original identity, resolve replays, then persist safe evidence.

    A caller's active SQL transaction remains caller-owned. With a clean
    session this service owns the transaction and commits it before returning.
    The object store may contain an immutable retained-byte orphan if a later
    SQL write fails; retries verify and reuse that object. Original report bytes
    are never passed to the evidence store when a positive secret is projected.
    """
    organisation_id, source_identity = _actor_storage_identity(actor)
    _authorize_ingest(actor)
    key_hash = _hash_idempotency_key(idempotency_key)
    effective_limit = _effective_max_bytes(max_bytes)
    spool, original_payload, actual_digest, actual_size = _prepare_report(
        report,
        envelope,
        effective_limit,
    )
    retained_spool: IO[bytes] | None = None
    try:
        try:
            envelope_data = cast(
                dict[str, object],
                envelope.model_dump(
                    mode="json",
                    by_alias=True,
                    exclude_none=True,
                ),
            )
            # One strict parse serves secret classification, projection and
            # the evidence fence of this request.
            parsed_report: ParsedJson | None = parse_projection_report(original_payload)
            has_secrets = inspect_secret_projection(
                original_payload,
                envelope_data=envelope_data,
                parsed=parsed_report,
            )
            request_digest = scan_request_digest(
                envelope,
                verified_report_digest=actual_digest,
                verified_report_size=actual_size,
            )
            scope_fingerprint = scan_scope_fingerprint(envelope)
            execution_fingerprint = scan_execution_fingerprint(
                envelope,
                organisation_id=organisation_id,
                source_identity=source_identity,
                scope_fingerprint=scope_fingerprint,
            )
        except SecretProjectionError as exc:
            raise _map_secret_projection_error(exc) from None
        except TypeError, ValueError:
            raise ScanError(
                "SCAN_INVALID_METADATA",
                "The scan metadata envelope is invalid.",
                422,
            ) from None

        replay = _preflight_replay(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            execution_fingerprint=execution_fingerprint,
        )
        if replay is not None:
            return replay

        retained_digest = actual_digest
        retained_size = actual_size
        transform_version: str | None = None
        key_id: str | None = None
        secret_records: tuple[SecretProjectionRecord, ...] = ()
        storage_payload: IO[bytes] = spool

        if has_secrets:
            try:
                hmac_key, resolved_key_id = _resolve_secret_hmac_config(
                    secret_hmac_key_hex,
                    secret_hmac_key_id,
                )
                projection = prepare_secret_projection(
                    original_payload,
                    organisation_id=organisation_id,
                    envelope_data=envelope_data,
                    hmac_key=hmac_key,
                    key_id=resolved_key_id,
                    parsed=parsed_report,
                )
                retained_payload = projection.retained_payload
                if len(retained_payload) > effective_limit:
                    raise ScanError(
                        "SCAN_SECRET_REPORT_TOO_LARGE",
                        "The retained report exceeds the configured size limit.",
                        413,
                    )
                retained_digest = sha256_hash(retained_payload).hexdigest()
                retained_size = len(retained_payload)
                transform_version = projection.transform_version
                key_id = projection.key_id
                secret_records = projection.records
                retained_spool = SpooledTemporaryFile(
                    max_size=_SPOOL_MEMORY_LIMIT,
                    mode="w+b",
                )
                retained_spool.write(retained_payload)
                retained_spool.seek(0)
                storage_payload = retained_spool
            except SecretProjectionError as exc:
                mapped = _map_secret_projection_error(exc)
                replay = _preflight_replay(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    execution_fingerprint=execution_fingerprint,
                )
                if replay is not None:
                    return replay
                raise mapped from None
            except ScanError:
                replay = _preflight_replay(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    execution_fingerprint=execution_fingerprint,
                )
                if replay is not None:
                    return replay
                raise
            except Exception:
                replay = _preflight_replay(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    execution_fingerprint=execution_fingerprint,
                )
                if replay is not None:
                    return replay
                raise ScanError(
                    "SCAN_SECRET_PROJECTION_FAILED",
                    "Secret normalization is temporarily unavailable.",
                    503,
                ) from None

        if has_secrets:
            # Retained bytes differ from the original; free the original parse.
            parsed_report = None
        try:
            return _persist_scan(
                session,
                store,
                actor,
                envelope,
                storage_payload,
                parsed=parsed_report,
                organisation_id=organisation_id,
                source_identity=source_identity,
                key_hash=key_hash,
                request_digest=request_digest,
                scope_fingerprint=scope_fingerprint,
                execution_fingerprint=execution_fingerprint,
                report_sha256=actual_digest,
                report_size=actual_size,
                retained_report_sha256=retained_digest,
                retained_report_size=retained_size,
                transform_version=transform_version,
                secret_key_id=key_id,
                secret_records=secret_records,
                request_id=request_id,
                max_bytes=effective_limit,
            )
        except EvidenceError:
            raise
        except ScanError:
            raise
        except IntegrityError:
            recovered = _recover_integrity_race(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                execution_fingerprint=execution_fingerprint,
            )
            if recovered is not None:
                return recovered
            raise ScanError(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be persisted.",
                503,
            ) from None
        except SQLAlchemyError:
            raise ScanError(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be persisted.",
                503,
            ) from None
    finally:
        spool.close()
        if retained_spool is not None:
            retained_spool.close()


def _map_secret_projection_error(error: SecretProjectionError) -> ScanError:
    mapping: dict[str, tuple[str, str, int]] = {
        "malformed_report": (
            "SCAN_SECRET_REPORT_INVALID",
            "The scan report is invalid.",
            422,
        ),
        "resource_limit": (
            "SCAN_SECRET_REPORT_TOO_LARGE",
            "The scan report exceeds configured limits.",
            413,
        ),
        "unsafe_content": (
            "SCAN_SECRET_CONTENT_UNSAFE",
            "The scan report contains unsafe content.",
            422,
        ),
        "key_unavailable": (
            "SCAN_SECRET_KEY_UNAVAILABLE",
            "Secret normalization is temporarily unavailable.",
            503,
        ),
    }
    error_code = getattr(error, "code", None)
    result = mapping.get(error_code) if isinstance(error_code, str) else None
    if result is None:
        return ScanError(
            "SCAN_SECRET_REPORT_INVALID",
            "The scan report is invalid.",
            422,
        )
    safe_code, message, status_code = result
    return ScanError(safe_code, message, status_code)


def _resolve_secret_hmac_config(
    key_hex: SecretStr | None,
    key_id: str | None,
) -> tuple[bytes, str]:
    if (
        type(key_hex) is not SecretStr
        or type(key_id) is not str
        or _SECRET_KEY_ID_PATTERN.fullmatch(key_id) is None
    ):
        raise _secret_key_unavailable()
    encoded_key = key_hex.get_secret_value()
    if (
        type(encoded_key) is not str
        or _SECRET_KEY_HEX_PATTERN.fullmatch(encoded_key) is None
    ):
        raise _secret_key_unavailable()
    try:
        decoded_key = bytes.fromhex(encoded_key)
    except ValueError:
        raise _secret_key_unavailable() from None
    if not 32 <= len(decoded_key) <= 128:
        raise _secret_key_unavailable()
    return decoded_key, key_id


def _secret_key_unavailable() -> ScanError:
    return ScanError(
        "SCAN_SECRET_KEY_UNAVAILABLE",
        "Secret normalization is temporarily unavailable.",
        503,
    )


def _preflight_replay(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    execution_fingerprint: str | None,
) -> ScanIngestResult | None:
    transaction = (
        session.begin_nested() if session.in_transaction() else session.begin()
    )
    try:
        with transaction:
            return _find_replay_in_transaction(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                execution_fingerprint=execution_fingerprint,
            )
    except ScanError:
        raise
    except IntegrityError:
        recovered = _recover_integrity_race(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            execution_fingerprint=execution_fingerprint,
        )
        if recovered is not None:
            return recovered
        raise ScanError(
            "SCAN_PERSISTENCE_FAILED",
            "The scan could not be persisted.",
            503,
        ) from None
    except SQLAlchemyError:
        raise ScanError(
            "SCAN_PERSISTENCE_FAILED",
            "The scan could not be loaded.",
            503,
        ) from None


def _find_replay_in_transaction(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    execution_fingerprint: str | None,
) -> ScanIngestResult | None:
    existing_key = _find_key(
        session,
        organisation_id,
        actor.actor_type,
        actor.actor_id,
        key_hash,
    )
    if existing_key is not None:
        _require_same_request(existing_key, request_digest)
        scan = session.get(Scan, existing_key.scan_id)
        if scan is None:
            raise ScanError(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be loaded.",
                503,
            )
        return ScanIngestResult(scan=scan, deduplicated=True)

    existing_execution = _find_execution(
        session,
        organisation_id,
        execution_fingerprint,
    )
    if existing_execution is None:
        return None
    _require_same_execution_request(existing_execution, request_digest)
    _insert_alias_key(
        session,
        organisation_id=organisation_id,
        actor=actor,
        key_hash=key_hash,
        request_digest=request_digest,
        scan_id=existing_execution.id,
    )
    return ScanIngestResult(scan=existing_execution, deduplicated=True)


def _prepare_report(
    report: IO[bytes],
    envelope: IngestEnvelope,
    max_bytes: int,
) -> tuple[IO[bytes], bytes, str, int]:
    if envelope.report.format != "trivy-json":
        raise ScanError(
            "SCAN_UNSUPPORTED_REPORT",
            "The submitted report format is not supported.",
            422,
        )

    spool = SpooledTemporaryFile(max_size=_SPOOL_MEMORY_LIMIT, mode="w+b")
    total = 0
    try:
        while True:
            chunk = report.read(min(_CHUNK_SIZE, max_bytes - total + 1))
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

        # The bounded original spool remains app-owned and is closed by the
        # caller. These bytes support strict scan-only validation/projection.
        spool.seek(0)
        payload = spool.read(max_bytes + 1)
        spool.seek(0)
        if len(payload) > max_bytes:
            raise EvidenceError(
                "EVIDENCE_TOO_LARGE",
                "The evidence payload exceeds the configured size limit.",
                413,
            )
        if total != envelope.report.size:
            raise ScanError(
                "SCAN_REPORT_SIZE_MISMATCH",
                "The report size does not match its metadata.",
                422,
            )
        actual_digest = sha256_hash(payload).hexdigest()
        if actual_digest != envelope.report.sha256:
            raise ScanError(
                "SCAN_REPORT_DIGEST_MISMATCH",
                "The report digest does not match its metadata.",
                422,
            )
        spool.seek(0)
        return spool, payload, actual_digest, total
    except EvidenceError, ScanError:
        spool.close()
        raise
    except BaseException as exc:
        spool.close()
        if not isinstance(exc, Exception):
            raise
        raise EvidenceError(
            "EVIDENCE_INVALID_PAYLOAD",
            "The evidence payload is invalid.",
            422,
        ) from None


def _effective_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ScanError(
            "SCAN_INVALID_SIZE_LIMIT",
            "The scan report size limit is invalid.",
            500,
        )
    return min(max_bytes, MAX_EVIDENCE_BYTES)


def _authorize_ingest(actor: Actor) -> None:
    if actor.actor_type == "user":
        if actor.role is None or actor.role.casefold() not in _ALLOWED_USER_ROLES:
            raise ScanError(
                "SCAN_INGEST_FORBIDDEN",
                "The actor may not ingest scans.",
                403,
            )
        return
    if actor.actor_type == "service" and "scans:ingest" in actor.scopes:
        return
    raise ScanError(
        "SCAN_INGEST_FORBIDDEN",
        "The actor may not ingest scans.",
        403,
    )


def _actor_storage_identity(actor: Actor) -> tuple[str, str]:
    try:
        organisation_id = str(UUID(actor.organisation_id))
        actor_id = str(UUID(actor.actor_id))
    except AttributeError, TypeError, ValueError:
        raise ScanError(
            "SCAN_INVALID_ACTOR",
            "The scan actor is invalid.",
            403,
        ) from None
    if (
        organisation_id != actor.organisation_id
        or actor_id != actor.actor_id
        or actor.actor_type not in {"user", "service"}
    ):
        raise ScanError(
            "SCAN_INVALID_ACTOR",
            "The scan actor is invalid.",
            403,
        )
    source_identity = f"{actor.actor_type}:{actor_id}"
    return organisation_id, source_identity


def _hash_idempotency_key(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _IDEMPOTENCY_KEY_MAX_LENGTH
        or not value.isascii()
        or any(not character.isprintable() for character in value)
    ):
        raise ScanError(
            "SCAN_INVALID_IDEMPOTENCY_KEY",
            "The idempotency key must contain 1 to 200 printable ASCII characters.",
            422,
        )
    return sha256_hash(value.encode("ascii")).hexdigest()


def _persist_scan(
    session: Session,
    store: EvidenceStore,
    actor: Actor,
    envelope: IngestEnvelope,
    report: IO[bytes],
    *,
    parsed: ParsedJson | None = None,
    organisation_id: str,
    source_identity: str,
    key_hash: str,
    request_digest: str,
    scope_fingerprint: str,
    execution_fingerprint: str | None,
    report_sha256: str,
    report_size: int,
    retained_report_sha256: str,
    retained_report_size: int,
    transform_version: str | None,
    secret_key_id: str | None,
    secret_records: tuple[SecretProjectionRecord, ...],
    request_id: str | None,
    max_bytes: int,
) -> ScanIngestResult:
    transaction = (
        session.begin_nested() if session.in_transaction() else session.begin()
    )
    with transaction:
        _lock_organisation(session, organisation_id)
        replay = _find_replay_in_transaction(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            execution_fingerprint=execution_fingerprint,
        )
        if replay is not None:
            return replay

        scan_id = new_id()
        # The deferred composite FK permits a key reservation before the
        # object-store call while preserving an all-or-nothing SQL commit.
        session.add(
            ScanIngestKey(
                organisation_id=organisation_id,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                endpoint=IDEMPOTENCY_ENDPOINT,
                key_hash=key_hash,
                request_digest=request_digest,
                request_digest_version=REQUEST_DIGEST_VERSION,
                scan_id=scan_id,
            )
        )
        session.flush()

        evidence, _ = ingest_evidence(
            session,
            store,
            actor,
            report,
            sha256=retained_report_sha256,
            content_type="application/json",
            evidence_class="raw_scan_report",
            request_id=request_id,
            max_bytes=max_bytes,
            parsed=parsed,
        )
        from repocheck_api.evidence.blob_retention import require_raw_admission

        require_raw_admission(session, organisation_id, evidence.id)
        if (
            evidence.organisation_id != organisation_id
            or evidence.sha256 != retained_report_sha256
            or evidence.size_bytes != retained_report_size
            or evidence.object_key
            != f"{organisation_id}/{retained_report_sha256[:2]}/{retained_report_sha256}"
            or evidence.immutable is not True
        ):
            raise EvidenceError(
                "EVIDENCE_STORAGE_INTEGRITY",
                "Stored evidence metadata failed integrity verification.",
                503,
            )

        secret_manifest: dict[str, object] | None = None
        if transform_version is None:
            if (
                secret_key_id is not None
                or secret_records
                or retained_report_sha256 != report_sha256
                or retained_report_size != report_size
            ):
                raise ScanError(
                    "SCAN_PERSISTENCE_FAILED",
                    "The transformed report metadata is invalid.",
                    503,
                )
        else:
            if secret_key_id is None or not secret_records:
                raise ScanError(
                    "SCAN_PERSISTENCE_FAILED",
                    "The transformed report metadata is invalid.",
                    503,
                )
            try:
                secret_manifest = build_secret_manifest(
                    organisation_id=organisation_id,
                    scan_id=scan_id,
                    evidence_id=evidence.id,
                    original_report_digest=f"sha256:{report_sha256}",
                    original_report_size_bytes=report_size,
                    retained_report_digest=f"sha256:{retained_report_sha256}",
                    retained_report_size_bytes=retained_report_size,
                    transform_version=transform_version,
                    key_id=secret_key_id,
                    records=secret_records,
                )
            except TypeError, ValueError:
                raise ScanError(
                    "SCAN_PERSISTENCE_FAILED",
                    "The transformed report metadata is invalid.",
                    503,
                ) from None

        scan = Scan(
            id=scan_id,
            organisation_id=organisation_id,
            evidence_id=evidence.id,
            source_identity=source_identity,
            source_kind=envelope.source.kind,
            scanner_version=envelope.source.version,
            adapter_hint=envelope.source.adapter_hint,
            report_format=envelope.report.format,
            report_digest=f"sha256:{report_sha256}",
            report_size_bytes=report_size,
            retained_report_digest=f"sha256:{retained_report_sha256}",
            retained_report_size_bytes=retained_report_size,
            evidence_transform_version=transform_version,
            secret_manifest=secret_manifest,
            target_type=envelope.subject.type,
            target_identity=envelope.target_identity,
            scope_fingerprint=scope_fingerprint,
            scope_fingerprint_version=SCOPE_FINGERPRINT_VERSION,
            request_digest=request_digest,
            request_digest_version=REQUEST_DIGEST_VERSION,
            execution_fingerprint=execution_fingerprint,
            execution_fingerprint_version=(
                EXECUTION_FINGERPRINT_VERSION
                if execution_fingerprint is not None
                else None
            ),
            source_started_at=envelope.execution.started_at,
            source_completed_at=envelope.execution.completed_at,
            status="accepted",
        )
        session.add(scan)
        session.flush()
        session.add(
            ScanProcessingJob(
                organisation_id=organisation_id,
                scan_id=scan_id,
                status="pending",
                attempts=0,
            )
        )
        session.add(
            AuditEvent(
                organisation_id=organisation_id,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="scan.accepted",
                target_type="scan",
                target_id=scan_id,
                request_id=request_id,
                payload={
                    "evidence_id": evidence.id,
                    "report_digest": scan.report_digest,
                    "report_size_bytes": report_size,
                    "scope_fingerprint": scope_fingerprint,
                },
            )
        )
        session.flush()
        return ScanIngestResult(scan=scan, deduplicated=False)


def _find_key(
    session: Session,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    key_hash: str,
) -> ScanIngestKey | None:
    return session.scalar(
        select(ScanIngestKey).where(
            ScanIngestKey.organisation_id == organisation_id,
            ScanIngestKey.actor_type == actor_type,
            ScanIngestKey.actor_id == actor_id,
            ScanIngestKey.endpoint == IDEMPOTENCY_ENDPOINT,
            ScanIngestKey.key_hash == key_hash,
        )
    )


def _find_execution(
    session: Session,
    organisation_id: str,
    execution_fingerprint: str | None,
) -> Scan | None:
    if execution_fingerprint is None:
        return None
    return session.scalar(
        select(Scan).where(
            Scan.organisation_id == organisation_id,
            Scan.execution_fingerprint == execution_fingerprint,
        )
    )


def _require_same_request(record: ScanIngestKey, request_digest: str) -> None:
    if (
        record.request_digest_version != REQUEST_DIGEST_VERSION
        or record.request_digest != request_digest
    ):
        raise ScanError(
            "SCAN_IDEMPOTENCY_CONFLICT",
            "The idempotency key was already used for a different scan request.",
            409,
        )


def _require_same_execution_request(scan: Scan, request_digest: str) -> None:
    if (
        scan.request_digest_version != REQUEST_DIGEST_VERSION
        or scan.request_digest != request_digest
    ):
        raise ScanError(
            "SCAN_EXECUTION_CONFLICT",
            "The execution identity was already used for a different scan request.",
            409,
        )


def _insert_alias_key(
    session: Session,
    *,
    organisation_id: str,
    actor: Actor,
    key_hash: str,
    request_digest: str,
    scan_id: str,
) -> None:
    session.add(
        ScanIngestKey(
            organisation_id=organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            endpoint=IDEMPOTENCY_ENDPOINT,
            key_hash=key_hash,
            request_digest=request_digest,
            request_digest_version=REQUEST_DIGEST_VERSION,
            scan_id=scan_id,
        )
    )
    session.flush()


def _recover_integrity_race(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    execution_fingerprint: str | None,
) -> ScanIngestResult | None:
    transaction = (
        session.begin() if not session.in_transaction() else session.begin_nested()
    )
    try:
        with transaction:
            winning_key = _find_key(
                session,
                organisation_id,
                actor.actor_type,
                actor.actor_id,
                key_hash,
            )
            if winning_key is not None:
                _require_same_request(winning_key, request_digest)
                alias_target = session.get(Scan, winning_key.scan_id)
                if alias_target is not None:
                    return ScanIngestResult(
                        scan=alias_target,
                        deduplicated=True,
                    )
                return None
            winning_execution = _find_execution(
                session,
                organisation_id,
                execution_fingerprint,
            )
            if winning_execution is None:
                return None
            _require_same_execution_request(winning_execution, request_digest)
            _insert_alias_key(
                session,
                organisation_id=organisation_id,
                actor=actor,
                key_hash=key_hash,
                request_digest=request_digest,
                scan_id=winning_execution.id,
            )
        return ScanIngestResult(scan=winning_execution, deduplicated=True)
    except ScanError:
        raise
    except IntegrityError:
        return _read_integrity_winner(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
        )
    except SQLAlchemyError:
        return None


def _read_integrity_winner(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
) -> ScanIngestResult | None:
    transaction = (
        session.begin() if not session.in_transaction() else session.begin_nested()
    )
    try:
        with transaction:
            winning_key = _find_key(
                session,
                organisation_id,
                actor.actor_type,
                actor.actor_id,
                key_hash,
            )
            if winning_key is None:
                return None
            _require_same_request(winning_key, request_digest)
            winning_scan = session.get(Scan, winning_key.scan_id)
            if winning_scan is None:
                return None
            return ScanIngestResult(scan=winning_scan, deduplicated=True)
    except ScanError:
        raise
    except SQLAlchemyError:
        return None
