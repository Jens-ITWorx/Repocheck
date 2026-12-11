from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from tempfile import SpooledTemporaryFile
from typing import IO, cast
from uuid import UUID

from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from repocheck_api.adapters.sdk import SecretProjectionRecord
from repocheck_api.evidence import MAX_EVIDENCE_BYTES, EvidenceError
from repocheck_api.evidence.json_preflight import ParsedJson
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.evidence.storage import EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    IssuedScanRun,
    Organisation,
    Repository,
    RepositoryRevision,
    Scan,
    ScanIngestKey,
    ScanProcessingJob,
    ScanProfile,
    ScanRunReceipt,
    new_id,
)
from repocheck_api.scan_provenance.core import (
    CoverageProofV1,
    IssuedScanRunV1,
    ScanProfileV1,
    ScanProvenanceError,
    TrivyReportShapeV1,
    TrustedRunReceiptV1,
    capture_trivy_report_shape,
    classify_scan_coverage,
    parse_bounded_trivy_report,
    receipt_digest,
    scan_profile_digest,
    verify_coverage_proof,
)
from repocheck_api.scans import ScanError, ScanIngestResult
from repocheck_api.scans.report import canonical_json_bytes
from repocheck_api.scans.report_v2 import (
    COVERAGE_EQUIVALENCE_V1_VERSION,
    EXECUTION_FINGERPRINT_V2_VERSION,
    REQUEST_DIGEST_V2_VERSION,
    SNAPSHOT_SCOPE_V2_VERSION,
    scan_coverage_equivalence_fingerprint_v2,
    scan_execution_fingerprint_v2,
    scan_request_digest_v2,
    scan_snapshot_scope_fingerprint_v2,
)
from repocheck_api.scans.schemas import IngestEnvelope
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2
from repocheck_api.scans.secret_manifest import build_secret_manifest
from repocheck_api.scans.secret_projection import (
    SecretProjectionError,
    inspect_secret_projection,
    parse_projection_report,
    prepare_secret_projection,
)

IDEMPOTENCY_ENDPOINT_V2 = "POST:/api/v2/scans/ingest"
PROVENANCE_SNAPSHOT_VERSION = "scan-provenance-snapshot-v1"
_SPOOL_MEMORY_LIMIT = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class _Admission:
    profile_row: ScanProfile
    run_row: IssuedScanRun
    receipt_row: ScanRunReceipt
    profile: ScanProfileV1
    run: IssuedScanRunV1
    receipt: TrustedRunReceiptV1
    shape: TrivyReportShapeV1
    proof: CoverageProofV1
    provenance_snapshot: dict[str, object]
    provenance_digest: str
    scope_fingerprint: str
    coverage_equivalence_fingerprint: str


def ingest_scan_v2(
    session: Session,
    actor: Actor,
    envelope: IngestEnvelopeV2,
    report: IO[bytes],
    *,
    idempotency_key: str,
    store_factory: Callable[[], EvidenceStore],
    request_id: str | None = None,
    max_bytes: int = MAX_EVIDENCE_BYTES,
    secret_hmac_key_hex: SecretStr | None = None,
    secret_hmac_key_id: str | None = None,
    runtime_authorized: bool = False,
    assessment_authorized: bool = False,
    parsed_report: ParsedJson | None = None,
) -> ScanIngestResult:
    """Accept a report only against its server-issued run and stored receipt.

    Replay identity and byte validation happen before mutable run, profile,
    receipt, or HMAC configuration checks. Scan, provenance proof, ingest key,
    job and audit rows commit in one SQL transaction. A lease route that has
    already parsed the same upload passes ``parsed_report`` (from
    ``parse_projection_report``); it is reused only for byte-identical input.
    """
    if envelope.subject.type == "assessment_source" and not assessment_authorized:
        raise _scan_error(
            "SCAN_ASSESSMENT_LEASE_REQUIRED", "An assessment lease is required.", 403
        )
    if envelope.subject.type == "runtime_image" and not runtime_authorized:
        raise _scan_error(
            "SCAN_RUNTIME_LEASE_REQUIRED", "A runtime lease is required.", 403
        )
    organisation_id, source_identity = _service_actor_identity(actor)
    key_hash = _hash_idempotency_key(idempotency_key)
    effective_limit = _effective_max_bytes(max_bytes)
    spool, original_payload, actual_digest, actual_size = _prepare_report_v2(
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
                    exclude_none=False,
                ),
            )
            # One strict parse serves every admission check of this request:
            # secret classification, provenance shape and the evidence fence.
            # The worker parses the bytes it reads back from storage itself.
            if (
                parsed_report is None
                or parsed_report.document_for(original_payload) is None
            ):
                parsed_report = parse_projection_report(original_payload)
            has_secrets = inspect_secret_projection(
                original_payload,
                envelope_data=envelope_data,
                parsed=parsed_report,
            )
            shape = capture_trivy_report_shape(
                parse_bounded_trivy_report(original_payload, parsed=parsed_report),
                actual_digest,
                actual_size,
            )
            request_digest = scan_request_digest_v2(
                envelope,
                original_report_digest=actual_digest,
                original_report_size_bytes=actual_size,
            )
        except SecretProjectionError as exc:
            raise _map_secret_projection_error(exc) from None
        except ScanProvenanceError:
            raise _scan_error(
                "SCAN_REPORT_INVALID",
                "The scan report is invalid or unsupported.",
                422,
            ) from None
        except TypeError, ValueError, ValidationError:
            raise _scan_error(
                "SCAN_INVALID_METADATA",
                "The scan metadata envelope is invalid.",
                422,
            ) from None

        replay = _preflight_replay_v2(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            issued_run_id=envelope.scan_run_id,
            receipt_id=envelope.receipt_id,
        )
        if replay is not None:
            return replay

        scan_id = new_id()
        try:
            admission_transaction = (
                session.begin_nested() if session.in_transaction() else session.begin()
            )
            with admission_transaction:
                admission = _load_admission(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    envelope=envelope,
                    original_digest=actual_digest,
                    original_size=actual_size,
                    shape=shape,
                    scan_id=scan_id,
                )
        except ScanError:
            replay = _preflight_replay_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=envelope.scan_run_id,
                receipt_id=envelope.receipt_id,
            )
            if replay is not None:
                return replay
            raise

        try:
            execution_fingerprint = scan_execution_fingerprint_v2(
                issued_run_id=envelope.scan_run_id,
                organisation_id=organisation_id,
                producer_identity=f"service:{admission.run.receipt_producer_id}",
            )
        except TypeError, ValueError:
            raise _provenance_integrity_error() from None

        retained_digest = actual_digest
        retained_size = actual_size
        transform_version: str | None = None
        key_id: str | None = None
        secret_records: tuple[SecretProjectionRecord, ...] = ()
        storage_payload: IO[bytes] = spool

        if has_secrets:
            reflection_data = _reflection_data(
                envelope_data=envelope_data,
                admission=admission,
                scan_id=scan_id,
                request_digest=request_digest,
                execution_fingerprint=execution_fingerprint,
            )
            try:
                if not inspect_secret_projection(
                    original_payload,
                    envelope_data=reflection_data,
                    parsed=parsed_report,
                ):
                    raise _scan_error(
                        "SCAN_REPORT_INVALID",
                        "The scan report is invalid or unsupported.",
                        422,
                    )
                hmac_key, resolved_key_id = _resolve_secret_hmac_config(
                    secret_hmac_key_hex,
                    secret_hmac_key_id,
                )
                projection = prepare_secret_projection(
                    original_payload,
                    organisation_id=organisation_id,
                    envelope_data=reflection_data,
                    hmac_key=hmac_key,
                    key_id=resolved_key_id,
                    parsed=parsed_report,
                )
                retained_payload = projection.retained_payload
                if len(retained_payload) > effective_limit:
                    raise _scan_error(
                        "SCAN_SECRET_REPORT_TOO_LARGE",
                        "The retained report exceeds the configured size limit.",
                        413,
                    )
                retained_digest = sha256(retained_payload).hexdigest()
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
                replay = _preflight_replay_v2(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    issued_run_id=envelope.scan_run_id,
                    receipt_id=envelope.receipt_id,
                )
                if replay is not None:
                    return replay
                raise _map_secret_projection_error(exc) from None
            except ScanError:
                replay = _preflight_replay_v2(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    issued_run_id=envelope.scan_run_id,
                    receipt_id=envelope.receipt_id,
                )
                if replay is not None:
                    return replay
                raise
            except Exception:
                replay = _preflight_replay_v2(
                    session,
                    actor=actor,
                    organisation_id=organisation_id,
                    key_hash=key_hash,
                    request_digest=request_digest,
                    issued_run_id=envelope.scan_run_id,
                    receipt_id=envelope.receipt_id,
                )
                if replay is not None:
                    return replay
                raise _scan_error(
                    "SCAN_SECRET_PROJECTION_FAILED",
                    "Secret normalization is temporarily unavailable.",
                    503,
                ) from None

        if has_secrets:
            # Retained bytes differ from the original; free the original parse
            # before the evidence fence parses the projection.
            parsed_report = None
        try:
            return _persist_scan_v2(
                session,
                store_factory,
                actor,
                envelope,
                storage_payload,
                parsed=parsed_report,
                admission=admission,
                scan_id=scan_id,
                organisation_id=organisation_id,
                source_identity=source_identity,
                key_hash=key_hash,
                request_digest=request_digest,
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
        except EvidenceError, ScanError:
            replay = _preflight_replay_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=envelope.scan_run_id,
                receipt_id=envelope.receipt_id,
            )
            if replay is not None:
                return replay
            raise
        except IntegrityError:
            recovered = _recover_integrity_race_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=envelope.scan_run_id,
                receipt_id=envelope.receipt_id,
            )
            if recovered is not None:
                return recovered
            raise _scan_error(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be persisted.",
                503,
            ) from None
        except SQLAlchemyError:
            raise _scan_error(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be persisted.",
                503,
            ) from None
        except Exception:
            replay = _preflight_replay_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=envelope.scan_run_id,
                receipt_id=envelope.receipt_id,
            )
            if replay is not None:
                return replay
            raise _scan_error(
                "SCAN_INGEST_FAILED",
                "The scan request could not be completed.",
                500,
            ) from None
    finally:
        spool.close()
        if retained_spool is not None:
            retained_spool.close()


def _service_actor_identity(actor: Actor) -> tuple[str, str]:
    try:
        organisation_id = str(UUID(actor.organisation_id))
        actor_id = str(UUID(actor.actor_id))
    except AttributeError, TypeError, ValueError:
        raise _scan_error(
            "SCAN_INVALID_ACTOR",
            "The scan actor is invalid.",
            403,
        ) from None
    if (
        organisation_id != actor.organisation_id
        or actor_id != actor.actor_id
        or actor.actor_type != "service"
        or "scans:ingest" not in actor.scopes
    ):
        raise _scan_error(
            "SCAN_INGEST_FORBIDDEN",
            "The actor may not ingest scans.",
            403,
        )
    return organisation_id, f"service:{actor_id}"


def _prepare_report_v2(
    report: IO[bytes],
    envelope: IngestEnvelopeV2,
    max_bytes: int,
) -> tuple[IO[bytes], bytes, str, int]:
    """Reuse the v1 bounded byte verifier for the shared report fields."""
    from repocheck_api.scans.service import _prepare_report

    return _prepare_report(report, cast(IngestEnvelope, envelope), max_bytes)


def _effective_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise _scan_error(
            "SCAN_INVALID_SIZE_LIMIT",
            "The scan report size limit is invalid.",
            500,
        )
    return min(max_bytes, MAX_EVIDENCE_BYTES)


def _hash_idempotency_key(value: str) -> str:
    from repocheck_api.scans.service import _hash_idempotency_key as hash_key

    return hash_key(value)


def _map_secret_projection_error(error: SecretProjectionError) -> ScanError:
    from repocheck_api.scans.service import _map_secret_projection_error as map_error

    return map_error(error)


def _resolve_secret_hmac_config(
    key_hex: SecretStr | None,
    key_id: str | None,
) -> tuple[bytes, str]:
    from repocheck_api.scans.service import (
        _resolve_secret_hmac_config as resolve_config,
    )

    return resolve_config(key_hex, key_id)


def _preflight_replay_v2(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    issued_run_id: str,
    receipt_id: str,
) -> ScanIngestResult | None:
    transaction = (
        session.begin_nested() if session.in_transaction() else session.begin()
    )
    try:
        with transaction:
            return _find_replay_in_transaction_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=issued_run_id,
                receipt_id=receipt_id,
            )
    except ScanError:
        raise
    except IntegrityError:
        recovered = _recover_integrity_race_v2(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            issued_run_id=issued_run_id,
            receipt_id=receipt_id,
        )
        if recovered is not None:
            return recovered
        raise _scan_error(
            "SCAN_PERSISTENCE_FAILED",
            "The scan could not be loaded.",
            503,
        ) from None
    except SQLAlchemyError:
        raise _scan_error(
            "SCAN_PERSISTENCE_FAILED",
            "The scan could not be loaded.",
            503,
        ) from None


def _find_replay_in_transaction_v2(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    issued_run_id: str,
    receipt_id: str,
) -> ScanIngestResult | None:
    existing_key = session.scalar(
        select(ScanIngestKey).where(
            ScanIngestKey.organisation_id == organisation_id,
            ScanIngestKey.actor_type == actor.actor_type,
            ScanIngestKey.actor_id == actor.actor_id,
            ScanIngestKey.endpoint == IDEMPOTENCY_ENDPOINT_V2,
            ScanIngestKey.key_hash == key_hash,
        )
    )
    if existing_key is not None:
        if (
            existing_key.request_digest_version != REQUEST_DIGEST_V2_VERSION
            or existing_key.request_digest != request_digest
        ):
            raise _idempotency_conflict()
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == organisation_id,
                Scan.id == existing_key.scan_id,
            )
        )
        if scan is None:
            raise _scan_error(
                "SCAN_PERSISTENCE_FAILED",
                "The scan could not be loaded.",
                503,
            )
        if (
            scan.request_digest_version != REQUEST_DIGEST_V2_VERSION
            or scan.request_digest != request_digest
            or scan.issued_run_id != issued_run_id
            or scan.receipt_id != receipt_id
        ):
            raise _idempotency_conflict()
        return ScanIngestResult(scan=scan, deduplicated=True)

    existing_scan = session.scalar(
        select(Scan).where(
            Scan.organisation_id == organisation_id,
            Scan.issued_run_id == issued_run_id,
        )
    )
    if existing_scan is None:
        return None
    if (
        existing_scan.request_digest_version != REQUEST_DIGEST_V2_VERSION
        or existing_scan.request_digest != request_digest
        or existing_scan.receipt_id != receipt_id
    ):
        raise _execution_conflict()
    _insert_alias_key_v2(
        session,
        organisation_id=organisation_id,
        actor=actor,
        key_hash=key_hash,
        request_digest=request_digest,
        scan_id=existing_scan.id,
    )
    return ScanIngestResult(scan=existing_scan, deduplicated=True)


def _insert_alias_key_v2(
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
            endpoint=IDEMPOTENCY_ENDPOINT_V2,
            key_hash=key_hash,
            request_digest=request_digest,
            request_digest_version=REQUEST_DIGEST_V2_VERSION,
            scan_id=scan_id,
        )
    )
    session.flush()


def _recover_integrity_race_v2(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    key_hash: str,
    request_digest: str,
    issued_run_id: str,
    receipt_id: str,
) -> ScanIngestResult | None:
    try:
        transaction = (
            session.begin_nested() if session.in_transaction() else session.begin()
        )
        with transaction:
            return _find_replay_in_transaction_v2(
                session,
                actor=actor,
                organisation_id=organisation_id,
                key_hash=key_hash,
                request_digest=request_digest,
                issued_run_id=issued_run_id,
                receipt_id=receipt_id,
            )
    except ScanError:
        raise
    except SQLAlchemyError:
        return None


def _lock_ingest_organisation(session: Session, organisation_id: str) -> None:
    # Evidence upload/disposal and runtime/assessment controls serialize tenant
    # work before subordinate run rows. Keep that order for direct service callers
    # too, including a caller-owned transaction spanning admission and persist.
    if (
        session.scalar(
            select(Organisation.id)
            .where(Organisation.id == organisation_id)
            .with_for_update(key_share=True)
        )
        is None
    ):
        raise _scan_error("SCAN_INVALID_ACTOR", "The scan actor is invalid.", 403)


def _load_admission(
    session: Session,
    *,
    actor: Actor,
    organisation_id: str,
    envelope: IngestEnvelopeV2,
    original_digest: str,
    original_size: int,
    shape: TrivyReportShapeV1,
    scan_id: str,
    locked_run: IssuedScanRun | None = None,
) -> _Admission:
    if locked_run is None:
        _lock_ingest_organisation(session, organisation_id)
    run_row = locked_run or session.scalar(
        select(IssuedScanRun)
        .where(
            IssuedScanRun.organisation_id == organisation_id,
            IssuedScanRun.id == envelope.scan_run_id,
        )
        .with_for_update()
    )
    if run_row is None:
        raise _run_not_found()

    receipt_row = session.scalar(
        select(ScanRunReceipt).where(
            ScanRunReceipt.organisation_id == organisation_id,
            ScanRunReceipt.id == envelope.receipt_id,
            ScanRunReceipt.issued_scan_run_id == run_row.id,
        )
    )
    if receipt_row is None:
        raise _run_not_found()
    profile_row = session.scalar(
        select(ScanProfile).where(
            ScanProfile.organisation_id == organisation_id,
            ScanProfile.id == run_row.scan_profile_id,
        )
    )
    if profile_row is None:
        raise _provenance_integrity_error()

    try:
        profile = ScanProfileV1.model_validate(profile_row.profile_snapshot)
        run = IssuedScanRunV1.model_validate(run_row.run_snapshot)
        receipt = TrustedRunReceiptV1.model_validate(receipt_row.receipt_snapshot)
        profile_dump = _model_dump(profile)
        run_dump = _model_dump(run)
        receipt_dump = _model_dump(receipt)
    except TypeError, ValueError, ValidationError, AttributeError:
        raise _provenance_integrity_error() from None

    if (
        profile_dump != profile_row.profile_snapshot
        or profile_dump != run_row.profile_snapshot
        or run_dump != run_row.run_snapshot
        or receipt_dump != receipt_row.receipt_snapshot
        or scan_profile_digest(profile) != profile_row.profile_digest
        or profile_row.profile_digest != run_row.profile_digest
        or receipt_digest(receipt) != receipt_row.receipt_digest
        or _canonical_snapshot_digest(run_dump) != run_row.run_digest
        or run.organization_id != organisation_id
        or run.run_id != run_row.id
        or run.profile_digest != run_row.profile_digest
        or run.receipt_producer_id != run_row.receipt_producer_service_identity_id
        or run.repository_id != run_row.repository_id
        or run.revision_id != run_row.repository_revision_id
        or run.branch_id != run_row.branch_id
        or run.branch_generation != run_row.branch_generation
        or run.assessment_sequence != run_row.assessment_sequence
        or run.subject_type != run_row.subject_type
        or run.subject_identity != run_row.subject_identity
        or _utc(run.issued_at) != _utc(run_row.issued_at)
        or _utc(run.expires_at) != _utc(run_row.expires_at)
        or receipt.receipt_id != receipt_row.id
        or receipt.organization_id != organisation_id
        or receipt.run_id != run_row.id
        or receipt.producer_id != receipt_row.receipt_producer_service_identity_id
        or receipt.profile_digest != receipt_row.profile_digest
        or receipt.subject_type != receipt_row.subject_type
        or receipt.subject_identity != receipt_row.subject_identity
        or receipt.report_sha256 != receipt_row.report_digest.removeprefix("sha256:")
        or receipt.report_size_bytes != receipt_row.report_size_bytes
        or _utc(receipt.started_at) != _utc(receipt_row.source_started_at)
        or _utc(receipt.completed_at) != _utc(receipt_row.source_completed_at)
        or receipt.outcome != receipt_row.outcome
        or _model_dump_list(receipt.analyzer_outcomes) != receipt_row.analyzer_outcomes
    ):
        raise _provenance_integrity_error()

    actor_id = actor.actor_id
    if run_row.report_uploader_service_identity_id != actor_id:
        raise _scan_error(
            "SCAN_RUN_UPLOADER_MISMATCH",
            "The scan run is not authorized for this uploader.",
            403,
        )
    if run_row.cancelled_at is not None:
        raise _scan_error(
            "SCAN_RUN_CANCELLED",
            "The issued scan run is cancelled.",
            409,
        )
    if _utc(run_row.expires_at) <= datetime.now(UTC):
        raise _scan_error(
            "SCAN_RUN_EXPIRED",
            "The issued scan run has expired.",
            409,
        )

    if (
        envelope.scan_run_id != run.run_id
        or envelope.receipt_id != receipt.receipt_id
        or envelope.subject.type != run.subject_type
        or envelope.target_identity != run.subject_identity
        or envelope.subject.repository_id != run.repository_id
        or receipt.subject_type != run.subject_type
        or receipt.subject_identity != run.subject_identity
        or receipt.report_sha256 != original_digest
        or receipt.report_size_bytes != original_size
        or receipt_row.report_digest != f"sha256:{original_digest}"
        or receipt.started_at != envelope.execution.started_at
        or receipt.completed_at != envelope.execution.completed_at
        or profile.scanner_kind != envelope.source.kind
        or profile.scanner_version != envelope.source.version
        or profile.adapter_id != envelope.source.adapter_hint
        or profile.report_format != envelope.report.format
        or profile.subject_type != envelope.subject.type
    ):
        raise _receipt_mismatch()

    _verify_target_lineage(
        session,
        organisation_id=organisation_id,
        envelope=envelope,
        run=run,
        run_row=run_row,
    )
    try:
        proof = classify_scan_coverage(profile, run, receipt, shape)
        verify_coverage_proof(proof, profile, run, receipt, shape)
    except ScanProvenanceError:
        raise _receipt_mismatch() from None

    try:
        provenance_snapshot: dict[str, object] = {
            "schemaVersion": PROVENANCE_SNAPSHOT_VERSION,
            "profile": profile_dump,
            "run": run_dump,
            "receipt": receipt_dump,
            "reportShape": _model_dump(shape),
            "coverageProof": _model_dump(proof),
        }
        if run.subject_type == "runtime_image":
            from repocheck_api.runtime.scan_jobs import binding_for_run

            binding = binding_for_run(session, organisation_id, run.run_id)
            if envelope.subject.runtime_host_id != binding["runtimeHostId"]:
                raise _receipt_mismatch()
            provenance_snapshot["schemaVersion"] = "runtime-scan-provenance-v1"
            provenance_snapshot["runtimeBinding"] = binding
        if run.subject_type == "assessment_source":
            from repocheck_api.external_assessment.jobs import (
                binding_for_run as assessment_binding,
            )

            binding = assessment_binding(session, organisation_id, run.run_id)
            if envelope.subject.external_assessment_id != binding["jobId"]:
                raise _receipt_mismatch()
            provenance_snapshot["schemaVersion"] = "assessment-scan-provenance-v1"
            provenance_snapshot["assessmentBinding"] = binding
        provenance_digest = _canonical_snapshot_digest(provenance_snapshot)
        scope_fingerprint = scan_snapshot_scope_fingerprint_v2(
            envelope,
            profile_digest=profile_row.profile_digest,
        )
        coverage_equivalence_fingerprint = scan_coverage_equivalence_fingerprint_v2(
            organisation_id=organisation_id,
            profile_digest=profile_row.profile_digest,
            subject_type=run.subject_type,
            target_identity=run.subject_identity,
            repository_id=run_row.repository_id,
            branch_id=run_row.branch_id,
        )
    except TypeError, ValueError, ScanProvenanceError:
        raise _provenance_integrity_error() from None

    return _Admission(
        profile_row=profile_row,
        run_row=run_row,
        receipt_row=receipt_row,
        profile=profile,
        run=run,
        receipt=receipt,
        shape=shape,
        proof=proof,
        provenance_snapshot=provenance_snapshot,
        provenance_digest=provenance_digest,
        scope_fingerprint=scope_fingerprint,
        coverage_equivalence_fingerprint=coverage_equivalence_fingerprint,
    )


def _verify_target_lineage(
    session: Session,
    *,
    organisation_id: str,
    envelope: IngestEnvelopeV2,
    run: IssuedScanRunV1,
    run_row: IssuedScanRun,
) -> None:
    if run.repository_id is None:
        if envelope.subject.project_id is not None:
            raise _receipt_mismatch()
        return
    repository = session.scalar(
        select(Repository).where(
            Repository.organisation_id == organisation_id,
            Repository.id == run.repository_id,
        )
    )
    revision = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == organisation_id,
            RepositoryRevision.repository_id == run.repository_id,
            RepositoryRevision.id == run_row.repository_revision_id,
        )
    )
    if repository is None or revision is None:
        raise _provenance_integrity_error()
    if (
        envelope.subject.repository_id != repository.id
        or envelope.subject.revision != revision.revision
        or run.subject_identity != f"git:{revision.object_format}:{revision.revision}"
        or (
            envelope.subject.project_id is not None
            and envelope.subject.project_id != repository.project_id
        )
    ):
        raise _receipt_mismatch()


def _reflection_data(
    *,
    envelope_data: dict[str, object],
    admission: _Admission,
    scan_id: str,
    request_digest: str,
    execution_fingerprint: str,
) -> dict[str, object]:
    value = dict(envelope_data)
    value["serverProvenance"] = admission.provenance_snapshot
    value["serverScanMetadata"] = {
        "scanId": scan_id,
        "requestDigest": request_digest,
        "executionFingerprint": execution_fingerprint,
        "scopeFingerprint": admission.scope_fingerprint,
        "scopeFingerprintVersion": SNAPSHOT_SCOPE_V2_VERSION,
        "coverageEquivalenceFingerprint": admission.coverage_equivalence_fingerprint,
        "coverageEquivalenceVersion": COVERAGE_EQUIVALENCE_V1_VERSION,
        "transformVersion": "trivy-secret-projection-v1",
    }
    return value


def _persist_scan_v2(
    session: Session,
    store_factory: Callable[[], EvidenceStore],
    actor: Actor,
    envelope: IngestEnvelopeV2,
    report: IO[bytes],
    *,
    parsed: ParsedJson | None = None,
    admission: _Admission,
    scan_id: str,
    organisation_id: str,
    source_identity: str,
    key_hash: str,
    request_digest: str,
    execution_fingerprint: str,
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
        _lock_ingest_organisation(session, organisation_id)
        # Replay remains available after the issued run expires or is
        # cancelled. Resolve immutable request identity before mutable run
        # state, then resolve it again after taking the run lock.
        replay = _find_replay_in_transaction_v2(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            issued_run_id=envelope.scan_run_id,
            receipt_id=envelope.receipt_id,
        )
        if replay is not None:
            return replay
        run_row = session.scalar(
            select(IssuedScanRun)
            .where(
                IssuedScanRun.organisation_id == organisation_id,
                IssuedScanRun.id == envelope.scan_run_id,
            )
            .with_for_update()
        )
        if run_row is None:
            raise _run_not_found()
        # The row lock fences cancellation/expiry updates and a second upload
        # of this same run. Re-resolve all receipt/profile bindings under it.
        admission = _load_admission(
            session,
            actor=actor,
            organisation_id=organisation_id,
            envelope=envelope,
            original_digest=report_sha256,
            original_size=report_size,
            shape=admission.shape,
            scan_id=scan_id,
            locked_run=run_row,
        )
        replay = _find_replay_in_transaction_v2(
            session,
            actor=actor,
            organisation_id=organisation_id,
            key_hash=key_hash,
            request_digest=request_digest,
            issued_run_id=envelope.scan_run_id,
            receipt_id=envelope.receipt_id,
        )
        if replay is not None:
            return replay

        session.add(
            ScanIngestKey(
                organisation_id=organisation_id,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                endpoint=IDEMPOTENCY_ENDPOINT_V2,
                key_hash=key_hash,
                request_digest=request_digest,
                request_digest_version=REQUEST_DIGEST_V2_VERSION,
                scan_id=scan_id,
            )
        )
        session.flush()

        try:
            store = store_factory()
        except Exception:
            raise _scan_error(
                "SCAN_STORAGE_UNAVAILABLE",
                "Evidence storage is unavailable.",
                503,
            ) from None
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
                raise _provenance_integrity_error()
        else:
            if secret_key_id is None or not secret_records:
                raise _provenance_integrity_error()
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
                raise _provenance_integrity_error() from None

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
            scope_fingerprint=admission.scope_fingerprint,
            scope_fingerprint_version=SNAPSHOT_SCOPE_V2_VERSION,
            request_digest=request_digest,
            request_digest_version=REQUEST_DIGEST_V2_VERSION,
            execution_fingerprint=execution_fingerprint,
            execution_fingerprint_version=EXECUTION_FINGERPRINT_V2_VERSION,
            source_started_at=admission.receipt.started_at,
            source_completed_at=admission.receipt.completed_at,
            status="accepted",
            issued_run_id=admission.run.run_id,
            receipt_id=admission.receipt.receipt_id,
            provenance_snapshot=admission.provenance_snapshot,
            provenance_digest=admission.provenance_digest,
            coverage_equivalence_fingerprint=(
                admission.coverage_equivalence_fingerprint
            ),
            coverage_equivalence_version=COVERAGE_EQUIVALENCE_V1_VERSION,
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
                    "scope_fingerprint": admission.scope_fingerprint,
                    "issued_run_id": admission.run.run_id,
                    "receipt_id": admission.receipt.receipt_id,
                    "provenance_digest": admission.provenance_digest,
                    "coverage_equivalence_fingerprint": (
                        admission.coverage_equivalence_fingerprint
                    ),
                },
            )
        )
        session.flush()
        return ScanIngestResult(scan=scan, deduplicated=False)


def _model_dump(model: object) -> dict[str, object]:
    dumped = model.model_dump(  # type: ignore[attr-defined]
        mode="json",
        by_alias=True,
        exclude_none=False,
    )
    if type(dumped) is not dict:
        raise ValueError("invalid canonical model")
    return cast(dict[str, object], dumped)


def _model_dump_list(models: tuple[object, ...]) -> list[dict[str, object]]:
    return [_model_dump(model) for model in models]


def _canonical_snapshot_digest(value: object) -> str:
    return sha256(canonical_json_bytes(value)).hexdigest()


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _scan_error(code: str, message: str, status_code: int) -> ScanError:
    return ScanError(code, message, status_code)


def _run_not_found() -> ScanError:
    return _scan_error(
        "SCAN_RUN_NOT_FOUND",
        "The issued scan run or receipt was not found.",
        404,
    )


def _receipt_mismatch() -> ScanError:
    return _scan_error(
        "SCAN_RECEIPT_MISMATCH",
        "The scan request does not match its issued run and receipt.",
        422,
    )


def _provenance_integrity_error() -> ScanError:
    return _scan_error(
        "SCAN_PROVENANCE_INTEGRITY",
        "The stored scan provenance failed integrity verification.",
        503,
    )


def _idempotency_conflict() -> ScanError:
    return _scan_error(
        "SCAN_IDEMPOTENCY_CONFLICT",
        "The idempotency key was already used for a different scan request.",
        409,
    )


def _execution_conflict() -> ScanError:
    return _scan_error(
        "SCAN_EXECUTION_CONFLICT",
        "The issued run was already used for a different scan request.",
        409,
    )


__all__ = ["IDEMPOTENCY_ENDPOINT_V2", "ingest_scan_v2"]
