"""Explicit offline retirement of expired, wholly unreferenced raw reports.

Preparation checks the live FK catalog and commits withdrawal of an unreferenced
metadata identity before object I/O. Apply commits a permanent content fence
before touching the exact historical key. Loss of SQL locks cannot recreate its
FK target or admit a reupload. Absence on resume is not a new deletion claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import and_, column, exists, inspect, select, text
from sqlalchemy import table as sql_table
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import quoted_name

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence import ALLOWED_CONTENT_TYPES, MAX_EVIDENCE_BYTES
from repocheck_api.evidence.storage import EvidenceRetirer, S3EvidenceStore
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceDisposal,
    EvidenceObject,
    Organisation,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings

POLICY_VERSION = "orphan-raw-report-v1"
_HASH = re.compile(r"[0-9a-f]{64}")
_FINAL = frozenset({"deleted", "already_missing", "protected", "cancelled"})
_MAX_REFERENCES = 512
_PG_REFERENCES = text("""
SELECT ns.nspname AS source_schema, child.relname AS source_table,
       child.relkind AS source_kind, child.relrowsecurity AS source_rls,
       con.convalidated AS validated, con.conenforced AS enforced,
       con.conperiod AS period,
       ARRAY(SELECT att.attname FROM unnest(con.conkey) WITH ORDINALITY cols(num, pos)
             JOIN pg_catalog.pg_attribute att ON att.attrelid = con.conrelid
              AND att.attnum = cols.num AND NOT att.attisdropped ORDER BY cols.pos) AS source_columns,
       ARRAY(SELECT att.attname FROM unnest(con.confkey) WITH ORDINALITY cols(num, pos)
             JOIN pg_catalog.pg_attribute att ON att.attrelid = con.confrelid
              AND att.attnum = cols.num AND NOT att.attisdropped ORDER BY cols.pos) AS target_columns
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class child ON child.oid = con.conrelid
JOIN pg_catalog.pg_namespace ns ON ns.oid = child.relnamespace
WHERE con.contype = 'f' AND con.confrelid = 'evidence_objects'::regclass
ORDER BY ns.nspname, child.relname, con.oid
LIMIT 513
""")


class DisposalError(Exception):
    def __init__(self, code: str, status_code: int = 409) -> None:
        self.code, self.status_code = code, status_code
        super().__init__(code)


def _uuid(value: object) -> str:
    if not isinstance(value, str):
        raise DisposalError("EVIDENCE_DISPOSAL_INVALID_REQUEST", 400)
    try:
        canonical = str(UUID(value))
    except ValueError:
        raise DisposalError("EVIDENCE_DISPOSAL_INVALID_REQUEST", 400) from None
    if canonical != value:
        raise DisposalError("EVIDENCE_DISPOSAL_INVALID_REQUEST", 400)
    return canonical


def now() -> datetime:
    return datetime.now(UTC)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _metadata(evidence: EvidenceObject) -> dict[str, Any]:
    return {
        column.name: instant_text(value)
        if isinstance(value := getattr(evidence, column.name), datetime)
        else value
        for column in EvidenceObject.__table__.columns
    }


def _validate_metadata(value: dict[str, Any]) -> datetime:
    try:
        if set(value) != set(EvidenceObject.__table__.columns.keys()):
            raise ValueError
        _uuid(value["id"])
        org = _uuid(value["organisation_id"])
        digest = value["sha256"]
        if (
            not isinstance(digest, str)
            or _HASH.fullmatch(digest) is None
            or type(value["size_bytes"]) is not int
            or not 0 <= value["size_bytes"] <= MAX_EVIDENCE_BYTES
            or value["immutable"] is not True
            or value["evidence_class"] != "raw_scan_report"
            or value["content_type"] not in ALLOWED_CONTENT_TYPES
            or not isinstance(value["source_identity"], str)
            or len(value["source_identity"]) > 256
            or value["object_key"] != f"{org}/{digest[:2]}/{digest}"
        ):
            raise ValueError
        dates = []
        for field in ("created_at", "retention_until"):
            raw = value[field]
            if field == "retention_until" and raw is None:
                continue
            if not isinstance(raw, str):
                raise ValueError
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if instant_text(stamp) != raw:
                raise ValueError
            dates.append(_utc(stamp))
        return max(dates[0] + timedelta(days=90), *dates)
    except ValueError, TypeError, KeyError, OverflowError, DisposalError:
        raise DisposalError("EVIDENCE_DISPOSAL_INTEGRITY", 503) from None


def _lock_admin(session: Session, actor: Actor) -> None:
    if actor.actor_type != "user" or actor.role != "administrator":
        raise DisposalError("EVIDENCE_DISPOSAL_ACCESS_DENIED", 403)
    _uuid(actor.actor_id)
    _uuid(actor.organisation_id)
    org = session.scalar(
        select(Organisation)
        .where(Organisation.id == actor.organisation_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    if org is None or org.mode != "real":
        raise DisposalError("EVIDENCE_DISPOSAL_ACCESS_DENIED", 403)
    membership = session.execute(
        select(User, OrganisationMembership)
        .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
        .where(
            User.id == actor.actor_id,
            User.disabled_at.is_(None),
            OrganisationMembership.organisation_id == actor.organisation_id,
            OrganisationMembership.role == "administrator",
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if membership is None:
        raise DisposalError("EVIDENCE_DISPOSAL_ACCESS_DENIED", 403)


def _transaction_limits(session: Session) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
        session.execute(text("SET LOCAL statement_timeout = '30s'"))
        session.execute(text("SET LOCAL lock_timeout = '5s'"))
    elif session.get_bind().dialect.name != "sqlite":
        raise DisposalError("EVIDENCE_DISPOSAL_DATABASE_UNSUPPORTED", 503)


def _schema_lock(session: Session) -> None:
    if session.get_bind().dialect.name == "postgresql":
        version = session.scalar(
            text("SELECT current_setting('server_version_num')::integer")
        )
        if type(version) is not int or not 180000 <= version < 190000:
            raise DisposalError("EVIDENCE_DISPOSAL_DATABASE_UNSUPPORTED", 503)
        # Self-exclusive: two offline applies cannot delete S3 and then deadlock
        # while both upgrade a shared table lock for their metadata DELETE.
        session.execute(text("LOCK TABLE evidence_objects IN SHARE ROW EXCLUSIVE MODE"))
        parent = session.execute(
            text(
                "SELECT relkind, relrowsecurity FROM pg_catalog.pg_class WHERE oid = 'evidence_objects'::regclass"
            )
        ).one()
        if parent.relkind != "r" or parent.relrowsecurity:
            raise DisposalError("EVIDENCE_DISPOSAL_SCHEMA_UNAVAILABLE", 503)


def _live_references(session: Session, evidence: EvidenceObject) -> bool:
    connection = session.connection()
    dialect = connection.dialect
    references: list[tuple[str | None, str, list[str], list[str]]] = []
    if dialect.name == "postgresql":
        rows = session.execute(_PG_REFERENCES).mappings().all()
        if len(rows) > _MAX_REFERENCES:
            raise DisposalError("EVIDENCE_DISPOSAL_SCHEMA_UNAVAILABLE", 503)
        for row in rows:
            if (
                not row["validated"]
                or not row["enforced"]
                or row["period"]
                or row["source_rls"]
                or row["source_kind"] not in {"r", "p"}
            ):
                raise DisposalError("EVIDENCE_DISPOSAL_SCHEMA_UNAVAILABLE", 503)
            references.append(
                (
                    row["source_schema"],
                    row["source_table"],
                    list(row["source_columns"]),
                    list(row["target_columns"]),
                )
            )
    elif dialect.name == "sqlite":
        # SQLite is a source-test lane only; the CLI refuses it for application.
        catalog = inspect(connection)
        tables = catalog.get_table_names()
        if len(tables) > _MAX_REFERENCES:
            raise DisposalError("EVIDENCE_DISPOSAL_SCHEMA_UNAVAILABLE", 503)
        for table in tables:
            for ref in catalog.get_foreign_keys(table):
                if ref["referred_table"] == "evidence_objects":
                    references.append(
                        (
                            None,
                            table,
                            ref["constrained_columns"],
                            ref["referred_columns"],
                        )
                    )
    else:
        raise DisposalError("EVIDENCE_DISPOSAL_DATABASE_UNSUPPORTED", 503)
    for schema, table, source, target in references:
        if (
            not source
            or len(source) != len(target)
            or not all(isinstance(name, str) and name for name in source + target)
            or not set(target) <= set(EvidenceObject.__table__.columns.keys())
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_SCHEMA_UNAVAILABLE", 503)
        child = sql_table(
            quoted_name(table, True),
            *(column(quoted_name(name, True)) for name in dict.fromkeys(source)),
            schema=None if schema is None else quoted_name(schema, True),
        )
        predicates = [
            child.c[name] == getattr(evidence, target_name)
            for name, target_name in zip(source, target, strict=True)
        ]
        if session.scalar(
            select(exists(select(1).select_from(child).where(and_(*predicates))))
        ):
            return True
    return False


def _payload(row: EvidenceDisposal) -> dict[str, object]:
    return {
        "evidenceId": row.evidence_id,
        "digest": "sha256:" + row.sha256,
        "sizeBytes": row.size_bytes,
        "policyVersion": row.policy_version,
    }


def _verify_ledger(session: Session, row: EvidenceDisposal) -> None:
    try:
        metadata = json.loads(row.metadata_json)
        if (
            not isinstance(metadata, dict)
            or _canonical(metadata) != row.metadata_json
            or _hash(row.metadata_json) != row.metadata_digest
        ):
            raise ValueError
        _validate_metadata(metadata)
        if (
            metadata["id"] != row.evidence_id
            or metadata["organisation_id"] != row.organisation_id
            or metadata["sha256"] != row.sha256
            or metadata["size_bytes"] != row.size_bytes
            or metadata["object_key"] != row.object_key
            or row.policy_version != POLICY_VERSION
            or row.status not in _FINAL | {"pending"}
            or (row.status == "pending") != (row.completed_at is None)
            or (row.status == "pending") != (row.completed_by_user_id is None)
            or (row.apply_started_at is None) != (row.started_by_user_id is None)
            or (
                row.status in {"deleted", "already_missing"}
                and row.apply_started_at is None
            )
            or (
                row.status in {"protected", "cancelled"}
                and row.apply_started_at is not None
            )
            or (
                row.apply_started_at is not None
                and _utc(row.apply_started_at) < _utc(row.created_at)
            )
            or (
                row.completed_at is not None
                and _utc(row.completed_at)
                < _utc(row.apply_started_at or row.created_at)
            )
        ):
            raise ValueError
        expected: dict[str, tuple[datetime, str | None, dict[str, object]]] = {
            "evidence.disposal_prepared": (row.created_at, row.actor_id, _payload(row))
        }
        if row.apply_started_at is not None:
            expected["evidence.disposal_started"] = (
                row.apply_started_at,
                row.started_by_user_id,
                _payload(row),
            )
        if row.completed_at is not None:
            expected["evidence.disposal_completed"] = (
                row.completed_at,
                row.completed_by_user_id,
                {**_payload(row), "result": row.status},
            )
        audits = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == row.organisation_id,
                AuditEvent.target_type == "evidence_disposal",
                AuditEvent.target_id == row.id,
                AuditEvent.action.in_(
                    (
                        "evidence.disposal_prepared",
                        "evidence.disposal_started",
                        "evidence.disposal_completed",
                    )
                ),
            )
            .limit(4)
        ).all()
        if len(audits) != len(expected) or len(
            {audit.action for audit in audits}
        ) != len(audits):
            raise ValueError
        for audit in audits:
            at, actor_id, payload = expected[audit.action]
            if actor_id is None:
                raise ValueError
            _uuid(actor_id)
            if (
                audit.actor_type != "user"
                or audit.actor_id != actor_id
                or audit.request_id != row.request_id
                or audit.payload != payload
                or _utc(audit.occurred_at) != _utc(at)
            ):
                raise ValueError
    except ValueError, TypeError, KeyError, OverflowError, DisposalError:
        raise DisposalError("EVIDENCE_DISPOSAL_INTEGRITY", 503) from None


def _dto(row: EvidenceDisposal) -> dict[str, object]:
    return {
        "schemaVersion": "evidence-disposal-v1",
        "disposalId": row.id,
        "organisationId": row.organisation_id,
        "requestId": row.request_id,
        **_payload(row),
        "metadataDigest": "sha256:" + row.metadata_digest,
        "status": row.status,
        "createdAt": instant_text(row.created_at),
        "completedAt": None
        if row.completed_at is None
        else instant_text(row.completed_at),
        "physicalBytesDeleted": True
        if row.status == "deleted"
        else None
        if row.apply_started_at is not None
        else False,
        "deletionObserved": row.status == "deleted",
        "metadataRetired": row.status not in {"protected", "cancelled"},
        "completedByUserId": row.completed_by_user_id,
        "applyStartedAt": None
        if row.apply_started_at is None
        else instant_text(row.apply_started_at),
        "startedByUserId": row.started_by_user_id,
    }


def retired_metadata(
    session: Session, *, organisation_id: str, evidence_id: str
) -> dict[str, Any] | None:
    """Internal permission input for an unavailable identity, never raw export.

    The original source identity permits the metadata endpoint to retain its
    existing access rule. Callers must not serialize this private metadata.
    """
    organisation_id, evidence_id = _uuid(organisation_id), _uuid(evidence_id)
    with session.no_autoflush:
        rows = session.scalars(
            select(EvidenceDisposal)
            .where(
                EvidenceDisposal.organisation_id == organisation_id,
                EvidenceDisposal.evidence_id == evidence_id,
                EvidenceDisposal.status.in_(("deleted", "already_missing")),
            )
            .limit(2)
        ).all()
        if not rows:
            return None
        if len(rows) != 1:
            raise DisposalError("EVIDENCE_DISPOSAL_INTEGRITY", 503)
        row = rows[0]
        _verify_ledger(session, row)
        return json.loads(row.metadata_json)


def prepare_disposal(
    sessions: Callable[[], Session],
    actor: Actor,
    evidence_id: str,
    request_id: str,
    expected_sha256: str,
    expected_size_bytes: int,
) -> dict[str, object]:
    evidence_id, request_id = _uuid(evidence_id), _uuid(request_id)
    if (
        not isinstance(expected_sha256, str)
        or _HASH.fullmatch(expected_sha256) is None
        or type(expected_size_bytes) is not int
        or not 0 <= expected_size_bytes <= MAX_EVIDENCE_BYTES
    ):
        raise DisposalError("EVIDENCE_DISPOSAL_INVALID_REQUEST", 400)
    with sessions() as session, session.begin():
        _transaction_limits(session)
        _lock_admin(session, actor)
        row = session.scalar(
            select(EvidenceDisposal)
            .where(
                EvidenceDisposal.organisation_id == actor.organisation_id,
                EvidenceDisposal.request_id == request_id,
            )
            .with_for_update()
        )
        if row is not None:
            _verify_ledger(session, row)
            if (
                row.evidence_id != evidence_id
                or row.sha256 != expected_sha256
                or row.size_bytes != expected_size_bytes
            ):
                raise DisposalError("EVIDENCE_DISPOSAL_CONFLICT")
            return _dto(row)
        if (
            session.scalar(
                select(EvidenceDisposal.id).where(
                    EvidenceDisposal.organisation_id == actor.organisation_id,
                    EvidenceDisposal.evidence_id == evidence_id,
                    EvidenceDisposal.status.in_(
                        ("pending", "deleted", "already_missing")
                    ),
                )
            )
            is not None
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_CONFLICT")
        _schema_lock(session)
        evidence = session.scalar(
            select(EvidenceObject)
            .where(
                EvidenceObject.organisation_id == actor.organisation_id,
                EvidenceObject.id == evidence_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if evidence is None:
            raise DisposalError("EVIDENCE_DISPOSAL_NOT_FOUND", 404)
        metadata = _metadata(evidence)
        expires = _validate_metadata(metadata)
        at = now()
        if expires > at:
            raise DisposalError("EVIDENCE_DISPOSAL_NOT_DUE")
        if (
            evidence.sha256 != expected_sha256
            or evidence.size_bytes != expected_size_bytes
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_CONFLICT")
        canonical = _canonical(metadata)
        protected = _live_references(session, evidence)
        row = EvidenceDisposal(
            organisation_id=actor.organisation_id,
            request_id=request_id,
            evidence_id=evidence_id,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            object_key=evidence.object_key,
            metadata_json=canonical,
            metadata_digest=_hash(canonical),
            policy_version=POLICY_VERSION,
            actor_id=actor.actor_id,
            status="protected" if protected else "pending",
            created_at=at,
            completed_at=at if protected else None,
            completed_by_user_id=actor.actor_id if protected else None,
        )
        session.add(row)
        session.flush()
        if not protected:
            session.delete(evidence)
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="evidence.disposal_prepared",
            target_type="evidence_disposal",
            target_id=row.id,
            request_id=request_id,
            payload=_payload(row),
            now=at,
        )
        if protected:
            _audit(
                session,
                organisation_id=actor.organisation_id,
                actor_type="user",
                actor_id=actor.actor_id,
                action="evidence.disposal_completed",
                target_type="evidence_disposal",
                target_id=row.id,
                request_id=request_id,
                payload={**_payload(row), "result": "protected"},
                now=at,
            )
        return _dto(row)


def _intent(session: Session, actor: Actor, request_id: str) -> EvidenceDisposal:
    row = session.scalar(
        select(EvidenceDisposal)
        .where(
            EvidenceDisposal.organisation_id == actor.organisation_id,
            EvidenceDisposal.request_id == request_id,
        )
        .with_for_update()
    )
    if row is None:
        raise DisposalError("EVIDENCE_DISPOSAL_NOT_FOUND", 404)
    _verify_ledger(session, row)
    return row


def _original_evidence(row: EvidenceDisposal) -> EvidenceObject:
    metadata = json.loads(row.metadata_json)
    _validate_metadata(metadata)
    for field in ("created_at", "retention_until"):
        if metadata[field] is not None:
            metadata[field] = datetime.fromisoformat(
                metadata[field].replace("Z", "+00:00")
            )
    return EvidenceObject(**metadata)


def _check_withdrawn(session: Session, row: EvidenceDisposal) -> None:
    _schema_lock(session)
    if (
        session.scalar(
            select(EvidenceObject.id)
            .where(
                (EvidenceObject.id == row.evidence_id)
                | (
                    (EvidenceObject.organisation_id == row.organisation_id)
                    & (EvidenceObject.sha256 == row.sha256)
                )
            )
            .limit(1)
        )
        is not None
    ):
        raise DisposalError("EVIDENCE_DISPOSAL_TARGET_REAPPEARED", 503)
    original = _original_evidence(row)
    if _validate_metadata(_metadata(original)) > now() or _live_references(
        session, original
    ):
        raise DisposalError("EVIDENCE_DISPOSAL_REFERENCE_CONFLICT", 503)


def execute_disposal(
    sessions: Callable[[], Session],
    store: EvidenceRetirer,
    actor: Actor,
    request_id: str,
) -> dict[str, object]:
    request_id = _uuid(request_id)
    # This transaction MUST commit before any object I/O. A lost SQL connection
    # after this point cannot permit cancellation or a same-content reupload.
    with sessions() as session, session.begin():
        _transaction_limits(session)
        _lock_admin(session, actor)
        row = _intent(session, actor, request_id)
        if row.status in _FINAL:
            return _dto(row)
        _check_withdrawn(session, row)
        if row.apply_started_at is None:
            row.apply_started_at, row.started_by_user_id = now(), actor.actor_id
            _audit(
                session,
                organisation_id=actor.organisation_id,
                actor_type="user",
                actor_id=actor.actor_id,
                action="evidence.disposal_started",
                target_type="evidence_disposal",
                target_id=row.id,
                request_id=request_id,
                payload=_payload(row),
                now=row.apply_started_at,
            )
    # All retries address the same withdrawn, permanently fenced identity.
    # Any current admin may recover the request if its original owner was lost.
    with sessions() as session, session.begin():
        _transaction_limits(session)
        _lock_admin(session, actor)
        row = _intent(session, actor, request_id)
        if row.status in _FINAL:
            return _dto(row)
        if row.apply_started_at is None:
            raise DisposalError("EVIDENCE_DISPOSAL_INTEGRITY", 503)
        _check_withdrawn(session, row)
        deleted = store.retire_exact(
            row.object_key, sha256=row.sha256, size_bytes=row.size_bytes
        )
        if deleted is not True and deleted is not False:
            raise DisposalError("EVIDENCE_DISPOSAL_STORAGE_UNCONFIRMED", 503)
        result = "deleted" if deleted else "already_missing"
        row.status, row.completed_at, row.completed_by_user_id = (
            result,
            now(),
            actor.actor_id,
        )
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="evidence.disposal_completed",
            target_type="evidence_disposal",
            target_id=row.id,
            request_id=request_id,
            payload={**_payload(row), "result": result},
            now=row.completed_at,
        )
        return _dto(row)


def cancel_disposal(
    sessions: Callable[[], Session],
    actor: Actor,
    request_id: str,
    *,
    expected: tuple[str, str, int] | None = None,
) -> dict[str, object]:
    """Restore a withdrawn identity only before apply could have touched S3.

    This cannot establish that bytes still exist. The request stays immutable;
    later retirement requires a new request and all admission checks.
    """
    request_id = _uuid(request_id)
    if expected is not None:
        evidence_id, digest, size = expected
        _uuid(evidence_id)
        if (
            not isinstance(digest, str)
            or _HASH.fullmatch(digest) is None
            or type(size) is not int
            or not 0 <= size <= MAX_EVIDENCE_BYTES
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_INVALID_REQUEST", 400)
    with sessions() as session, session.begin():
        _transaction_limits(session)
        _lock_admin(session, actor)
        row = session.scalar(
            select(EvidenceDisposal)
            .where(
                EvidenceDisposal.organisation_id == actor.organisation_id,
                EvidenceDisposal.request_id == request_id,
            )
            .with_for_update()
        )
        if row is None:
            raise DisposalError("EVIDENCE_DISPOSAL_NOT_FOUND", 404)
        _verify_ledger(session, row)
        if (
            expected is not None
            and (row.evidence_id, row.sha256, row.size_bytes) != expected
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_CONFLICT")
        if row.apply_started_at is not None:
            raise DisposalError("EVIDENCE_DISPOSAL_ALREADY_STARTED")
        if row.status == "cancelled":
            return _dto(row)
        if row.status != "pending":
            raise DisposalError("EVIDENCE_DISPOSAL_CONFLICT")
        _schema_lock(session)
        if (
            session.scalar(
                select(EvidenceObject.id)
                .where(
                    (EvidenceObject.id == row.evidence_id)
                    | (
                        (EvidenceObject.organisation_id == row.organisation_id)
                        & (EvidenceObject.sha256 == row.sha256)
                    )
                )
                .limit(1)
            )
            is not None
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_TARGET_REAPPEARED", 503)
        session.add(_original_evidence(row))
        row.status, row.completed_at, row.completed_by_user_id = (
            "cancelled",
            now(),
            actor.actor_id,
        )
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="evidence.disposal_completed",
            target_type="evidence_disposal",
            target_id=row.id,
            request_id=request_id,
            payload={**_payload(row), "result": "cancelled"},
            now=row.completed_at,
        )
        return _dto(row)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Explicit offline apply for orphan raw-report disposal"
    )
    for name in ("organisation-id", "actor-id", "evidence-id", "request-id"):
        parser.add_argument("--" + name, required=True, type=_uuid)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--size-bytes", required=True, type=int)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--cancel", action="store_true")
    args = parser.parse_args(argv)
    engine: Engine | None = None
    try:
        if not args.apply and not args.cancel:
            raise DisposalError("EVIDENCE_DISPOSAL_APPLY_REQUIRED", 400)
        settings = Settings.from_env()
        url = make_url(settings.database_url)
        if (
            settings.environment != "production"
            or url.drivername != "postgresql+psycopg"
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_REQUIRES_PRODUCTION_POSTGRESQL", 400)
        timeout = url.query.get("connect_timeout") or "5"
        if (
            not isinstance(timeout, str)
            or not timeout.isascii()
            or not timeout.isdecimal()
            or not 1 <= int(timeout) <= 30
        ):
            raise DisposalError("EVIDENCE_DISPOSAL_INVALID_TIMEOUT", 400)
        url = url.set(query={**url.query, "connect_timeout": timeout})
        engine = build_engine(url.render_as_string(hide_password=False))
        sessions = build_session_factory(engine)
        actor = Actor("user", args.actor_id, args.organisation_id, "administrator")
        if args.cancel:
            result = cancel_disposal(
                sessions,
                actor,
                args.request_id,
                expected=(args.evidence_id, args.sha256, args.size_bytes),
            )
        else:
            prepare_disposal(
                sessions,
                actor,
                args.evidence_id,
                args.request_id,
                args.sha256,
                args.size_bytes,
            )
            result = execute_disposal(
                sessions,
                S3EvidenceStore.from_settings(settings),
                actor,
                args.request_id,
            )
        print(_canonical(result))
        return 0
    except DisposalError as exc:
        print(_canonical({"status": "error", "code": exc.code}), file=sys.stderr)
        return 2
    except Exception:
        print(
            _canonical({"status": "error", "code": "EVIDENCE_DISPOSAL_UNAVAILABLE"}),
            file=sys.stderr,
        )
        return 2
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
