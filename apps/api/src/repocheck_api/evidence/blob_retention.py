"""Explicit retirement of referenced raw bytes, preserving normalized identities.

Prepared intent blocks new raw promises. Started intent permanently fences the
digest before object I/O, so lost SQL locks cannot admit a same-key reupload.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, column, exists, inspect, select, table, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import quoted_name

from repocheck_api.browse.comparison import retained_scan_contents
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import MAX_EVIDENCE_BYTES, EvidenceError
from repocheck_api.evidence.storage import EvidenceRetirer, S3EvidenceStore
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceBlobRetirement,
    EvidenceObject,
    Observation,
    ReleaseEvaluation,
    Scan,
    ScanProcessingJob,
    new_id,
)
from repocheck_api.settings import Settings

from . import disposal as orphan

POLICY_VERSION = "referenced-raw-report-v1"
_HASH = re.compile(r"[0-9a-f]{64}")
_FINAL = {"deleted", "already_missing", "cancelled"}
_PREFIX = "evidence.blob_retirement_"
_TARGET = "evidence_blob_retirement"
_ALLOWED = {
    ("scans", ("organisation_id", "evidence_id")),
    ("observations", ("organisation_id", "evidence_id")),
    ("evidence_blob_retirements", ("organisation_id", "evidence_id")),
}
_CATALOG = text("""
SELECT ns.nspname AS source_schema, child.relname AS source_table,
 child.relkind, child.relrowsecurity, con.convalidated, con.conenforced,
 con.conperiod, con.condeferrable, con.condeferred,
 EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent=child.oid OR i.inhrelid=child.oid) AS has_inheritance,
 ARRAY(SELECT att.attname FROM unnest(con.conkey) WITH ORDINALITY c(num,pos)
 JOIN pg_catalog.pg_attribute att ON att.attrelid=con.conrelid AND att.attnum=c.num
 AND NOT att.attisdropped ORDER BY c.pos) AS source_columns,
 ARRAY(SELECT att.attname FROM unnest(con.confkey) WITH ORDINALITY c(num,pos)
 JOIN pg_catalog.pg_attribute att ON att.attrelid=con.confrelid AND att.attnum=c.num
 AND NOT att.attisdropped ORDER BY c.pos) AS target_columns
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class child ON child.oid=con.conrelid
JOIN pg_catalog.pg_namespace ns ON ns.oid=child.relnamespace
WHERE con.contype='f' AND con.confrelid='evidence_objects'::regclass
ORDER BY ns.nspname, child.relname, con.oid LIMIT 513
""")


def now() -> datetime:
    return datetime.now(UTC)


def _error(code: str = "INTEGRITY", status: int = 503) -> EvidenceError:
    return EvidenceError(
        "EVIDENCE_RAW_RETENTION_" + code,
        "Raw evidence retirement could not be completed.",
        status,
    )


def _uuid(value: object) -> str:
    try:
        return orphan._uuid(value)
    except orphan.DisposalError:
        raise _error("INVALID_REQUEST", 400) from None


def _payload(row: EvidenceBlobRetirement) -> dict[str, Any]:
    return {
        "evidenceId": row.evidence_id,
        "digest": "sha256:" + row.sha256,
        "sizeBytes": row.size_bytes,
        "metadataDigest": "sha256:" + row.metadata_digest,
        "policyVersion": row.policy_version,
    }


def _evidence(session: Session, org: str, identifier: str) -> EvidenceObject:
    item = session.scalar(
        select(EvidenceObject)
        .where(EvidenceObject.organisation_id == org, EvidenceObject.id == identifier)
        .execution_options(populate_existing=True)
    )
    if item is None:
        raise _error()
    return item


def _verify(session: Session, row: EvidenceBlobRetirement) -> None:
    try:
        if len(row.metadata_json.encode("utf-8")) > 16 * 1024:
            raise ValueError
        for value in (
            row.id,
            row.organisation_id,
            row.request_id,
            row.evidence_id,
            row.prepared_by_user_id,
        ):
            _uuid(value)
        original = json.loads(row.metadata_json)
        if (
            not isinstance(original, dict)
            or orphan._canonical(original) != row.metadata_json
            or orphan._hash(row.metadata_json) != row.metadata_digest
            or row.policy_version != POLICY_VERSION
            or row.status not in {"prepared", "started", *_FINAL}
            or not isinstance(row.sha256, str)
            or _HASH.fullmatch(row.sha256) is None
            or type(row.size_bytes) is not int
            or not 1 <= row.size_bytes <= MAX_EVIDENCE_BYTES
        ):
            raise ValueError
        deadline = orphan._validate_metadata(original)
        if orphan._utc(row.prepared_at) < deadline:
            raise ValueError
        evidence = _evidence(session, row.organisation_id, row.evidence_id)
        current = orphan._metadata(evidence)
        # Retention may legitimately be extended. Identity is immutable;
        # every pre-I/O eligibility check uses the CURRENT retention deadline.
        if {
            key: value for key, value in current.items() if key != "retention_until"
        } != {
            key: value for key, value in original.items() if key != "retention_until"
        } or (
            row.evidence_id,
            row.organisation_id,
            row.sha256,
            row.size_bytes,
            row.object_key,
        ) != (
            original["id"],
            original["organisation_id"],
            original["sha256"],
            original["size_bytes"],
            original["object_key"],
        ):
            raise ValueError
        expected: dict[str, tuple[datetime, str, dict[str, Any]]] = {
            _PREFIX + "prepared": (
                row.prepared_at,
                row.prepared_by_user_id,
                _payload(row),
            )
        }
        if row.status in {"started", "deleted", "already_missing"}:
            if (
                row.started_at is None
                or row.started_by_user_id is None
                or orphan._utc(row.started_at) < orphan._utc(row.prepared_at)
            ):
                raise ValueError
            expected[_PREFIX + "started"] = (
                row.started_at,
                row.started_by_user_id,
                _payload(row),
            )
        elif row.started_at is not None or row.started_by_user_id is not None:
            raise ValueError
        if row.status in _FINAL:
            if (
                row.completed_at is None
                or row.completed_by_user_id is None
                or orphan._utc(row.completed_at)
                < orphan._utc(row.started_at or row.prepared_at)
            ):
                raise ValueError
            expected[_PREFIX + "completed"] = (
                row.completed_at,
                row.completed_by_user_id,
                {**_payload(row), "result": row.status},
            )
        elif row.completed_at is not None or row.completed_by_user_id is not None:
            raise ValueError
        audits = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == row.organisation_id,
                AuditEvent.target_type == _TARGET,
                AuditEvent.target_id == row.id,
                AuditEvent.action.in_(
                    (_PREFIX + "prepared", _PREFIX + "started", _PREFIX + "completed")
                ),
            )
            .limit(4)
        ).all()
        if len(audits) != len(expected) or len({a.action for a in audits}) != len(
            audits
        ):
            raise ValueError
        for audit in audits:
            timestamp, actor, payload = expected[audit.action]
            _uuid(actor)
            if (
                audit.actor_type != "user"
                or audit.actor_id != actor
                or audit.request_id != row.request_id
                or audit.payload != payload
                or orphan._utc(audit.occurred_at) != orphan._utc(timestamp)
            ):
                raise ValueError
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
        EvidenceError,
        orphan.DisposalError,
    ):
        raise _error() from None


def _active(
    session: Session,
    org: str,
    *,
    evidence_id: str | None = None,
    sha256: str | None = None,
) -> EvidenceBlobRetirement | None:
    predicate = (
        EvidenceBlobRetirement.evidence_id == evidence_id
        if evidence_id is not None
        else EvidenceBlobRetirement.sha256 == sha256
    )
    rows = session.scalars(
        select(EvidenceBlobRetirement)
        .where(EvidenceBlobRetirement.organisation_id == org, predicate)
        .order_by(EvidenceBlobRetirement.id)
        .limit(101)
    ).all()
    if len(rows) > 100:
        raise _error("HISTORY_BUDGET")
    active = []
    for row in rows:
        _verify(session, row)
        if row.status != "cancelled":
            active.append(row)
    if len(active) > 1:
        raise _error()
    return active[0] if active else None


def raw_state(
    session: Session, organisation_id: str, evidence_id: str
) -> dict[str, Any]:
    org, identifier = _uuid(organisation_id), _uuid(evidence_id)
    try:
        row = _active(session, org, evidence_id=identifier)
    except EvidenceError as exc:
        if exc.status_code == 503:
            raise _error() from None
        raise
    return {
        "schemaVersion": "evidence-raw-availability-v1",
        "organisationId": org,
        "evidenceId": identifier,
        "rawAvailability": "not_checked"
        if row is None
        else "retired"
        if row.status in {"deleted", "already_missing"}
        else "retiring",
    }


def require_raw_admission(
    session: Session, organisation_id: str, evidence_id: str
) -> None:
    state = raw_state(session, organisation_id, evidence_id)["rawAvailability"]
    if state != "not_checked":
        raise EvidenceError(
            "EVIDENCE_RAW_RETIRED" if state == "retired" else "EVIDENCE_RAW_RETIRING",
            "The raw evidence is retired or retiring.",
            410 if state == "retired" else 409,
        )


def require_digest_admission(
    session: Session, organisation_id: str, sha256: str
) -> None:
    """Central upload fence, called under the existing organisation mutex."""
    try:
        row = _active(session, _uuid(organisation_id), sha256=sha256)
    except EvidenceError as exc:
        if exc.status_code == 503:
            raise _error() from None
        raise
    if row is not None:
        permanent = row.started_at is not None
        raise EvidenceError(
            "EVIDENCE_RAW_RETIRED" if permanent else "EVIDENCE_RAW_RETIRING",
            "Submit a fresh scanner report; this content is retired or retiring.",
            410 if permanent else 409,
        )


def _schema(session: Session, *, lock: bool):
    expected = set()
    for child in Base.metadata.tables.values():
        for fk in child.foreign_key_constraints:
            if fk.referred_table.name == "evidence_objects":
                expected.add(
                    (
                        child.name,
                        tuple(e.parent.name for e in fk.elements),
                        tuple(e.column.name for e in fk.elements),
                    )
                )
    refs = []
    if session.get_bind().dialect.name == "postgresql":
        version = session.scalar(
            text("SELECT current_setting('server_version_num')::integer")
        )
        if type(version) is not int or not 180000 <= version < 190000:
            raise _error("DATABASE_UNSUPPORTED")
        if lock:
            session.execute(
                text("LOCK TABLE evidence_objects IN ACCESS EXCLUSIVE MODE")
            )
        parent = session.execute(
            text(
                "SELECT relkind,relrowsecurity, EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid) AS has_inheritance FROM pg_catalog.pg_class c WHERE oid='evidence_objects'::regclass"
            )
        ).one()
        if parent.relkind != "r" or parent.relrowsecurity or parent.has_inheritance:
            raise _error("SCHEMA_UNAVAILABLE")
        schema = session.scalar(text("SELECT current_schema()"))
        rows = session.execute(_CATALOG).mappings().all()
        if len(rows) > 512:
            raise _error("SCHEMA_UNAVAILABLE")
        for row in rows:
            if (
                row["source_schema"] != schema
                or row["relkind"] != "r"
                or row["relrowsecurity"]
                or row["has_inheritance"]
                or not row["convalidated"]
                or not row["conenforced"]
                or row["conperiod"]
                or row["condeferrable"]
                or row["condeferred"]
            ):
                raise _error("SCHEMA_UNAVAILABLE")
            refs.append(
                (
                    schema,
                    row["source_table"],
                    tuple(row["source_columns"]),
                    tuple(row["target_columns"]),
                )
            )
    elif session.get_bind().dialect.name == "sqlite":
        catalog = inspect(session.connection())
        names = catalog.get_table_names()
        if len(names) > 512:
            raise _error("SCHEMA_UNAVAILABLE")
        for name in names:
            for ref in catalog.get_foreign_keys(name):
                if ref["referred_table"] == "evidence_objects":
                    refs.append(
                        (
                            None,
                            name,
                            tuple(ref["constrained_columns"]),
                            tuple(ref["referred_columns"]),
                        )
                    )
    else:
        raise _error("DATABASE_UNSUPPORTED")
    if {(name, sources, targets) for _, name, sources, targets in refs} != expected:
        raise _error("SCHEMA_UNAVAILABLE")
    return refs


@dataclass
class _Budget:
    scans: int = 100
    observations: int = 10_000


def _eligibility(
    session: Session, evidence: EvidenceObject, refs, at: datetime, budget: _Budget
) -> list[str]:
    reasons = []
    try:
        deadline = orphan._validate_metadata(orphan._metadata(evidence))
    except orphan.DisposalError:
        raise _error() from None
    if at < deadline:
        reasons.append("minimum_retention")
    for schema, name, sources, targets in refs:
        if (name, sources) in _ALLOWED:
            continue
        child = table(
            quoted_name(name, True),
            *(column(quoted_name(c, True)) for c in sources),
            schema=quoted_name(schema, True) if schema else None,
        )
        predicate = and_(
            *(
                child.c[source] == getattr(evidence, target)
                for source, target in zip(sources, targets, strict=True)
            )
        )
        if session.scalar(
            select(exists(select(1).select_from(child).where(predicate)))
        ):
            reasons.append("reference:" + name)
    scans = session.scalars(
        select(Scan)
        .where(
            Scan.organisation_id == evidence.organisation_id,
            Scan.evidence_id == evidence.id,
        )
        .order_by(Scan.id)
        .limit(min(25, budget.scans) + 1)
    ).all()
    if not scans:
        reasons.append("no_normalized_scan")
    if len(scans) > min(25, budget.scans):
        return sorted(set([*reasons, "verification_budget"]))
    budget.scans -= len(scans)
    ids = [scan.id for scan in scans]
    if ids:
        if any(scan.status != "completed" for scan in scans):
            reasons.append("incomplete_scan")
        if session.scalar(
            select(
                exists().where(
                    ScanProcessingJob.organisation_id == evidence.organisation_id,
                    ScanProcessingJob.scan_id.in_(ids),
                    ScanProcessingJob.status.in_(("pending", "processing")),
                )
            )
        ):
            reasons.append("active_processing_job")
        if session.scalar(
            select(
                exists().where(
                    ReleaseEvaluation.organisation_id == evidence.organisation_id,
                    ReleaseEvaluation.scan_id.in_(ids),
                )
            )
        ):
            reasons.append("release_evidence")
    observations = session.execute(
        select(Observation.id, Observation.scan_id)
        .where(
            Observation.organisation_id == evidence.organisation_id,
            Observation.evidence_id == evidence.id,
        )
        .limit(budget.observations + 1)
    ).all()
    if len(observations) > budget.observations:
        return sorted(set([*reasons, "verification_budget"]))
    else:
        budget.observations -= len(observations)
        if any(item.scan_id not in ids for item in observations):
            raise _error()
    # The normalized verifier reads by SCAN, not by evidence. Bound that exact
    # population too, and reject malformed cross-evidence observations.
    all_observations = (
        session.execute(
            select(Observation.id, Observation.evidence_id)
            .where(
                Observation.organisation_id == evidence.organisation_id,
                Observation.scan_id.in_(ids),
            )
            .limit(len(observations) + 1)
        ).all()
        if ids
        else []
    )
    if len(all_observations) != len(observations) or any(
        item.evidence_id != evidence.id for item in all_observations
    ):
        raise _error("NORMALIZED_INTEGRITY")
    if not reasons:
        for scan in scans:
            try:
                retained_scan_contents(
                    session, organisation_id=evidence.organisation_id, scan_id=scan.id
                )
            except Exception:
                raise _error("NORMALIZED_INTEGRITY") from None
    return sorted(set(reasons))


def _admin(session: Session, actor: Actor) -> None:
    try:
        orphan._lock_admin(session, actor)
    except orphan.DisposalError as exc:
        raise _error("ACCESS_DENIED", exc.status_code) from None


def _limits(session: Session) -> None:
    try:
        orphan._transaction_limits(session)
    except orphan.DisposalError:
        raise _error("DATABASE_UNSUPPORTED") from None
    if session.get_bind().dialect.name == "postgresql":
        version = session.scalar(
            text("SELECT current_setting('server_version_num')::integer")
        )
        if type(version) is not int or not 180000 <= version < 190000:
            raise _error("DATABASE_UNSUPPORTED")


def _expected(evidence_id: str, request_id: str, sha256: str, size_bytes: int) -> None:
    _uuid(evidence_id)
    _uuid(request_id)
    if (
        not isinstance(sha256, str)
        or _HASH.fullmatch(sha256) is None
        or type(size_bytes) is not int
        or not 1 <= size_bytes <= MAX_EVIDENCE_BYTES
    ):
        raise _error("INVALID_REQUEST", 400)


def _dto(row: EvidenceBlobRetirement) -> dict[str, Any]:
    return {
        "schemaVersion": "evidence-blob-retirement-v1",
        "retirementId": row.id,
        "organisationId": row.organisation_id,
        "requestId": row.request_id,
        **_payload(row),
        "status": row.status,
        "preparedAt": instant_text(row.prepared_at),
        "startedAt": None if row.started_at is None else instant_text(row.started_at),
        "completedAt": None
        if row.completed_at is None
        else instant_text(row.completed_at),
        "physicalBytesDeleted": True
        if row.status == "deleted"
        else None
        if row.started_at is not None
        else False,
        "deletionObserved": row.status == "deleted",
        "physicalStorageReclaimed": None,
    }


def prepare_retirement(
    sessions: Callable[[], Session],
    actor: Actor,
    evidence_id: str,
    request_id: str,
    expected_sha256: str,
    expected_size_bytes: int,
) -> dict[str, Any]:
    _expected(evidence_id, request_id, expected_sha256, expected_size_bytes)
    with sessions() as session, session.begin():
        _limits(session)
        _admin(session, actor)
        refs = _schema(session, lock=True)
        prior = session.scalar(
            select(EvidenceBlobRetirement).where(
                EvidenceBlobRetirement.organisation_id == actor.organisation_id,
                EvidenceBlobRetirement.request_id == request_id,
            )
        )
        if prior is not None:
            _verify(session, prior)
            if (prior.evidence_id, prior.sha256, prior.size_bytes) != (
                evidence_id,
                expected_sha256,
                expected_size_bytes,
            ):
                raise _error("CONFLICT", 409)
            return _dto(prior)
        require_digest_admission(session, actor.organisation_id, expected_sha256)
        evidence = _evidence(session, actor.organisation_id, evidence_id)
        if (evidence.sha256, evidence.size_bytes) != (
            expected_sha256,
            expected_size_bytes,
        ):
            raise _error("CONFLICT", 409)
        prepared_at = now()
        if _eligibility(session, evidence, refs, prepared_at, _Budget()):
            raise _error("PROTECTED", 409)
        metadata = orphan._canonical(orphan._metadata(evidence))
        row = EvidenceBlobRetirement(
            id=new_id(),
            organisation_id=actor.organisation_id,
            request_id=request_id,
            evidence_id=evidence.id,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            object_key=evidence.object_key,
            metadata_json=metadata,
            metadata_digest=orphan._hash(metadata),
            policy_version=POLICY_VERSION,
            status="prepared",
            prepared_at=prepared_at,
            prepared_by_user_id=actor.actor_id,
        )
        session.add(row)
        session.flush()
        _audit(
            session,
            organisation_id=row.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action=_PREFIX + "prepared",
            target_type=_TARGET,
            target_id=row.id,
            request_id=row.request_id,
            payload=_payload(row),
            now=row.prepared_at,
        )
        _verify(session, row)
        return _dto(row)


def _intent(
    session: Session,
    actor: Actor,
    evidence_id: str,
    request_id: str,
    sha256: str,
    size_bytes: int,
) -> EvidenceBlobRetirement:
    row = session.scalar(
        select(EvidenceBlobRetirement)
        .where(
            EvidenceBlobRetirement.organisation_id == actor.organisation_id,
            EvidenceBlobRetirement.request_id == request_id,
        )
        .with_for_update()
    )
    if row is None:
        raise _error("NOT_FOUND", 404)
    _verify(session, row)
    if (row.evidence_id, row.sha256, row.size_bytes) != (
        evidence_id,
        sha256,
        size_bytes,
    ):
        raise _error("CONFLICT", 409)
    return row


def execute_retirement(
    sessions: Callable[[], Session],
    store: EvidenceRetirer,
    actor: Actor,
    evidence_id: str,
    request_id: str,
    expected_sha256: str,
    expected_size_bytes: int,
) -> dict[str, Any]:
    _expected(evidence_id, request_id, expected_sha256, expected_size_bytes)
    # Durable start before any object-store call. Cancellation can never clear
    # the fence after a matching delete might have been sent.
    with sessions() as session, session.begin():
        _limits(session)
        _admin(session, actor)
        refs = _schema(session, lock=True)
        row = _intent(
            session,
            actor,
            evidence_id,
            request_id,
            expected_sha256,
            expected_size_bytes,
        )
        if row.status in _FINAL:
            return _dto(row)
        if row.status == "prepared":
            evidence = _evidence(session, actor.organisation_id, evidence_id)
            started_at = now()
            if _eligibility(session, evidence, refs, started_at, _Budget()):
                raise _error("PROTECTED", 409)
            row.status, row.started_at, row.started_by_user_id = (
                "started",
                max(started_at, orphan._utc(row.prepared_at)),
                actor.actor_id,
            )
            _audit(
                session,
                organisation_id=row.organisation_id,
                actor_type="user",
                actor_id=actor.actor_id,
                action=_PREFIX + "started",
                target_type=_TARGET,
                target_id=row.id,
                request_id=row.request_id,
                payload=_payload(row),
                now=row.started_at,
            )
    with sessions() as session, session.begin():
        _limits(session)
        _admin(session, actor)
        refs = _schema(session, lock=True)
        row = _intent(
            session,
            actor,
            evidence_id,
            request_id,
            expected_sha256,
            expected_size_bytes,
        )
        if row.status in _FINAL:
            return _dto(row)
        if row.status != "started":
            raise _error()
        # A committed started intent is irreversible. Later normalized release
        # metadata is not a new promise of raw availability and cannot cancel it.
        target = (row.object_key, row.sha256, row.size_bytes)
    # Durable start and permanent digest admission fencing are the cross-store
    # boundary. Keep metadata readable while the exact remote call is in flight.
    deleted = store.retire_exact(target[0], sha256=target[1], size_bytes=target[2])
    if deleted is not True and deleted is not False:
        raise _error("STORAGE_UNCONFIRMED")
    with sessions() as session, session.begin():
        _limits(session)
        _admin(session, actor)
        _schema(session, lock=True)
        row = _intent(
            session,
            actor,
            evidence_id,
            request_id,
            expected_sha256,
            expected_size_bytes,
        )
        if row.status in _FINAL:
            return _dto(row)
        if (
            row.status != "started"
            or (row.object_key, row.sha256, row.size_bytes) != target
        ):
            raise _error()
        row.status, row.completed_at, row.completed_by_user_id = (
            "deleted" if deleted else "already_missing",
            max(now(), orphan._utc(row.started_at or row.prepared_at)),
            actor.actor_id,
        )
        _audit(
            session,
            organisation_id=row.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action=_PREFIX + "completed",
            target_type=_TARGET,
            target_id=row.id,
            request_id=row.request_id,
            payload={**_payload(row), "result": row.status},
            now=row.completed_at,
        )
        return _dto(row)


def cancel_retirement(
    sessions: Callable[[], Session],
    actor: Actor,
    evidence_id: str,
    request_id: str,
    expected_sha256: str,
    expected_size_bytes: int,
) -> dict[str, Any]:
    _expected(evidence_id, request_id, expected_sha256, expected_size_bytes)
    with sessions() as session, session.begin():
        _limits(session)
        _admin(session, actor)
        row = _intent(
            session,
            actor,
            evidence_id,
            request_id,
            expected_sha256,
            expected_size_bytes,
        )
        if row.status == "cancelled":
            return _dto(row)
        if row.status != "prepared":
            raise _error("ALREADY_STARTED", 409)
        row.status, row.completed_at, row.completed_by_user_id = (
            "cancelled",
            max(now(), orphan._utc(row.prepared_at)),
            actor.actor_id,
        )
        _audit(
            session,
            organisation_id=row.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action=_PREFIX + "completed",
            target_type=_TARGET,
            target_id=row.id,
            request_id=row.request_id,
            payload={**_payload(row), "result": row.status},
            now=row.completed_at,
        )
        return _dto(row)


def preview(
    session: Session, actor: Actor, *, limit: int = 100, after_id: str | None = None
) -> dict[str, Any]:
    from repocheck_api.identity.project_access import current_membership

    if (
        actor.actor_type != "user"
        or actor.role != "administrator"
        or current_membership(session, actor) is None
    ):
        raise _error("ACCESS_DENIED", 403)
    _uuid(actor.organisation_id)
    if type(limit) is not int or not 1 <= limit <= 100:
        raise _error("INVALID_REQUEST", 400)
    if after_id is not None:
        _uuid(after_id)
    refs = _schema(session, lock=False)
    query = select(EvidenceObject).where(
        EvidenceObject.organisation_id == actor.organisation_id,
        EvidenceObject.evidence_class == "raw_scan_report",
    )
    if after_id is not None:
        query = query.where(EvidenceObject.id > after_id)
    rows = session.scalars(query.order_by(EvidenceObject.id).limit(limit + 1)).all()
    candidates, protected, unavailable = [], 0, 0
    budget = _Budget()
    for evidence in rows[:limit]:
        if _active(session, actor.organisation_id, evidence_id=evidence.id) is not None:
            unavailable += 1
            continue
        if _eligibility(session, evidence, refs, now(), budget):
            protected += 1
            continue
        candidates.append(
            {
                "evidenceId": evidence.id,
                "digest": "sha256:" + evidence.sha256,
                "sizeBytes": evidence.size_bytes,
                "minimumRetentionUntil": instant_text(
                    max(
                        orphan._utc(evidence.created_at) + timedelta(days=90),
                        orphan._utc(evidence.retention_until)
                        if evidence.retention_until
                        else orphan._utc(evidence.created_at),
                    )
                ),
            }
        )
    return {
        "schemaVersion": "referenced-evidence-retention-preview-v1",
        "organisationId": actor.organisation_id,
        "candidates": candidates,
        "protectedCount": protected,
        "unavailableCount": unavailable,
        "truncated": len(rows) > limit,
        "nextAfterId": rows[limit - 1].id if len(rows) > limit else None,
        "physicalStorageReclaimed": None,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Explicit referenced-report retirement; default read-only preview"
    )
    parser.add_argument("--organisation-id", required=True, type=_uuid)
    parser.add_argument("--actor-id", required=True, type=_uuid)
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument("--apply", action="store_true")
    operations.add_argument("--cancel", action="store_true")
    parser.add_argument("--evidence-id", type=_uuid)
    parser.add_argument("--request-id", type=_uuid)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--expected-size-bytes", type=int)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--after-id", type=_uuid)
    args = parser.parse_args(argv)
    engine: Engine | None = None
    try:
        settings = Settings.from_env()
        url = make_url(settings.database_url)
        exact = (
            args.evidence_id,
            args.request_id,
            args.expected_sha256,
            args.expected_size_bytes,
        )
        mutation = args.apply or args.cancel
        if (
            settings.environment != "production"
            or url.drivername != "postgresql+psycopg"
            or (
                mutation
                and (
                    any(value is None for value in exact)
                    or args.after_id is not None
                    or args.limit != 100
                )
            )
            or (not mutation and any(value is not None for value in exact))
        ):
            raise _error("CLI_CONFIGURATION", 400)
        timeout = url.query.get("connect_timeout") or "5"
        if (
            not isinstance(timeout, str)
            or not timeout.isascii()
            or not timeout.isdecimal()
            or not 1 <= int(timeout) <= 30
        ):
            raise _error("CLI_CONFIGURATION", 400)
        engine = build_engine(
            url.set(query={**url.query, "connect_timeout": timeout}).render_as_string(
                hide_password=False
            )
        )
        sessions = build_session_factory(engine)
        actor = Actor("user", args.actor_id, args.organisation_id, "administrator")
        if mutation:
            if args.cancel:
                result = cancel_retirement(sessions, actor, *exact)
            else:
                prepared = prepare_retirement(sessions, actor, *exact)
                result = (
                    prepared
                    if prepared["status"] in _FINAL
                    else execute_retirement(
                        sessions, S3EvidenceStore.from_settings(settings), actor, *exact
                    )
                )
        else:
            with sessions() as session, session.begin():
                session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
                session.execute(text("SET TRANSACTION READ ONLY"))
                session.execute(text("SET LOCAL statement_timeout = '30s'"))
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                result = preview(
                    session, actor, limit=args.limit, after_id=args.after_id
                )
        print(orphan._canonical(result))
        return 0
    except EvidenceError as exc:
        print(orphan._canonical({"status": "error", "code": exc.code}), file=sys.stderr)
        return 2
    except Exception:
        print(
            orphan._canonical(
                {"status": "error", "code": "EVIDENCE_RAW_RETENTION_UNAVAILABLE"}
            ),
            file=sys.stderr,
        )
        return 2
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
