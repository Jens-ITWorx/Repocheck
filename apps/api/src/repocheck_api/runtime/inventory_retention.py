"""Explicit SQL-only retirement of expired incomplete inventory payloads."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, column, exists, inspect, select, table, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import quoted_name

from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import current_membership, lock_organisation
from repocheck_api.models import (
    AuditEvent,
    Collector,
    EstateJob,
    RuntimeHost,
    RuntimeInventoryHistoryReceipt,
    RuntimeInventoryRetirement,
    RuntimeInventorySnapshot,
    new_id,
)
from repocheck_api.settings import Settings

from . import inventory_history as history
from .inventory_schemas import MAX_INVENTORY_BYTES
from .service import CollectorError, require_human, utc

POLICY_VERSION = "incomplete-inventory-v1"
COMPLETE_POLICY_VERSION = "complete-inventory-v1"
ACTION = "collector.inventory_payload_retired"
_HASH = re.compile(r"[0-9a-f]{64}")
_ALLOWED_METADATA = {
    ("runtime_inventory_history_receipts", ("organisation_id", "snapshot_id")),
    ("runtime_inventory_events", ("organisation_id", "snapshot_id")),
    ("runtime_inventory_events", ("organisation_id", "previous_snapshot_id")),
    ("runtime_inventory_retirements", ("organisation_id", "snapshot_id")),
}
_CATALOG = text("""
SELECT ns.nspname AS source_schema, child.relname AS source_table,
 child.relkind, child.relrowsecurity, con.convalidated, con.conenforced, con.conperiod,
 con.condeferrable, con.condeferred,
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
WHERE con.contype='f' AND con.confrelid='runtime_inventory_snapshots'::regclass
ORDER BY ns.nspname, child.relname, con.oid LIMIT 513
""")


def _error(code: str = "INTEGRITY_FAILED", status: int = 503) -> CollectorError:
    return CollectorError(status, "COLLECTOR_INVENTORY_RETENTION_" + code)


def _payload(row: RuntimeInventoryRetirement) -> dict[str, Any]:
    return {
        "retirementId": row.id,
        "snapshotId": row.snapshot_id,
        "manifestDigest": "sha256:" + row.source_manifest_digest,
        "sourceMetadataDigest": "sha256:" + row.source_metadata_digest,
        "projectionDigest": "sha256:" + row.projection_digest,
        "logicalBytesRetired": row.retired_bytes,
        "policyVersion": row.policy_version,
        "retiredAt": instant_text(row.retired_at),
    }


def verified_retirement(
    session: Session, snapshot: RuntimeInventorySnapshot
) -> RuntimeInventoryRetirement | None:
    """Verify both sentinel and immutable issuance proof; never treat corruption as expiry."""
    row = session.scalar(
        select(RuntimeInventoryRetirement).where(
            RuntimeInventoryRetirement.organisation_id == snapshot.organisation_id,
            RuntimeInventoryRetirement.snapshot_id == snapshot.id,
        )
    )
    if row is None:
        if snapshot.manifest_json == "":
            raise _error()
        return None
    try:
        for value in (
            row.id,
            row.organisation_id,
            row.request_id,
            row.snapshot_id,
            row.retired_by_user_id,
        ):
            history._uuid(value)
        if (
            snapshot.manifest_json != ""
            or (row.policy_version, snapshot.complete)
            not in ((POLICY_VERSION, False), (COMPLETE_POLICY_VERSION, True))
            or type(row.retired_bytes) is not int
            or not 0 < row.retired_bytes <= MAX_INVENTORY_BYTES
            or utc(row.retired_at) < utc(snapshot.received_at) + timedelta(days=30)
        ):
            raise ValueError
        receipt = session.get(
            RuntimeInventoryHistoryReceipt, (snapshot.organisation_id, snapshot.id)
        )
        if receipt is None:
            raise ValueError
        history.verify_receipt(session, receipt)
        if any(
            _HASH.fullmatch(value) is None
            for value in (
                row.source_manifest_digest,
                row.source_metadata_digest,
                row.projection_digest,
            )
        ):
            raise ValueError
        if (
            row.source_manifest_digest != snapshot.manifest_digest
            or row.source_manifest_digest != receipt.source_manifest_digest
            or row.source_metadata_digest != receipt.source_metadata_digest
            or row.projection_digest != receipt.projection_digest
        ):
            raise ValueError
        audits = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == row.organisation_id,
                AuditEvent.action == ACTION,
                AuditEvent.target_type == "runtime_inventory_retirement",
                AuditEvent.target_id == row.id,
            )
            .limit(2)
        ).all()
        if len(audits) != 1:
            raise ValueError
        audit = audits[0]
        if (
            audit.actor_type != "user"
            or audit.actor_id != row.retired_by_user_id
            or audit.request_id != row.request_id
            or audit.payload != _payload(row)
            or utc(audit.occurred_at) != utc(row.retired_at)
        ):
            raise ValueError
    except ValueError, TypeError, AttributeError, OverflowError:
        raise _error() from None
    return row


def _admin(session: Session, actor: Actor, *, lock: bool) -> None:
    require_human(actor, admin=True)
    history._uuid(actor.organisation_id)
    history._uuid(actor.actor_id)
    org = lock_organisation(session, actor.organisation_id) if lock else None
    if (
        current_membership(session, actor) is None
        or org is not None
        and org.mode != "real"
    ):
        raise _error("ACCESS_DENIED", 403)


def _schema(
    session: Session, *, lock: bool
) -> list[tuple[str | None, str, tuple[str, ...], tuple[str, ...]]]:
    """Actual incoming catalog must match the known source schema, including empty tables."""
    expected = set()
    for child in Base.metadata.tables.values():
        for fk in child.foreign_key_constraints:
            if fk.referred_table.name == "runtime_inventory_snapshots":
                expected.add(
                    (
                        child.name,
                        tuple(e.parent.name for e in fk.elements),
                        tuple(e.column.name for e in fk.elements),
                    )
                )
    references: list[tuple[str | None, str, tuple[str, ...], tuple[str, ...]]] = []
    if session.get_bind().dialect.name == "postgresql":
        version = session.scalar(
            text("SELECT current_setting('server_version_num')::integer")
        )
        if type(version) is not int or not 180000 <= version < 190000:
            raise _error("DATABASE_UNSUPPORTED")
        if lock:
            session.execute(
                text("LOCK TABLE runtime_inventory_snapshots IN ACCESS EXCLUSIVE MODE")
            )
        parent = session.execute(
            text(
                "SELECT relkind,relrowsecurity, EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid) AS has_inheritance FROM pg_catalog.pg_class c WHERE oid='runtime_inventory_snapshots'::regclass"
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
                or not row["convalidated"]
                or not row["conenforced"]
                or row["conperiod"]
                or row["condeferrable"]
                or row["condeferred"]
                or row["has_inheritance"]
            ):
                raise _error("SCHEMA_UNAVAILABLE")
            references.append(
                (
                    row["source_schema"],
                    row["source_table"],
                    tuple(row["source_columns"]),
                    tuple(row["target_columns"]),
                )
            )
    elif session.get_bind().dialect.name == "sqlite":
        inspector = inspect(session.connection())
        for name in inspector.get_table_names():
            for fk_data in inspector.get_foreign_keys(name):
                if fk_data["referred_table"] == "runtime_inventory_snapshots":
                    references.append(
                        (
                            None,
                            name,
                            tuple(fk_data["constrained_columns"]),
                            tuple(fk_data["referred_columns"]),
                        )
                    )
    else:
        raise _error("DATABASE_UNSUPPORTED")
    if {
        (name, sources, targets) for _, name, sources, targets in references
    } != expected:
        raise _error("SCHEMA_UNAVAILABLE")
    return references


def _reasons(
    session: Session,
    snapshot: RuntimeInventorySnapshot,
    references,
    at: datetime,
    *,
    include_complete: bool = False,
) -> list[str]:
    reasons = []
    if snapshot.complete is not False and not include_complete:
        reasons.append("complete_snapshot")
    if utc(snapshot.received_at) + timedelta(days=30) > at:
        reasons.append("minimum_age")
    latest = session.scalar(
        select(RuntimeInventorySnapshot.id)
        .where(
            RuntimeInventorySnapshot.organisation_id == snapshot.organisation_id,
            RuntimeInventorySnapshot.host_id == snapshot.host_id,
        )
        .order_by(RuntimeInventorySnapshot.revision.desc())
        .limit(1)
    )
    if latest == snapshot.id:
        reasons.append("latest_attempt")
    latest_complete = session.scalar(
        select(RuntimeInventorySnapshot.id)
        .where(
            RuntimeInventorySnapshot.organisation_id == snapshot.organisation_id,
            RuntimeInventorySnapshot.host_id == snapshot.host_id,
            RuntimeInventorySnapshot.complete.is_(True),
        )
        .order_by(RuntimeInventorySnapshot.revision.desc())
        .limit(1)
    )
    if latest_complete == snapshot.id:
        reasons.append("latest_complete")
    host = session.scalar(
        select(RuntimeHost).where(
            RuntimeHost.organisation_id == snapshot.organisation_id,
            RuntimeHost.id == snapshot.host_id,
        )
    )
    if host is None:
        raise _error()
    if session.scalar(
        select(
            exists().where(
                EstateJob.organisation_id == snapshot.organisation_id,
                EstateJob.collector_id == host.collector_id,
                EstateJob.status.in_(("queued", "leased")),
            )
        )
    ):
        reasons.append("active_estate_job")
    for schema, name, sources, targets in references:
        if (name, sources) in _ALLOWED_METADATA:
            continue
        child = table(
            quoted_name(name, True),
            *(column(quoted_name(c, True)) for c in sources),
            schema=quoted_name(schema, True) if schema else None,
        )
        predicate = and_(
            *(
                child.c[source] == getattr(snapshot, target)
                for source, target in zip(sources, targets, strict=True)
            )
        )
        if session.scalar(
            select(exists(select(1).select_from(child).where(predicate)))
        ):
            reasons.append("reference:" + name)
    # Both typed and historical generic source identities remain pins until explicitly released.
    from repocheck_api.models import NexusCaptureSourcePin

    if session.scalar(
        select(
            exists().where(
                NexusCaptureSourcePin.organisation_id == snapshot.organisation_id,
                NexusCaptureSourcePin.source_kind == "inventory_snapshot",
                NexusCaptureSourcePin.source_id == snapshot.id,
            )
        )
    ):
        reasons.append("nexus_source_pin")
    return sorted(set(reasons))


def _dto(row: RuntimeInventoryRetirement) -> dict[str, Any]:
    return {
        "schemaVersion": "collector-inventory-retirement-v1",
        "organisationId": row.organisation_id,
        "requestId": row.request_id,
        **_payload(row),
        "physicalStorageReclaimed": None,
    }


def _retirement_read(
    row: RuntimeInventoryRetirement, collector_id: str
) -> dict[str, Any]:
    return {
        **_dto(row),
        "schemaVersion": "collector-inventory-retirement-read-v1",
        "collectorId": collector_id,
    }


def get_retirement(
    session: Session, actor: Actor, collector_id: str, snapshot_id: str
) -> dict[str, Any]:
    from .inventory import _read_host

    _admin(session, actor, lock=False)
    _, host = _read_host(session, actor, collector_id)
    snapshot = (
        None
        if host is None
        else session.scalar(
            select(RuntimeInventorySnapshot).where(
                RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
                RuntimeInventorySnapshot.host_id == host.id,
                RuntimeInventorySnapshot.id == snapshot_id,
            )
        )
    )
    row = None if snapshot is None else verified_retirement(session, snapshot)
    if row is None:
        raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    return _retirement_read(row, collector_id)


def get_retirement_by_id(
    session: Session, actor: Actor, retirement_id: str
) -> dict[str, Any]:
    _admin(session, actor, lock=False)
    snapshot = session.scalar(
        select(RuntimeInventorySnapshot)
        .join(
            RuntimeInventoryRetirement,
            (RuntimeInventoryRetirement.snapshot_id == RuntimeInventorySnapshot.id)
            & (
                RuntimeInventoryRetirement.organisation_id
                == RuntimeInventorySnapshot.organisation_id
            ),
        )
        .where(
            RuntimeInventoryRetirement.id == retirement_id,
            RuntimeInventoryRetirement.organisation_id == actor.organisation_id,
        )
    )
    if snapshot is None:
        raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    row = verified_retirement(session, snapshot)
    if row is None or row.id != retirement_id:
        raise _error()
    collector, _ = history._scope(session, snapshot)
    return _retirement_read(row, collector.id)


def retire_snapshot(
    session: Session,
    actor: Actor,
    snapshot_id: str,
    *,
    expected_manifest_digest: str,
    expected_projection_digest: str,
    request_id: str,
    now: datetime | None = None,
    include_complete: bool = False,
) -> dict[str, Any]:
    """Caller commits this single atomic SQL transaction; never an automatic worker action."""
    from . import inventory

    history._uuid(snapshot_id)
    history._uuid(request_id)
    if type(include_complete) is not bool:
        raise _error("INVALID_REQUEST", 400)
    if any(
        not isinstance(value, str) or _HASH.fullmatch(value) is None
        for value in (expected_manifest_digest, expected_projection_digest)
    ):
        raise _error("INVALID_REQUEST", 400)
    _admin(session, actor, lock=True)
    # Resolve ownership before the table lock, then refresh everything under it.
    host_id = session.scalar(
        select(RuntimeInventorySnapshot.host_id).where(
            RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
            RuntimeInventorySnapshot.id == snapshot_id,
        )
    )
    host = session.scalar(
        select(RuntimeHost).where(
            RuntimeHost.organisation_id == actor.organisation_id,
            RuntimeHost.id == host_id,
        )
    )
    if host is None:
        raise _error("NOT_FOUND", 404)
    collector = session.scalar(
        select(Collector)
        .where(
            Collector.organisation_id == actor.organisation_id,
            Collector.id == host.collector_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if collector is None:
        raise _error()
    references = _schema(session, lock=True)
    snapshot = session.scalar(
        select(RuntimeInventorySnapshot)
        .where(
            RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
            RuntimeInventorySnapshot.id == snapshot_id,
        )
        .execution_options(populate_existing=True)
    )
    if snapshot is None or snapshot.host_id != host.id:
        raise _error()
    prior = session.scalar(
        select(RuntimeInventoryRetirement).where(
            RuntimeInventoryRetirement.organisation_id == actor.organisation_id,
            RuntimeInventoryRetirement.request_id == request_id,
        )
    )
    retired = verified_retirement(session, snapshot)
    if prior is not None and (prior.snapshot_id != snapshot.id or prior is not retired):
        raise _error("CONFLICT", 409)
    if snapshot.manifest_digest != expected_manifest_digest:
        raise _error("CONFLICT", 409)
    if retired is not None:
        if (
            retired.request_id != request_id
            or retired.projection_digest != expected_projection_digest
        ):
            raise _error("CONFLICT", 409)
        return _dto(retired)
    instant = utc(now or datetime.now(UTC))
    if _reasons(
        session, snapshot, references, instant, include_complete=include_complete
    ):
        raise _error("PROTECTED", 409)
    inventory._verified(session, snapshot)
    receipt = session.get(
        RuntimeInventoryHistoryReceipt, (actor.organisation_id, snapshot.id)
    )
    if receipt is None:
        raise _error("RECEIPT_REQUIRED", 409)
    history.verify_receipt(session, receipt)
    if receipt.projection_digest != expected_projection_digest:
        raise _error("CONFLICT", 409)
    row = RuntimeInventoryRetirement(
        id=new_id(),
        organisation_id=actor.organisation_id,
        request_id=request_id,
        snapshot_id=snapshot.id,
        source_manifest_digest=snapshot.manifest_digest,
        source_metadata_digest=receipt.source_metadata_digest,
        projection_digest=receipt.projection_digest,
        retired_bytes=len(snapshot.manifest_json.encode("utf-8")),
        policy_version=COMPLETE_POLICY_VERSION if snapshot.complete else POLICY_VERSION,
        retired_at=instant,
        retired_by_user_id=actor.actor_id,
    )
    snapshot.manifest_json = ""
    session.add(row)
    session.flush()
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action=ACTION,
        target_type="runtime_inventory_retirement",
        target_id=row.id,
        request_id=request_id,
        payload=_payload(row),
        now=instant,
    )
    verified_retirement(session, snapshot)
    return _dto(row)


def preview(
    session: Session,
    actor: Actor,
    *,
    limit: int = 100,
    after_id: str | None = None,
    now: datetime | None = None,
    include_complete: bool = False,
) -> dict[str, Any]:
    _admin(session, actor, lock=False)
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or type(include_complete) is not bool
    ):
        raise _error("INVALID_REQUEST", 400)
    if after_id is not None:
        history._uuid(after_id)
    references = _schema(session, lock=False)
    query = select(RuntimeInventorySnapshot).where(
        RuntimeInventorySnapshot.organisation_id == actor.organisation_id
    )
    if after_id is not None:
        query = query.where(RuntimeInventorySnapshot.id > after_id)
    rows = session.scalars(
        query.order_by(RuntimeInventorySnapshot.id).limit(limit + 1)
    ).all()
    candidates, protected, retired = [], 0, 0
    for snapshot in rows[:limit]:
        if verified_retirement(session, snapshot) is not None:
            retired += 1
            continue
        if _reasons(
            session,
            snapshot,
            references,
            utc(now or datetime.now(UTC)),
            include_complete=include_complete,
        ):
            protected += 1
            continue
        from . import inventory

        inventory._verified(session, snapshot)
        receipt = session.get(
            RuntimeInventoryHistoryReceipt, (snapshot.organisation_id, snapshot.id)
        )
        if receipt is None:
            protected += 1
            continue
        history.verify_receipt(session, receipt)
        candidates.append(
            {
                "snapshotId": snapshot.id,
                "manifestDigest": "sha256:" + snapshot.manifest_digest,
                "projectionDigest": "sha256:" + receipt.projection_digest,
                "logicalBytes": len(snapshot.manifest_json.encode("utf-8")),
                "minimumRetentionUntil": instant_text(
                    utc(snapshot.received_at) + timedelta(days=30)
                ),
            }
        )
    return {
        "schemaVersion": "collector-inventory-retention-preview-v1",
        "organisationId": actor.organisation_id,
        "candidates": candidates,
        "protectedCount": protected,
        "retiredCount": retired,
        "truncated": len(rows) > limit,
        "nextAfterId": rows[limit - 1].id if len(rows) > limit else None,
        "physicalStorageReclaimed": None,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline incomplete inventory retirement; default read-only preview"
    )
    parser.add_argument("--organisation-id", required=True, type=history._uuid)
    parser.add_argument("--actor-id", required=True, type=history._uuid)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--after-id", type=history._uuid)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--include-complete", action="store_true")
    parser.add_argument("--snapshot-id", type=history._uuid)
    parser.add_argument("--expected-manifest-digest")
    parser.add_argument("--expected-projection-digest")
    parser.add_argument("--request-id", type=history._uuid)
    args = parser.parse_args(argv)
    engine: Engine | None = None
    try:
        settings = Settings.from_env()
        url = make_url(settings.database_url)
        exact = (
            args.snapshot_id,
            args.expected_manifest_digest,
            args.expected_projection_digest,
            args.request_id,
        )
        if (
            settings.environment != "production"
            or url.drivername != "postgresql+psycopg"
            or (
                args.apply
                and (not all(exact) or args.after_id is not None or args.limit != 100)
            )
            or (not args.apply and any(exact))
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
        url = url.set(query={**url.query, "connect_timeout": timeout})
        engine = build_engine(url.render_as_string(hide_password=False))
        with build_session_factory(engine)() as session, session.begin():
            session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
            if not args.apply:
                session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            actor = Actor("user", args.actor_id, args.organisation_id, "administrator")
            result = (
                retire_snapshot(
                    session,
                    actor,
                    args.snapshot_id,
                    expected_manifest_digest=args.expected_manifest_digest,
                    expected_projection_digest=args.expected_projection_digest,
                    request_id=args.request_id,
                    include_complete=args.include_complete,
                )
                if args.apply
                else preview(
                    session,
                    actor,
                    limit=args.limit,
                    after_id=args.after_id,
                    include_complete=args.include_complete,
                )
            )
        print(history.canonical_json(result))
        return 0
    except CollectorError as exc:
        print(
            history.canonical_json({"status": "error", "code": exc.code}),
            file=sys.stderr,
        )
        return 2
    except Exception:
        print(
            history.canonical_json(
                {"status": "error", "code": "COLLECTOR_INVENTORY_RETENTION_UNAVAILABLE"}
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
