"""Separately retained normalized inventory facts; never raw-payload disposal.

Issuance verifies the canonical detailed source and its historical drift. Reads
verify the frozen projection, source envelope, actual event identities and audit
without rereading raw details or recursively requiring predecessor receipts.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import current_membership, lock_organisation
from repocheck_api.models import (
    AuditEvent,
    Collector,
    CollectorCredential,
    RuntimeHost,
    RuntimeInventoryEvent,
    RuntimeInventoryHistoryReceipt,
    RuntimeInventorySnapshot,
)
from repocheck_api.settings import Settings

from .service import CollectorError, require_human, utc

VERSION = "collector-normalized-history-v1"
MAX_BYTES = 1024 * 1024
MAX_EVENTS = 3072  # Union of two admitted 512-workload/1024-image snapshots.
_HASH = re.compile(r"sha256:[a-f0-9]{64}")
_HEX = re.compile(r"[a-f0-9]{64}")
_STATES = frozenset(
    {
        "created",
        "restarting",
        "running",
        "removing",
        "paused",
        "exited",
        "dead",
        "unknown",
    }
)
_GAPS = frozenset(
    {
        "docker_unavailable",
        "docker_api_incompatible",
        "inventory_budget_exceeded",
        "invalid_docker_metadata",
    }
)
_SOURCE_FIELDS = (
    "id",
    "organisation_id",
    "host_id",
    "credential_generation",
    "sequence",
    "revision",
    "manifest_digest",
    "acknowledgement",
    "complete",
    "collection_started_at",
    "observed_at",
    "received_at",
)
_ACTION = "collector.inventory_history_retained"


def _integrity() -> CollectorError:
    return CollectorError(503, "COLLECTOR_HISTORY_INTEGRITY_FAILED")


def _uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("canonical UUID required")
    if str(UUID(value)) != value:
        raise ValueError("canonical UUID required")
    return value


def _source_metadata(row: RuntimeInventorySnapshot) -> dict[str, Any]:
    return {
        field: instant_text(value)
        if isinstance(value := getattr(row, field), datetime)
        else value
        for field in _SOURCE_FIELDS
    }


def _scope(
    session: Session, row: RuntimeInventorySnapshot
) -> tuple[Collector, dict[str, str]]:
    host = session.scalar(
        select(RuntimeHost).where(
            RuntimeHost.organisation_id == row.organisation_id,
            RuntimeHost.id == row.host_id,
        )
    )
    collector = (
        None
        if host is None
        else session.scalar(
            select(Collector).where(
                Collector.organisation_id == row.organisation_id,
                Collector.id == host.collector_id,
            )
        )
    )
    credential = session.scalar(
        select(CollectorCredential).where(
            CollectorCredential.organisation_id == row.organisation_id,
            CollectorCredential.id == row.credential_generation,
        )
    )
    if (
        collector is None
        or credential is None
        or credential.collector_id != collector.id
        or credential.inventory_profile != "docker-list-v1"
    ):
        raise _integrity()
    return collector, {
        "organisationId": row.organisation_id,
        "collectorId": collector.id,
        "hostId": row.host_id,
        "credentialGeneration": row.credential_generation,
    }


def _events(session: Session, row: RuntimeInventorySnapshot) -> list[dict[str, Any]]:
    events = session.scalars(
        select(RuntimeInventoryEvent)
        .where(
            RuntimeInventoryEvent.organisation_id == row.organisation_id,
            RuntimeInventoryEvent.snapshot_id == row.id,
        )
        .order_by(RuntimeInventoryEvent.id)
        .limit(MAX_EVENTS + 1)
    ).all()
    if len(events) > MAX_EVENTS or any(
        event.host_id != row.host_id for event in events
    ):
        raise _integrity()
    return [
        {
            "eventId": event.id,
            "kind": event.kind,
            "subjectId": event.subject_id,
            "previousSnapshotId": event.previous_snapshot_id,
            "occurredAt": instant_text(event.occurred_at),
        }
        for event in events
    ]


def _head(row: RuntimeInventorySnapshot, scope: dict[str, str]) -> dict[str, Any]:
    return {
        "schemaVersion": VERSION,
        "scope": scope,
        "source": {
            "snapshotId": row.id,
            "manifestDigest": "sha256:" + row.manifest_digest,
            "metadataDigest": "sha256:" + digest(_source_metadata(row)),
        },
        "sequence": row.sequence,
        "revision": row.revision,
        "collectionStartedAt": instant_text(row.collection_started_at),
        "observedAt": instant_text(row.observed_at),
        "receivedAt": instant_text(row.received_at),
        "complete": row.complete,
    }


def _build(
    session: Session, row: RuntimeInventorySnapshot
) -> tuple[Collector, dict[str, Any]]:
    from . import inventory

    manifest = inventory._verified(session, row)
    collector, scope = _scope(session, row)
    previous = session.scalar(
        select(RuntimeInventorySnapshot)
        .where(
            RuntimeInventorySnapshot.organisation_id == row.organisation_id,
            RuntimeInventorySnapshot.host_id == row.host_id,
            RuntimeInventorySnapshot.complete.is_(True),
            RuntimeInventorySnapshot.revision < row.revision,
        )
        .order_by(RuntimeInventorySnapshot.revision.desc())
        .limit(1)
    )
    events = _events(session, row)
    projection = {
        **_head(row, scope),
        "gaps": manifest["gaps"],
        "previousCompleteSnapshotId": None if previous is None else previous.id,
        "workloads": [
            {
                "containerId": item["containerId"],
                "imageConfigDigest": item["imageConfigDigest"],
                "state": item["state"],
                "recordDigest": "sha256:" + digest(item),
            }
            for item in manifest["workloads"]
        ],
        "images": [
            {
                "configDigest": item["configDigest"],
                "recordDigest": "sha256:" + digest(item),
            }
            for item in manifest["images"]
        ],
        "eventCount": len(events),
        "eventSetDigest": "sha256:" + digest(events),
    }
    if len(canonical_json(projection).encode("utf-8")) > MAX_BYTES:
        raise CollectorError(409, "COLLECTOR_HISTORY_TOO_LARGE")
    return collector, projection


def _audit_payload(row: RuntimeInventoryHistoryReceipt) -> dict[str, object]:
    return {
        "snapshotId": row.snapshot_id,
        "sourceManifestDigest": "sha256:" + row.source_manifest_digest,
        "sourceMetadataDigest": "sha256:" + row.source_metadata_digest,
        "projectionDigest": "sha256:" + row.projection_digest,
        "minimumRetentionUntil": instant_text(row.history_until),
    }


def verify_receipt(
    session: Session, receipt: RuntimeInventoryHistoryReceipt
) -> dict[str, Any]:
    try:
        if len(receipt.projection_json.encode("utf-8")) > MAX_BYTES:
            raise ValueError
        projection = json.loads(receipt.projection_json)
        snapshot = session.scalar(
            select(RuntimeInventorySnapshot).where(
                RuntimeInventorySnapshot.organisation_id == receipt.organisation_id,
                RuntimeInventorySnapshot.id == receipt.snapshot_id,
            )
        )
        if snapshot is None:
            raise ValueError
        _, scope = _scope(session, snapshot)
        head = _head(snapshot, scope)
        if (
            not isinstance(projection, dict)
            or set(projection)
            != set(head)
            | {
                "gaps",
                "previousCompleteSnapshotId",
                "workloads",
                "images",
                "eventCount",
                "eventSetDigest",
            }
            or any(projection.get(key) != value for key, value in head.items())
            or canonical_json(projection) != receipt.projection_json
            or digest(projection) != receipt.projection_digest
            or receipt.projection_version != VERSION
            or receipt.source_manifest_digest != snapshot.manifest_digest
            or receipt.source_metadata_digest != digest(_source_metadata(snapshot))
            or utc(receipt.history_until)
            != utc(snapshot.received_at) + timedelta(days=365)
        ):
            raise ValueError
        _uuid(receipt.organisation_id)
        _uuid(receipt.snapshot_id)
        _uuid(receipt.actor_id)
        previous = projection["previousCompleteSnapshotId"]
        if previous is not None:
            _uuid(previous)
            if previous == receipt.snapshot_id:
                raise ValueError
        gaps = projection["gaps"]
        if (
            not isinstance(gaps, list)
            or len(gaps) > 4
            or not all(isinstance(gap, str) and gap in _GAPS for gap in gaps)
            or gaps != sorted(set(gaps))
            or bool(gaps) == snapshot.complete
        ):
            raise ValueError
        configs: set[str] = set()
        for field, key, maximum in (
            ("images", "configDigest", 1024),
            ("workloads", "containerId", 512),
        ):
            items = projection[field]
            if not isinstance(items, list) or len(items) > maximum:
                raise ValueError
            identities = []
            for item in items:
                keys = (
                    {key, "recordDigest"}
                    if field == "images"
                    else {key, "recordDigest", "imageConfigDigest", "state"}
                )
                if (
                    not isinstance(item, dict)
                    or set(item) != keys
                    or not isinstance(item[key], str)
                    or (_HASH if field == "images" else _HEX).fullmatch(item[key])
                    is None
                    or not isinstance(item["recordDigest"], str)
                    or _HASH.fullmatch(item["recordDigest"]) is None
                ):
                    raise ValueError
                identities.append(item[key])
                if field == "images":
                    configs.add(item[key])
                elif (
                    item["state"] not in _STATES
                    or not isinstance(item["imageConfigDigest"], str)
                    or _HASH.fullmatch(item["imageConfigDigest"]) is None
                    or snapshot.complete
                    and item["imageConfigDigest"] not in configs
                ):
                    raise ValueError
            if identities != sorted(set(identities)):
                raise ValueError
        events = _events(session, snapshot)
        if (
            type(projection["eventCount"]) is not int
            or projection["eventCount"] != len(events)
            or projection["eventSetDigest"] != "sha256:" + digest(events)
        ):
            raise ValueError
        ack = snapshot.acknowledgement
        for field, expected in (
            ("workloadCount", len(projection["workloads"])),
            ("imageCount", len(projection["images"])),
            ("eventCount", len(events)),
        ):
            if type(ack.get(field)) is not int or ack[field] != expected:
                raise ValueError
        audits = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == receipt.organisation_id,
                AuditEvent.action == _ACTION,
                AuditEvent.target_type == "runtime_inventory_history_receipt",
                AuditEvent.target_id == receipt.snapshot_id,
            )
            .limit(2)
        ).all()
        if (
            len(audits) != 1
            or audits[0].actor_type != receipt.actor_type
            or audits[0].actor_id != receipt.actor_id
            or audits[0].request_id != receipt.request_id
            or utc(audits[0].occurred_at) != utc(receipt.created_at)
            or audits[0].payload != _audit_payload(receipt)
        ):
            raise ValueError
        return projection
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        raise _integrity() from None


def retain_snapshot(
    session: Session,
    collector: Collector,
    snapshot: RuntimeInventorySnapshot,
    request_id: str,
    *,
    actor: Actor | None = None,
) -> RuntimeInventoryHistoryReceipt:
    existing = session.get(
        RuntimeInventoryHistoryReceipt, (snapshot.organisation_id, snapshot.id)
    )
    if existing is not None:
        verify_receipt(session, existing)
        return existing
    source_collector, projection = _build(session, snapshot)
    if (
        source_collector.id != collector.id
        or collector.organisation_id != snapshot.organisation_id
    ):
        raise _integrity()
    issuer = actor or Actor(
        "service", collector.service_identity_id, snapshot.organisation_id
    )
    if (
        issuer.organisation_id != snapshot.organisation_id
        or issuer.actor_type not in {"user", "service"}
        or not request_id
        or len(request_id) > 120
    ):
        raise _integrity()
    receipt = RuntimeInventoryHistoryReceipt(
        organisation_id=snapshot.organisation_id,
        snapshot_id=snapshot.id,
        projection_version=VERSION,
        source_manifest_digest=snapshot.manifest_digest,
        source_metadata_digest=digest(_source_metadata(snapshot)),
        projection_json=canonical_json(projection),
        projection_digest=digest(projection),
        created_at=datetime.now(UTC),
        history_until=utc(snapshot.received_at) + timedelta(days=365),
        actor_type=issuer.actor_type,
        actor_id=issuer.actor_id,
        request_id=request_id,
    )
    session.add(receipt)
    session.flush()
    _audit(
        session,
        organisation_id=snapshot.organisation_id,
        actor_type=issuer.actor_type,
        actor_id=issuer.actor_id,
        action=_ACTION,
        target_type="runtime_inventory_history_receipt",
        target_id=snapshot.id,
        request_id=request_id,
        payload=_audit_payload(receipt),
        now=receipt.created_at,
    )
    verify_receipt(session, receipt)
    return receipt


def summary_from_receipt(
    session: Session, snapshot: RuntimeInventorySnapshot
) -> dict[str, Any] | None:
    receipt = session.get(
        RuntimeInventoryHistoryReceipt, (snapshot.organisation_id, snapshot.id)
    )
    if receipt is None:
        return None
    projection = verify_receipt(session, receipt)
    return {
        "snapshotId": snapshot.id,
        "credentialGeneration": snapshot.credential_generation,
        "sequence": snapshot.sequence,
        "receivedAt": instant_text(snapshot.received_at),
        "collectionStartedAt": instant_text(snapshot.collection_started_at),
        "observedAt": instant_text(snapshot.observed_at),
        "complete": snapshot.complete,
        "gaps": projection["gaps"],
        "manifestDigest": "sha256:" + snapshot.manifest_digest,
        "workloadCount": len(projection["workloads"]),
        "imageCount": len(projection["images"]),
        "eventCount": projection["eventCount"],
    }


def get_receipt(
    session: Session, actor: Actor, collector_id: str, snapshot_id: str
) -> dict[str, Any]:
    from . import inventory

    collector, host = inventory._read_host(session, actor, collector_id)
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
    receipt = (
        None
        if snapshot is None
        else session.get(
            RuntimeInventoryHistoryReceipt, (actor.organisation_id, snapshot.id)
        )
    )
    if receipt is None:
        raise CollectorError(404, "COLLECTOR_HISTORY_NOT_FOUND")
    projection = verify_receipt(session, receipt)
    if projection["scope"]["collectorId"] != collector.id:
        raise _integrity()
    return {
        "schemaVersion": "collector-normalized-history-receipt-v1",
        "organisationId": actor.organisation_id,
        "collectorId": collector.id,
        "snapshotId": receipt.snapshot_id,
        "projectionDigest": "sha256:" + receipt.projection_digest,
        "createdAt": instant_text(receipt.created_at),
        "minimumRetentionUntil": instant_text(receipt.history_until),
        "projection": projection,
    }


def backfill_history(
    session: Session,
    actor: Actor,
    *,
    limit: int = 100,
    after_id: str | None = None,
    apply: bool = False,
    request_id: str,
) -> dict[str, Any]:
    require_human(actor, admin=True)
    if type(limit) is not int or not 1 <= limit <= 100:
        raise CollectorError(400, "COLLECTOR_HISTORY_INVALID_REQUEST")
    try:
        _uuid(actor.organisation_id)
        _uuid(actor.actor_id)
        if after_id is not None:
            _uuid(after_id)
    except ValueError:
        raise CollectorError(400, "COLLECTOR_HISTORY_INVALID_REQUEST") from None
    if apply:
        lock_organisation(session, actor.organisation_id)
    if current_membership(session, actor) is None:
        raise CollectorError(403, "COLLECTOR_ACCESS_DENIED")
    query = select(RuntimeInventorySnapshot).where(
        RuntimeInventorySnapshot.organisation_id == actor.organisation_id
    )
    if after_id is not None:
        query = query.where(RuntimeInventorySnapshot.id > after_id)
    rows = session.scalars(
        query.order_by(RuntimeInventorySnapshot.id).limit(limit + 1).with_for_update()
        if apply
        else query.order_by(RuntimeInventorySnapshot.id).limit(limit + 1)
    ).all()
    created = existing = 0
    candidate_ids = []
    for snapshot in rows[:limit]:
        receipt = session.get(
            RuntimeInventoryHistoryReceipt, (actor.organisation_id, snapshot.id)
        )
        if receipt is not None:
            verify_receipt(session, receipt)
            existing += 1
            continue
        collector, _ = _build(session, snapshot)
        candidate_ids.append(snapshot.id)
        if apply:
            retain_snapshot(session, collector, snapshot, request_id, actor=actor)
            created += 1
    return {
        "schemaVersion": "collector-history-backfill-v1",
        "organisationId": actor.organisation_id,
        "apply": apply,
        "checkedCount": min(len(rows), limit),
        "existingCount": existing,
        "candidateSnapshotIds": candidate_ids,
        "createdCount": created,
        "more": len(rows) > limit,
        "nextAfterId": rows[limit - 1].id if len(rows) > limit else None,
        "rawPayloadsChanged": False,
        "physicalBytesDeleted": False,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bounded normalized inventory history backfill; default read-only preview"
    )
    parser.add_argument("--organisation-id", required=True, type=_uuid)
    parser.add_argument("--actor-id", required=True, type=_uuid)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--after-id", type=_uuid)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    engine: Engine | None = None
    try:
        settings = Settings.from_env()
        url = make_url(settings.database_url)
        if (
            settings.environment != "production"
            or url.drivername != "postgresql+psycopg"
            or not 1 <= args.limit <= 100
        ):
            raise CollectorError(400, "COLLECTOR_HISTORY_CLI_CONFIGURATION")
        timeout = url.query.get("connect_timeout") or "5"
        if (
            not isinstance(timeout, str)
            or not timeout.isascii()
            or not timeout.isdecimal()
            or not 1 <= int(timeout) <= 30
        ):
            raise CollectorError(400, "COLLECTOR_HISTORY_CLI_CONFIGURATION")
        url = url.set(query={**url.query, "connect_timeout": timeout})
        engine = build_engine(url.render_as_string(hide_password=False))
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
            if not args.apply:
                session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            result = backfill_history(
                session,
                Actor("user", args.actor_id, args.organisation_id, "administrator"),
                limit=args.limit,
                after_id=args.after_id,
                apply=args.apply,
                request_id=str(uuid4()),
            )
        print(canonical_json(result))
        return 0
    except CollectorError as exc:
        print(canonical_json({"status": "error", "code": exc.code}), file=sys.stderr)
        return 2
    except Exception:
        print(
            canonical_json(
                {"status": "error", "code": "COLLECTOR_HISTORY_UNAVAILABLE"}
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
