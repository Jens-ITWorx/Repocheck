"""Immutable projected inventory; current views bind only to complete snapshots."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.identity.auth import Actor, hash_service_token
from repocheck_api.models import (
    Collector,
    CollectorCredential,
    RuntimeHost,
    RuntimeInventoryEvent,
    RuntimeInventorySnapshot,
    ServiceIdentity,
    new_id,
)

from .inventory_schemas import MAX_INVENTORY_BYTES, InventoryBody
from .service import (
    CollectorError,
    _collector,
    enrollment_registration,
    require_human,
    utc,
)


def _integrity() -> CollectorError:
    return CollectorError(503, "COLLECTOR_INVENTORY_INTEGRITY_FAILED")


def _host(session: Session, collector: Collector) -> RuntimeHost | None:
    return session.scalar(
        select(RuntimeHost).where(
            RuntimeHost.organisation_id == collector.organisation_id,
            RuntimeHost.collector_id == collector.id,
        )
    )


def _latest(
    session: Session,
    host: RuntimeHost,
    *,
    complete: bool = False,
    generation: str | None = None,
) -> RuntimeInventorySnapshot | None:
    query = select(RuntimeInventorySnapshot).where(
        RuntimeInventorySnapshot.organisation_id == host.organisation_id,
        RuntimeInventorySnapshot.host_id == host.id,
    )
    if complete:
        query = query.where(RuntimeInventorySnapshot.complete.is_(True))
    if generation is not None:
        query = query.where(
            RuntimeInventorySnapshot.credential_generation == generation
        )
    return session.scalar(
        query.order_by(RuntimeInventorySnapshot.revision.desc()).limit(1)
    )


def _changes(
    before: dict[str, Any] | None, manifest: dict[str, Any]
) -> list[tuple[str, str]]:
    changes: list[tuple[str, str]] = []
    if manifest["complete"]:
        for field, key, noun in (
            ("workloads", "containerId", "workload"),
            ("images", "configDigest", "image"),
        ):
            old = {} if before is None else {item[key]: item for item in before[field]}
            new = {item[key]: item for item in manifest[field]}
            for subject in sorted(set(old) | set(new)):
                kind = (
                    "appeared"
                    if subject not in old
                    else "disappeared"
                    if subject not in new
                    else "changed"
                    if old[subject] != new[subject]
                    else None
                )
                if kind is not None:
                    changes.append((f"{noun}_{kind}", subject))
    return changes


def _verified(
    session: Session, row: RuntimeInventorySnapshot, *, check_events: bool = True
) -> dict[str, Any]:
    from .inventory_retention import verified_retirement

    if verified_retirement(session, row) is not None:
        raise CollectorError(410, "COLLECTOR_INVENTORY_RETIRED")
    try:
        if len(row.manifest_json.encode("utf-8")) > MAX_INVENTORY_BYTES:
            raise _integrity()
        manifest = InventoryBody.model_validate(
            json.loads(row.manifest_json)
        ).model_dump(mode="json")
        if (
            canonical_json(manifest) != row.manifest_json
            or digest(manifest) != row.manifest_digest
            or manifest["snapshotId"] != row.id
            or manifest["sequence"] != row.sequence
            or manifest["credentialGeneration"] != row.credential_generation
            or manifest["complete"] != row.complete
        ):
            raise _integrity()
        if utc(datetime.fromisoformat(manifest["observedAt"])) != utc(
            row.observed_at
        ) or utc(datetime.fromisoformat(manifest["collectionStartedAt"])) != utc(
            row.collection_started_at
        ):
            raise _integrity()
        ack = row.acknowledgement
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
            or manifest["hostIdentity"] != collector.stable_identity
            or ack.get("collectorId") != collector.id
        ):
            raise _integrity()
        if (
            ack.get("schemaVersion") != "collector-inventory-ack-v1"
            or ack.get("snapshotId") != row.id
            or ack.get("sequence") != row.sequence
            or ack.get("credentialGeneration") != row.credential_generation
            or ack.get("receivedAt") != instant_text(row.received_at)
            or ack.get("manifestDigest") != f"sha256:{row.manifest_digest}"
            or ack.get("applied") != row.complete
            or ack.get("workloadCount") != len(manifest["workloads"])
            or ack.get("imageCount") != len(manifest["images"])
        ):
            raise _integrity()
        count = session.scalar(
            select(func.count())
            .select_from(RuntimeInventoryEvent)
            .where(
                RuntimeInventoryEvent.organisation_id == row.organisation_id,
                RuntimeInventoryEvent.snapshot_id == row.id,
            )
        )
        if ack.get("eventCount") != count:
            raise _integrity()
        if check_events:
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
            from repocheck_api.models import RuntimeInventoryHistoryReceipt

            from .inventory_history import verify_receipt

            receipt = (
                None
                if previous is None
                else session.get(
                    RuntimeInventoryHistoryReceipt,
                    (previous.organisation_id, previous.id),
                )
            )
            if receipt is None:
                before = (
                    None
                    if previous is None
                    else _verified(session, previous, check_events=False)
                )
                changes = _changes(before, manifest)
            else:
                # Receipt hashes bind full records verified at issuance; this
                # does not assert current availability of predecessor raw bytes.
                retained = verify_receipt(session, receipt)
                changes = []
                if manifest["complete"]:
                    for field, key, noun in (
                        ("workloads", "containerId", "workload"),
                        ("images", "configDigest", "image"),
                    ):
                        old = {
                            item[key]: item["recordDigest"] for item in retained[field]
                        }
                        new = {
                            item[key]: "sha256:" + digest(item)
                            for item in manifest[field]
                        }
                        for subject in sorted(set(old) | set(new)):
                            kind = (
                                "appeared"
                                if subject not in old
                                else "disappeared"
                                if subject not in new
                                else "changed"
                                if old[subject] != new[subject]
                                else None
                            )
                            if kind is not None:
                                changes.append((f"{noun}_{kind}", subject))
            expected = {
                (
                    kind,
                    subject,
                    None if previous is None else previous.id,
                    instant_text(row.received_at),
                )
                for kind, subject in changes
            }
            event_rows = session.scalars(
                select(RuntimeInventoryEvent).where(
                    RuntimeInventoryEvent.organisation_id == row.organisation_id,
                    RuntimeInventoryEvent.snapshot_id == row.id,
                )
            ).all()
            actual = {
                (
                    item.kind,
                    item.subject_id,
                    item.previous_snapshot_id,
                    instant_text(item.occurred_at),
                )
                for item in event_rows
            }
            if (
                actual != expected
                or len(actual) != len(event_rows)
                or any(item.host_id != row.host_id for item in event_rows)
            ):
                raise _integrity()
        return manifest
    except ValueError, TypeError, KeyError, AttributeError, RecursionError:
        raise _integrity() from None


def _summary(session: Session, row: RuntimeInventorySnapshot) -> dict[str, Any]:
    from .inventory_history import summary_from_receipt

    normalized = summary_from_receipt(session, row)
    if normalized is not None:
        return normalized
    manifest = _verified(session, row)
    return {
        "snapshotId": row.id,
        "credentialGeneration": row.credential_generation,
        "sequence": row.sequence,
        "receivedAt": instant_text(row.received_at),
        "collectionStartedAt": instant_text(row.collection_started_at),
        "observedAt": instant_text(row.observed_at),
        "complete": row.complete,
        "gaps": manifest["gaps"],
        "manifestDigest": f"sha256:{row.manifest_digest}",
        "workloadCount": len(manifest["workloads"]),
        "imageCount": len(manifest["images"]),
        "eventCount": row.acknowledgement["eventCount"],
    }


def _authenticate(
    session: Session, identifier: str, token: str
) -> tuple[Collector, CollectorCredential, RuntimeHost]:
    if re.fullmatch(r"vwci_[A-Za-z0-9_-]{43}", token) is None:
        raise CollectorError(401, "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED")
    hashed = hash_service_token(token)
    candidate = session.execute(
        select(
            CollectorCredential.organisation_id, CollectorCredential.collector_id
        ).where(CollectorCredential.token_hash == hashed)
    ).one_or_none()
    if candidate is None:
        raise CollectorError(401, "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED")
    if candidate.collector_id != identifier:
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    row = _collector(session, candidate.organisation_id, identifier, lock=True)
    credential = session.scalar(
        select(CollectorCredential)
        .where(CollectorCredential.token_hash == hashed)
        .execution_options(populate_existing=True)
    )
    identity = session.get(ServiceIdentity, row.service_identity_id)
    if (
        credential is None
        or credential.revoked_at is not None
        or row.revoked_at is not None
        or identity is None
        or identity.disabled_at is not None
    ):
        raise CollectorError(401, "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED")
    if (
        row.inventory_profile != "docker-list-v1"
        or credential.inventory_profile != "docker-list-v1"
    ):
        raise CollectorError(403, "COLLECTOR_INVENTORY_NOT_GRANTED")
    if row.protocol_version != 1 or row.capabilities != ["heartbeat"]:
        raise CollectorError(409, "COLLECTOR_INVENTORY_INCOMPATIBLE")
    host = _host(session, row)
    if host is None or host.credential_generation != credential.id:
        raise CollectorError(503, "COLLECTOR_INVENTORY_INTEGRITY_FAILED")
    return row, credential, host


def submit(
    session: Session,
    identifier: str,
    token: str,
    body: InventoryBody,
    *,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    instant = utc(now or datetime.now(UTC))
    collector, credential, host = _authenticate(session, identifier, token)
    if (
        body.hostIdentity != collector.stable_identity
        or body.credentialGeneration != credential.id
    ):
        raise CollectorError(403, "COLLECTOR_HOST_SCOPE_MISMATCH")
    manifest = body.model_dump(mode="json")
    encoded = canonical_json(manifest)
    if len(encoded.encode("utf-8")) > MAX_INVENTORY_BYTES:
        raise CollectorError(400, "COLLECTOR_INVENTORY_TOO_LARGE")
    hashed = digest(manifest)
    existing = session.scalar(
        select(RuntimeInventorySnapshot).where(
            RuntimeInventorySnapshot.organisation_id == host.organisation_id,
            RuntimeInventorySnapshot.host_id == host.id,
            or_(
                RuntimeInventorySnapshot.id == body.snapshotId,
                (RuntimeInventorySnapshot.credential_generation == credential.id)
                & (RuntimeInventorySnapshot.sequence == body.sequence),
            ),
        )
    )
    if existing is not None:
        from .inventory_retention import verified_retirement

        retired = verified_retirement(session, existing)
        if retired is not None:
            if existing.id != body.snapshotId or existing.manifest_digest != hashed:
                raise CollectorError(409, "COLLECTOR_INVENTORY_CONFLICT")
            return existing.acknowledgement
        _verified(session, existing)
        if existing.id != body.snapshotId or existing.manifest_digest != hashed:
            raise CollectorError(409, "COLLECTOR_INVENTORY_CONFLICT")
        return existing.acknowledgement  # Original receipt even beyond age gate.
    previous_attempt = _latest(session, host)
    if (
        body.sequence <= host.last_sequence
        or previous_attempt is not None
        and previous_attempt.credential_generation == credential.id
        and utc(body.observedAt) < utc(previous_attempt.observed_at)
    ):
        raise CollectorError(409, "COLLECTOR_INVENTORY_OUT_OF_ORDER")
    if utc(body.observedAt) < instant - timedelta(hours=24) or utc(
        body.observedAt
    ) > instant + timedelta(minutes=5):
        raise CollectorError(400, "COLLECTOR_INVENTORY_TIME_INVALID")
    previous = _latest(session, host, complete=True)
    before = None if previous is None else _verified(session, previous)
    if previous_attempt is not None and previous_attempt.id != (
        None if previous is None else previous.id
    ):
        _verified(session, previous_attempt)
    changes = _changes(before, manifest)
    host.revision += 1
    host.last_sequence = body.sequence
    acknowledgement = {
        "schemaVersion": "collector-inventory-ack-v1",
        "collectorId": collector.id,
        "snapshotId": body.snapshotId,
        "credentialGeneration": credential.id,
        "sequence": body.sequence,
        "manifestDigest": f"sha256:{hashed}",
        "receivedAt": instant_text(instant),
        "applied": body.complete,
        "workloadCount": len(body.workloads),
        "imageCount": len(body.images),
        "eventCount": len(changes),
    }
    row = RuntimeInventorySnapshot(
        id=body.snapshotId,
        organisation_id=host.organisation_id,
        host_id=host.id,
        credential_generation=credential.id,
        sequence=body.sequence,
        revision=host.revision,
        manifest_json=encoded,
        manifest_digest=hashed,
        acknowledgement=acknowledgement,
        complete=body.complete,
        collection_started_at=body.collectionStartedAt,
        observed_at=body.observedAt,
        received_at=instant,
    )
    session.add(row)
    session.flush()
    for kind, subject in changes:
        session.add(
            RuntimeInventoryEvent(
                id=new_id(),
                organisation_id=host.organisation_id,
                host_id=host.id,
                snapshot_id=row.id,
                previous_snapshot_id=None if previous is None else previous.id,
                kind=kind,
                subject_id=subject,
                occurred_at=instant,
            )
        )
    _audit(
        session,
        organisation_id=collector.organisation_id,
        actor_type="service",
        actor_id=collector.service_identity_id,
        action="collector.inventory_received",
        target_type="runtime_inventory_snapshot",
        target_id=row.id,
        request_id=request_id,
        payload={
            "collectorId": collector.id,
            "manifestDigest": f"sha256:{hashed}",
            "complete": row.complete,
            "workloadCount": len(body.workloads),
            "imageCount": len(body.images),
            "eventCount": len(changes),
        },
        now=instant,
    )
    session.flush()
    from .inventory_history import retain_snapshot

    retain_snapshot(session, collector, row, request_id)
    return acknowledgement


def _read_host(
    session: Session, actor: Actor, identifier: str
) -> tuple[Collector, RuntimeHost | None]:
    require_human(actor)
    collector = _collector(session, actor.organisation_id, identifier)
    return collector, _host(session, collector)


def enrollment_inventory(
    session: Session, actor: Actor, enrollment_id: str
) -> dict[str, Any]:
    enrollment, state, collector = enrollment_registration(
        session, actor, enrollment_id
    )
    result = {
        "schemaVersion": "collector-enrollment-inventory-v1",
        "enrollmentId": enrollment.id,
        "hostIdentity": enrollment.host_identity,
        "state": state,
        "collectorId": None,
        "lastAttempt": None,
        "lastComplete": None,
    }
    if collector is None:
        return result
    if collector.inventory_profile is None:
        return {**result, "state": "not_enabled"}

    # Exchange creates the credential and consumes the invitation at the same instant.
    # Match that durable issuance, even if the logical host is re-enrolled mid-read.
    generations = session.execute(
        select(CollectorCredential.id, CollectorCredential.inventory_profile)
        .where(
            CollectorCredential.organisation_id == actor.organisation_id,
            CollectorCredential.collector_id == collector.id,
            CollectorCredential.created_at == enrollment.consumed_at,
        )
        .limit(2)
    ).all()
    host = _host(session, collector)
    if (
        len(generations) != 1
        or host is None
        or generations[0].inventory_profile != collector.inventory_profile
    ):
        return {**result, "state": "unavailable"}
    generation = generations[0].id
    attempt = _latest(session, host, generation=generation)
    # An attempt committed after the first query cannot appear as an earlier
    # complete observation. Keep both summaries coherent at the admitted revision.
    complete = (
        attempt
        if attempt is None or attempt.complete
        else session.scalar(
            select(RuntimeInventorySnapshot)
            .where(
                RuntimeInventorySnapshot.organisation_id == host.organisation_id,
                RuntimeInventorySnapshot.host_id == host.id,
                RuntimeInventorySnapshot.credential_generation == generation,
                RuntimeInventorySnapshot.revision < attempt.revision,
                RuntimeInventorySnapshot.complete.is_(True),
            )
            .order_by(RuntimeInventorySnapshot.revision.desc())
            .limit(1)
        )
    )
    return {
        **result,
        "collectorId": collector.id,
        "lastAttempt": None if attempt is None else _summary(session, attempt),
        "lastComplete": None if complete is None else _summary(session, complete),
    }


def status(
    session: Session, actor: Actor, identifier: str, *, now: datetime | None = None
) -> dict[str, Any]:
    collector, _ = _read_host(session, actor, identifier)
    return status_for_collector(session, collector, now=now)


def status_for_collector(
    session: Session, collector: Collector, *, now: datetime | None = None
) -> dict[str, Any]:
    """Internal read for an already tenant-bound Collector, not an auth bypass route."""
    instant = utc(now or datetime.now(UTC))
    host = _host(session, collector)
    attempt = None if host is None else _latest(session, host)
    complete = None if host is None else _latest(session, host, complete=True)
    identity = session.get(ServiceIdentity, collector.service_identity_id)
    complete_credential = (
        None
        if complete is None
        else session.scalar(
            select(CollectorCredential).where(
                CollectorCredential.organisation_id == collector.organisation_id,
                CollectorCredential.collector_id == collector.id,
                CollectorCredential.id == complete.credential_generation,
            )
        )
    )
    fresh = (
        complete is not None
        and host is not None
        and complete.credential_generation == host.credential_generation
        and complete_credential is not None
        and complete_credential.revoked_at is None
        and identity is not None
        and identity.disabled_at is None
        and collector.revoked_at is None
        and collector.protocol_version == 1
        and collector.capabilities == ["heartbeat"]
        and collector.inventory_profile == "docker-list-v1"
        and (instant - utc(complete.received_at)).total_seconds() < 900
        and (instant - utc(complete.observed_at)).total_seconds() < 900
    )
    return {
        "schemaVersion": "collector-inventory-status-v1",
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "inventoryProfile": collector.inventory_profile,
        "assessedAt": instant_text(instant),
        "freshness": "never_received"
        if complete is None
        else "fresh"
        if fresh
        else "stale",
        "lastAttempt": None if attempt is None else _summary(session, attempt),
        "lastComplete": None if complete is None else _summary(session, complete),
    }


def history(
    session: Session, actor: Actor, identifier: str, *, limit: int, offset: int
) -> dict[str, Any]:
    collector, host = _read_host(session, actor, identifier)
    rows = (
        []
        if host is None
        else session.scalars(
            select(RuntimeInventorySnapshot)
            .where(
                RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
                RuntimeInventorySnapshot.host_id == host.id,
            )
            .order_by(RuntimeInventorySnapshot.revision.desc())
            .offset(offset)
            .limit(limit + 1)
        ).all()
    )
    return {
        "schemaVersion": "collector-inventory-list-v1",
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "items": [_summary(session, row) for row in rows[:limit]],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def detail(
    session: Session, actor: Actor, identifier: str, snapshot_id: str
) -> dict[str, Any]:
    collector, host = _read_host(session, actor, identifier)
    row = (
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
    if row is None:
        raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    return {
        "schemaVersion": "collector-inventory-snapshot-v1",
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "snapshot": _summary(session, row),
        "manifest": _verified(session, row),
    }


def view(
    session: Session,
    actor: Actor,
    identifier: str,
    kind: str,
    *,
    limit: int,
    offset: int,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    collector, host = _read_host(session, actor, identifier)
    row = None if host is None else _latest(session, host, complete=True)
    if snapshot_id is not None:
        row = (
            None
            if host is None
            else session.scalar(
                select(RuntimeInventorySnapshot).where(
                    RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
                    RuntimeInventorySnapshot.host_id == host.id,
                    RuntimeInventorySnapshot.id == snapshot_id,
                    RuntimeInventorySnapshot.complete.is_(True),
                )
            )
        )
        if row is None:
            raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    manifest = None if row is None else _verified(session, row)
    items = [] if manifest is None else manifest[kind]
    return {
        "schemaVersion": "runtime-workload-list-v1"
        if kind == "workloads"
        else "runtime-image-list-v1",
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "snapshotId": None if row is None else row.id,
        "observedAt": None if row is None else instant_text(row.observed_at),
        "receivedAt": None if row is None else instant_text(row.received_at),
        "items": items[offset : offset + limit],
        "nextOffset": offset + limit if len(items) > offset + limit else None,
    }


def events(
    session: Session, actor: Actor, identifier: str, *, limit: int, offset: int
) -> dict[str, Any]:
    collector, host = _read_host(session, actor, identifier)
    rows = (
        []
        if host is None
        else session.scalars(
            select(RuntimeInventoryEvent)
            .where(
                RuntimeInventoryEvent.organisation_id == actor.organisation_id,
                RuntimeInventoryEvent.host_id == host.id,
            )
            .order_by(
                RuntimeInventoryEvent.occurred_at.desc(),
                RuntimeInventoryEvent.id.desc(),
            )
            .offset(offset)
            .limit(limit + 1)
        ).all()
    )
    page = rows[:limit]
    snapshot_digests: dict[str, str] = {}
    for row in page:
        if row.snapshot_id not in snapshot_digests:
            snapshot = session.scalar(
                select(RuntimeInventorySnapshot).where(
                    RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
                    RuntimeInventorySnapshot.host_id == row.host_id,
                    RuntimeInventorySnapshot.id == row.snapshot_id,
                )
            )
            if snapshot is None:
                raise _integrity()
            from .inventory_history import summary_from_receipt

            if summary_from_receipt(session, snapshot) is None:
                _verified(session, snapshot)
            snapshot_digests[row.snapshot_id] = f"sha256:{snapshot.manifest_digest}"
    previous_ids = {
        row.previous_snapshot_id
        for row in page
        if row.previous_snapshot_id is not None
        and row.previous_snapshot_id not in snapshot_digests
    }
    if host is not None and previous_ids:
        previous_digests = session.execute(
            select(
                RuntimeInventorySnapshot.id, RuntimeInventorySnapshot.manifest_digest
            ).where(
                RuntimeInventorySnapshot.organisation_id == actor.organisation_id,
                RuntimeInventorySnapshot.host_id == host.id,
                RuntimeInventorySnapshot.complete.is_(True),
                RuntimeInventorySnapshot.id.in_(previous_ids),
            )
        )
        snapshot_digests.update(
            (snapshot_id, f"sha256:{manifest_digest}")
            for snapshot_id, manifest_digest in previous_digests
        )
    return {
        "schemaVersion": "collector-inventory-event-list-v1",
        "collectorId": collector.id,
        "hostIdentity": collector.stable_identity,
        "items": [
            {
                "eventId": row.id,
                "snapshotId": row.snapshot_id,
                "snapshotManifestDigest": snapshot_digests[row.snapshot_id],
                "previousSnapshotId": row.previous_snapshot_id,
                "previousSnapshotManifestDigest": snapshot_digests.get(
                    row.previous_snapshot_id
                )
                if row.previous_snapshot_id is not None
                else None,
                "kind": row.kind,
                "subjectId": row.subject_id,
                "occurredAt": instant_text(row.occurred_at),
            }
            for row in page
        ],
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
