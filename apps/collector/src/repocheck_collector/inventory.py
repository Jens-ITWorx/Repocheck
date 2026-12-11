"""Explicit local inventory, one durable pending snapshot, exact safe retries."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

from .client import ClientError, request
from .docker_inventory import InventoryError, collect_inventory
from .state import StateError, load_state, save_state

MAX_INVENTORY_BYTES = 1024 * 1024
GAPS = frozenset(
    {
        "docker_unavailable",
        "docker_api_incompatible",
        "inventory_budget_exceeded",
        "invalid_docker_metadata",
    }
)


@dataclass(frozen=True, slots=True)
class InventoryReceipt:
    status: Literal["complete", "partial"]
    snapshot_id: str
    manifest_digest: str


def canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except ValueError, TypeError, RecursionError:
        raise ClientError("COLLECTOR_INVENTORY_INVALID") from None


def _instant(value: datetime) -> str:
    if value.tzinfo is None:
        raise ClientError("COLLECTOR_INVENTORY_INVALID")
    return (
        value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def _normalize(body: dict[str, Any]) -> None:
    try:
        for field in ("collectionStartedAt", "observedAt"):
            value = body[field]
            if not isinstance(value, str):
                raise ValueError
            body[field] = _instant(datetime.fromisoformat(value))
        for kind in ("images", "workloads"):
            items = body[kind]
            if not isinstance(items, list):
                raise ValueError
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError
                value = item.get("createdAt")
                if value is not None:
                    if not isinstance(value, str):
                        raise ValueError
                    item["createdAt"] = _instant(datetime.fromisoformat(value))
    except ValueError, TypeError, KeyError:
        raise ClientError("COLLECTOR_INVENTORY_INVALID") from None


def inventory_once(path: Path, socket_path: Path) -> InventoryReceipt:
    state = load_state(path)
    if state.get("inventoryProfile") != "docker-list-v1":
        raise ClientError("COLLECTOR_INVENTORY_NOT_GRANTED")
    pending = state.get("pendingInventory")
    body: dict[str, Any]
    if pending is None:
        started = datetime.now(UTC)
        try:
            projected = collect_inventory(socket_path)
        except InventoryError as exc:
            gap = exc.code if exc.code in GAPS else "invalid_docker_metadata"
            projected = {
                "docker": None,
                "workloads": [],
                "images": [],
                "complete": False,
                "gaps": [gap],
            }
        if not isinstance(projected, dict) or set(projected) != {
            "docker",
            "workloads",
            "images",
            "complete",
            "gaps",
        }:
            raise ClientError("COLLECTOR_INVENTORY_INVALID")
        sequence = state["inventorySequence"]
        if type(sequence) is not int or sequence >= 9007199254740991:
            raise StateError()
        sequence += 1
        body = {
            **projected,
            "schemaVersion": "collector-inventory-v1",
            "snapshotId": str(uuid4()),
            "hostIdentity": state["hostIdentity"],
            "credentialGeneration": state["credentialGeneration"],
            "sequence": sequence,
            "collectionStartedAt": _instant(started),
            "observedAt": _instant(datetime.now(UTC)),
        }
        _normalize(body)
        if len(canonical(body)) > MAX_INVENTORY_BYTES:
            raise ClientError("COLLECTOR_INVENTORY_TOO_LARGE")
        state["inventorySequence"], state["pendingInventory"] = sequence, body
        save_state(path, state)  # Commit exact retry bytes/sequence before HTTP.
    elif isinstance(pending, dict):
        body = pending
    else:
        raise StateError()
    snapshot_id = body.get("snapshotId")
    try:
        if not isinstance(snapshot_id, str) or str(UUID(snapshot_id)) != snapshot_id:
            raise ValueError
    except ValueError:
        raise StateError() from None
    server, identifier, credential = (
        state["server"],
        state["collectorId"],
        state["credential"],
    )
    if (
        not isinstance(server, str)
        or not isinstance(identifier, str)
        or not isinstance(credential, str)
    ):
        raise StateError()
    try:
        ack = request(
            server,
            f"/api/v1/collectors/{identifier}/inventory",
            body,
            credential=credential,
            allow_loopback_http=state["allowLoopbackHttp"] is True,
        )
    except ClientError as exc:
        if exc.code == "COLLECTOR_INVENTORY_TIME_INVALID":
            # Server checks exact duplicates before age, so a rejected old
            # pending sample is safe to compact for the next collection cycle.
            state.pop("pendingInventory", None)
            save_state(path, state)
        raise
    expected = "sha256:" + hashlib.sha256(canonical(body)).hexdigest()
    workloads, images = body.get("workloads"), body.get("images")
    if not isinstance(workloads, list) or not isinstance(images, list):
        raise StateError()
    event_count = ack.get("eventCount")
    if (
        ack.get("schemaVersion") != "collector-inventory-ack-v1"
        or ack.get("collectorId") != identifier
        or ack.get("snapshotId") != snapshot_id
        or ack.get("credentialGeneration") != state["credentialGeneration"]
        or type(ack.get("sequence")) is not int
        or ack.get("sequence") != body["sequence"]
        or ack.get("manifestDigest") != expected
        or type(ack.get("applied")) is not bool
        or ack.get("applied") != body["complete"]
        or type(ack.get("workloadCount")) is not int
        or ack.get("workloadCount") != len(workloads)
        or type(ack.get("imageCount")) is not int
        or ack.get("imageCount") != len(images)
        or type(event_count) is not int
        or not 0 <= event_count <= 3072
        or not isinstance(ack.get("receivedAt"), str)
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    received_at = ack["receivedAt"]
    try:
        if (
            not isinstance(received_at, str)
            or datetime.fromisoformat(received_at).tzinfo is None
        ):
            raise ValueError
    except ValueError, TypeError:
        raise ClientError("COLLECTOR_RESPONSE_INVALID") from None
    state.pop("pendingInventory", None)
    save_state(path, state)
    return InventoryReceipt(
        "complete" if body["complete"] is True else "partial",
        snapshot_id,
        expected,
    )
