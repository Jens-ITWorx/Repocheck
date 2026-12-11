"""Canonical captured identities and projection-only differences, never re-evaluation."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from .capture_schemas import MAX_BYTES, EntityRef, Projection


class CaptureError(Exception):
    def __init__(self, status_code: int, code: str):
        self.status_code, self.code = status_code, code
        super().__init__(code)


def canonical(value) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def instant(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def bounded(value):
    if len(canonical(value)) > MAX_BYTES:
        raise CaptureError(409, "NEXUS_CAPTURE_BUDGET_EXCEEDED")
    return value


def key(ref):
    value = EntityRef.model_validate(ref)
    return value.type + ":" + value.id


def projection(entities, relations):
    by_id: dict[str, Any] = {}
    for entity in entities:
        identifier = key(entity["ref"])
        if identifier in by_id and by_id[identifier] != entity:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
        by_id[identifier] = entity
    edges = {}
    for relation in relations:
        source, target = key(relation["source"]), key(relation["target"])
        if source not in by_id or target not in by_id:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
        edges[(source, target, relation["kind"])] = relation
    if len(by_id) > 2000 or len(edges) > 5000:
        raise CaptureError(409, "NEXUS_CAPTURE_BUDGET_EXCEEDED")
    return Projection.model_validate(
        {
            "entities": [by_id[k] for k in sorted(by_id)],
            "relations": [edges[k] for k in sorted(edges)],
        }
    ).model_dump(mode="json")


def diff(baseline, target):
    if any(
        baseline[k] != target[k]
        for k in ("organisationId", "scopeDigest", "sceneType", "projectionVersion")
    ):
        raise CaptureError(409, "NEXUS_CAPTURE_SCOPE_MISMATCH")
    a = {key(e["ref"]): e for e in baseline["projection"]["entities"]}
    b = {key(e["ref"]): e for e in target["projection"]["entities"]}

    def edges(manifest):
        return {
            (key(e["source"]), key(e["target"]), e["kind"]): e
            for e in manifest["projection"]["relations"]
        }

    ae, be = edges(baseline), edges(target)
    absence = baseline["coverage"]["complete"] and target["coverage"]["complete"]
    changes, risks = [], []
    for identifier in sorted(set(a) & set(b)):
        before, after = a[identifier], b[identifier]
        changed = [
            field
            for field in ("label", "state", "riskBand", "risk")
            if before[field] != after[field]
        ]
        if changed:
            changes.append(
                {
                    "ref": before["ref"],
                    "changedFields": changed,
                    "before": before,
                    "after": after,
                }
            )
        if before["risk"] != after["risk"]:
            old, new = before["risk"], after["risk"]
            reason = (
                "missing_risk"
                if old is None
                or new is None
                or not old["isCurrentAtCapture"]
                or not new["isCurrentAtCapture"]
                else "model_changed"
                if old["modelDefinitionDigest"] != new["modelDefinitionDigest"]
                or old["modelVersion"] != new["modelVersion"]
                else None
            )
            risks.append(
                {
                    "ref": before["ref"],
                    "before": old,
                    "after": new,
                    "comparable": reason is None,
                    "reason": reason,
                }
            )

    def ref(manifest):
        return {
            "captureId": manifest["captureId"],
            "manifestDigest": digest(manifest),
            "capturedAt": manifest["capturedAt"],
        }

    return bounded(
        {
            "schemaVersion": "nexus-capture-diff-v1",
            "organisationId": baseline["organisationId"],
            "scopeDigest": baseline["scopeDigest"],
            "sceneType": baseline["sceneType"],
            "projectionVersion": baseline["projectionVersion"],
            "baseline": ref(baseline),
            "target": ref(target),
            "completeness": {
                "baselineComplete": baseline["coverage"]["complete"],
                "targetComplete": target["coverage"]["complete"],
                "absenceComparable": absence,
            },
            "entitiesAdded": [b[k] for k in sorted(set(b) - set(a))],
            "entitiesAbsent": [a[k] for k in sorted(set(a) - set(b))]
            if absence
            else [],
            "semanticChanges": changes,
            "relationsAdded": [be[k] for k in sorted(set(be) - set(ae))],
            "relationsAbsent": [ae[k] for k in sorted(set(ae) - set(be))]
            if absence
            else [],
            "riskChanges": risks,
            "unknownReasons": [] if absence else ["partial_projection_absence_unknown"],
        }
    )
