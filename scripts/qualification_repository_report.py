"""Read actual full-suite report bytes for native v2 step observations."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any

import qualification_receipts as receipts
import qualification_v2_wire as wire
from qualification_collection import collect_source_inventory
from qualification_context import (
    NativeQualificationContext,
    context_to_wire,
    require_native_context,
)
from qualification_step_receipts import (
    StepReceiptError,
    add_file,
    record_counts,
    write_evidence,
)

FIXED_OUTPUTS = (
    "01-api-tests.json",
    "api-junit.xml",
    "api-pytest.json",
    "02-web-tests.json",
    "web-junit.xml",
    "03-web-typecheck.json",
    "04-web-build.json",
)
_RECEIPT_KEYS = {
    "schemaVersion",
    "context",
    "selector",
    "step",
    "argv",
    "cwd",
    "startedAt",
    "finishedAt",
    "durationMs",
    "exitCode",
    "reportsValid",
    "reports",
}


@dataclass(frozen=True, slots=True)
class RepositoryCounts:
    passed: int
    failed: int
    skipped: int
    descriptors: Mapping[str, Mapping[str, object]]


def _snapshot(expected: NativeQualificationContext) -> dict[str, object]:
    actual = require_native_context()
    if actual != expected or actual.schema_version != wire.PROVIDER:
        raise StepReceiptError()
    return context_to_wire(actual)


def _load(raw: bytes) -> Any:
    def invalid(_value: str) -> None:
        raise StepReceiptError()

    return json.loads(raw, object_pairs_hook=receipts._unique, parse_constant=invalid)


def validate_repository_reports(
    context: NativeQualificationContext,
) -> RepositoryCounts:
    """Recompute counts/hashes; reported labels or reportsValid alone never pass."""
    try:
        expected_context = _snapshot(context)
        api_counts: dict[str, Any] | None = None
        web_counts: dict[str, Any] | None = None
        descriptors: dict[str, Mapping[str, object]] = {}
        for step, (filename, selector, names) in receipts.STEPS.items():
            _snapshot(context)
            receipt_raw = receipts._read(filename)
            descriptors[filename] = MappingProxyType(
                {
                    "path": filename,
                    "sha256": hashlib.sha256(receipt_raw).hexdigest(),
                    "sizeBytes": len(receipt_raw),
                }
            )
            receipt = _load(receipt_raw)
            wire.canonical_json(receipt)
            if (
                type(receipt) is not dict
                or set(receipt) != _RECEIPT_KEYS
                or receipt["schemaVersion"] != "vulnweave.native-substep-receipt/v1"
                or wire.canonical_json(receipt["context"])
                != wire.canonical_json(expected_context)
                or receipt["step"] != step
                or receipt["selector"] != selector
                or type(receipt["exitCode"]) is not int
                or receipt["exitCode"] != 0
                or receipt["reportsValid"] is not True
                or type(receipt["durationMs"]) is not int
                or receipt["durationMs"] < 0
                or type(receipt["argv"]) is not list
                or not receipt["argv"]
                or any(type(value) is not str for value in receipt["argv"])
                or type(receipt["cwd"]) is not str
                or not receipt["cwd"]
                or type(receipt["reports"]) is not list
                or len(receipt["reports"]) != len(names)
            ):
                raise StepReceiptError()
            start = datetime.fromisoformat(receipt["startedAt"])
            finish = datetime.fromisoformat(receipt["finishedAt"])
            if (
                start.utcoffset() != timedelta(0)
                or finish.utcoffset() != timedelta(0)
                or start > finish
            ):
                raise StepReceiptError()
            recomputed = []
            for name, report in zip(names, receipt["reports"], strict=True):
                raw = receipts._read(name)
                descriptors[name] = MappingProxyType(
                    {
                        "path": name,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "sizeBytes": len(raw),
                    }
                )
                counts: dict[str, Any] = {}
                if name.endswith(".xml"):
                    counts.update(receipts._junit(raw))
                    if step == "web-tests":
                        counts["node"] = receipts._node_counts(raw)
                else:
                    counts.update(receipts._pytest(raw, 0))
                if wire.canonical_json(report) != wire.canonical_json(
                    {
                        "file": name,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "counts": counts,
                    }
                ):
                    raise StepReceiptError()
                recomputed.append(counts)
            if step == "api-tests":
                junit, metrics = recomputed
                if (
                    junit["tests"] <= 0
                    or any(junit[key] != 0 for key in ("failures", "errors", "skipped"))
                    or any(
                        metrics[key] != 0
                        for key in (
                            "failures",
                            "errors",
                            "skipped",
                            "deselected",
                            "xfailed",
                            "xpassed",
                            "collectionErrors",
                            "collectionSkipped",
                        )
                    )
                    or not metrics["collected"]
                    == metrics["selected"]
                    == metrics["started"]
                    == metrics["passed"]
                    == junit["tests"]
                ):
                    raise StepReceiptError()
                api_counts = metrics
            elif step == "web-tests":
                junit = recomputed[0]
                node = junit["node"]
                if (
                    junit["tests"] <= 0
                    or any(junit[key] != 0 for key in ("failures", "errors", "skipped"))
                    or not node["tests"] == node["pass"] == junit["tests"]
                    or any(
                        node[key] != 0
                        for key in ("fail", "cancelled", "skipped", "todo")
                    )
                ):
                    raise StepReceiptError()
                web_counts = node
            _snapshot(context)
        if (
            api_counts is None
            or web_counts is None
            or set(descriptors) != set(FIXED_OUTPUTS)
        ):
            raise StepReceiptError()
        return RepositoryCounts(
            api_counts["passed"] + web_counts["pass"],
            api_counts["failures"] + api_counts["errors"] + web_counts["fail"],
            api_counts["skipped"] + web_counts["skipped"],
            MappingProxyType(descriptors),
        )
    except Exception:
        raise StepReceiptError() from None


def record_repository_validation(context: NativeQualificationContext) -> str:
    """Bind true report counts and the separate source-suite inventory bytes."""
    counts = validate_repository_reports(context)
    for relative in FIXED_OUTPUTS:
        add_file(relative, expected_descriptor=counts.descriptors[relative])
    record_counts(counts.passed, counts.failed, counts.skipped)
    inventory = collect_source_inventory()
    if (
        inventory.payload["sourceRevision"] != context.source_revision
        or inventory.payload["sourceTree"] != context.source_tree
    ):
        raise StepReceiptError()
    _snapshot(context)
    write_evidence("repository-full.source-inventory.json", inventory.payload)
    _snapshot(context)
    return inventory.sha256
