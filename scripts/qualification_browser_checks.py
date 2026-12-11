"""Consume actual Node assertion observations, never qualification authority."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from contextlib import nullcontext
from itertools import count
from pathlib import Path
from typing import Any

import qualification_step_receipts as receipts
import qualification_v2_wire as wire
from qualification_context import context_to_wire, require_native_context

STEPS = frozenset({"browser", "oidc", "demo", "dogfood-release"})
MAX_CHECK_BYTES = 16 * 1024 * 1024
NATIVE_BROWSER_CACHE = "/opt/vulnweave-browsers"
_CHECK_SEQUENCE = count(1)


def observed_check(name: str) -> None:
    receipts.record_check(f"{name}:{next(_CHECK_SEQUENCE)}")


def retain_native_binary_evidence(
    source: Path, relative: str, *, maximum: int, required_magic: bytes = b""
) -> None:
    if os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") in {
        None,
        "itworx.native-source-qualification/v1",
    }:
        return
    context = require_native_context()
    if type(maximum) is not int or not 0 < maximum <= receipts.MAX_FILE_BYTES:
        raise receipts.StepReceiptError()
    for parent in source.parents:
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise receipts.StepReceiptError()
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 < before.st_size <= maximum
        ):
            raise receipts.StepReceiptError()
        output = receipts._open_output(
            relative,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(output, "wb") as target:
            total = 0
            digest = hashlib.sha256()
            while chunk := stream.read(65536):
                if total == 0 and not chunk.startswith(required_magic):
                    raise receipts.StepReceiptError()
                total += len(chunk)
                if total > maximum:
                    raise receipts.StepReceiptError()
                target.write(chunk)
                digest.update(chunk)
            target.flush()
            os.fsync(target.fileno())
        if total != before.st_size or receipts._identity(before) != receipts._identity(
            os.fstat(stream.fileno())
        ):
            raise receipts.StepReceiptError()
    receipts.add_file(
        relative,
        expected_descriptor={
            "path": relative,
            "sha256": digest.hexdigest(),
            "sizeBytes": total,
        },
    )
    if context_to_wire(require_native_context()) != context_to_wire(context):
        raise receipts.StepReceiptError()


def native_step(step: str) -> receipts.StepRecorder | nullcontext[None]:
    provider = os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
    if provider is None or provider == "itworx.native-source-qualification/v1":
        return nullcontext()
    return receipts.StepRecorder(step)


def native_browser_environment(environment: Mapping[str, str]) -> dict[str, str]:
    result = dict(environment)
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        context = require_native_context()
        if context.schema_version == wire.PROVIDER:
            if "GITEA_ACTIONS" in result:
                raise receipts.StepReceiptError()
            if (
                result.get("PLAYWRIGHT_BROWSERS_PATH", NATIVE_BROWSER_CACHE)
                != NATIVE_BROWSER_CACHE
            ):
                raise receipts.StepReceiptError()
            result["REPOCHECK_QUALIFICATION_PROVIDER"] = wire.PROVIDER
            result["PLAYWRIGHT_BROWSERS_PATH"] = NATIVE_BROWSER_CACHE
    return result


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in items:
        if name in result:
            raise receipts.StepReceiptError()
        result[name] = value
    return result


def validate_browser_checks(
    value: Any, *, step: str, context: Mapping[str, object]
) -> tuple[int, int, int]:
    keys = {
        "schemaVersion",
        "step",
        "qualificationId",
        "sourceRevision",
        "sourceTree",
        "contextSha256",
        "passed",
        "failed",
        "skipped",
        "checks",
    }
    if (
        step not in STEPS
        or type(value) is not dict
        or set(value) != keys
        or value["schemaVersion"] != "vulnweave.native-browser-checks/v2"
        or value["step"] != step
        or any(
            value[key] != context[key]
            for key in ("qualificationId", "sourceRevision", "sourceTree")
        )
        or value["contextSha256"]
        != hashlib.sha256(wire.canonical_json(dict(context))).hexdigest()
        or type(value["checks"]) is not list
        or not 0 < len(value["checks"]) <= 100000
    ):
        raise receipts.StepReceiptError()
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    names: set[str] = set()
    for event in value["checks"]:
        if (
            type(event) is not dict
            or set(event) != {"name", "outcome"}
            or type(event["name"]) is not str
            or len(event["name"]) > 128
            or re.fullmatch(
                r"assert\.[A-Za-z][A-Za-z0-9]*:[1-9][0-9]{0,5}", event["name"]
            )
            is None
            or event["name"] in names
            or type(event["outcome"]) is not str
            or event["outcome"] not in {"passed", "failed"}
        ):
            raise receipts.StepReceiptError()
        names.add(event["name"])
        counts[event["outcome"]] += 1
    if any(
        type(value[key]) is not int or value[key] != count
        for key, count in counts.items()
    ):
        raise receipts.StepReceiptError()
    return counts["passed"], counts["failed"], counts["skipped"]


def read_native_browser_checks(step: str) -> None:
    if os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") in {
        None,
        "itworx.native-source-qualification/v1",
    }:
        return
    context = require_native_context()
    if context.schema_version != wire.PROVIDER or step not in STEPS:
        raise receipts.StepReceiptError()
    relative = step + ".browser-checks.json"
    descriptor = receipts._open_output(
        relative, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    )
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 < before.st_size <= MAX_CHECK_BYTES
        ):
            raise receipts.StepReceiptError()
        raw = stream.read(MAX_CHECK_BYTES + 1)
        if len(raw) != before.st_size or receipts._identity(
            before
        ) != receipts._identity(os.fstat(stream.fileno())):
            raise receipts.StepReceiptError()
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
    except ValueError, TypeError, UnicodeError:
        raise receipts.StepReceiptError() from None
    counts = validate_browser_checks(value, step=step, context=context_to_wire(context))
    receipts.add_file(
        relative,
        expected_descriptor={
            "path": relative,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        },
    )
    receipts.record_counts(*counts)
    if context_to_wire(require_native_context()) != context_to_wire(context):
        raise receipts.StepReceiptError()


_CANVAS_VECTORS = {
    "expectedBox": 4,
    "plannedPoint": 2,
    "currentCanvasBox": 4,
    "currentPickPoint": 2,
    "cameraPosition": 3,
    "cameraTarget": 3,
    "previouslyObservedCameraPosition": 3,
    "previouslyObservedCameraTarget": 3,
    "viewport": 2,
}
_CANVAS_BOOLEANS = {
    "hitCanvas",
    "pickIdMatchesExpected",
    "selectedMatchesExpected",
    "focusMatchesExpected",
}


def validate_canvas_failure(value: Any, *, context: Mapping[str, object]) -> None:
    """Validate bounded nonsecret geometry; it contributes no passing counts."""
    keys = {
        "schemaVersion",
        "step",
        "qualificationId",
        "sourceRevision",
        "sourceTree",
        "contextSha256",
        "phase",
        "snapshotUnavailable",
        "values",
    }
    if (
        type(value) is not dict
        or set(value) != keys
        or value["schemaVersion"] != "vulnweave.native-canvas-failure/v1"
        or value["step"] != "browser"
        or any(
            value[key] != context[key]
            for key in ("qualificationId", "sourceRevision", "sourceTree")
        )
        or value["contextSha256"]
        != hashlib.sha256(wire.canonical_json(dict(context))).hexdigest()
        or type(value["phase"]) is not str
        or value["phase"] not in {"click", "selection-wait"}
        or type(value["snapshotUnavailable"]) is not bool
    ):
        raise receipts.StepReceiptError()
    data = value["values"]
    if value["snapshotUnavailable"]:
        if data is not None:
            raise receipts.StepReceiptError()
        return
    if type(data) is not dict or set(data) != set(
        _CANVAS_VECTORS
    ) | _CANVAS_BOOLEANS | {"selectedCount"}:
        raise receipts.StepReceiptError()
    for key, length in _CANVAS_VECTORS.items():
        item = data[key]
        if item is not None and (
            type(item) is not list
            or len(item) != length
            or any(
                number is not None
                and (
                    type(number) not in {int, float}
                    or not math.isfinite(number)
                    or abs(number) > 1e9
                )
                for number in item
            )
        ):
            raise receipts.StepReceiptError()
    if any(
        data[key] is not None and type(data[key]) is not bool
        for key in _CANVAS_BOOLEANS
    ):
        raise receipts.StepReceiptError()
    count_value = data["selectedCount"]
    if count_value is not None and (
        type(count_value) is not int or not 0 <= count_value <= 100000
    ):
        raise receipts.StepReceiptError()


def _validate_canvas_failure_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != 10001
        or info.st_nlink != 1
        or not 0 < info.st_size <= 8192
    ):
        raise receipts.StepReceiptError()


def read_native_canvas_failure() -> None:
    """Register an optional failure-only Node file while StepRecorder is active."""
    if os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") in {
        None,
        "itworx.native-source-qualification/v1",
    }:
        return
    if os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") != wire.PROVIDER:
        raise receipts.StepReceiptError()
    receipts._directory()
    context = require_native_context()
    if context.schema_version != wire.PROVIDER:
        raise receipts.StepReceiptError()
    relative = "browser.canvas-failure.json"
    try:
        fd = receipts._open_output(
            relative,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        _validate_canvas_failure_file(before)
        raw = stream.read(8193)
        if (
            len(raw) > 8192
            or len(raw) != before.st_size
            or receipts._identity(before)
            != receipts._identity(os.fstat(stream.fileno()))
        ):
            raise receipts.StepReceiptError()
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
    except ValueError, TypeError, UnicodeError:
        raise receipts.StepReceiptError() from None
    validate_canvas_failure(value, context=context_to_wire(context))
    receipts.add_file(
        relative,
        expected_descriptor={
            "path": relative,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        },
    )
    if context_to_wire(require_native_context()) != context_to_wire(context):
        raise receipts.StepReceiptError()
