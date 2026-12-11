"""Unsigned observations of actual native full substeps; never admission authority."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from qualification_context import NativeQualificationContext, context_to_wire

OUTPUT = Path("/run/itworx/qualification/output")
MAX_REPORT = 16 * 1024 * 1024
STEPS = {
    "api-tests": ("01-api-tests.json", "api", ("api-junit.xml", "api-pytest.json")),
    "web-tests": ("02-web-tests.json", "web", ("web-junit.xml",)),
    "web-typecheck": ("03-web-typecheck.json", "web", ()),
    "web-build": ("04-web-build.json", "web", ()),
}


class ReceiptError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Native substep receipt is invalid or unavailable.")


def _utc() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _private_directory() -> None:
    for path in (OUTPUT, *OUTPUT.parents):
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ReceiptError()
    info = OUTPUT.stat()
    if (
        os.name != "posix"
        or getattr(os, "getuid", lambda: -1)() != 10001
        or info.st_uid != 10001
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ReceiptError()


def _read(name: str) -> bytes:
    if not stat.S_ISREG((OUTPUT / name).lstat().st_mode):
        raise ReceiptError()
    fd = os.open(
        OUTPUT / name,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_REPORT:
            raise ReceiptError()
        data = stream.read(MAX_REPORT + 1)
        after = os.fstat(stream.fileno())
        if len(data) != info.st_size or (
            info.st_size,
            info.st_mtime_ns,
            info.st_ino,
        ) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ReceiptError()
        return data


def _xml(data: bytes) -> ET.Element:
    text = data.decode("utf-8", errors="strict")
    if "\0" in text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ReceiptError()
    # Bounded UTF-8 only, with DTDs/entities rejected before the stdlib parser.
    root = ET.fromstring(text)  # noqa: S314
    if root.tag not in {"testsuite", "testsuites"}:
        raise ReceiptError()
    return root


def _junit(data: bytes) -> dict[str, int]:
    root = _xml(data)
    cases = list(root.iter("testcase"))
    return {
        "tests": len(cases),
        "failures": sum(case.find("failure") is not None for case in cases),
        "errors": sum(case.find("error") is not None for case in cases),
        "skipped": sum(case.find("skipped") is not None for case in cases),
    }


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError()
        result[key] = value
    return result


def _pytest(data: bytes, exit_code: int) -> dict[str, object]:
    result = json.loads(data, object_pairs_hook=_unique)
    counts = {
        "collected",
        "selected",
        "started",
        "passed",
        "failures",
        "errors",
        "skipped",
        "deselected",
        "xfailed",
        "xpassed",
        "collectionErrors",
        "collectionSkipped",
    }
    if (
        not isinstance(result, dict)
        or set(result)
        != counts | {"schemaVersion", "exitCode", "startedAt", "finishedAt"}
        or result["schemaVersion"] != "vulnweave.pytest-counts/v1"
        or type(result["exitCode"]) is not int
        or result["exitCode"] != exit_code
        or any(type(result[key]) is not int or result[key] < 0 for key in counts)
        or any(not isinstance(result[key], str) for key in ("startedAt", "finishedAt"))
        or result["collected"] != result["selected"] + result["deselected"]
    ):
        raise ReceiptError()
    return result


def _node_counts(data: bytes) -> dict[str, int]:
    # Node's built-in JUnit reporter has testcases plus actual runner totals in
    # comments. Keep cancelled/todo distinct instead of treating them as passes.
    result: dict[str, int] = {}
    for key in ("tests", "suites", "pass", "fail", "cancelled", "skipped", "todo"):
        values = re.findall(rb"<!-- " + key.encode() + rb" ([0-9]+) -->", data)
        if len(values) != 1:
            raise ReceiptError()
        result[key] = int(values[0])
    return result


def _context(context: NativeQualificationContext) -> dict[str, object]:
    return context_to_wire(context)


class Recorder:
    def __init__(self, context: NativeQualificationContext) -> None:
        try:
            _private_directory()
            # Refuse stale artifacts, including dangling symlinks. Root owns a
            # new exclusive mount per execution, never a shared results cache.
            if any(OUTPUT.iterdir()):
                raise ReceiptError()
            self.context = _context(context)
        except OSError, ValueError:
            raise ReceiptError() from None

    def run(self, step: str, command: list[str], *, cwd: Path) -> None:
        filename, selector, report_names = STEPS[step]
        try:
            _private_directory()
            for name in (filename, *report_names):
                if os.path.lexists(OUTPUT / name):
                    raise ReceiptError()
            started = _utc()
            monotonic_start = time.monotonic_ns()
            print("+", " ".join(command), flush=True)
            # Fixed internal argv from validate.py; no shell/caller command route.
            result = subprocess.run(command, cwd=cwd, check=False)  # noqa: S603
            finished = _utc()
            duration_ms = (time.monotonic_ns() - monotonic_start) // 1_000_000
            reports: list[dict[str, object]] = []
            valid = True
            try:
                for name in report_names:
                    data = _read(name)
                    counts: dict[str, object] = {}
                    if name.endswith(".xml"):
                        counts.update(_junit(data))
                        if step == "web-tests":
                            counts["node"] = _node_counts(data)
                    else:
                        counts.update(_pytest(data, result.returncode))
                    reports.append(
                        {
                            "file": name,
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "counts": counts,
                        }
                    )
                if result.returncode == 0 and report_names:
                    junit = reports[0]["counts"]
                    if not isinstance(junit, dict):
                        raise ReceiptError()
                    valid = junit["tests"] > 0 and all(
                        junit[key] == 0 for key in ("failures", "errors", "skipped")
                    )
                    if step == "api-tests":
                        metrics = reports[1]["counts"]
                        if not isinstance(metrics, dict):
                            raise ReceiptError()
                        valid = valid and all(
                            metrics[key] == 0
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
                        valid = (
                            valid
                            and metrics["collected"]
                            == metrics["selected"]
                            == metrics["started"]
                            == metrics["passed"]
                            == junit["tests"]
                        )
                    else:
                        node = junit["node"]
                        valid = (
                            valid
                            and node["tests"] == node["pass"] == junit["tests"]
                            and all(
                                node[key] == 0
                                for key in ("fail", "cancelled", "skipped", "todo")
                            )
                        )
            except OSError, ValueError, ET.ParseError, ReceiptError:
                valid = False
            receipt = {
                "schemaVersion": "vulnweave.native-substep-receipt/v1",
                "context": self.context,
                "selector": selector,
                "step": step,
                "argv": command,
                "cwd": str(cwd),
                "startedAt": started,
                "finishedAt": finished,
                "durationMs": duration_ms,
                "exitCode": result.returncode,
                "reportsValid": valid,
                "reports": reports,
            }
            fd = os.open(
                OUTPUT / filename,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(receipt, stream, sort_keys=True, separators=(",", ":"))
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, command)
            if not valid:
                raise ReceiptError()
        except OSError, ValueError:
            raise ReceiptError() from None
