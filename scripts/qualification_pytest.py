"""Actual pytest counts for the explicitly enabled native full invocation.

collected/selected count leaf items before/after deselection; started counts
unique runtest starts. Each test has at most one final category, in precedence:
setup/teardown error, call failure, expected failure, unexpected pass, skip, pass.
Strict XPASS is a failure, matching pytest. errors/skipped also include collector
errors/skips, exposed separately as collectionErrors/collectionSkipped. A skipped
collector does not invent a count of tests that were never collected. Interrupted
tests may have started without a final category. No selection or fixtures change.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

_OUTPUT_PATH = Path("/run/itworx/qualification/output/api-pytest.json")
_MAX_RECEIPT = 4096
_RECEIPT_ERROR = "Native pytest receipt could not be written."
_RUN_ERROR = "Native pytest run failed."


def _timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _write_receipt(payload: dict[str, object]) -> None:
    encoded = (
        json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")
    if len(encoded) > _MAX_RECEIPT:
        raise ValueError(_RECEIPT_ERROR)
    descriptor = os.open(
        _OUTPUT_PATH,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0),
        0o600,
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(_RECEIPT_ERROR)
        view = memoryview(encoded)
        while view:
            size = os.write(descriptor, view)
            if size <= 0:
                raise ValueError(_RECEIPT_ERROR)
            view = view[size:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@dataclass
class _Outcome:
    error: bool = False
    failure: bool = False
    xfailed: bool = False
    xpassed: bool = False
    skipped: bool = False
    passed: bool = False

    def category(self) -> str | None:
        for name in ("error", "failure", "xfailed", "xpassed", "skipped", "passed"):
            if getattr(self, name):
                return {"error": "errors", "failure": "failures"}.get(name, name)
        return None


class _Counts:
    def __init__(self) -> None:
        self.started_at = _timestamp()
        self.selected = 0
        self.deselected: set[str] = set()
        self.started: set[str] = set()
        self.outcomes: dict[str, _Outcome] = {}
        self.collection_errors: set[str] = set()
        self.collection_skipped: set[str] = set()

    def pytest_deselected(self, items: list[pytest.Item]) -> None:
        self.deselected.update(item.nodeid for item in items)

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.selected = len(session.items)

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.failed:
            self.collection_errors.add(report.nodeid)
        elif report.skipped:
            self.collection_skipped.add(report.nodeid)

    def pytest_runtest_logstart(self, nodeid: str, location: object) -> None:
        self.started.add(nodeid)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        outcome = self.outcomes.setdefault(report.nodeid, _Outcome())
        expected = hasattr(report, "wasxfail")
        if report.failed:
            if report.when == "call":
                outcome.failure = True
            else:
                outcome.error = True
        elif report.skipped:
            if expected:
                outcome.xfailed = True
            else:
                outcome.skipped = True
        elif report.when == "call" and report.passed:
            if expected:
                outcome.xpassed = True
            else:
                outcome.passed = True

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        counts = {
            name: 0
            for name in (
                "passed",
                "failures",
                "errors",
                "skipped",
                "xfailed",
                "xpassed",
            )
        }
        for nodeid in self.started:
            outcome = self.outcomes.get(nodeid)
            category = outcome.category() if outcome else None
            if category is not None:
                counts[category] += 1
        counts["errors"] += len(self.collection_errors)
        counts["skipped"] += len(self.collection_skipped)
        payload: dict[str, object] = {
            "schemaVersion": "vulnweave.pytest-counts/v1",
            "collected": self.selected + len(self.deselected),
            "selected": self.selected,
            "started": len(self.started),
            **counts,
            "deselected": len(self.deselected),
            "collectionErrors": len(self.collection_errors),
            "collectionSkipped": len(self.collection_skipped),
            "exitCode": int(exitstatus),
            "startedAt": self.started_at,
            "finishedAt": _timestamp(),
        }
        message = _RUN_ERROR if exitstatus else None
        try:
            _write_receipt(payload)
        except Exception:
            session.exitstatus = pytest.ExitCode.INTERNAL_ERROR
            message = _RECEIPT_ERROR
        if message is not None:
            reporter = session.config.pluginmanager.get_plugin("terminalreporter")
            if reporter is not None:
                reporter.write_line(message, red=True)


def pytest_configure(config: pytest.Config) -> None:
    config.pluginmanager.register(_Counts(), "vulnweave-native-pytest-counts")
