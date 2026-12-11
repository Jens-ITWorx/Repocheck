"""Unsigned native v2 observations of actual step effects; never authority."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Mapping
from contextlib import suppress
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal

import qualification_v2_wire as wire
from qualification_context import context_to_wire, require_native_context

OUTPUT = Path("/run/itworx/qualification/output")
DOMAIN = b"vulnweave-native-step-artifacts/v2\0"
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_CONTROL_BYTES = 1024 * 1024
MAX_FILES = 2000
MAX_COUNT = 10**9
STEPS = frozenset(step for step, _ in wire.COMMANDS)
_CURRENT: ContextVar[StepRecorder | None] = ContextVar(
    "native_step_recorder", default=None
)


class StepReceiptError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Native step receipt is invalid or unavailable.")


def _utc() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_uid,
        info.st_gid,
        info.st_size,
        info.st_mtime_ns,
        # Native qualification is POSIX-only. Windows local probes expose
        # differing ctime semantics between fstat and lstat on newly made files.
        info.st_ctime_ns if os.name == "posix" else 0,
    )


def _directory() -> None:
    for path in (OUTPUT, *OUTPUT.parents):
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise StepReceiptError()
    info = OUTPUT.stat()
    if (
        os.name != "posix"
        or getattr(os, "getuid", lambda: -1)() != 10001
        or info.st_uid != 10001
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise StepReceiptError()


def _relative(value: str) -> Path:
    if (
        type(value) is not str
        or not 0 < len(value) <= 1024
        or re.fullmatch(r"[A-Za-z0-9_./-]+", value) is None
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise StepReceiptError()
    target = OUTPUT.joinpath(*value.split("/"))
    for parent in (target.parent, *target.parent.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise StepReceiptError()
        if parent == OUTPUT:
            break
    return target


def _existing() -> set[str]:
    result: set[str] = set()
    pending = [(OUTPUT, 0)]
    seen = 0
    while pending:
        directory, depth = pending.pop()
        if depth > 16:
            raise StepReceiptError()
        for child in directory.iterdir():
            seen += 1
            if seen > MAX_FILES:
                raise StepReceiptError()
            info = child.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.append((child, depth + 1))
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                result.add(child.relative_to(OUTPUT).as_posix())
            else:
                raise StepReceiptError()
    return result


def _open_output(relative: str, flags: int, mode: int = 0o600) -> int:
    path = _relative(relative)
    if os.name != "posix":
        # Native production is Linux-only; this branch supports local file tests.
        return os.open(path, flags, mode)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if not nofollow or not directory:
        raise StepReceiptError()
    directory_flags = os.O_RDONLY | directory | nofollow
    descriptor = os.open(OUTPUT, directory_flags)
    try:
        parts = relative.split("/")
        for part in parts[:-1]:
            child = os.open(part, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return os.open(parts[-1], flags | nofollow, mode, dir_fd=descriptor)
    finally:
        os.close(descriptor)


def _descriptor(relative: str) -> dict[str, Any]:
    path = _relative(relative)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise StepReceiptError()
    fd = _open_output(
        relative,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 <= before.st_size <= MAX_FILE_BYTES
        ):
            raise StepReceiptError()
        digest = hashlib.sha256()
        size = 0
        while chunk := stream.read(65536):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise StepReceiptError()
            digest.update(chunk)
        if (
            size != before.st_size
            or _identity(before) != _identity(os.fstat(stream.fileno()))
            or _identity(before) != _identity(path.lstat())
        ):
            raise StepReceiptError()
    return {"path": relative, "sha256": digest.hexdigest(), "sizeBytes": size}


def _write(relative: str, payload: dict[str, Any]) -> None:
    encoded = wire.canonical_json(payload)
    if len(encoded) > MAX_CONTROL_BYTES:
        raise StepReceiptError()
    fd = _open_output(
        relative,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(fd, "wb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StepReceiptError()
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())


class StepRecorder:
    """Call checks only after real assertions; counts never imply execution auth.

    record_counts is additive and accepts only actual observed nonnegative
    bounded counters. Required failures/skips or zero passes prevent clean exit.
    """

    def __init__(self, step: str) -> None:
        if type(step) is not str or step not in STEPS:
            raise StepReceiptError()
        self.step = step
        self.passed = self.failed = self.skipped = 0
        self._checks: set[str] = set()
        self._check_events: list[dict[str, str]] = []
        self._counted_batches: list[dict[str, int]] = []
        self._files: dict[str, dict[str, Any]] = {}
        self._entered = False
        self._finished = False
        self._context: dict[str, Any] = {}
        self._stale: set[str] = set()
        self._started = ""
        self._token: Token[StepRecorder | None] | None = None

    def _verify(self) -> None:
        _directory()
        actual = context_to_wire(require_native_context())
        wire.validate_context(actual)
        if actual != self._context:
            raise StepReceiptError()
        for relative in self._reserved():
            if os.path.lexists(OUTPUT / relative):
                raise StepReceiptError()

    def _reserved(self) -> set[str]:
        return {
            self.step + suffix
            for suffix in (".json", ".artifacts.json", ".checks.json")
        }

    def __enter__(self) -> StepRecorder:
        try:
            if self._entered or self._finished or _CURRENT.get() is not None:
                raise StepReceiptError()
            _directory()
            context = context_to_wire(require_native_context())
            wire.validate_context(context)
            self._context = context
            self._verify()
            self._stale = _existing()
            self._started = _utc()
            self._entered = True
            self._token = _CURRENT.set(self)
            return self
        except Exception:
            raise StepReceiptError() from None

    def _active(self) -> None:
        if not self._entered or self._finished:
            raise StepReceiptError()

    def record_check(self, name: str) -> None:
        self._active()
        if type(name) is not str or not name or len(name) > 128 or name in self._checks:
            raise StepReceiptError()
        if self.passed >= MAX_COUNT or len(self._check_events) >= MAX_FILES:
            raise StepReceiptError()
        self._checks.add(name)
        self._check_events.append({"name": name, "outcome": "passed"})
        self.passed += 1

    def record_counts(self, passed: int, failed: int, skipped: int) -> None:
        self._active()
        values = (passed, failed, skipped)
        if any(
            type(value) is not int or not 0 <= value <= MAX_COUNT for value in values
        ):
            raise StepReceiptError()
        totals = (self.passed + passed, self.failed + failed, self.skipped + skipped)
        if any(
            type(value) is not int or not 0 <= value <= MAX_COUNT
            for value in (*values, *totals)
        ):
            raise StepReceiptError()
        if len(self._counted_batches) >= MAX_FILES:
            raise StepReceiptError()
        self.passed, self.failed, self.skipped = totals
        self._counted_batches.append(
            {"passed": passed, "failed": failed, "skipped": skipped}
        )

    def add_file(
        self, relative: str, *, expected_descriptor: Mapping[str, object] | None = None
    ) -> None:
        self._active()
        if (
            relative in self._stale
            or relative in self._files
            or relative in self._reserved()
            or len(self._files) >= MAX_FILES
        ):
            raise StepReceiptError()
        try:
            self._verify()
            actual = _descriptor(relative)
            if expected_descriptor is not None:
                expected = dict(expected_descriptor)
                if (
                    set(expected) != {"path", "sha256", "sizeBytes"}
                    or expected["path"] != relative
                    or type(expected["sha256"]) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", str(expected["sha256"])) is None
                    or type(expected["sizeBytes"]) is not int
                    or not 0 <= expected["sizeBytes"] <= MAX_FILE_BYTES
                    or wire.canonical_json(actual) != wire.canonical_json(expected)
                ):
                    raise StepReceiptError()
            self._files[relative] = actual
        except Exception:
            raise StepReceiptError() from None

    def write_evidence(self, relative: str, payload: dict[str, Any]) -> None:
        """Write caller-observed nonsecret JSON privately, then bind actual bytes."""
        self._active()
        if (
            relative in self._reserved()
            or relative in self._stale
            or relative in self._files
        ):
            raise StepReceiptError()
        try:
            self._verify()
            encoded = wire.canonical_json(payload)
            _write(relative, payload)
            self.add_file(relative)
            descriptor = self._files[relative]
            if (
                descriptor["sizeBytes"] != len(encoded)
                or descriptor["sha256"] != hashlib.sha256(encoded).hexdigest()
            ):
                raise StepReceiptError()
        except Exception:
            raise StepReceiptError() from None

    def finish(self) -> None:
        self._active()
        try:
            self._verify()
            for relative, descriptor in self._files.items():
                if _descriptor(relative) != descriptor:
                    raise StepReceiptError()
            context_hash = hashlib.sha256(
                wire.canonical_json(self._context)
            ).hexdigest()
            common = {
                "step": self.step,
                "sourceRevision": self._context["sourceRevision"],
                "sourceTree": self._context["sourceTree"],
                "contextSha256": context_hash,
            }
            checks = {
                "schemaVersion": "vulnweave.native-checks/v2",
                **common,
                "artifactBundleSha256": self._context["artifactBundleSha256"],
                "passed": self.passed,
                "failed": self.failed,
                "skipped": self.skipped,
                "checks": list(self._check_events),
                "countedBatches": list(self._counted_batches),
            }
            checks_name = self.step + ".checks.json"
            checks_bytes = wire.canonical_json(checks)
            _write(checks_name, checks)
            descriptor = _descriptor(checks_name)
            if (
                descriptor["sizeBytes"] != len(checks_bytes)
                or descriptor["sha256"] != hashlib.sha256(checks_bytes).hexdigest()
            ):
                raise StepReceiptError()
            self._files[checks_name] = descriptor
            sidecar = {
                **common,
                "files": [self._files[key] for key in sorted(self._files)],
            }
            sidecar_hash = hashlib.sha256(
                DOMAIN + wire.canonical_json(sidecar)
            ).hexdigest()
            finished = _utc()
            if finished < self._started:
                raise StepReceiptError()
            report = {
                **common,
                "startedAt": self._started,
                "finishedAt": finished,
                "passed": self.passed,
                "failed": self.failed,
                "skipped": self.skipped,
                "artifactsSha256": sidecar_hash,
            }
            _write(self.step + ".artifacts.json", sidecar)
            # Verify the source and context again between sidecar and final report.
            if context_to_wire(require_native_context()) != self._context:
                raise StepReceiptError()
            _write(self.step + ".json", report)
            for relative, descriptor in self._files.items():
                if _descriptor(relative) != descriptor:
                    raise StepReceiptError()
            if context_to_wire(require_native_context()) != self._context:
                raise StepReceiptError()
            self._finished = True
            if self.passed == 0 or self.failed or self.skipped:
                raise StepReceiptError()
        except Exception:
            self._finished = True
            raise StepReceiptError() from None

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        try:
            if kind is not None:
                with suppress(Exception):
                    self.record_counts(0, 1, 0)
                    self.finish()
                return False
            self.finish()
            return False
        finally:
            if self._token is not None:
                _CURRENT.reset(self._token)
                self._token = None


def _current() -> StepRecorder | None:
    recorder = _CURRENT.get()
    if recorder is None and "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        if (
            os.environ["REPOCHECK_QUALIFICATION_PROVIDER"]
            != "itworx.native-source-qualification/v1"
        ):
            raise StepReceiptError()
    return recorder


def record_check(name: str) -> None:
    recorder = _current()
    if recorder is not None:
        recorder.record_check(name)


def record_counts(passed: int, failed: int, skipped: int) -> None:
    recorder = _current()
    if recorder is not None:
        recorder.record_counts(passed, failed, skipped)


def add_file(
    relative: str, *, expected_descriptor: Mapping[str, object] | None = None
) -> None:
    recorder = _current()
    if recorder is not None:
        recorder.add_file(relative, expected_descriptor=expected_descriptor)


def write_evidence(relative: str, payload: dict[str, Any]) -> None:
    recorder = _current()
    if recorder is not None:
        recorder.write_evidence(relative, payload)
