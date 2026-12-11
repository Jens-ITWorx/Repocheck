"""Managed-only preparation and execution of the pinned Slice 11 Trivy scan."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Literal, TypeGuard
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "deploy" / "scanners" / "trivy.json"

TRIVY_VERSION = "0.75.0"
TRIVY_SOURCE_COMMIT = "591e9799316a602e703f0b484f6c6d7b234ec8f3"
TRIVY_ARCHIVE_NAME = "trivy_0.75.0_Linux-64bit.tar.gz"
TRIVY_ARCHIVE_SIZE = 51_704_231
TRIVY_ARCHIVE_SHA256 = (
    "c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
)
TRIVY_ARCHIVE_URL = (
    "https://github.com/aquasecurity/trivy/releases/download/v0.75.0/"
    "trivy_0.75.0_Linux-64bit.tar.gz"
)
CHECKSUMS_NAME = "trivy_0.75.0_checksums.txt"
CHECKSUMS_SIZE = 2_121
CHECKSUMS_SHA256 = "43a87485d39b60dae55cb1a14725dddd612040c0b1ec4caa88948c07d6c06219"
CHECKSUMS_URL = (
    "https://github.com/aquasecurity/trivy/releases/download/v0.75.0/"
    "trivy_0.75.0_checksums.txt"
)
DOWNLOAD_HOSTS = ("github.com", "release-assets.githubusercontent.com")
ENABLED_SCANNERS = ("vuln", "misconfig", "secret", "license")
ENABLED_ANALYZERS = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "license_package",
    "license_file",
)
MISCONFIGURATION_SCANNERS = (
    "ansible",
    "azure-arm",
    "cloudformation",
    "dockerfile",
    "helm",
    "kubernetes",
    "terraform",
    "terraformplan-json",
    "terraformplan-snapshot",
)
_RFC3339_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\Z")
_REVISION = re.compile(r"[0-9a-f]{40}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256_PREFIXED = re.compile(r"sha256:[0-9a-f]{64}\Z")
_COMPOSE_PROJECT = re.compile(r"vwevidence-[1-9][0-9]*-[1-9][0-9]*\Z")
_MAX_CONFIG_BYTES = 32 * 1024
_MAX_TAR_MEMBERS = 100_000
_MAX_GIT_TREE_OUTPUT_BYTES = 64 * 1024 * 1024
_MAX_SOURCE_PATH_BYTES = 4_096
_SOURCE_REF_PREFIX = "refs/heads/"
_FILTERS: dict[str, object] = {
    "includePaths": [],
    "excludePaths": [],
    "excludedRuleIds": [],
    "excludedPackageIds": [],
    "severityAllowlist": None,
    "ignoreUnfixed": False,
    "ignorePolicyDigest": None,
}


class ScannerError(RuntimeError):
    """A safe, fixed-message scanner boundary error."""

    _MESSAGES = {
        "MANAGED_CONTEXT_REQUIRED": (
            "Dogfood scanner requires the isolated managed FULL CI context."
        ),
        "INVALID_INPUT": "Dogfood scanner input is invalid.",
        "INVALID_CONFIGURATION": "Dogfood scanner configuration is invalid.",
        "DOWNLOAD_FAILED": "Pinned Trivy assets could not be verified.",
        "ARCHIVE_INVALID": "A scanner or source archive is invalid.",
        "PROCESS_FAILED": "A bounded scanner preparation or scan failed.",
        "DATABASE_INVALID": "Trivy database metadata could not be verified.",
        "REPORT_INVALID": "Trivy did not produce a bounded regular report file.",
        "CLEANUP_FAILED": "Private scanner workspace cleanup failed.",
    }

    def __init__(self, code: str) -> None:
        self.code = code if code in self._MESSAGES else "INVALID_INPUT"
        super().__init__(self._MESSAGES[self.code])


class ScannerPreflightError(ScannerError):
    """The side-effect boundary did not match managed FULL CI."""

    def __init__(self) -> None:
        super().__init__("MANAGED_CONTEXT_REQUIRED")


class ScannerInputError(ScannerError):
    """Untrusted input or local scanner evidence was malformed."""

    def __init__(self) -> None:
        super().__init__("INVALID_INPUT")


class ScannerConfigurationError(ScannerError):
    """The checked-in scanner configuration did not match its contract."""

    def __init__(self) -> None:
        super().__init__("INVALID_CONFIGURATION")


class ScannerDownloadError(ScannerError):
    """A pinned download, checksum, or redirect failed safely."""

    def __init__(self) -> None:
        super().__init__("DOWNLOAD_FAILED")


class ScannerArchiveError(ScannerError):
    """A source or scanner archive failed safe extraction checks."""

    def __init__(self) -> None:
        super().__init__("ARCHIVE_INVALID")


class ScannerExecutionError(ScannerError):
    """A scanner process failed, timed out, or exceeded output bounds."""

    def __init__(self) -> None:
        super().__init__("PROCESS_FAILED")


class ScannerDatabaseError(ScannerError):
    """A Trivy database file or metadata record was not verifiable."""

    def __init__(self) -> None:
        super().__init__("DATABASE_INVALID")


class ScannerReportError(ScannerError):
    """The bounded report output was missing or unsafe."""

    def __init__(self) -> None:
        super().__init__("REPORT_INVALID")


@dataclass(frozen=True, slots=True)
class ScannerConfig:
    scanner_version: str
    scanner_source_commit: str
    release_archive_name: str
    release_archive_size: int
    release_archive_sha256: str
    release_archive_url: str
    checksums_name: str
    checksums_size: int
    checksums_sha256: str
    checksums_url: str
    allowed_download_hosts: tuple[str, ...]
    enabled_scanners: tuple[str, ...]
    enabled_analyzers: tuple[str, ...]
    misconfiguration_scanners: tuple[str, ...]
    include_dev_dependencies: bool
    license_full: bool
    external_config_mode: Literal["default_full"]
    filters: dict[str, object]
    vulnerability_repository: str
    java_repository: str
    metadata_maximum_bytes: int
    database_maximum_bytes: int
    download_timeout_seconds: int
    process_timeout_seconds: int
    git_timeout_seconds: int
    maximum_process_output_bytes: int
    maximum_source_archive_bytes: int
    maximum_expanded_archive_bytes: int
    maximum_report_bytes: int
    source_label: Literal["vulnweave"] = "vulnweave"
    subject_type: Literal["repository"] = "repository"
    scope_mode: Literal["whole_subject"] = "whole_subject"


@dataclass(frozen=True, slots=True)
class DatabaseMetadata:
    version: int
    next_update: str
    updated_at: str
    downloaded_at: str
    database_sha256: str
    database_size_bytes: int
    metadata_sha256: str

    def public_value(self) -> dict[str, object]:
        return {
            "version": self.version,
            "nextUpdate": self.next_update,
            "updatedAt": self.updated_at,
            "downloadedAt": self.downloaded_at,
            "databaseSha256": self.database_sha256,
            "databaseSizeBytes": self.database_size_bytes,
            "metadataSha256": self.metadata_sha256,
        }


@dataclass(slots=True)
class PreparedDogfoodScan(AbstractContextManager["PreparedDogfoodScan"]):
    source_revision: str
    source_tree: str
    source_archive_sha256: str
    source_ref: str
    scanner_version: str
    scanner_artifact_digest: str
    enabled_analyzers: tuple[str, ...]
    external_config_digest: str
    external_config_mode: Literal["default_full"]
    public_manifest: dict[str, object]
    _workspace: tempfile.TemporaryDirectory[str] = field(repr=False, compare=False)
    _scanner_binary: Path = field(repr=False, compare=False)
    _source_directory: Path = field(repr=False, compare=False)
    _cache_directory: Path = field(repr=False, compare=False)
    _environment: dict[str, str] = field(repr=False, compare=False)
    _config: ScannerConfig = field(repr=False, compare=False)
    _vulnerability_database: DatabaseMetadata = field(repr=False, compare=False)
    _java_database: DatabaseMetadata = field(repr=False, compare=False)
    _native_binding: tuple[str, str, str] | None = field(
        default=None, repr=False, compare=False
    )
    _scan_started: bool = field(default=False, repr=False, compare=False)
    _closed: bool = field(default=False, repr=False, compare=False)

    def __enter__(self) -> PreparedDogfoodScan:
        if self._closed:
            raise ScannerInputError
        return self

    def __exit__(
        self, exc_type: object, exc: object, traceback: object
    ) -> Literal[False]:
        self.close()
        return False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._workspace.cleanup()
        except OSError:
            raise ScannerError("CLEANUP_FAILED") from None


@dataclass(frozen=True, slots=True)
class DogfoodScanResult:
    source_revision: str
    source_tree: str
    source_archive_sha256: str
    source_ref: str
    scanner_version: str
    scanner_artifact_digest: str
    enabled_analyzers: tuple[str, ...]
    external_config_digest: str
    external_config_mode: Literal["default_full"]
    report_path: Path = field(repr=False, compare=False)
    report_sha256: str
    report_size_bytes: int
    started_at: str
    completed_at: str
    analyzer_outcomes: tuple[tuple[str, str], ...]
    public_manifest: dict[str, object]


@dataclass(frozen=True, slots=True)
class _ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    started_at: str
    completed_at: str
    output_overflow: bool


class _BoundedCapture:
    def __init__(self, maximum_bytes: int) -> None:
        self._maximum_bytes = maximum_bytes
        self._lock = threading.Lock()
        self._total_bytes = 0
        self._stdout = bytearray()
        self._stderr = bytearray()
        self.overflow = threading.Event()

    def drain(self, stream: BinaryIO, destination: bytearray) -> None:
        try:
            while True:
                chunk = stream.read(4_096)
                if not chunk:
                    return
                with self._lock:
                    remaining = self._maximum_bytes - self._total_bytes
                    if remaining > 0:
                        destination.extend(chunk[:remaining])
                        self._total_bytes += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        self.overflow.set()
        except OSError, ValueError:
            return

    def values(self) -> tuple[bytes, bytes]:
        with self._lock:
            return bytes(self._stdout), bytes(self._stderr)


def _strict_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _strict_json(payload: bytes) -> object:
    try:
        return json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_object_pairs,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
    except UnicodeDecodeError, json.JSONDecodeError, ValueError:
        raise ScannerInputError from None


def _exact_keys(value: object, expected: set[str]) -> dict[str, object]:
    if type(value) is not dict or set(value) != expected:
        raise ScannerConfigurationError
    return value


def _fixed_text(value: object, expected: str) -> str:
    if type(value) is not str or value != expected:
        raise ScannerConfigurationError
    return value


def _strict_int(
    value: object,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ScannerConfigurationError
    return value


def _string_list(value: object, expected: tuple[str, ...]) -> tuple[str, ...]:
    if type(value) is not list or tuple(value) != expected:
        raise ScannerConfigurationError
    if any(type(item) is not str for item in value):
        raise ScannerConfigurationError
    return expected


def load_config(path: Path = CONFIG_PATH) -> ScannerConfig:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_CONFIG_BYTES:
            raise ScannerConfigurationError
        raw = _strict_json(path.read_bytes())
    except ScannerError:
        raise
    except OSError:
        raise ScannerConfigurationError from None

    top = _exact_keys(
        raw,
        {
            "schemaVersion",
            "sourceLabel",
            "subjectType",
            "scopeMode",
            "scannerVersion",
            "scannerSourceCommit",
            "releaseArchive",
            "checksumsAsset",
            "allowedDownloadHosts",
            "enabledScanners",
            "enabledAnalyzers",
            "misconfigurationScanners",
            "includeDevDependencies",
            "licenseFull",
            "ignoreFileMode",
            "secretConfigMode",
            "trivyConfigMode",
            "externalConfigMode",
            "filters",
            "database",
            "limits",
        },
    )
    _fixed_text(top["schemaVersion"], "vulnweave-trivy-dogfood-v1")
    _fixed_text(top["sourceLabel"], "vulnweave")
    _fixed_text(top["subjectType"], "repository")
    _fixed_text(top["scopeMode"], "whole_subject")
    _fixed_text(top["scannerVersion"], TRIVY_VERSION)
    _fixed_text(top["scannerSourceCommit"], TRIVY_SOURCE_COMMIT)
    _fixed_text(top["ignoreFileMode"], "disabled")
    _fixed_text(top["secretConfigMode"], "disabled")
    _fixed_text(top["trivyConfigMode"], "disabled")
    external_config_mode = _fixed_text(top["externalConfigMode"], "default_full")

    release = _exact_keys(
        top["releaseArchive"], {"fileName", "sizeBytes", "sha256", "url"}
    )
    _fixed_text(release["fileName"], TRIVY_ARCHIVE_NAME)
    if (
        _strict_int(release["sizeBytes"], minimum=1, maximum=100_000_000)
        != TRIVY_ARCHIVE_SIZE
    ):
        raise ScannerConfigurationError
    _fixed_text(release["sha256"], TRIVY_ARCHIVE_SHA256)
    _fixed_text(release["url"], TRIVY_ARCHIVE_URL)

    checksums = _exact_keys(
        top["checksumsAsset"], {"fileName", "sizeBytes", "sha256", "url"}
    )
    _fixed_text(checksums["fileName"], CHECKSUMS_NAME)
    if _strict_int(checksums["sizeBytes"], minimum=1, maximum=10_000) != CHECKSUMS_SIZE:
        raise ScannerConfigurationError
    _fixed_text(checksums["sha256"], CHECKSUMS_SHA256)
    _fixed_text(checksums["url"], CHECKSUMS_URL)
    allowed_hosts = _string_list(top["allowedDownloadHosts"], DOWNLOAD_HOSTS)
    enabled_scanners = _string_list(top["enabledScanners"], ENABLED_SCANNERS)
    enabled_analyzers = _string_list(top["enabledAnalyzers"], ENABLED_ANALYZERS)
    misconfiguration_scanners = _string_list(
        top["misconfigurationScanners"], MISCONFIGURATION_SCANNERS
    )
    for key in ("includeDevDependencies", "licenseFull"):
        if type(top[key]) is not bool or top[key] is not True:
            raise ScannerConfigurationError

    filters = _exact_keys(top["filters"], set(_FILTERS))
    if filters != _FILTERS:
        raise ScannerConfigurationError

    database = _exact_keys(
        top["database"],
        {
            "vulnerabilityRepository",
            "javaRepository",
            "metadataMaximumBytes",
            "databaseMaximumBytes",
        },
    )
    vulnerability_repository = _fixed_text(
        database["vulnerabilityRepository"], "ghcr.io/aquasecurity/trivy-db:2"
    )
    java_repository = _fixed_text(
        database["javaRepository"], "ghcr.io/aquasecurity/trivy-java-db:1"
    )
    metadata_maximum_bytes = _strict_int(
        database["metadataMaximumBytes"], minimum=1_024, maximum=64 * 1024
    )
    database_maximum_bytes = _strict_int(
        database["databaseMaximumBytes"], minimum=1, maximum=2 * 1024**3
    )

    limits = _exact_keys(
        top["limits"],
        {
            "downloadTimeoutSeconds",
            "processTimeoutSeconds",
            "gitTimeoutSeconds",
            "maximumProcessOutputBytes",
            "maximumSourceArchiveBytes",
            "maximumExpandedArchiveBytes",
            "maximumReportBytes",
        },
    )
    return ScannerConfig(
        scanner_version=TRIVY_VERSION,
        scanner_source_commit=TRIVY_SOURCE_COMMIT,
        release_archive_name=TRIVY_ARCHIVE_NAME,
        release_archive_size=TRIVY_ARCHIVE_SIZE,
        release_archive_sha256=TRIVY_ARCHIVE_SHA256,
        release_archive_url=TRIVY_ARCHIVE_URL,
        checksums_name=CHECKSUMS_NAME,
        checksums_size=CHECKSUMS_SIZE,
        checksums_sha256=CHECKSUMS_SHA256,
        checksums_url=CHECKSUMS_URL,
        allowed_download_hosts=allowed_hosts,
        enabled_scanners=enabled_scanners,
        enabled_analyzers=enabled_analyzers,
        misconfiguration_scanners=misconfiguration_scanners,
        include_dev_dependencies=True,
        license_full=True,
        external_config_mode=external_config_mode,  # type: ignore[arg-type]
        filters=dict(filters),
        vulnerability_repository=vulnerability_repository,
        java_repository=java_repository,
        metadata_maximum_bytes=metadata_maximum_bytes,
        database_maximum_bytes=database_maximum_bytes,
        download_timeout_seconds=_strict_int(
            limits["downloadTimeoutSeconds"], minimum=10, maximum=300
        ),
        process_timeout_seconds=_strict_int(
            limits["processTimeoutSeconds"], minimum=60, maximum=1_800
        ),
        git_timeout_seconds=_strict_int(
            limits["gitTimeoutSeconds"], minimum=5, maximum=120
        ),
        maximum_process_output_bytes=_strict_int(
            limits["maximumProcessOutputBytes"], minimum=1_024, maximum=1_048_576
        ),
        maximum_source_archive_bytes=_strict_int(
            limits["maximumSourceArchiveBytes"],
            minimum=1_024 * 1024,
            maximum=2 * 1024**3,
        ),
        maximum_expanded_archive_bytes=_strict_int(
            limits["maximumExpandedArchiveBytes"],
            minimum=1_024 * 1024,
            maximum=4 * 1024**3,
        ),
        maximum_report_bytes=_strict_int(
            limits["maximumReportBytes"],
            minimum=1_024,
            maximum=100 * 1024 * 1024,
        ),
    )


def require_managed_context(
    *,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> None:
    values = os.environ if env is None else env
    current_platform = sys.platform if platform is None else platform
    if (
        current_platform != "linux"
        or values.get("GITEA_ACTIONS") != "true"
        or values.get("REQUESTED_PROFILE") != "full"
        or values.get("REPOCHECK_TEST_SERVICES") != "1"
        or _COMPOSE_PROJECT.fullmatch(values.get("REPOCHECK_TEST_COMPOSE_PROJECT", ""))
        is None
    ):
        raise ScannerPreflightError


def scanner_environment(
    *,
    work_directory: Path,
    inherited: Mapping[str, str] | None = None,
) -> dict[str, str]:
    del inherited
    return {
        "HOME": str(work_directory / "home"),
        "XDG_CACHE_HOME": str(work_directory / "xdg-cache"),
        "TMPDIR": str(work_directory / "tmp"),
        "TRIVY_CACHE_DIR": str(work_directory / "cache"),
        "PATH": os.defpath,
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "NO_COLOR": "1",
    }


def _source_ref(value: object) -> str:
    if (
        type(value) is not str
        or not value.startswith(_SOURCE_REF_PREFIX)
        or len(value) > 256
        or len(value) <= len(_SOURCE_REF_PREFIX)
        or not value.isascii()
        or any(ord(char) < 0x21 or ord(char) > 0x7E for char in value)
        or any(char in value for char in "~^:?*[\\")
        or ".." in value
        or "@{" in value
        or value.endswith(("/", ".", ".lock"))
        or "//" in value
        or any(
            part.startswith(".") or part.endswith(".lock") for part in value.split("/")
        )
    ):
        raise ScannerInputError
    return value


def _require_revision(value: object) -> str:
    if type(value) is not str or _REVISION.fullmatch(value) is None:
        raise ScannerInputError
    return value


def _now_utc() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _git_environment(work_directory: Path) -> dict[str, str]:
    return {
        "HOME": str(work_directory / "home"),
        "PATH": os.defpath,
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }


def _process_has_exited(
    process: subprocess.Popen[bytes], *, isolated_process_group: bool
) -> bool:
    if not isolated_process_group:
        return process.poll() is not None
    if process.returncode is not None:
        return True
    # WNOWAIT observes completion without reaping the session leader. Keeping
    # its PID reserved lets cleanup safely signal the private process group
    # before wait() releases that PID for reuse.
    waitid = getattr(os, "waitid", None)
    pid_type = getattr(os, "P_PID", None)
    exited_option = getattr(os, "WEXITED", None)
    nohang_option = getattr(os, "WNOHANG", None)
    nowait_option = getattr(os, "WNOWAIT", None)
    if (
        not callable(waitid)
        or not isinstance(pid_type, int)
        or not isinstance(exited_option, int)
        or not isinstance(nohang_option, int)
        or not isinstance(nowait_option, int)
    ):
        raise ScannerExecutionError
    result = waitid(
        pid_type, process.pid, exited_option | nohang_option | nowait_option
    )
    return result is not None


def _stop_owned_process(
    process: subprocess.Popen[bytes], *, isolated_process_group: bool
) -> bool:
    """Stop an owned child tree and reap its leader without leaking errors."""
    signal_succeeded = True
    for _attempt in range(2):
        if process.returncode is None:
            try:
                if isolated_process_group:
                    killpg = getattr(os, "killpg", None)
                    kill_signal = getattr(signal, "SIGKILL", None)
                    if not callable(killpg) or not isinstance(kill_signal, int):
                        signal_succeeded = False
                        process.kill()
                    else:
                        killpg(process.pid, kill_signal)
                else:
                    process.kill()
            except ProcessLookupError:
                try:
                    process.kill()
                except OSError:
                    pass
            except OSError:
                signal_succeeded = False
                try:
                    process.kill()
                except OSError:
                    pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return signal_succeeded and process.returncode is not None
        return signal_succeeded and process.returncode is not None
    return signal_succeeded and process.returncode is not None


def _capture_process(
    argv: Sequence[str | Path],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: int,
    maximum_output_bytes: int,
) -> _ProcessResult:
    started_at = _now_utc()
    isolated_process_group = sys.platform == "linux"
    try:
        # argv is built locally; shell parsing is disabled at this boundary.
        process = subprocess.Popen(  # noqa: S603
            [str(value) for value in argv],
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=isolated_process_group,
        )
    except OSError, ValueError:
        raise ScannerExecutionError from None
    process_reaped = False
    stdout_thread: threading.Thread | None = None
    stderr_thread: threading.Thread | None = None
    try:
        if process.stdout is None or process.stderr is None:
            raise ScannerExecutionError
        stdout_stream = process.stdout
        stderr_stream = process.stderr

        capture = _BoundedCapture(maximum_output_bytes)
        stdout_thread = threading.Thread(
            target=capture.drain,
            args=(stdout_stream, capture._stdout),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=capture.drain,
            args=(stderr_stream, capture._stderr),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()
        deadline = time.monotonic() + timeout_seconds
        timed_out = False
        while not _process_has_exited(
            process, isolated_process_group=isolated_process_group
        ):
            if capture.overflow.is_set():
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.02)

        # This also closes any child processes that retained the pipes after
        # the direct child exited. On Linux the leader remains unreaped until
        # this group signal has been sent.
        if not _stop_owned_process(
            process, isolated_process_group=isolated_process_group
        ):
            raise ScannerExecutionError
        process_reaped = True

        for reader_thread in (stdout_thread, stderr_thread):
            reader_thread.join(timeout=2)
        if stdout_thread.is_alive() or stderr_thread.is_alive():
            for stream_forced_closed in (stdout_stream, stderr_stream):
                try:
                    stream_forced_closed.close()
                except OSError:
                    pass
            for reader_thread in (stdout_thread, stderr_thread):
                reader_thread.join(timeout=1)
        if (
            timed_out
            or capture.overflow.is_set()
            or stdout_thread.is_alive()
            or stderr_thread.is_alive()
        ):
            raise ScannerExecutionError
        stdout, stderr = capture.values()
        returncode = process.returncode
        if returncode is None:
            raise ScannerExecutionError
        return _ProcessResult(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            completed_at=_now_utc(),
            output_overflow=capture.overflow.is_set(),
        )
    finally:
        if not process_reaped:
            if not _stop_owned_process(
                process, isolated_process_group=isolated_process_group
            ):
                raise ScannerExecutionError
            process_reaped = True
        for final_stream in (process.stdout, process.stderr):
            if final_stream is not None:
                try:
                    final_stream.close()
                except OSError:
                    pass
        for cleanup_thread in (stdout_thread, stderr_thread):
            if cleanup_thread is not None:
                cleanup_thread.join(timeout=1)


def _require_success(result: _ProcessResult) -> _ProcessResult:
    if result.returncode != 0 or result.output_overflow:
        raise ScannerExecutionError
    return result


def _run_git(
    repository: Path,
    work_directory: Path,
    args: list[str],
    *,
    config: ScannerConfig,
    maximum_output_bytes: int = 4_096,
) -> bytes:
    git = shutil.which("git", path=os.defpath)
    if git is None or not Path(git).is_absolute():
        raise ScannerExecutionError
    result = _require_success(
        _capture_process(
            [git, *args],
            cwd=repository,
            env=_git_environment(work_directory),
            timeout_seconds=config.git_timeout_seconds,
            maximum_output_bytes=maximum_output_bytes,
        )
    )
    return result.stdout


def _tracked_blob_paths(
    repository: Path,
    work_directory: Path,
    *,
    config: ScannerConfig,
) -> set[bytes]:
    output = _run_git(
        repository,
        work_directory,
        ["ls-tree", "-r", "-z", "--full-tree", "HEAD"],
        config=config,
        maximum_output_bytes=_MAX_GIT_TREE_OUTPUT_BYTES,
    )
    return _parse_tracked_blob_paths(output)


def _parse_tracked_blob_paths(output: bytes) -> set[bytes]:
    """Apply the same tracked-file budgets to managed and hardened native Git."""
    if type(output) is not bytes or len(output) > _MAX_GIT_TREE_OUTPUT_BYTES:
        raise ScannerInputError
    entries = output.split(b"\0")
    if entries and entries[-1] == b"":
        entries.pop()
    if len(entries) > _MAX_TAR_MEMBERS:
        raise ScannerInputError
    paths: set[bytes] = set()
    for entry in entries:
        metadata, separator, raw_path = entry.partition(b"\t")
        fields = metadata.split(b" ")
        if (
            not separator
            or len(fields) != 3
            or fields[1] != b"blob"
            or fields[0] not in {b"100644", b"100755"}
            or not raw_path
            or len(raw_path) > _MAX_SOURCE_PATH_BYTES
            or raw_path in paths
        ):
            raise ScannerInputError
        paths.add(raw_path)
    if not paths:
        raise ScannerInputError
    return paths


def _source_archive(
    repository: Path,
    work_directory: Path,
    *,
    revision: str,
    config: ScannerConfig,
) -> tuple[Path, str, str]:
    head = (
        _run_git(
            repository,
            work_directory,
            ["rev-parse", "--verify", "HEAD^{commit}"],
            config=config,
        )
        .decode("ascii", errors="strict")
        .strip()
    )
    if head != revision:
        raise ScannerInputError
    tree = (
        _run_git(
            repository,
            work_directory,
            ["rev-parse", "--verify", "HEAD^{tree}"],
            config=config,
        )
        .decode("ascii", errors="strict")
        .strip()
    )
    if not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise ScannerInputError
    dirty = _capture_process(
        ["git", "diff", "--quiet", "HEAD", "--"],
        cwd=repository,
        env=_git_environment(work_directory),
        timeout_seconds=config.git_timeout_seconds,
        maximum_output_bytes=1_024,
    )
    if dirty.returncode != 0 or dirty.output_overflow:
        raise ScannerInputError

    archive_path = work_directory / "source.tar"
    try:
        with archive_path.open("xb") as archive:
            git = shutil.which("git", path=os.defpath)
            if git is None or not Path(git).is_absolute():
                raise ScannerExecutionError
            # revision is validated as a fixed-length lowercase commit OID.
            isolated_process_group = sys.platform == "linux"
            process = subprocess.Popen(  # noqa: S603
                [git, "archive", "--format=tar", revision],
                cwd=repository,
                env=_git_environment(work_directory),
                stdin=subprocess.DEVNULL,
                stdout=archive,
                stderr=subprocess.DEVNULL,
                shell=False,
                start_new_session=isolated_process_group,
            )
            process_reaped = False
            try:
                deadline = time.monotonic() + config.git_timeout_seconds
                while not _process_has_exited(
                    process, isolated_process_group=isolated_process_group
                ):
                    try:
                        if archive.tell() > config.maximum_source_archive_bytes:
                            raise ScannerInputError
                    except OSError, ValueError:
                        raise ScannerInputError from None
                    if time.monotonic() >= deadline:
                        raise ScannerExecutionError
                    time.sleep(0.02)
                try:
                    if archive.tell() > config.maximum_source_archive_bytes:
                        raise ScannerInputError
                except OSError, ValueError:
                    raise ScannerInputError from None
                if not _stop_owned_process(
                    process, isolated_process_group=isolated_process_group
                ):
                    raise ScannerExecutionError
                process_reaped = True
                if process.returncode != 0:
                    raise ScannerInputError
            finally:
                if not process_reaped and not _stop_owned_process(
                    process, isolated_process_group=isolated_process_group
                ):
                    raise ScannerExecutionError
    except ScannerError:
        raise
    except OSError, ValueError, subprocess.TimeoutExpired:
        raise ScannerInputError from None
    info = archive_path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_size <= 0
        or info.st_size > config.maximum_source_archive_bytes
    ):
        raise ScannerInputError
    expected_paths = _tracked_blob_paths(repository, work_directory, config=config)
    _validate_source_archive_paths(archive_path, expected_paths, config)
    archive_sha256 = _hash_regular_file(
        archive_path,
        maximum_bytes=config.maximum_source_archive_bytes,
        error_type=ScannerInputError,
    )
    after = (
        _run_git(
            repository,
            work_directory,
            ["rev-parse", "--verify", "HEAD^{commit}"],
            config=config,
        )
        .decode("ascii", errors="strict")
        .strip()
    )
    if after != revision:
        raise ScannerInputError
    return archive_path, tree, archive_sha256


def _normalized_member_name(member: tarfile.TarInfo) -> str:
    name = member.name
    if type(name) is not str or not name or "\\" in name or "\x00" in name:
        raise ScannerArchiveError
    if member.isdir() and name.endswith("/"):
        name = name[:-1]
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in name.split("/")):
        raise ScannerArchiveError
    if len(name.encode("utf-8", errors="surrogateescape")) > _MAX_SOURCE_PATH_BYTES:
        raise ScannerArchiveError
    return path.as_posix()


def _archive_members(
    archive: BinaryIO,
    *,
    maximum_expanded_bytes: int,
    mode: Literal["r|gz", "r|"] = "r|gz",
    maximum_members: int = _MAX_TAR_MEMBERS,
) -> list[tarfile.TarInfo]:
    try:
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode=mode) as tar:
            members: list[tarfile.TarInfo] = []
            names: set[str] = set()
            total_size = 0
            for member in tar:
                if len(members) >= maximum_members:
                    raise ScannerArchiveError
                normalized = _normalized_member_name(member)
                if normalized in names or member.issym() or member.islnk():
                    raise ScannerArchiveError
                names.add(normalized)
                if member.isdir():
                    members.append(member)
                    continue
                if (
                    not member.isfile()
                    or type(member.size) is not int
                    or member.size < 0
                ):
                    raise ScannerArchiveError
                total_size += member.size
                if total_size > maximum_expanded_bytes:
                    raise ScannerArchiveError
                members.append(member)
            if not members:
                raise ScannerArchiveError
            return members
    except ScannerError:
        raise
    except OSError, tarfile.TarError, ValueError, EOFError:
        raise ScannerArchiveError from None


def _open_archive(source: Path | BinaryIO) -> tuple[BinaryIO, bool]:
    if isinstance(source, Path):
        try:
            info = source.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ScannerArchiveError
            return source.open("rb"), True
        except ScannerError:
            raise
        except OSError:
            raise ScannerArchiveError from None
    if not hasattr(source, "seek") or not hasattr(source, "read"):
        raise ScannerArchiveError
    try:
        source.seek(0)
    except OSError, ValueError:
        raise ScannerArchiveError from None
    return source, False


def _create_private_file(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(path, flags, 0o600)
    except OSError:
        raise ScannerArchiveError from None


def _copy_tar_member(
    tar_stream: tarfile.TarFile,
    member: tarfile.TarInfo,
    destination: Path,
    *,
    maximum_bytes: int,
    executable: bool,
    allow_empty: bool = False,
) -> None:
    if (
        member.size < 0
        or (member.size == 0 and not allow_empty)
        or member.size > maximum_bytes
    ):
        raise ScannerArchiveError
    source = tar_stream.extractfile(member)
    if source is None:
        raise ScannerArchiveError
    fd = _create_private_file(destination)
    written = 0
    try:
        with os.fdopen(fd, "wb") as output, source:
            while True:
                chunk = source.read(64 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > member.size or written > maximum_bytes:
                    raise ScannerArchiveError
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if written != member.size:
            raise ScannerArchiveError
        destination.chmod(0o700 if executable else 0o600)
    except ScannerError:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except OSError, tarfile.TarError:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise ScannerArchiveError from None


def extract_trivy_binary(
    archive: Path | BinaryIO,
    destination: Path,
    *,
    maximum_expanded_bytes: int = 1_073_741_824,
) -> Path:
    source, close_source = _open_archive(archive)
    try:
        members = _archive_members(
            source, maximum_expanded_bytes=maximum_expanded_bytes
        )
        binary_members = [
            member
            for member in members
            if _normalized_member_name(member) == "trivy" and member.isfile()
        ]
        if len(binary_members) != 1:
            raise ScannerArchiveError
        if destination.is_symlink() or not destination.is_dir():
            raise ScannerArchiveError
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r|gz") as tar:
            for member in tar:
                if _normalized_member_name(member) == "trivy":
                    output = destination / "trivy"
                    _copy_tar_member(
                        tar,
                        member,
                        output,
                        maximum_bytes=maximum_expanded_bytes,
                        executable=True,
                    )
                    return output
        raise ScannerArchiveError
    except ScannerError:
        raise
    except OSError, ValueError, tarfile.TarError:
        raise ScannerArchiveError from None
    finally:
        if close_source:
            source.close()


def _validate_source_archive_paths(
    archive_path: Path,
    expected_paths: set[bytes],
    config: ScannerConfig,
) -> None:
    source, close_source = _open_archive(archive_path)
    try:
        members = _archive_members(
            source,
            maximum_expanded_bytes=config.maximum_expanded_archive_bytes,
            mode="r|",
        )
        actual_paths = {
            member.name.encode("utf-8", errors="surrogateescape")
            for member in members
            if member.isfile()
        }
        if actual_paths != expected_paths:
            raise ScannerArchiveError
    except ScannerError:
        raise
    except OSError, ValueError, tarfile.TarError:
        raise ScannerArchiveError from None
    finally:
        if close_source:
            source.close()


def _extract_source_archive(
    archive_path: Path,
    destination: Path,
    *,
    expected_paths: set[bytes],
    config: ScannerConfig,
) -> None:
    _validate_source_archive_paths(archive_path, expected_paths, config)
    source, close_source = _open_archive(archive_path)
    created: list[Path] = []
    try:
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r|") as tar:
            for member in tar:
                relative_name = _normalized_member_name(member)
                path = destination.joinpath(*PurePosixPath(relative_name).parts)
                if not path.resolve().is_relative_to(destination.resolve()):
                    raise ScannerArchiveError
                if member.isdir():
                    path.mkdir(parents=True, exist_ok=True, mode=0o700)
                    path.chmod(0o700)
                    continue
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                for parent in (path.parent, *path.parent.parents):
                    if parent == destination.parent:
                        break
                    if parent.is_symlink():
                        raise ScannerArchiveError
                _copy_tar_member(
                    tar,
                    member,
                    path,
                    maximum_bytes=config.maximum_expanded_archive_bytes,
                    executable=member.mode & 0o111 != 0,
                    allow_empty=True,
                )
                created.append(path)
    except ScannerError:
        raise
    except OSError, ValueError, tarfile.TarError:
        raise ScannerArchiveError from None
    finally:
        if close_source:
            source.close()


def verify_checksum_asset(
    payload: bytes,
    *,
    expected_asset_sha256: str = CHECKSUMS_SHA256,
) -> str:
    digest = hashlib.sha256(payload).hexdigest()
    if (
        len(payload) != CHECKSUMS_SIZE
        or _SHA256.fullmatch(expected_asset_sha256) is None
        or digest != expected_asset_sha256
    ):
        raise ScannerInputError
    return digest


def verify_release_checksum_line(
    checksums_text: str,
    *,
    expected_archive_sha256: str = TRIVY_ARCHIVE_SHA256,
) -> None:
    if (
        type(checksums_text) is not str
        or len(checksums_text) > 10_000
        or _SHA256.fullmatch(expected_archive_sha256) is None
    ):
        raise ScannerInputError
    found: list[str] = []
    for line in checksums_text.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) == 2 and parts[1].lstrip("*") == TRIVY_ARCHIVE_NAME:
            found.append(parts[0])
    if found != [expected_archive_sha256]:
        raise ScannerInputError


class _PinnedRedirectHandler(HTTPRedirectHandler):
    max_redirections = 5
    max_repeats = 3

    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed_hosts = frozenset(allowed_hosts)

    def redirect_request(
        self,
        request: Request,
        file_pointer: object,
        code: int,
        message: str,
        headers: object,
        new_url: str,
    ) -> Request | None:
        _validate_asset_url(new_url, self._allowed_hosts)
        try:
            return super().redirect_request(
                request,
                file_pointer,  # type: ignore[arg-type]
                code,
                message,
                headers,  # type: ignore[arg-type]
                new_url,
            )
        except OSError, ValueError:
            raise ScannerDownloadError from None


def _validate_asset_url(url: object, allowed_hosts: frozenset[str]) -> None:
    if type(url) is not str:
        raise ScannerDownloadError
    try:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.hostname not in allowed_hosts
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
        ):
            raise ScannerDownloadError
    except ValueError:
        raise ScannerDownloadError from None


def _download_asset(
    url: str,
    destination: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    allowed_hosts: tuple[str, ...],
    timeout_seconds: int,
) -> None:
    allowed = frozenset(allowed_hosts)
    _validate_asset_url(url, allowed)
    if (
        type(expected_size) is not int
        or expected_size <= 0
        or _SHA256.fullmatch(expected_sha256) is None
    ):
        raise ScannerDownloadError
    # URL was restricted to HTTPS and an exact allowlisted host above.
    request = Request(  # noqa: S310
        url,
        headers={
            "Accept": "application/octet-stream",
            "User-Agent": "Repocheck-Dogfood/1",
        },
        method="GET",
    )
    opener = build_opener(
        ProxyHandler({}),
        _PinnedRedirectHandler(allowed_hosts),
    )
    deadline = time.monotonic() + timeout_seconds
    digest = hashlib.sha256()
    written = 0
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            _validate_asset_url(response.geturl(), allowed)
            status = getattr(response, "status", None)
            if status is not None and status != 200:
                raise ScannerDownloadError
            content_length = response.headers.get("Content-Length")
            if content_length is not None and content_length != str(expected_size):
                raise ScannerDownloadError
            fd = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "wb") as output:
                while True:
                    if time.monotonic() > deadline:
                        raise ScannerDownloadError
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > expected_size:
                        raise ScannerDownloadError
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
    except ScannerError:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except OSError, URLError, ValueError:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise ScannerDownloadError from None
    if written != expected_size or digest.hexdigest() != expected_sha256:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise ScannerDownloadError


def _hash_regular_file(
    path: Path,
    *,
    maximum_bytes: int,
    error_type: type[ScannerError],
) -> str:
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0
            or info.st_size > maximum_bytes
        ):
            raise error_type
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as stream:
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum_bytes:
                    raise error_type
                digest.update(chunk)
        if total != info.st_size:
            raise error_type
        return digest.hexdigest()
    except ScannerError:
        raise
    except OSError:
        raise error_type from None


def read_database_metadata(
    directory: Path,
    *,
    database_filename: str = "trivy.db",
    metadata_maximum_bytes: int = 16_384,
    database_maximum_bytes: int = 536_870_912,
) -> DatabaseMetadata:
    if (
        type(database_filename) is not str
        or not database_filename
        or "/" in database_filename
        or "\\" in database_filename
        or type(metadata_maximum_bytes) is not int
        or type(database_maximum_bytes) is not int
    ):
        raise ScannerDatabaseError
    metadata_path = directory / "metadata.json"
    database_path = directory / database_filename
    try:
        metadata_digest = _hash_regular_file(
            metadata_path,
            maximum_bytes=metadata_maximum_bytes,
            error_type=ScannerDatabaseError,
        )
        metadata_bytes = metadata_path.read_bytes()
        value = _strict_json(metadata_bytes)
        if type(value) is not dict:
            raise ScannerDatabaseError
        version = value.get("Version")
        next_update = value.get("NextUpdate")
        updated_at = value.get("UpdatedAt")
        downloaded_at = value.get("DownloadedAt")
        if type(version) is not int or version <= 0:
            raise ScannerDatabaseError
        if not (
            _valid_database_timestamp(next_update)
            and _valid_database_timestamp(updated_at)
            and _valid_database_timestamp(downloaded_at)
        ):
            raise ScannerDatabaseError
        info = database_path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ScannerDatabaseError
        database_digest = _hash_regular_file(
            database_path,
            maximum_bytes=database_maximum_bytes,
            error_type=ScannerDatabaseError,
        )
    except ScannerError:
        raise
    except OSError, ValueError, TypeError:
        raise ScannerDatabaseError from None
    return DatabaseMetadata(
        version=version,
        next_update=next_update,
        updated_at=updated_at,
        downloaded_at=downloaded_at,
        database_sha256=f"sha256:{database_digest}",
        database_size_bytes=info.st_size,
        metadata_sha256=f"sha256:{metadata_digest}",
    )


def _version_from_json(output: bytes, expected_version: str) -> None:
    value = _strict_json(output)
    if (
        type(value) is not dict
        or type(value.get("Version")) is not str
        or value["Version"] != expected_version
    ):
        raise ScannerExecutionError


def _valid_database_timestamp(value: object) -> TypeGuard[str]:
    if type(value) is not str or _RFC3339_UTC.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _run_version(
    binary: Path,
    *,
    work_directory: Path,
    environment: Mapping[str, str],
    config: ScannerConfig,
) -> None:
    result = _require_success(
        _capture_process(
            [
                binary,
                "version",
                "--format",
                "json",
            ],
            cwd=work_directory,
            env=environment,
            timeout_seconds=30,
            maximum_output_bytes=config.maximum_process_output_bytes,
        )
    )
    _version_from_json(result.stdout, config.scanner_version)


def _run_database_update(
    binary: Path,
    *,
    work_directory: Path,
    cache_directory: Path,
    environment: Mapping[str, str],
    config: ScannerConfig,
    java: bool,
) -> None:
    argv: list[str | Path] = [
        binary,
        "image",
        "--cache-dir",
        cache_directory,
        "--skip-version-check",
        "--disable-telemetry",
        "--quiet",
    ]
    if java:
        argv.extend(
            [
                "--java-db-repository",
                config.java_repository,
                "--download-java-db-only",
            ]
        )
    else:
        argv.extend(
            [
                "--db-repository",
                config.vulnerability_repository,
                "--download-db-only",
            ]
        )
    result = _capture_process(
        argv,
        cwd=work_directory,
        env=environment,
        timeout_seconds=config.process_timeout_seconds,
        maximum_output_bytes=config.maximum_process_output_bytes,
    )
    _require_success(result)


def _make_directories(work_directory: Path) -> tuple[Path, Path, Path]:
    home = work_directory / "home"
    cache = work_directory / "cache"
    temporary = work_directory / "tmp"
    for directory in (home, cache, temporary):
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)
    return home, cache, temporary


def _public_preparation_manifest(
    *,
    source_revision: str,
    source_tree: str,
    source_archive_sha256: str,
    source_ref: str,
    config: ScannerConfig,
    config_digest: str,
    scanner_artifact_digest: str,
    vulnerability_database: DatabaseMetadata,
    java_database: DatabaseMetadata,
) -> dict[str, object]:
    return {
        "schemaVersion": "vulnweave-trivy-dogfood-v1",
        "source": {
            "label": config.source_label,
            "ref": source_ref,
            "revision": source_revision,
            "tree": source_tree,
            "archiveSha256": source_archive_sha256,
        },
        "scanner": {
            "kind": "trivy",
            "version": config.scanner_version,
            "sourceCommit": config.scanner_source_commit,
            "releaseArchiveSha256": config.release_archive_sha256,
            "checksumsAssetSha256": config.checksums_sha256,
            "artifactDigest": scanner_artifact_digest,
        },
        "profile": {
            "subjectType": config.subject_type,
            "scopeMode": config.scope_mode,
            "enabledScanners": list(config.enabled_scanners),
            "enabledAnalyzers": list(config.enabled_analyzers),
            "misconfigurationScanners": list(config.misconfiguration_scanners),
            "includeDevDependencies": config.include_dev_dependencies,
            "licenseFull": config.license_full,
            "externalConfigDigest": config_digest,
            "externalConfigMode": config.external_config_mode,
            "filters": json.loads(json.dumps(config.filters)),
        },
        "databases": {
            "vulnerability": vulnerability_database.public_value(),
            "java": java_database.public_value(),
        },
    }


def _copy_public_manifest(value: dict[str, object]) -> dict[str, object]:
    try:
        copied = json.loads(json.dumps(value, sort_keys=True))
    except TypeError, ValueError:
        raise ScannerInputError from None
    if type(copied) is not dict:
        raise ScannerInputError
    return copied


def prepare_dogfood_scan(
    repository: Path,
    expected_revision: str,
    *,
    source_ref: str,
) -> PreparedDogfoodScan:
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from native_dogfood_preparation import prepare_native_scan

        try:
            return prepare_native_scan(
                repository, expected_revision, source_ref=source_ref
            )
        except ScannerError:
            raise
        except Exception:
            raise ScannerInputError from None
    require_managed_context()
    revision = _require_revision(expected_revision)
    canonical_ref = _source_ref(source_ref)
    if not isinstance(repository, Path) or repository.is_symlink():
        raise ScannerInputError
    try:
        repository = repository.resolve(strict=True)
        if not repository.is_dir():
            raise ScannerInputError
    except OSError, RuntimeError:
        raise ScannerInputError from None
    config = load_config()
    workspace = tempfile.TemporaryDirectory(
        prefix="vulnweave-trivy-dogfood-",
        dir="/tmp",
    )
    work_directory = Path(workspace.name)
    try:
        work_directory.chmod(0o700)
        _make_directories(work_directory)
        environment = scanner_environment(work_directory=work_directory)
        archive_path, source_tree, source_archive_sha256 = _source_archive(
            repository,
            work_directory,
            revision=revision,
            config=config,
        )
        expected_paths = _tracked_blob_paths(repository, work_directory, config=config)
        source_directory = work_directory / "source"
        source_directory.mkdir(mode=0o700)
        source_directory.chmod(0o700)
        _extract_source_archive(
            archive_path,
            source_directory,
            expected_paths=expected_paths,
            config=config,
        )

        archive_download = work_directory / config.release_archive_name
        checksums_download = work_directory / config.checksums_name
        _download_asset(
            config.release_archive_url,
            archive_download,
            expected_size=config.release_archive_size,
            expected_sha256=config.release_archive_sha256,
            allowed_hosts=config.allowed_download_hosts,
            timeout_seconds=config.download_timeout_seconds,
        )
        _download_asset(
            config.checksums_url,
            checksums_download,
            expected_size=config.checksums_size,
            expected_sha256=config.checksums_sha256,
            allowed_hosts=config.allowed_download_hosts,
            timeout_seconds=config.download_timeout_seconds,
        )
        checksum_bytes = checksums_download.read_bytes()
        verify_checksum_asset(
            checksum_bytes,
            expected_asset_sha256=config.checksums_sha256,
        )
        try:
            checksums_text = checksum_bytes.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            raise ScannerDownloadError from None
        verify_release_checksum_line(checksums_text)

        scanner_directory = work_directory / "scanner"
        scanner_directory.mkdir(mode=0o700)
        scanner_directory.chmod(0o700)
        with archive_download.open("rb") as archive:
            scanner_binary = extract_trivy_binary(
                archive,
                scanner_directory,
                maximum_expanded_bytes=config.maximum_expanded_archive_bytes,
            )
        scanner_digest = _hash_regular_file(
            scanner_binary,
            maximum_bytes=config.maximum_expanded_archive_bytes,
            error_type=ScannerArchiveError,
        )
        scanner_artifact_digest = f"sha256:{scanner_digest}"
        _run_version(
            scanner_binary,
            work_directory=work_directory,
            environment=environment,
            config=config,
        )
        _run_database_update(
            scanner_binary,
            work_directory=work_directory,
            cache_directory=work_directory / "cache",
            environment=environment,
            config=config,
            java=False,
        )
        _run_database_update(
            scanner_binary,
            work_directory=work_directory,
            cache_directory=work_directory / "cache",
            environment=environment,
            config=config,
            java=True,
        )
        vulnerability_database = read_database_metadata(
            work_directory / "cache" / "db",
            database_filename="trivy.db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
        java_database = read_database_metadata(
            work_directory / "cache" / "java-db",
            database_filename="trivy-java.db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
        config_digest = f"sha256:{_hash_regular_file(config_path(), maximum_bytes=_MAX_CONFIG_BYTES, error_type=ScannerConfigurationError)}"
        manifest = _public_preparation_manifest(
            source_revision=revision,
            source_tree=source_tree,
            source_archive_sha256=source_archive_sha256,
            source_ref=canonical_ref,
            config=config,
            config_digest=config_digest,
            scanner_artifact_digest=scanner_artifact_digest,
            vulnerability_database=vulnerability_database,
            java_database=java_database,
        )
        return PreparedDogfoodScan(
            source_revision=revision,
            source_tree=source_tree,
            source_archive_sha256=source_archive_sha256,
            source_ref=canonical_ref,
            scanner_version=config.scanner_version,
            scanner_artifact_digest=scanner_artifact_digest,
            enabled_analyzers=config.enabled_analyzers,
            external_config_digest=config_digest,
            external_config_mode=config.external_config_mode,
            public_manifest=manifest,
            _workspace=workspace,
            _scanner_binary=scanner_binary,
            _source_directory=source_directory,
            _cache_directory=work_directory / "cache",
            _environment=environment,
            _config=config,
            _vulnerability_database=vulnerability_database,
            _java_database=java_database,
        )
    except BaseException:
        try:
            workspace.cleanup()
        except OSError:
            pass
        raise


def config_path() -> Path:
    return CONFIG_PATH


def build_scan_command(
    *,
    binary: Path,
    cache: Path,
    target: Path,
    report: Path,
    config: ScannerConfig,
) -> list[str]:
    return [
        str(binary),
        "fs",
        "--cache-dir",
        str(cache),
        "--db-repository",
        config.vulnerability_repository,
        "--java-db-repository",
        config.java_repository,
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--config=",
        "--ignorefile=",
        "--secret-config=",
        "--scanners",
        ",".join(config.enabled_scanners),
        "--misconfig-scanners",
        ",".join(config.misconfiguration_scanners),
        "--include-dev-deps",
        "--license-full",
        "--format",
        "json",
        "--output",
        str(report),
        "--timeout",
        f"{config.process_timeout_seconds}s",
        "--exit-code",
        "0",
        "--quiet",
        str(target),
    ]


def _database_pair_unchanged(prepared: PreparedDogfoodScan) -> bool:
    config = prepared._config
    try:
        current_vulnerability = read_database_metadata(
            prepared._cache_directory / "db",
            database_filename="trivy.db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
        current_java = read_database_metadata(
            prepared._cache_directory / "java-db",
            database_filename="trivy-java.db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
    except ScannerError:
        return False
    return (
        current_vulnerability == prepared._vulnerability_database
        and current_java == prepared._java_database
    )


def run_dogfood_scan(prepared: PreparedDogfoodScan) -> DogfoodScanResult:
    native = "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ
    if not native:
        require_managed_context()
    if (
        type(prepared) is not PreparedDogfoodScan
        or prepared._closed
        or prepared._scan_started
    ):
        raise ScannerInputError
    if native:
        from native_dogfood_preparation import verify_native_preparation

        try:
            verify_native_preparation(prepared)
        except ScannerError:
            raise
        except Exception:
            raise ScannerInputError from None
    elif prepared._native_binding is not None:
        raise ScannerInputError
    prepared._scan_started = True
    work_directory = Path(prepared._workspace.name)
    report_path = work_directory / "trivy-report.json"
    argv = build_scan_command(
        binary=prepared._scanner_binary,
        cache=prepared._cache_directory,
        target=prepared._source_directory,
        report=report_path,
        config=prepared._config,
    )
    result = _require_success(
        _capture_process(
            argv,
            cwd=work_directory,
            env=prepared._environment,
            timeout_seconds=prepared._config.process_timeout_seconds,
            maximum_output_bytes=prepared._config.maximum_process_output_bytes,
        )
    )
    if native:
        try:
            verify_native_preparation(prepared)
        except ScannerError:
            raise
        except Exception:
            raise ScannerInputError from None
    if not _database_pair_unchanged(prepared):
        raise ScannerDatabaseError
    try:
        report_digest = _hash_regular_file(
            report_path,
            maximum_bytes=prepared._config.maximum_report_bytes,
            error_type=ScannerReportError,
        )
        report_info = report_path.lstat()
        if (
            not stat.S_ISREG(report_info.st_mode)
            or report_info.st_size <= 0
            or report_info.st_size > prepared._config.maximum_report_bytes
        ):
            raise ScannerReportError
    except ScannerError:
        raise
    except OSError:
        raise ScannerReportError from None

    manifest = _copy_public_manifest(prepared.public_manifest)
    manifest["execution"] = {
        "startedAt": result.started_at,
        "completedAt": result.completed_at,
        "exitCode": 0,
    }
    manifest["report"] = {
        "sha256": report_digest,
        "sizeBytes": report_info.st_size,
    }
    outcomes = tuple((analyzer, "complete") for analyzer in prepared.enabled_analyzers)
    return DogfoodScanResult(
        source_revision=prepared.source_revision,
        source_tree=prepared.source_tree,
        source_archive_sha256=prepared.source_archive_sha256,
        source_ref=prepared.source_ref,
        scanner_version=prepared.scanner_version,
        scanner_artifact_digest=prepared.scanner_artifact_digest,
        enabled_analyzers=prepared.enabled_analyzers,
        external_config_digest=prepared.external_config_digest,
        external_config_mode=prepared.external_config_mode,
        report_path=report_path,
        report_sha256=report_digest,
        report_size_bytes=report_info.st_size,
        started_at=result.started_at,
        completed_at=result.completed_at,
        analyzer_outcomes=outcomes,
        public_manifest=manifest,
    )


__all__ = [
    "CONFIG_PATH",
    "DogfoodScanResult",
    "PreparedDogfoodScan",
    "ScannerArchiveError",
    "ScannerConfig",
    "ScannerConfigurationError",
    "ScannerDatabaseError",
    "ScannerDownloadError",
    "ScannerError",
    "ScannerExecutionError",
    "ScannerInputError",
    "ScannerPreflightError",
    "ScannerReportError",
    "build_scan_command",
    "extract_trivy_binary",
    "load_config",
    "prepare_dogfood_scan",
    "read_database_metadata",
    "require_managed_context",
    "run_dogfood_scan",
    "scanner_environment",
    "verify_checksum_asset",
    "verify_release_checksum_line",
]
