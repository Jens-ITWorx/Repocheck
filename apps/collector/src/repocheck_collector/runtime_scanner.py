"""Approved local, offline Trivy execution. Server data never supplies argv.

This wrapper is not an Agent Lab sandbox. Native execution requires a separately
qualified Linux host, approved executable/cache, and explicit Docker read access.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO

VERSION = "0.75.0"
SOURCE_COMMIT = "591e9799316a602e703f0b484f6c6d7b234ec8f3"
ARCHIVE_DIGEST = (
    "sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
)
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
MAX_DB_BYTES = 2 * 1024**3
MAX_BINARY_BYTES = 1024**3
MAX_REPORT_BYTES = 16 * 1024**2
MAX_OUTPUT_BYTES = 65536
LIMITS = {
    "timeoutSeconds": 300,
    "maximumReportBytes": MAX_REPORT_BYTES,
    "maximumOutputBytes": MAX_OUTPUT_BYTES,
    "maximumImageBytes": 2 * 1024**3,
}


class RuntimeScanError(Exception):
    def __init__(self, code: str = "RUNTIME_SCAN_INVALID_PROFILE") -> None:
        self.code = code
        super().__init__(code)


def _effective_uid() -> int:
    function = getattr(os, "geteuid", None)
    if not callable(function):
        raise RuntimeScanError("RUNTIME_SCAN_PLATFORM_UNSUPPORTED")
    return int(function())


@dataclass(frozen=True, slots=True)
class ScanExecution:
    report_path: Path
    manifest: dict[str, object]


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except ValueError, TypeError, RecursionError:
        raise RuntimeScanError() from None


def manifest_digest(manifest: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(manifest)).hexdigest()


def profile_document(manifest: dict[str, Any]) -> dict[str, Any]:
    validate_manifest(manifest)
    return {
        "schemaVersion": "trivy-scan-profile-v1",
        "scannerKind": "trivy",
        "scannerVersion": VERSION,
        "scannerArtifactDigest": manifest["scanner"]["binarySha256"],
        "adapterId": "trivy-json",
        "adapterVersion": "1",
        "normalizerVersion": "scan-normalization-v1",
        "reportFormat": "trivy-json",
        "reportSchema": 2,
        "subjectType": "runtime_image",
        "scopeMode": "whole_subject",
        "enabledAnalyzers": ["vulnerability_library", "vulnerability_os"],
        "filters": {
            "includePaths": [],
            "excludePaths": [],
            "excludedRuleIds": [],
            "excludedPackageIds": [],
            "severityAllowlist": None,
            "ignoreUnfixed": False,
            "ignorePolicyDigest": None,
        },
        "externalConfigDigest": manifest_digest(manifest),
        "externalConfigMode": "default_full",
    }


def profile_digest(manifest: dict[str, Any]) -> str:
    return (
        "sha256:" + hashlib.sha256(_canonical(profile_document(manifest))).hexdigest()
    )


def _instant(value: datetime) -> str:
    if value.tzinfo is None:
        raise RuntimeScanError()
    return (
        value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def _timestamp(value: Any) -> datetime:
    try:
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(UTC)
    except ValueError, TypeError, OverflowError:
        raise RuntimeScanError() from None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise RuntimeScanError()
    return dict(pairs)


def _finite(_value: str) -> None:
    raise RuntimeScanError()


def _json(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_finite
        )
    except ValueError, UnicodeError, RecursionError:
        raise RuntimeScanError() from None


def _path(value: Any) -> Path:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or any(ord(char) < 32 for char in value)
    ):
        raise RuntimeScanError()
    try:
        path = Path(value)
        if not path.is_absolute() or path.is_symlink():
            raise RuntimeScanError()
        return path
    except OSError:
        raise RuntimeScanError() from None


def _file_digest(
    path: Path, maximum: int, cancellation: threading.Event | None = None
) -> str:
    try:
        facts = path.lstat()
        if (
            not stat.S_ISREG(facts.st_mode)
            or facts.st_nlink != 1
            or not 0 < facts.st_size <= maximum
        ):
            raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        if os.name == "posix" and (
            facts.st_uid not in {0, _effective_uid()}
            or stat.S_IMODE(facts.st_mode) & 0o022
        ):
            raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as source:
            opened = os.fstat(source.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size) != (
                facts.st_dev,
                facts.st_ino,
                facts.st_size,
            ):
                raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
            digest = hashlib.sha256()
            total = 0
            while chunk := source.read(1024 * 1024):
                if cancellation is not None and cancellation.is_set():
                    raise RuntimeScanError("RUNTIME_SCAN_CANCELLED")
                total += len(chunk)
                if total > maximum:
                    raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
                digest.update(chunk)
            if total != facts.st_size:
                raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        return "sha256:" + digest.hexdigest()
    except OSError:
        raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID") from None


def _database(
    cache: Path, java: bool, cancellation: threading.Event | None = None
) -> dict[str, str]:
    directory = cache / ("java-db" if java else "db")
    metadata_path = directory / "metadata.json"
    metadata_digest = _file_digest(metadata_path, 16384, cancellation)
    try:
        metadata = _json(metadata_path.read_bytes())
        if (
            not isinstance(metadata, dict)
            or type(metadata.get("Version")) is not int
            or metadata["Version"] != (1 if java else 2)
        ):
            raise RuntimeScanError()
        updated = _timestamp(metadata.get("UpdatedAt"))
        next_update = _timestamp(metadata.get("NextUpdate"))
        if (
            next_update <= updated
            or _file_digest(metadata_path, 16384, cancellation) != metadata_digest
        ):
            raise RuntimeScanError()
        return {
            "databaseSha256": _file_digest(
                directory / ("trivy-java.db" if java else "trivy.db"),
                MAX_DB_BYTES,
                cancellation,
            ),
            "metadataSha256": metadata_digest,
            "updatedAt": _instant(updated),
            "nextUpdate": _instant(next_update),
        }
    except OSError:
        raise RuntimeScanError("RUNTIME_SCAN_DATABASE_INVALID") from None


def prepare_manifest(
    binary_path: Path, cache_dir: Path, cancellation: threading.Event | None = None
) -> dict[str, Any]:
    """Measure local inputs for explicit human approval; never download or update."""
    binary, cache = _path(str(binary_path)), _path(str(cache_dir))
    return {
        "schemaVersion": "runtime-scan-profile-manifest-v1",
        "profileName": "runtime-vuln-offline-v1",
        "commandTemplateVersion": "trivy-runtime-vuln-v1",
        "scanner": {
            "kind": "trivy",
            "version": VERSION,
            "sourceCommit": SOURCE_COMMIT,
            "archiveSha256": ARCHIVE_DIGEST,
            "binarySha256": _file_digest(binary, MAX_BINARY_BYTES, cancellation),
        },
        "database": {
            "vulnerability": _database(cache, False, cancellation),
            "java": _database(cache, True, cancellation),
        },
        "limits": dict(LIMITS),
    }


def validate_manifest(manifest: dict[str, Any]) -> None:
    try:
        if (
            set(manifest)
            != {
                "schemaVersion",
                "profileName",
                "commandTemplateVersion",
                "scanner",
                "database",
                "limits",
            }
            or manifest["schemaVersion"] != "runtime-scan-profile-manifest-v1"
            or manifest["profileName"] != "runtime-vuln-offline-v1"
            or manifest["commandTemplateVersion"] != "trivy-runtime-vuln-v1"
        ):
            raise RuntimeScanError()
        scanner = manifest["scanner"]
        if (
            not isinstance(scanner, dict)
            or set(scanner)
            != {"kind", "version", "sourceCommit", "archiveSha256", "binarySha256"}
            or scanner["kind"] != "trivy"
            or scanner["version"] != VERSION
            or scanner["sourceCommit"] != SOURCE_COMMIT
            or scanner["archiveSha256"] != ARCHIVE_DIGEST
            or not isinstance(scanner["binarySha256"], str)
            or DIGEST.fullmatch(scanner["binarySha256"]) is None
        ):
            raise RuntimeScanError()
        if not isinstance(manifest["limits"], dict) or _canonical(
            manifest["limits"]
        ) != _canonical(LIMITS):
            raise RuntimeScanError()
        database = manifest["database"]
        if not isinstance(database, dict) or set(database) != {"vulnerability", "java"}:
            raise RuntimeScanError()
        for facts in database.values():
            if not isinstance(facts, dict) or set(facts) != {
                "databaseSha256",
                "metadataSha256",
                "updatedAt",
                "nextUpdate",
            }:
                raise RuntimeScanError()
            for field in ("databaseSha256", "metadataSha256"):
                if (
                    not isinstance(facts[field], str)
                    or DIGEST.fullmatch(facts[field]) is None
                ):
                    raise RuntimeScanError()
            updated, next_update = (
                _timestamp(facts["updatedAt"]),
                _timestamp(facts["nextUpdate"]),
            )
            if (
                _instant(updated) != facts["updatedAt"]
                or _instant(next_update) != facts["nextUpdate"]
                or next_update <= updated
            ):
                raise RuntimeScanError()
    except KeyError, TypeError:
        raise RuntimeScanError() from None


def build_scan_command(
    binary: Path, cache: Path, socket_path: Path, report: Path, config_digest: str
) -> list[str]:
    if DIGEST.fullmatch(config_digest) is None:
        raise RuntimeScanError("RUNTIME_SCAN_SUBJECT_INVALID")
    return [
        str(binary),
        "image",
        "--image-src",
        "docker",
        "--docker-host",
        f"unix://{socket_path}",
        "--cache-dir",
        str(cache),
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--offline-scan",
        "--config=",
        "--ignorefile=",
        "--secret-config=",
        "--scanners",
        "vuln",
        "--include-dev-deps",
        "--format",
        "json",
        "--output",
        str(report),
        "--timeout",
        "300s",
        "--max-image-size",
        "2147483648",
        "--exit-code",
        "0",
        "--quiet",
        config_digest,
    ]


_LIMITED_EXEC = (
    "import ctypes,os,resource,signal,subprocess,sys,time\n"
    "parent=int(sys.argv[1]); timeout=float(sys.argv[2]); argv=sys.argv[3:]\n"
    "if parent<1 or not 0<timeout<=300 or not argv: raise SystemExit(125)\n"
    "def stop(_signum=None,_frame=None): os.killpg(os.getpgrp(),signal.SIGKILL)\n"
    "signal.signal(signal.SIGTERM,stop)\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]\n"
    "libc.prctl.restype=ctypes.c_int\n"
    "if libc.prctl(1,signal.SIGTERM,0,0,0)!=0 or libc.prctl(38,1,0,0,0)!=0: raise SystemExit(125)\n"
    "if os.getppid()!=parent: stop()\n"
    "os.umask(0o077)\n"
    "limits=((resource.RLIMIT_CPU,300),(resource.RLIMIT_AS,4294967296),"
    "(resource.RLIMIT_NOFILE,256),(resource.RLIMIT_CORE,0),(resource.RLIMIT_FSIZE,4294967296))\n"
    "for kind,limit in limits:\n"
    "    hard=resource.getrlimit(kind)[1]\n"
    "    bounded=limit if hard==resource.RLIM_INFINITY else min(limit,hard)\n"
    "    resource.setrlimit(kind,(bounded,bounded))\n"
    "child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,shell=False)\n"
    "deadline=time.monotonic()+timeout\n"
    "while child.poll() is None:\n"
    "    if os.getppid()!=parent or time.monotonic()>=deadline: stop()\n"
    "    time.sleep(0.02)\n"
    "code=child.returncode\n"
    "raise SystemExit(code if code>=0 else 128-code)\n"
)


def _stop(process: subprocess.Popen[bytes]) -> None:
    kill_group = getattr(os, "killpg", None)
    kill_signal = getattr(signal, "SIGKILL", None)
    if not callable(kill_group) or not isinstance(kill_signal, int):
        raise RuntimeScanError("RUNTIME_SCAN_PLATFORM_UNSUPPORTED")
    try:
        kill_group(process.pid, kill_signal)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        raise RuntimeScanError("RUNTIME_SCAN_PROCESS_STUCK") from None


def _capture(
    argv: list[str],
    directory: Path,
    environment: dict[str, str],
    cancellation: threading.Event,
    *,
    timeout: float,
    report: Path | None = None,
) -> tuple[bytes, bytes]:
    process: subprocess.Popen[bytes] | None = None
    output = [bytearray(), bytearray()]
    output_lock = threading.Lock()
    overflow = threading.Event()
    read_failed = threading.Event()
    threads: list[threading.Thread] = []
    successful = False

    def drain(stream: BinaryIO, index: int) -> None:
        try:
            while chunk := stream.read(16384):
                with output_lock:
                    remaining = MAX_OUTPUT_BYTES - len(output[0]) - len(output[1])
                    output[index].extend(chunk[: max(0, remaining)])
                    if len(chunk) > remaining:
                        overflow.set()
        except OSError, ValueError:
            read_failed.set()

    try:
        # A separate helper sets limits and owns the scanner process group.
        # Its parent-death signal and independent deadline survive supervisor
        # failure; preexec_fn would be unsafe with heartbeat/renewal threads.
        process = subprocess.Popen(  # noqa: S603 - fixed helper and approved executable with allowlisted argv
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _LIMITED_EXEC,
                str(os.getpid()),
                str(timeout),
                *argv,
            ],
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
        )
        if process.stdout is None or process.stderr is None:
            raise RuntimeScanError("RUNTIME_SCAN_PROCESS_FAILED")
        threads = [
            threading.Thread(target=drain, args=(stream, index), daemon=True)
            for index, stream in enumerate((process.stdout, process.stderr))
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if cancellation.is_set():
                raise RuntimeScanError("RUNTIME_SCAN_CANCELLED")
            if time.monotonic() >= deadline:
                raise RuntimeScanError("RUNTIME_SCAN_TIMEOUT")
            if overflow.is_set() or read_failed.is_set():
                raise RuntimeScanError("RUNTIME_SCAN_OUTPUT_LIMIT")
            if (
                report is not None
                and report.exists()
                and report.stat().st_size > MAX_REPORT_BYTES
            ):
                raise RuntimeScanError("RUNTIME_SCAN_REPORT_LIMIT")
            time.sleep(0.02)
        for thread in threads:
            thread.join(timeout=3)
        if (
            any(thread.is_alive() for thread in threads)
            or overflow.is_set()
            or read_failed.is_set()
        ):
            raise RuntimeScanError("RUNTIME_SCAN_OUTPUT_LIMIT")
        if cancellation.is_set():
            raise RuntimeScanError("RUNTIME_SCAN_CANCELLED")
        if process.returncode != 0:
            if time.monotonic() >= deadline:
                raise RuntimeScanError("RUNTIME_SCAN_TIMEOUT")
            raise RuntimeScanError("RUNTIME_SCAN_PROCESS_FAILED")
        successful = True
        return bytes(output[0]), bytes(output[1])
    except OSError, subprocess.SubprocessError:
        raise RuntimeScanError("RUNTIME_SCAN_PROCESS_FAILED") from None
    finally:
        if process is not None:
            if not successful or process.poll() is None:
                _stop(process)
            for thread in threads:
                thread.join(timeout=3)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()


def _local_profile(
    local: dict[str, Any], leased: dict[str, Any]
) -> tuple[dict[str, Any], Path, Path, Path, Path]:
    if set(local) != {
        "manifest",
        "binaryPath",
        "cacheDir",
        "dockerSocket",
        "workRoot",
    } or not isinstance(local.get("manifest"), dict):
        raise RuntimeScanError()
    manifest = local["manifest"]
    validate_manifest(manifest)
    if set(leased) != {
        "jobId",
        "attemptId",
        "runId",
        "configDigest",
        "profileDigest",
        "manifestDigest",
    }:
        raise RuntimeScanError("RUNTIME_SCAN_LEASE_INVALID")
    for field in ("jobId", "attemptId", "runId"):
        if not isinstance(leased[field], str) or UUID.fullmatch(leased[field]) is None:
            raise RuntimeScanError("RUNTIME_SCAN_LEASE_INVALID")
    for field in ("configDigest", "profileDigest", "manifestDigest"):
        if (
            not isinstance(leased[field], str)
            or DIGEST.fullmatch(leased[field]) is None
        ):
            raise RuntimeScanError("RUNTIME_SCAN_LEASE_INVALID")
    if leased["manifestDigest"] != manifest_digest(manifest) or leased[
        "profileDigest"
    ] != profile_digest(manifest):
        raise RuntimeScanError("RUNTIME_SCAN_PROFILE_MISMATCH")
    return (
        manifest,
        _path(local["binaryPath"]),
        _path(local["cacheDir"]),
        _path(local["dockerSocket"]),
        _path(local["workRoot"]),
    )


def cleanup_execution(report_path: Path, work_root: Path) -> None:
    """Delete only this wrapper's private run directory beneath the given root."""
    try:
        root = _path(str(work_root)).resolve(strict=True)
        directory = report_path.parent
        if (
            report_path.name != "report.json"
            or directory.is_symlink()
            or directory.resolve(strict=True).parent != root
            or re.fullmatch(
                r"runtime-scan-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
                directory.name,
            )
            is None
        ):
            raise RuntimeScanError("RUNTIME_SCAN_CLEANUP_REFUSED")
        facts = directory.stat()
        if os.name == "posix" and (
            facts.st_uid != _effective_uid() or stat.S_IMODE(facts.st_mode) & 0o077
        ):
            raise RuntimeScanError("RUNTIME_SCAN_CLEANUP_REFUSED")
        shutil.rmtree(directory)
    except OSError:
        raise RuntimeScanError("RUNTIME_SCAN_CLEANUP_FAILED") from None


def _run_directory(root: Path, leased: dict[str, Any]) -> Path:
    return root / f"runtime-scan-{leased['jobId']}-{leased['attemptId']}"


def _persist_execution(report: Path, execution: dict[str, object]) -> None:
    try:
        descriptor = os.open(report, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        descriptor = os.open(
            report.parent / "execution.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(_canonical(execution))
            destination.flush()
            os.fsync(destination.fileno())
        directory = os.open(report.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError:
        raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID") from None


def recover_execution(
    local_profile: dict[str, Any], leased_subject: dict[str, Any]
) -> ScanExecution | None:
    """Recover only an exact durable receipt; never infer execution from a file."""
    approved, _, _, _, root = _local_profile(local_profile, leased_subject)
    directory = _run_directory(root, leased_subject)
    if not directory.exists():
        return None
    try:
        if directory.is_symlink() or directory.resolve(
            strict=True
        ).parent != root.resolve(strict=True):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        facts = directory.stat()
        if os.name == "posix" and (
            facts.st_uid != _effective_uid() or stat.S_IMODE(facts.st_mode) & 0o077
        ):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        metadata_path, report = directory / "execution.json", directory / "report.json"
        metadata_digest = _file_digest(metadata_path, 32768)
        execution = _json(metadata_path.read_bytes())
        if not isinstance(execution, dict) or set(execution) != {
            "schemaVersion",
            "startedAt",
            "completedAt",
            "configDigest",
            "profileDigest",
            "manifestDigest",
            "scannerArtifactDigest",
            "reportSha256",
            "reportSizeBytes",
            "outcome",
            "analyzerOutcomes",
        }:
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        if (
            execution["schemaVersion"] != "runtime-scan-execution-v1"
            or execution["outcome"] != "succeeded"
            or any(
                execution[key] != leased_subject[key]
                for key in ("configDigest", "profileDigest", "manifestDigest")
            )
            or execution["scannerArtifactDigest"] != approved["scanner"]["binarySha256"]
        ):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        started, completed = (
            _timestamp(execution["startedAt"]),
            _timestamp(execution["completedAt"]),
        )
        if (
            _instant(started) != execution["startedAt"]
            or _instant(completed) != execution["completedAt"]
            or not 0 <= (completed - started).total_seconds() <= 310
        ):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        expected_analyzers = [
            {"analyzer": "vulnerability_library", "outcome": "complete"},
            {"analyzer": "vulnerability_os", "outcome": "complete"},
        ]
        if (
            execution["analyzerOutcomes"] != expected_analyzers
            or type(execution["reportSizeBytes"]) is not int
            or not 1 <= execution["reportSizeBytes"] <= MAX_REPORT_BYTES
            or not isinstance(execution["reportSha256"], str)
            or re.fullmatch(r"[a-f0-9]{64}", execution["reportSha256"]) is None
        ):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        if (
            _file_digest(report, MAX_REPORT_BYTES)
            != "sha256:" + execution["reportSha256"]
            or report.stat().st_size != execution["reportSizeBytes"]
            or _file_digest(metadata_path, 32768) != metadata_digest
        ):
            raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID")
        return ScanExecution(report, execution)
    except OSError, KeyError, TypeError, ValueError, RuntimeScanError:
        raise RuntimeScanError("RUNTIME_SCAN_PENDING_INVALID") from None


def execute(
    local_profile: dict[str, Any],
    leased_subject: dict[str, Any],
    cancellation: threading.Event,
) -> ScanExecution:
    """Run the locally approved executable on one exact local image config ID."""
    if (
        os.name != "posix"
        or platform.system() != "Linux"
        or platform.machine().lower() not in {"x86_64", "amd64"}
    ):
        raise RuntimeScanError("RUNTIME_SCAN_PLATFORM_UNSUPPORTED")
    manifest, binary, cache, socket_path, work_root = _local_profile(
        local_profile, leased_subject
    )
    if cancellation.is_set():
        raise RuntimeScanError("RUNTIME_SCAN_CANCELLED")
    now = datetime.now(UTC)
    for facts in manifest["database"].values():
        if _timestamp(facts["nextUpdate"]) <= now or _timestamp(
            facts["updatedAt"]
        ) > now + timedelta(minutes=5):
            raise RuntimeScanError("RUNTIME_SCAN_DATABASE_EXPIRED")
    try:
        if not os.access(binary, os.X_OK) or not stat.S_ISSOCK(
            socket_path.stat().st_mode
        ):
            raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        work_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_facts = work_root.stat()
        if (
            root_facts.st_uid != _effective_uid()
            or stat.S_IMODE(root_facts.st_mode) & 0o077
        ):
            raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        cache_facts = cache.stat()
        if (
            not stat.S_ISDIR(cache_facts.st_mode)
            or cache_facts.st_uid != _effective_uid()
            or stat.S_IMODE(cache_facts.st_mode) & 0o077
        ):
            raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID")
        if prepare_manifest(binary, cache, cancellation) != manifest:
            raise RuntimeScanError("RUNTIME_SCAN_PROFILE_MISMATCH")
        directory = _run_directory(work_root, leased_subject)
        directory.mkdir(mode=0o700, exist_ok=False)
        report = directory / "report.json"
        successful = False
        try:
            temporary = directory / "tmp"
            temporary.mkdir(mode=0o700)
            environment = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": str(directory),
                "TMPDIR": str(temporary),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "GOMAXPROCS": "2",
                "GOMEMLIMIT": "1073741824",
            }
            version_bytes, _ = _capture(
                [str(binary), "version", "--format", "json"],
                directory,
                environment,
                cancellation,
                timeout=30,
            )
            version = _json(version_bytes)
            if not isinstance(version, dict) or version.get("Version") != VERSION:
                raise RuntimeScanError("RUNTIME_SCAN_VERSION_MISMATCH")
            descriptor = os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            started = datetime.now(UTC)
            _capture(
                build_scan_command(
                    binary, cache, socket_path, report, leased_subject["configDigest"]
                ),
                directory,
                environment,
                cancellation,
                timeout=300,
                report=report,
            )
            completed = datetime.now(UTC)
            if prepare_manifest(binary, cache, cancellation) != manifest:
                raise RuntimeScanError("RUNTIME_SCAN_INPUT_CHANGED")
            report_digest = _file_digest(report, MAX_REPORT_BYTES)
            body = _json(report.read_bytes())
            if (
                not isinstance(body, dict)
                or type(body.get("SchemaVersion")) is not int
                or body["SchemaVersion"] != 2
                or not isinstance(body.get("Metadata"), dict)
                or body["Metadata"].get("ImageID") != leased_subject["configDigest"]
                or not isinstance(body.get("Results"), list)
                or not body["Results"]
            ):
                raise RuntimeScanError("RUNTIME_SCAN_REPORT_INVALID")
            if _file_digest(report, MAX_REPORT_BYTES) != report_digest:
                raise RuntimeScanError("RUNTIME_SCAN_INPUT_CHANGED")
            if cancellation.is_set():
                raise RuntimeScanError("RUNTIME_SCAN_CANCELLED")
            execution: dict[str, object] = {
                "schemaVersion": "runtime-scan-execution-v1",
                "startedAt": _instant(started),
                "completedAt": _instant(completed),
                "configDigest": leased_subject["configDigest"],
                "profileDigest": leased_subject["profileDigest"],
                "manifestDigest": leased_subject["manifestDigest"],
                "scannerArtifactDigest": manifest["scanner"]["binarySha256"],
                "reportSha256": report_digest.removeprefix("sha256:"),
                "reportSizeBytes": report.stat().st_size,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": "vulnerability_library", "outcome": "complete"},
                    {"analyzer": "vulnerability_os", "outcome": "complete"},
                ],
            }
            _persist_execution(report, execution)
            successful = True
            return ScanExecution(report, execution)
        finally:
            if not successful:
                cleanup_execution(report, work_root)
    except OSError:
        raise RuntimeScanError("RUNTIME_SCAN_INPUT_INVALID") from None
