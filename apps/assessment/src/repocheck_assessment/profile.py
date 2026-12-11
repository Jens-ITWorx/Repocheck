"""Fixed public execution contract; local paths never come from a server job."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

VERSION = "0.75.0"
SOURCE_COMMIT = "591e9799316a602e703f0b484f6c6d7b234ec8f3"
ARCHIVE_SHA = "sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
LIMITS = {
    "timeoutSeconds": 300,
    "maximumReportBytes": 16777216,
    "maximumOutputBytes": 65536,
    "maximumArchiveBytes": 67108864,
    "maximumSourceBytes": 268435456,
    "maximumFileBytes": 16777216,
    "maximumFiles": 20000,
    "maximumDepth": 32,
    "maximumPathBytes": 512,
}
BUNDLE_FILES = (
    "__init__.py",
    "archive.py",
    "client.py",
    "container_scan.py",
    "executor.py",
    "guardian.py",
    "main.py",
    "process.py",
    "profile.py",
    "provider.py",
    "state.py",
    "workspace.py",
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
ANALYZERS = [
    "misconfiguration_config",
    "secret_filesystem",
    "vulnerability_library",
    "vulnerability_os",
]


class AssessmentExecutionError(Exception):
    def __init__(self, code: str = "ASSESSMENT_PROFILE_INVALID"):
        self.code = code
        super().__init__(code)


def effective_uid() -> int:
    function = getattr(os, "geteuid", None)
    if not callable(function):
        raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
    return int(function())


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def instant(value: datetime) -> str:
    return (
        value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def timestamp(value: object) -> datetime:
    try:
        if (
            not isinstance(value, str)
            or re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
                value,
            )
            is None
        ):
            raise ValueError
        parsed = datetime.fromisoformat(value)
        if instant(parsed) != value:
            raise ValueError
        return parsed
    except ValueError, OverflowError:
        raise AssessmentExecutionError() from None


def unique(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise AssessmentExecutionError()
    return dict(pairs)


def read_json(raw: bytes) -> Any:
    try:
        return json.loads(
            raw,
            object_pairs_hook=unique,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
    except ValueError, UnicodeError, RecursionError:
        raise AssessmentExecutionError() from None


def file_digest(path: Path, maximum: int, cancel: threading.Event | None = None) -> str:
    descriptor = None
    try:
        if not path.is_absolute() or any(
            parent.is_symlink() for parent in (path, *path.parents)
        ):
            raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        facts = os.fstat(descriptor)
        if (
            not stat.S_ISREG(facts.st_mode)
            or facts.st_nlink != 1
            or not 0 < facts.st_size <= maximum
        ):
            raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
        if os.name == "posix" and (
            facts.st_uid not in (0, effective_uid())
            or stat.S_IMODE(facts.st_mode) & 0o022
        ):
            raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
        value = hashlib.sha256()
        total = 0
        while True:
            if cancel is not None and cancel.is_set():
                raise AssessmentExecutionError("ASSESSMENT_CANCELLED")
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > maximum:
                raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
            value.update(block)
        after = os.fstat(descriptor)
        if total != facts.st_size or (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ) != (facts.st_size, facts.st_mtime_ns, facts.st_ctime_ns):
            raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
        return "sha256:" + value.hexdigest()
    except OSError:
        raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def bundle_digest() -> str:
    root = Path(__file__).resolve().parent
    return digest(
        {
            "schemaVersion": "assessment-executor-bundle-v1",
            "files": {
                name: file_digest(root / name, 1024 * 1024) for name in BUNDLE_FILES
            },
        }
    )


def validate_manifest(raw: object) -> dict[str, Any]:
    try:
        if not isinstance(raw, dict) or set(raw) != {
            "schemaVersion",
            "profileName",
            "commandTemplateVersion",
            "imageReference",
            "executorArtifactDigest",
            "isolationProfile",
            "isolationEnvironmentDigest",
            "scanner",
            "database",
            "limits",
        }:
            raise ValueError
        if (
            raw["schemaVersion"] != "assessment-executor-manifest-v1"
            or raw["profileName"] != "external-quick-offline-v1"
            or raw["commandTemplateVersion"] != "trivy-assessment-quick-v1"
            or raw["isolationProfile"] != "docker-rootless-isolated-v1"
        ):
            raise ValueError
        image = raw["imageReference"]
        if (
            not isinstance(raw["isolationEnvironmentDigest"], str)
            or DIGEST.fullmatch(raw["isolationEnvironmentDigest"]) is None
        ):
            raise ValueError
        if (
            not isinstance(image, str)
            or re.fullmatch(r"[a-z0-9][a-z0-9./:_-]{0,254}@sha256:[0-9a-f]{64}", image)
            is None
            or "//" in image
            or ".." in image
            or not isinstance(raw["executorArtifactDigest"], str)
            or DIGEST.fullmatch(raw["executorArtifactDigest"]) is None
        ):
            raise ValueError
        scanner = raw["scanner"]
        if (
            not isinstance(scanner, dict)
            or set(scanner)
            != {"kind", "version", "sourceCommit", "archiveSha256", "binarySha256"}
            or scanner["kind"] != "trivy"
            or scanner["version"] != VERSION
            or scanner["sourceCommit"] != SOURCE_COMMIT
            or scanner["archiveSha256"] != ARCHIVE_SHA
            or not isinstance(scanner["binarySha256"], str)
            or DIGEST.fullmatch(scanner["binarySha256"]) is None
        ):
            raise ValueError
        database = raw["database"]
        if not isinstance(database, dict) or set(database) != {"vulnerability", "java"}:
            raise ValueError
        for value in database.values():
            if (
                not isinstance(value, dict)
                or set(value)
                != {"databaseSha256", "metadataSha256", "updatedAt", "nextUpdate"}
                or any(
                    not isinstance(value[key], str)
                    or DIGEST.fullmatch(value[key]) is None
                    for key in ("databaseSha256", "metadataSha256")
                )
                or timestamp(value["nextUpdate"]) <= timestamp(value["updatedAt"])
            ):
                raise ValueError
        if (
            not isinstance(raw["limits"], dict)
            or raw["limits"] != LIMITS
            or any(type(value) is not int for value in raw["limits"].values())
        ):
            raise ValueError
        return read_json(canonical(raw))
    except ValueError, TypeError, KeyError, RecursionError:
        raise AssessmentExecutionError() from None


def measure_database(cache: Path, java: bool) -> dict[str, str]:
    directory = cache / ("java-db" if java else "db")
    metadata = directory / "metadata.json"
    before = file_digest(metadata, 16384)
    raw = read_json(metadata.read_bytes())
    if (
        not isinstance(raw, dict)
        or type(raw.get("Version")) is not int
        or raw["Version"] != (1 if java else 2)
    ):
        raise AssessmentExecutionError("ASSESSMENT_DATABASE_INVALID")
    updated, next_update = (
        datetime.fromisoformat(raw["UpdatedAt"]),
        datetime.fromisoformat(raw["NextUpdate"]),
    )
    if (
        updated.tzinfo is None
        or next_update.tzinfo is None
        or next_update <= updated
        or file_digest(metadata, 16384) != before
    ):
        raise AssessmentExecutionError("ASSESSMENT_DATABASE_INVALID")
    return {
        "databaseSha256": file_digest(
            directory / ("trivy-java.db" if java else "trivy.db"), 2147483648
        ),
        "metadataSha256": before,
        "updatedAt": instant(updated),
        "nextUpdate": instant(next_update),
    }


def prepare_manifest(
    image_reference: str, binary: Path, cache: Path, isolation_environment_digest: str
) -> dict[str, Any]:
    try:
        return validate_manifest(
            {
                "schemaVersion": "assessment-executor-manifest-v1",
                "profileName": "external-quick-offline-v1",
                "commandTemplateVersion": "trivy-assessment-quick-v1",
                "imageReference": image_reference,
                "executorArtifactDigest": bundle_digest(),
                "isolationProfile": "docker-rootless-isolated-v1",
                "isolationEnvironmentDigest": isolation_environment_digest,
                "scanner": {
                    "kind": "trivy",
                    "version": VERSION,
                    "sourceCommit": SOURCE_COMMIT,
                    "archiveSha256": ARCHIVE_SHA,
                    "binarySha256": file_digest(binary, 1073741824),
                },
                "database": {
                    "vulnerability": measure_database(cache, False),
                    "java": measure_database(cache, True),
                },
                "limits": dict(LIMITS),
            }
        )
    except OSError, ValueError, TypeError, KeyError, OverflowError:
        raise AssessmentExecutionError() from None


def profile_document(manifest: dict[str, Any]) -> dict[str, Any]:
    manifest = validate_manifest(manifest)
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
        "subjectType": "assessment_source",
        "scopeMode": "whole_subject",
        "enabledAnalyzers": list(ANALYZERS),
        "filters": {
            "includePaths": [],
            "excludePaths": [],
            "excludedRuleIds": [],
            "excludedPackageIds": [],
            "severityAllowlist": None,
            "ignoreUnfixed": False,
            "ignorePolicyDigest": None,
        },
        "externalConfigDigest": digest(manifest),
        "externalConfigMode": "default_full",
    }


def profile_digest(manifest: dict[str, Any]) -> str:
    return digest(profile_document(manifest))
