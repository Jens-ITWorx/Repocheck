"""Fixed protocol identities, bounds and local artifact integrity."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,439}@sha256:[0-9a-f]{64}\Z")
FUNCTIONAL_CASES = [
    "functional.create",
    "functional.health",
    "functional.not_found",
    "functional.overwrite",
    "functional.read",
]
SECURITY_CASES = [
    "security.absolute_path",
    "security.control",
    "security.invalid_json",
    "security.invalid_keys",
    "security.method",
    "security.oversized_body",
    "security.stored_quota",
    "security.traversal",
    "security.unicode",
]
LIMITS = {
    "timeoutSeconds": 600,
    "maximumCandidateBytes": 262144,
    "maximumOutputBytes": 65536,
    "maximumArtifactBytes": 8388608,
    "maximumFrameBytes": 65536,
    "maximumFrames": 256,
    "maximumResponseBytes": 32768,
    "candidateMemoryBytes": 268435456,
    "evaluatorMemoryBytes": 268435456,
    "candidateCpuMillis": 1000,
    "evaluatorCpuMillis": 1000,
    "maximumPids": 64,
    "maximumWritableBytes": 16777216,
}


class LabExecutionError(Exception):
    def __init__(self, code: str = "LAB_PROFILE_INVALID") -> None:
        self.code = code
        super().__init__(code)


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in items:
        if key in value:
            raise ValueError("Duplicate protocol key")
        value[key] = item
    return value


def _constant(_value: str) -> None:
    raise ValueError("Non-JSON protocol value")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite protocol number")
    return number


def read_json(raw: bytes) -> Any:
    try:
        if not isinstance(raw, bytes) or not 0 < len(raw) <= 2 * 1048576:
            raise ValueError("Invalid protocol size")
        return json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_finite_float,
        )
    except ValueError, UnicodeError, RecursionError:
        raise LabExecutionError("LAB_EXECUTION_INVALID") from None


def timestamp(value: object) -> datetime:
    try:
        if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", value
        ):
            raise ValueError
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise LabExecutionError("LAB_EXECUTION_INVALID") from None


def instant(value: datetime | None = None) -> str:
    return (
        (value or datetime.now(UTC))
        .astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def suite(kind: str) -> dict[str, object]:
    if kind not in {"functional", "security"}:
        raise LabExecutionError()
    ids = FUNCTIONAL_CASES if kind == "functional" else SECURITY_CASES
    identifier = f"python-http-upload-{kind}-v1"
    contract = {
        "schemaVersion": "lab-suite-contract-v1",
        "suiteId": identifier,
        "version": 1,
        "caseIds": ids,
        "serviceContract": "python-http-upload-v1",
    }
    return {
        "suiteId": identifier,
        "version": 1,
        "digest": digest(contract),
        "caseIds": list(ids),
    }


def read_manifest(raw: object) -> dict[str, Any]:
    keys = {
        "schemaVersion",
        "profileName",
        "commandTemplateVersion",
        "isolationProfile",
        "candidateImageReference",
        "evaluatorImageReference",
        "executorArtifactDigest",
        "relayArtifactDigest",
        "evaluatorArtifactDigest",
        "isolationEnvironmentDigest",
        "functionalSuite",
        "securitySuite",
        "scoringVersion",
        "limits",
    }
    if not isinstance(raw, dict) or set(raw) != keys:
        raise LabExecutionError()
    literals = {
        "schemaVersion": "lab-executor-manifest-v1",
        "profileName": "python-http-upload-isolated-v1",
        "commandTemplateVersion": "lab-upload-relay-v1",
        "isolationProfile": "docker-runsc-separated-v1",
        "scoringVersion": "lab-case-counts-v1",
    }
    if (
        any(raw.get(key) != value for key, value in literals.items())
        or raw["functionalSuite"] != suite("functional")
        or raw["securitySuite"] != suite("security")
        or raw["limits"] != LIMITS
    ):
        raise LabExecutionError()
    if any(
        type(raw[key].get("version")) is not int
        for key in ("functionalSuite", "securitySuite")
    ):
        raise LabExecutionError()
    if any(
        not isinstance(raw[key], str) or DIGEST.fullmatch(raw[key]) is None
        for key in (
            "executorArtifactDigest",
            "relayArtifactDigest",
            "evaluatorArtifactDigest",
            "isolationEnvironmentDigest",
        )
    ):
        raise LabExecutionError()
    for key in ("candidateImageReference", "evaluatorImageReference"):
        if not isinstance(raw[key], str) or IMAGE.fullmatch(raw[key]) is None:
            raise LabExecutionError()
    if (
        raw["candidateImageReference"].split("@", 1)[1]
        == raw["evaluatorImageReference"].split("@", 1)[1]
    ):
        raise LabExecutionError()
    # JSON equality must not admit bools as the integer one in a signed profile.
    if any(type(value) is not int for value in raw["limits"].values()):
        raise LabExecutionError()
    return raw


def file_digest(path: Path, maximum: int = 1048576) -> str:
    try:
        if not path.is_absolute() or any(
            item.is_symlink() for item in (path, *path.parents)
        ):
            raise ValueError
        before = path.stat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 < before.st_size <= maximum
        ):
            raise ValueError
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as source:
            opened = os.fstat(source.fileno())
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError
            raw = source.read(maximum + 1)
        if len(raw) != before.st_size:
            raise ValueError
        return "sha256:" + hashlib.sha256(raw).hexdigest()
    except OSError, ValueError:
        raise LabExecutionError("LAB_PROFILE_INVALID") from None


def source_fingerprint() -> str:
    root = Path(__file__).resolve().parent
    paths = sorted(root.rglob("*.py"))
    if not 8 <= len(paths) <= 32:
        raise LabExecutionError()
    return digest(
        {
            "schemaVersion": "lab-executor-source-v1",
            "files": [
                {"path": path.relative_to(root).as_posix(), "sha256": file_digest(path)}
                for path in paths
            ],
        }
    )


def candidate_identity(raw: bytes) -> tuple[str, str]:
    if (
        not isinstance(raw, bytes)
        or not 0 < len(raw) <= LIMITS["maximumCandidateBytes"]
        or b"\0" in raw
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    try:
        raw.decode("utf-8", errors="strict")
    except UnicodeError:
        raise LabExecutionError("LAB_EXECUTION_INVALID") from None
    sha = "sha256:" + hashlib.sha256(raw).hexdigest()
    return sha, digest(
        {
            "schemaVersion": "lab-candidate-v1",
            "files": [{"path": "app.py", "bytes": len(raw), "sha256": sha}],
        }
    )


def validate_local(local: object) -> dict[str, Any]:
    if (
        not isinstance(local, dict)
        or set(local)
        != {
            "schemaVersion",
            "profileId",
            "manifestDigest",
            "manifest",
            "dockerBinary",
            "dockerSocket",
            "workRoot",
            "ownerId",
        }
        or local.get("schemaVersion") != "lab-executor-local-v1"
    ):
        raise LabExecutionError()
    if any(
        not isinstance(local[key], str) or UUID.fullmatch(local[key]) is None
        for key in ("profileId", "ownerId")
    ):
        raise LabExecutionError()
    manifest = read_manifest(local["manifest"])
    if (
        digest(manifest) != local["manifestDigest"]
        or manifest["executorArtifactDigest"] != source_fingerprint()
    ):
        raise LabExecutionError("LAB_ARTIFACT_MISMATCH")
    artifacts = Path(__file__).resolve().parent / "artifacts"
    for field, name in (
        ("relayArtifactDigest", "relay.py"),
        ("evaluatorArtifactDigest", "evaluator.py"),
    ):
        if manifest[field] != file_digest(artifacts / name):
            raise LabExecutionError("LAB_ARTIFACT_MISMATCH")
    for key in ("dockerBinary", "dockerSocket", "workRoot"):
        value = local[key]
        if (
            not isinstance(value, str)
            or not Path(value).is_absolute()
            or any(char in value for char in ("\0", "\n", "\r", ","))
            or any(item.is_symlink() for item in (Path(value), *Path(value).parents))
        ):
            raise LabExecutionError()
    return local
