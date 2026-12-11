#!/usr/bin/env python3
"""Read protected backup metadata and emit one bounded operational health result."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import stat
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

DAILY_NAME = re.compile(r"[0-9]{8}T[0-9]{6}Z")
RECEIPT_NAME = re.compile(r"restore-([0-9]{8}T[0-9]{6}Z)\.json")
SHA256 = re.compile(r"[0-9a-f]{64}")
TIMESTAMP = "%Y%m%dT%H%M%SZ"
FILE_TIME = "%Y-%m-%dT%H:%M:%SZ"
MAX_METADATA_BYTES = 16_384
RECOVERY_POINT_TARGET = timedelta(hours=24)
DEFAULT_RESTORE_WINDOW = timedelta(days=35)
BACKUP_V1 = "vulnweave-backup-v1"
BACKUP_V2 = "vulnweave-backup-v2"
BACKUP_V3 = "vulnweave-backup-v3"
FINGERPRINT_SCHEMAS = {BACKUP_V2, BACKUP_V3}
BACKUP_SCHEMAS = {BACKUP_V1, *FINGERPRINT_SCHEMAS}


def read_metadata(path: Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_METADATA_BYTES:
        raise ValueError
    with path.open("rb") as metadata:
        data = metadata.read(MAX_METADATA_BYTES + 1)
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError
    return data


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def metadata_document(raw: bytes) -> dict:
    value = json.loads(raw, object_pairs_hook=unique_object)
    if type(value) is not dict:
        raise ValueError
    return value


def latest_path(directory: Path, pattern: re.Pattern[str]) -> Path | None:
    try:
        mode = directory.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(mode):
        raise ValueError
    return max(
        (path for path in directory.iterdir() if pattern.fullmatch(path.name)),
        key=lambda path: path.name,
        default=None,
    )


def time_from(value: str, fmt: str) -> datetime:
    result = datetime.strptime(value, fmt).replace(tzinfo=UTC)
    if result.strftime(fmt) != value:
        raise ValueError
    return result


def age_status(instant: datetime, now: datetime, maximum: timedelta) -> dict:
    age = now - instant
    status = "future" if age < timedelta(0) else "stale" if age > maximum else "fresh"
    return {
        "status": status,
        "at": instant.strftime(FILE_TIME),
        "ageSeconds": int(age.total_seconds()),
    }


def backup_status(root: Path, now: datetime, maximum: timedelta) -> dict:
    backup = latest_path(root / "daily", DAILY_NAME)
    if backup is None:
        return {"status": "missing"}
    instant = time_from(backup.name, TIMESTAMP)
    if not stat.S_ISDIR(backup.lstat().st_mode):
        raise ValueError
    raw = read_metadata(backup / "manifest.json")
    manifest = metadata_document(raw)
    created = time_from(manifest["createdAt"], FILE_TIME)
    dump = backup / "database.dump.enc"
    evidence = backup / "evidence"
    database = manifest.get("database", {})
    evidence_record = manifest.get("evidence", {})
    digest = database.get("sha256")
    if (
        manifest.get("schemaVersion") not in BACKUP_SCHEMAS
        or not instant <= created <= now
        or database.get("file") != dump.name
        or type(digest) is not str
        or not SHA256.fullmatch(digest)
        or not stat.S_ISREG(dump.lstat().st_mode)
        or dump.stat().st_size < 1
        or not stat.S_ISDIR(evidence.lstat().st_mode)
        or evidence_record.get("directory") != evidence.name
    ):
        raise ValueError
    if manifest["schemaVersion"] in FINGERPRINT_SCHEMAS and not SHA256.fullmatch(
        evidence_record.get("snapshotFingerprint", "")
    ):
        raise ValueError
    expected = {
        f"{digest}  {dump.name}",
        f"{hashlib.sha256(raw).hexdigest()}  manifest.json",
    }
    checksums = read_metadata(backup / "SHA256SUMS").decode("ascii").splitlines()
    if len(checksums) != len(expected) or set(checksums) != expected:
        raise ValueError
    return {
        **age_status(instant, now, maximum),
        "backup": backup.name,
        "recoveryPointTargetSeconds": int(RECOVERY_POINT_TARGET.total_seconds()),
        "withinRecoveryPointTarget": now - instant <= RECOVERY_POINT_TARGET,
    }


def restore_status(root: Path, now: datetime, maximum: timedelta) -> dict:
    receipt = latest_path(root / "receipts", RECEIPT_NAME)
    if receipt is None:
        return {"status": "missing"}
    published = time_from(
        receipt.name.removeprefix("restore-").removesuffix(".json"), TIMESTAMP
    )
    data = metadata_document(read_metadata(receipt))
    tested = time_from(data["testedAt"], FILE_TIME)
    snapshot = data["backup"]
    if DAILY_NAME.fullmatch(snapshot):
        backed_up = time_from(snapshot, TIMESTAMP)
        retained = root / "daily" / snapshot
    else:
        backed_up = time_from(snapshot, "%Y%m")
        retained = root / "monthly" / snapshot
    if (
        data.get("schemaVersion") != "vulnweave-restore-test-v1"
        or not backed_up <= published <= tested
        or data.get("result") not in {"passed", "failed"}
    ):
        raise ValueError
    status = age_status(tested, now, maximum)
    status["backup"] = snapshot
    duration = data.get("durationMilliseconds")
    if duration is not None and (
        type(duration) is not int or not 0 <= duration < 2**53
    ):
        raise ValueError
    status["durationMilliseconds"] = duration
    if data["result"] == "failed":
        status["status"] = "failed"
    else:
        counts, evidence = data["counts"], data["evidence"]
        present = evidence.get("snapshotPresent", evidence["listed"])
        retired = evidence.get("verifiedRetired", 0)
        for value in (
            counts["organisations"],
            counts["findings"],
            counts["evidenceObjects"],
            evidence["listed"],
            evidence["missing"],
            present,
            retired,
        ):
            if type(value) is not int or value < 0:
                raise ValueError
        if (
            data.get("reason") != "restored_and_complete"
            or not counts["organisations"]
            or evidence["listed"] != counts["evidenceObjects"]
            or evidence["missing"]
            or ("snapshotPresent" in evidence) != ("verifiedRetired" in evidence)
            or present + retired != evidence["listed"]
        ):
            raise ValueError
        verify_receipt_binding(retained, data)
    return status


def verify_receipt_binding(retained: Path, receipt: dict) -> None:
    manifest_digest = receipt.get("backupManifestSha256")
    fingerprint = receipt.get("snapshotFingerprint")
    declared_schema = receipt.get("backupSchemaVersion")
    if manifest_digest is not None and not SHA256.fullmatch(manifest_digest):
        raise ValueError
    if fingerprint is not None and (
        manifest_digest is None or not SHA256.fullmatch(fingerprint)
    ):
        raise ValueError
    if "backupSchemaVersion" in receipt and (
        declared_schema not in BACKUP_SCHEMAS
        or manifest_digest is None
        or (fingerprint is not None) != (declared_schema in FINGERPRINT_SCHEMAS)
    ):
        raise ValueError
    try:
        if not stat.S_ISDIR(retained.parent.lstat().st_mode):
            raise ValueError
        mode = retained.lstat().st_mode
    except FileNotFoundError:
        return  # Normal daily rotation can precede the next restore rehearsal.
    if not stat.S_ISDIR(mode):
        raise ValueError
    raw = read_metadata(retained / "manifest.json")
    if (
        manifest_digest is not None
        and hashlib.sha256(raw).hexdigest() != manifest_digest
    ):
        raise ValueError
    manifest = metadata_document(raw)
    schema = manifest.get("schemaVersion")
    if (
        schema not in BACKUP_SCHEMAS
        or (declared_schema is not None and declared_schema != schema)
        or (fingerprint is not None) != (schema in FINGERPRINT_SCHEMAS)
        or manifest.get("evidence", {}).get("snapshotFingerprint") != fingerprint
    ):
        raise ValueError


def check_status(
    reader: Callable[[Path, datetime, timedelta], dict],
    root: Path,
    now: datetime,
    maximum: timedelta,
) -> dict:
    try:
        return reader(root, now, maximum)
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as _error:
        return {"status": "invalid"}


def capacity_status(path: Path, minimum: int) -> dict:
    try:
        if not path.is_absolute() or not stat.S_ISDIR(path.lstat().st_mode):
            return {"status": "unavailable"}
        free = shutil.disk_usage(path).free
    except OSError:
        return {"status": "unavailable"}
    return {"status": "low" if free < minimum else "ok", "availableBytes": free}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-root", required=True, type=Path)
    parser.add_argument(
        "--require-recovery-point-target",
        action="store_true",
        help="Treat a backup past the 24-hour recovery point target as attention.",
    )
    parser.add_argument(
        "--max-restore-age-hours",
        type=int,
        help="Tighten the restore receipt age limit (1–840 hours, default 840).",
    )
    parser.add_argument(
        "--min-free-bytes",
        type=int,
        help="Require this many available bytes on the backup filesystem.",
    )
    parser.add_argument(
        "--check-filesystem",
        type=Path,
        action="append",
        default=[],
        help="Also check an absolute directory against --min-free-bytes (repeat up to 8 times).",
    )
    args = parser.parse_args()
    restore_window = DEFAULT_RESTORE_WINDOW
    if args.max_restore_age_hours is not None:
        if not 1 <= args.max_restore_age_hours <= 840:
            parser.error("--max-restore-age-hours must be between 1 and 840")
        restore_window = timedelta(hours=args.max_restore_age_hours)
    if args.min_free_bytes is not None and not 1 <= args.min_free_bytes < 2**53:
        parser.error("--min-free-bytes must be a positive safe integer")
    if args.check_filesystem and args.min_free_bytes is None:
        parser.error("--check-filesystem requires --min-free-bytes")
    if len(args.check_filesystem) > 8:
        parser.error("at most 8 additional filesystems can be checked")
    root = args.backup_root
    now = datetime.now(UTC)
    try:
        root_ready = root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode)
    except OSError:
        root_ready = False
    result: dict[str, object] = {"schemaVersion": "vulnweave-backup-status-v1"}
    if not root_ready:
        print(json.dumps({**result, "status": "unavailable"}))
        return 2
    backup = check_status(backup_status, root, now, timedelta(hours=26))
    restore = check_status(restore_status, root, now, restore_window)
    if args.max_restore_age_hours is not None:
        restore["maxAgeSeconds"] = int(restore_window.total_seconds())
    healthy = (
        backup["status"] == "fresh"
        and restore["status"] == "fresh"
        and (
            not args.require_recovery_point_target
            or backup.get("withinRecoveryPointTarget") is True
        )
    )
    if args.min_free_bytes is not None:
        filesystems = [
            capacity_status(path, args.min_free_bytes)
            for path in [root, *args.check_filesystem]
        ]
        result["capacity"] = {
            "minimumBytes": args.min_free_bytes,
            "filesystems": filesystems,
        }
        healthy = healthy and all(item["status"] == "ok" for item in filesystems)
    print(
        json.dumps(
            {
                **result,
                "status": "healthy" if healthy else "attention",
                "backup": backup,
                "restore": restore,
            }
        )
    )
    return 0 if healthy else 1


if __name__ == "__main__":
    raise SystemExit(main())
