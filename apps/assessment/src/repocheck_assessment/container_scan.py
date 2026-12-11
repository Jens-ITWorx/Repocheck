"""Fixed offline scanner entrypoint inside the separately qualified OCI image.

No fetching, credentials, Docker client or project commands run in this phase.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import os
import platform
import stat
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .process import run
from .profile import (
    ANALYZERS,
    DIGEST,
    LIMITS,
    VERSION,
    AssessmentExecutionError,
    bundle_digest,
    canonical,
    digest,
    effective_uid,
    file_digest,
    instant,
    measure_database,
    profile_digest,
    read_json,
    timestamp,
    validate_manifest,
)

BINARY = Path("/opt/trivy/trivy")
CACHE = Path("/opt/trivy-cache")
WORK = Path("/work")
SOURCE = Path("/source")
CONFIG = Path("/opt/assessment-config")


def command() -> list[str]:
    return [
        BINARY.as_posix(),
        "filesystem",
        "--cache-dir",
        CACHE.as_posix(),
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--offline-scan",
        "--config",
        (CONFIG / "trivy.yaml").as_posix(),
        "--ignorefile",
        (CONFIG / "empty.ignore").as_posix(),
        "--secret-config",
        (CONFIG / "secret.yaml").as_posix(),
        "--scanners",
        "vuln,secret,misconfig",
        "--include-dev-deps",
        "--format",
        "json",
        "--output",
        (WORK / "report.json").as_posix(),
        "--timeout",
        "300s",
        "--exit-code",
        "0",
        "--quiet",
        SOURCE.as_posix(),
    ]


def _measure(manifest) -> None:
    if (
        bundle_digest() != manifest["executorArtifactDigest"]
        or file_digest(BINARY, 1073741824) != manifest["scanner"]["binarySha256"]
    ):
        raise AssessmentExecutionError("ASSESSMENT_EXECUTOR_CHANGED")
    for name, java in (("vulnerability", False), ("java", True)):
        measured = measure_database(CACHE, java)
        now = datetime.now(UTC)
        if (
            measured != manifest["database"][name]
            or timestamp(measured["updatedAt"]) > now + timedelta(minutes=5)
            or timestamp(measured["nextUpdate"]) <= now
        ):
            raise AssessmentExecutionError("ASSESSMENT_DATABASE_INVALID")


def scan(document: dict) -> dict:
    if (
        sys.platform != "linux"
        or platform.machine().lower() not in {"x86_64", "amd64"}
        or effective_uid() == 0
    ):
        raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
    if set(document) != {"manifest", "leasedSubject"} or not isinstance(
        document["leasedSubject"], dict
    ):
        raise AssessmentExecutionError()
    manifest = validate_manifest(document["manifest"])
    subject = document["leasedSubject"]
    if set(subject) != {
        "jobId",
        "attemptId",
        "runId",
        "subjectDigest",
        "profileDigest",
        "manifestDigest",
        "sourceBindingDigest",
    }:
        raise AssessmentExecutionError()
    for key in (
        "subjectDigest",
        "profileDigest",
        "manifestDigest",
        "sourceBindingDigest",
    ):
        if not isinstance(subject[key], str) or DIGEST.fullmatch(subject[key]) is None:
            raise AssessmentExecutionError()
    if subject["manifestDigest"] != digest(manifest) or subject[
        "profileDigest"
    ] != profile_digest(manifest):
        raise AssessmentExecutionError()
    if (
        not SOURCE.is_dir()
        or SOURCE.is_symlink()
        or not WORK.is_dir()
        or WORK.is_symlink()
        or (WORK / "report.json").exists()
        or (WORK / "execution.json").exists()
    ):
        raise AssessmentExecutionError("ASSESSMENT_INPUT_INVALID")
    resource = importlib.import_module("resource")

    for kind, maximum in (
        (resource.RLIMIT_CPU, 300),
        (resource.RLIMIT_AS, 4294967296),
        (resource.RLIMIT_NOFILE, 256),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, LIMITS["maximumReportBytes"]),
    ):
        soft, hard = resource.getrlimit(kind)
        cap = maximum if hard == resource.RLIM_INFINITY else min(maximum, hard)
        cap = cap if soft == resource.RLIM_INFINITY else min(cap, soft)
        resource.setrlimit(kind, (cap, cap))
    deadline = time.monotonic() + 300
    finished = threading.Event()

    def watchdog() -> None:
        if not finished.wait(300):
            os._exit(124)

    threading.Thread(
        target=watchdog, name="assessment-container-deadline", daemon=True
    ).start()
    started = instant(datetime.now(UTC))
    try:
        _measure(manifest)
        version = read_json(
            run(
                [str(BINARY), "version", "--format", "json"],
                cwd=WORK,
                home=Path("/scratch"),
                deadline=min(deadline, time.monotonic() + 15),
                cancel=threading.Event(),
            )
        )
        if not isinstance(version, dict) or version.get("Version") != VERSION:
            raise AssessmentExecutionError("ASSESSMENT_EXECUTOR_CHANGED")
        run(
            command(),
            cwd=WORK,
            home=Path("/scratch"),
            deadline=deadline,
            cancel=threading.Event(),
        )
        _measure(manifest)
        report_path = WORK / "report.json"
        before = file_digest(report_path, LIMITS["maximumReportBytes"])
        raw = report_path.read_bytes()
        report = read_json(raw)
        if (
            len(raw) > LIMITS["maximumReportBytes"]
            or hashlib.sha256(raw).hexdigest() != before.removeprefix("sha256:")
            or not isinstance(report, dict)
            or type(report.get("SchemaVersion")) is not int
            or report["SchemaVersion"] != 2
            or not isinstance(report.get("Results"), list)
        ):
            raise AssessmentExecutionError("ASSESSMENT_REPORT_INVALID")
        if not stat.S_ISREG(report_path.lstat().st_mode) or report_path.is_symlink():
            raise AssessmentExecutionError("ASSESSMENT_REPORT_INVALID")
        os.chmod(report_path, 0o600)
        execution = {
            "schemaVersion": "assessment-scan-execution-v1",
            "startedAt": started,
            "completedAt": instant(datetime.now(UTC)),
            "subjectDigest": subject["subjectDigest"],
            "sourceBindingDigest": subject["sourceBindingDigest"],
            "profileDigest": subject["profileDigest"],
            "manifestDigest": subject["manifestDigest"],
            "scannerArtifactDigest": manifest["scanner"]["binarySha256"],
            "reportSha256": before.removeprefix("sha256:"),
            "reportSizeBytes": len(raw),
            "outcome": "succeeded",
            "analyzerOutcomes": [
                {"analyzer": analyzer, "outcome": "complete"} for analyzer in ANALYZERS
            ],
        }
        with (WORK / "execution.json").open("xb") as output:
            os.chmod(output.name, 0o600)
            output.write(canonical(execution))
            output.flush()
            os.fsync(output.fileno())
        finished.set()
        return execution
    finally:
        # Failed scans have no execution receipt. The outer disposable executor
        # owns resource/source cleanup, including its interrupted attempts.
        finished.set()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["/work/profile.json"], required=True)
    arguments = parser.parse_args()
    try:
        path = Path(arguments.profile)
        file_digest(path, 16384)
        document = read_json(path.read_bytes())
        if not isinstance(document, dict):
            raise AssessmentExecutionError()
        scan(document)
        return 0
    except (
        AssessmentExecutionError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
    ):
        print("ASSESSMENT_SCAN_FAILED", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
