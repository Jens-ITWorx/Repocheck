"""Controlled report executor for the loopback browser fixture, never native proof.

The real Collector state, enrollment, lease and upload code remains in use. Only
the native Docker/Trivy execution is replaced with explicit synthetic inputs.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from repocheck_collector import runtime_jobs, runtime_scanner
from repocheck_collector.state import _private, locked_state


def instant(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def prepare(directory: Path) -> None:
    cache, work = directory / "fixture-cache", directory / "fixture-work"
    cache.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    binary = directory / "fixture-trivy"
    binary.write_bytes(b"synthetic-browser-fixture-not-a-scanner")
    binary.chmod(0o700)
    now = datetime.now(UTC)
    for name, version, filename in (
        ("db", 2, "trivy.db"),
        ("java-db", 1, "trivy-java.db"),
    ):
        target = cache / name
        target.mkdir(mode=0o700)
        (target / filename).write_bytes(b"synthetic-browser-database")
        (target / "metadata.json").write_text(
            json.dumps(
                {
                    "Version": version,
                    "UpdatedAt": instant(now - timedelta(minutes=1)),
                    "NextUpdate": instant(now + timedelta(hours=2)),
                }
            )
        )
        for child in target.iterdir():
            child.chmod(0o600)
    manifest = runtime_scanner.prepare_manifest(binary, cache)
    local = {
        "manifest": manifest,
        "binaryPath": str(binary),
        "cacheDir": str(cache),
        "dockerSocket": str(directory / "fixture-only.sock"),
        "workRoot": str(work),
    }
    profile = directory / "fixture-profile.json"
    profile.write_text(json.dumps(local))
    _private(profile)
    print(json.dumps(manifest))


def controlled_execute(local, subject, cancellation):
    if cancellation.is_set():
        raise runtime_scanner.RuntimeScanError("RUNTIME_SCAN_CANCELLED")
    raw = json.loads(
        (
            Path(__file__).parent
            / "fixtures"
            / "trivy"
            / "repository-vulnerabilities.json"
        ).read_bytes()
    )
    raw["ArtifactName"], raw["ArtifactType"] = (
        subject["configDigest"],
        "container_image",
    )
    raw["Trivy"] = {"Version": "0.75.0"}
    raw["Metadata"] = {
        "ImageID": subject["configDigest"],
        "ImageConfig": {"config": {"Env": ["PRIVATE=DO_NOT_EXPORT_RUNTIME_SCAN"]}},
    }
    raw["Results"] = raw["Results"][:1]
    raw["Results"][0]["Vulnerabilities"] = raw["Results"][0]["Vulnerabilities"][:1]
    report_bytes = json.dumps(raw).encode()
    target = (
        Path(local["workRoot"])
        / f"runtime-scan-{subject['jobId']}-{subject['attemptId']}"
    )
    target.mkdir(mode=0o700)
    report = target / "report.json"
    report.write_bytes(report_bytes)
    _private(report)
    now = instant(datetime.now(UTC))
    execution = {
        "schemaVersion": "runtime-scan-execution-v1",
        "startedAt": now,
        "completedAt": now,
        "configDigest": subject["configDigest"],
        "profileDigest": subject["profileDigest"],
        "manifestDigest": subject["manifestDigest"],
        "scannerArtifactDigest": local["manifest"]["scanner"]["binarySha256"],
        "reportSha256": hashlib.sha256(report_bytes).hexdigest(),
        "reportSizeBytes": len(report_bytes),
        "outcome": "succeeded",
        "analyzerOutcomes": [
            {"analyzer": "vulnerability_library", "outcome": "complete"},
            {"analyzer": "vulnerability_os", "outcome": "complete"},
        ],
    }
    return runtime_scanner.ScanExecution(report, execution)


def run(directory: Path) -> None:
    runtime_jobs.execute = controlled_execute
    with locked_state(directory / "collector-state.json"):
        client = runtime_jobs.RuntimeScanClient(
            directory / "collector-state.json", directory / "fixture-profile.json"
        )
        try:
            deadline = time.monotonic() + 20
            while client.completed == 0 and time.monotonic() < deadline:
                client.tick()
                time.sleep(0.02)
            if not client.last_success:
                raise RuntimeError("Controlled runtime upload did not complete")
        finally:
            client.stop()
    print("controlled runtime upload accepted")


if __name__ == "__main__":
    directory = Path(sys.argv[2]).resolve()
    if not directory.is_dir() or not directory.name.startswith("vulnweave-workflow-"):
        raise ValueError("An owned browser fixture directory is required")
    if sys.argv[1] == "prepare":
        prepare(directory)
    elif sys.argv[1] == "run":
        run(directory)
    else:
        raise ValueError("Unknown controlled fixture operation")
