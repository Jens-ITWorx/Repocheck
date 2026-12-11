"""Portable execution-contract checks. Native Docker qualification is separate."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps/assessment/src"))
from repocheck_assessment import container_scan, executor, process, state  # noqa: E402
from repocheck_assessment.profile import AssessmentExecutionError  # noqa: E402


def test_isolation_command_never_uses_source_argv_network_or_host_mounts():
    journal = {
        "owner": uuid4().hex,
        "jobId": str(uuid4()),
        "attemptId": str(uuid4()),
        "manifestDigest": "sha256:" + "a" * 64,
    }
    local = {
        "manifest": {"imageReference": "example.invalid/scanner@sha256:" + "b" * 64}
    }
    args = executor._container_args(local, journal, "owned-scanner", staging=False)
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("--pull") + 1] == "never"
    assert args[args.index("--user") + 1] == "10001:10001"
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert (
        args[args.index("--memory") + 1]
        == args[args.index("--memory-swap") + 1]
        == "2g"
    )
    assert args[args.index("--pids-limit") + 1] == "64"
    assert "--read-only" in args and "no-new-privileges=true" in args
    assert not any(
        "type=bind" in item or "docker.sock" in item or "--privileged" in item
        for item in args
    )
    mounts = [args[index + 1] for index, item in enumerate(args) if item == "--mount"]
    assert len(mounts) == 2 and all(item.startswith("type=volume,") for item in mounts)
    assert any("target=/source,readonly" in item for item in mounts)
    assert args[-6:] == [
        "-I",
        "-B",
        "-m",
        "repocheck_assessment.container_scan",
        "--profile",
        "/work/profile.json",
    ]


def test_fixed_scanner_command_disables_repository_configuration_and_downloads():
    args = container_scan.command()
    assert args[1] == "filesystem" and args[-1] == "/source"
    assert args[args.index("--scanners") + 1] == "vuln,secret,misconfig"
    assert args[args.index("--config") + 1] == "/opt/assessment-config/trivy.yaml"
    assert args[args.index("--ignorefile") + 1] == "/opt/assessment-config/empty.ignore"
    assert (
        args[args.index("--secret-config") + 1] == "/opt/assessment-config/secret.yaml"
    )
    for flag in (
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--offline-scan",
        "--disable-telemetry",
    ):
        assert flag in args
    assert "--license-full" not in args and "--server" not in args
    env = process.child_environment(Path("/private/owned-work"))
    assert not any(
        key.startswith(("DOCKER_", "TRIVY_", "AWS_")) or key.endswith("PROXY")
        for key in env
    )


def test_native_boundaries_refuse_unsupported_platforms_without_a_fallback(tmp_path):
    if sys.platform == "linux":
        cancelled = threading.Event()
        cancelled.set()
        with pytest.raises(AssessmentExecutionError, match="ASSESSMENT_CANCELLED"):
            process.run(
                [sys.executable, "-c", "raise SystemExit(99)"],
                cwd=tmp_path,
                deadline=time.monotonic() + 1,
                cancel=cancelled,
            )
        return
    with pytest.raises(
        AssessmentExecutionError, match="ASSESSMENT_PLATFORM_UNSUPPORTED"
    ):
        process.run(
            [sys.executable, "-c", "raise SystemExit(99)"],
            cwd=tmp_path,
            deadline=time.monotonic() + 1,
            cancel=threading.Event(),
        )
    with pytest.raises(
        AssessmentExecutionError, match="ASSESSMENT_PLATFORM_UNSUPPORTED"
    ):
        state.private_directory(tmp_path)
    with pytest.raises(
        AssessmentExecutionError, match="ASSESSMENT_PLATFORM_UNSUPPORTED"
    ):
        container_scan.scan({})
