from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "collector" / "src")
)
from repocheck_collector import runtime_scanner as runner  # noqa: E402


def instant(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


@pytest.fixture
def local(tmp_path):
    binary = tmp_path / "approved-trivy"
    binary.write_bytes(b"operator-measured-fixture-executable")
    binary.chmod(0o700)
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    now = datetime.now(UTC)
    for java in (False, True):
        folder = cache / ("java-db" if java else "db")
        folder.mkdir(mode=0o700)
        (folder / ("trivy-java.db" if java else "trivy.db")).write_bytes(
            b"measured-database-fixture"
        )
        (folder / "metadata.json").write_text(
            json.dumps(
                {
                    "Version": 1 if java else 2,
                    "UpdatedAt": instant(now - timedelta(hours=1)),
                    "NextUpdate": instant(now + timedelta(hours=12)),
                }
            )
        )
    manifest = runner.prepare_manifest(binary, cache)
    config = {
        "manifest": manifest,
        "binaryPath": str(binary),
        "cacheDir": str(cache),
        "dockerSocket": str(tmp_path / "socket"),
        "workRoot": str(tmp_path / "runs"),
    }
    lease = {
        "jobId": str(uuid4()),
        "attemptId": str(uuid4()),
        "runId": str(uuid4()),
        "configDigest": "sha256:" + "a" * 64,
        "profileDigest": runner.profile_digest(manifest),
        "manifestDigest": runner.manifest_digest(manifest),
    }
    return config, lease


def test_runtime_profile_measures_local_inputs_and_matches_normal_provenance_contract(
    local,
):
    from repocheck_api.scan_provenance.core import ScanProfileV1, scan_profile_digest

    config, lease = local
    manifest = config["manifest"]
    runner.validate_manifest(manifest)
    assert (
        manifest["scanner"]["binarySha256"]
        == "sha256:"
        + hashlib.sha256(Path(config["binaryPath"]).read_bytes()).hexdigest()
    )
    assert (
        manifest["database"]["vulnerability"]["databaseSha256"]
        == "sha256:" + hashlib.sha256(b"measured-database-fixture").hexdigest()
    )
    profile = ScanProfileV1.model_validate(runner.profile_document(manifest))
    assert profile.subject_type == "runtime_image"
    assert lease["profileDigest"] == "sha256:" + scan_profile_digest(profile)
    rendered = json.dumps(manifest)
    for path in (
        config["binaryPath"],
        config["cacheDir"],
        config["dockerSocket"],
        config["workRoot"],
    ):
        assert path not in rendered


@pytest.mark.parametrize(
    "field,value",
    [
        ("profileName", "arbitrary-command"),
        ("commandTemplateVersion", "remote-shell"),
        ("scanner", {"kind": "trivy", "binarySha256": "sha256:" + "b" * 64}),
        ("limits", {**runner.LIMITS, "timeoutSeconds": True}),
        ("database", {}),
        ("extra", "forbidden"),
    ],
)
def test_runtime_approval_rejects_modified_templates_and_resource_limits(
    local, field, value
):
    config, _ = local
    manifest = copy.deepcopy(config["manifest"])
    manifest[field] = value
    with pytest.raises(runner.RuntimeScanError):
        runner.validate_manifest(manifest)


def test_lease_subject_and_local_configuration_are_closed_contracts(local):
    config, lease = local
    runner._local_profile(config, lease)
    for changed in (
        {**lease, "configDigest": "image:latest"},
        {**lease, "argv": ["sh"]},
        {**lease, "manifestDigest": "sha256:" + "f" * 64},
        {**lease, "jobId": "../outside"},
    ):
        with pytest.raises(runner.RuntimeScanError):
            runner._local_profile(config, changed)
    for changed in (
        {**config, "binaryPath": "relative"},
        {**config, "environment": {"TOKEN": "DO_NOT_EXPORT"}},
        {**config, "workRoot": "../outside"},
    ):
        with pytest.raises(runner.RuntimeScanError):
            runner._local_profile(changed, lease)


def test_runtime_command_has_only_local_image_source_and_no_remote_or_secret_arguments(
    local,
):
    config, lease = local
    args = runner.build_scan_command(
        Path(config["binaryPath"]),
        Path(config["cacheDir"]),
        Path(config["dockerSocket"]),
        Path(config["workRoot"]) / "report.json",
        lease["configDigest"],
    )
    assert args[:4] == [config["binaryPath"], "image", "--image-src", "docker"]
    assert args[-1] == lease["configDigest"]
    for flag in (
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--config=",
        "--ignorefile=",
        "--secret-config=",
    ):
        assert flag in args
    assert args[args.index("--scanners") + 1] == "vuln"
    assert "remote" not in args and "--server" not in args and "--username" not in args
    with pytest.raises(runner.RuntimeScanError):
        runner.build_scan_command(
            Path(config["binaryPath"]),
            Path(config["cacheDir"]),
            Path(config["dockerSocket"]),
            Path("report.json"),
            "sha256:" + "a" * 64 + ";touch /tmp/outside",
        )


def test_measured_inputs_detect_mutation_symlinks_and_cancelled_hashing(
    local, tmp_path
):
    config, _ = local
    original = runner.prepare_manifest(
        Path(config["binaryPath"]), Path(config["cacheDir"])
    )
    Path(config["cacheDir"], "db", "trivy.db").write_bytes(b"changed")
    assert (
        runner.prepare_manifest(Path(config["binaryPath"]), Path(config["cacheDir"]))
        != original
    )
    stop = threading.Event()
    stop.set()
    with pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_CANCELLED"):
        runner.prepare_manifest(
            Path(config["binaryPath"]), Path(config["cacheDir"]), stop
        )
    if os.name == "posix":
        linked = tmp_path / "linked"
        linked.symlink_to(config["binaryPath"])
        with pytest.raises(runner.RuntimeScanError):
            runner.prepare_manifest(linked, Path(config["cacheDir"]))


def test_cleanup_refuses_anything_outside_its_exact_private_run_directory(tmp_path):
    root = tmp_path / "runs"
    root.mkdir(mode=0o700)
    other = tmp_path / "user-data"
    other.mkdir()
    (other / "report.json").write_bytes(b"preserve")
    with pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_CLEANUP_REFUSED"):
        runner.cleanup_execution(other / "report.json", root)
    assert (other / "report.json").read_bytes() == b"preserve"
    malformed = root / "runtime-scan-user-data"
    malformed.mkdir(mode=0o700)
    (malformed / "report.json").write_bytes(b"preserve")
    with pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_CLEANUP_REFUSED"):
        runner.cleanup_execution(malformed / "report.json", root)
    assert malformed.exists()


def test_restart_recovers_only_an_exact_private_durable_execution(local):
    config, lease = local
    root = Path(config["workRoot"])
    root.mkdir(mode=0o700)
    assert runner.recover_execution(config, lease) is None
    directory = root / f"runtime-scan-{lease['jobId']}-{lease['attemptId']}"
    directory.mkdir(mode=0o700)
    report = directory / "report.json"
    report.write_bytes(b'{"retained":"report"}')
    report.chmod(0o600)
    with pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_PENDING_INVALID"):
        runner.recover_execution(config, lease)
    now = instant(datetime.now(UTC))
    execution = {
        "schemaVersion": "runtime-scan-execution-v1",
        "startedAt": now,
        "completedAt": now,
        "configDigest": lease["configDigest"],
        "profileDigest": lease["profileDigest"],
        "manifestDigest": lease["manifestDigest"],
        "scannerArtifactDigest": config["manifest"]["scanner"]["binarySha256"],
        "reportSha256": hashlib.sha256(report.read_bytes()).hexdigest(),
        "reportSizeBytes": report.stat().st_size,
        "outcome": "succeeded",
        "analyzerOutcomes": [
            {"analyzer": "vulnerability_library", "outcome": "complete"},
            {"analyzer": "vulnerability_os", "outcome": "complete"},
        ],
    }
    metadata = directory / "execution.json"
    metadata.write_text(json.dumps(execution))
    metadata.chmod(0o600)
    recovered = runner.recover_execution(config, lease)
    assert (
        recovered is not None
        and recovered.report_path == report
        and recovered.manifest == execution
    )
    report.write_bytes(b'{"retained":"tampered"}')
    with pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_PENDING_INVALID"):
        runner.recover_execution(config, lease)
    runner.cleanup_execution(report, root)
    assert not directory.exists()


def test_incomplete_owned_attempt_can_be_cleaned_only_after_external_terminal_fence(
    local,
):
    config, lease = local
    root = Path(config["workRoot"])
    root.mkdir(mode=0o700)
    directory = root / f"runtime-scan-{lease['jobId']}-{lease['attemptId']}"
    directory.mkdir(mode=0o700)
    runner.cleanup_execution(directory / "report.json", root)
    assert not directory.exists()


def install_fixture_binary(config, mode="success"):
    # Controlled executable fixture only; this never invokes Trivy or Docker.
    source = f"""#!{sys.executable}
import json,os,sys,time
if sys.argv[1] == "version":
    print(json.dumps({{"Version":"0.75.0"}})); raise SystemExit(0)
mode={mode!r}
if mode == "wait": time.sleep(30)
if mode == "output": sys.stderr.write("DO_NOT_EXPORT"*7000); sys.stderr.flush()
report=sys.argv[sys.argv.index("--output")+1]
if mode == "parentdeath":
    with open(report+".pid","w") as out: out.write(str(os.getpid())); out.flush(); os.fsync(out.fileno())
    time.sleep(30)
config=sys.argv[-1] if mode != "wrong-subject" else "sha256:"+"f"*64
body={{"SchemaVersion":2,"Metadata":{{"ImageID":config}},"Results":[{{"Target":"alpine-fixture","Class":"os-pkgs","Type":"alpine","Packages":[]}}]}}
with open(report,"w") as out: json.dump(body,out)
if mode == "mutate":
    with open(__file__,"a") as out: out.write("#changed")
if mode == "env" and "TRIVY_USERNAME" in os.environ: raise SystemExit(9)
"""
    binary = Path(config["binaryPath"])
    binary.write_text(source)
    binary.chmod(0o700)
    config["manifest"] = runner.prepare_manifest(binary, Path(config["cacheDir"]))


def native_or_refused(config, lease):
    if (
        os.name == "posix"
        and platform.system() == "Linux"
        and platform.machine().lower() in {"x86_64", "amd64"}
    ):
        return True
    with pytest.raises(
        runner.RuntimeScanError, match="RUNTIME_SCAN_PLATFORM_UNSUPPORTED"
    ):
        runner.execute(config, lease, threading.Event())
    return False


@contextmanager
def socket_fixture(config):
    family = getattr(socket, "AF_UNIX", None)
    assert family is not None
    connection = socket.socket(family)
    try:
        connection.bind(config["dockerSocket"])
        yield connection
    finally:
        connection.close()
        Path(config["dockerSocket"]).unlink(missing_ok=True)


def bind_lease(config, lease):
    lease.update(
        profileDigest=runner.profile_digest(config["manifest"]),
        manifestDigest=runner.manifest_digest(config["manifest"]),
    )


def test_native_fixture_execution_returns_exact_receipt_and_keeps_report_until_ack(
    local, monkeypatch
):
    config, lease = local
    if not native_or_refused(config, lease):
        return
    install_fixture_binary(config, "env")
    bind_lease(config, lease)
    monkeypatch.setenv("TRIVY_USERNAME", "DO_NOT_EXPORT")
    with socket_fixture(config):
        execution = runner.execute(config, lease, threading.Event())
    assert execution.manifest["outcome"] == "succeeded"
    assert (
        execution.manifest["reportSha256"]
        == hashlib.sha256(execution.report_path.read_bytes()).hexdigest()
    )
    assert execution.manifest["reportSizeBytes"] == execution.report_path.stat().st_size
    assert execution.manifest["analyzerOutcomes"] == [
        {"analyzer": "vulnerability_library", "outcome": "complete"},
        {"analyzer": "vulnerability_os", "outcome": "complete"},
    ]
    assert stat_private(execution.report_path)
    assert runner.recover_execution(config, lease) == execution
    runner.cleanup_execution(execution.report_path, Path(config["workRoot"]))
    assert not execution.report_path.parent.exists()


def stat_private(path):
    return path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("mode", ["wrong-subject", "output", "mutate"])
def test_native_fixture_failures_never_return_a_success_receipt_or_retain_reports(
    local, mode
):
    config, lease = local
    if not native_or_refused(config, lease):
        return
    install_fixture_binary(config, mode)
    bind_lease(config, lease)
    with socket_fixture(config), pytest.raises(runner.RuntimeScanError) as failure:
        runner.execute(config, lease, threading.Event())
    assert "DO_NOT_EXPORT" not in str(failure.value)
    assert list(Path(config["workRoot"]).iterdir()) == []


def test_native_timeout_and_cancellation_stop_the_owned_process_group(
    local, monkeypatch
):
    config, lease = local
    if not native_or_refused(config, lease):
        return
    install_fixture_binary(config, "wait")
    bind_lease(config, lease)
    original = runner._capture

    def short_scan(argv, directory, environment, stop, *, timeout, report=None):
        return original(
            argv,
            directory,
            environment,
            stop,
            timeout=0.3 if report is not None else timeout,
            report=report,
        )

    monkeypatch.setattr(runner, "_capture", short_scan)
    with (
        socket_fixture(config),
        pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_TIMEOUT"),
    ):
        runner.execute(config, lease, threading.Event())
    stop = threading.Event()
    timer = threading.Timer(0.1, stop.set)
    timer.start()
    try:
        with (
            socket_fixture(config),
            pytest.raises(runner.RuntimeScanError, match="RUNTIME_SCAN_CANCELLED"),
        ):
            runner.execute(config, lease, stop)
    finally:
        timer.cancel()
        timer.join()
    assert list(Path(config["workRoot"]).iterdir()) == []


def test_native_collector_crash_kills_the_owned_scanner_group(local, tmp_path):
    config, lease = local
    if not native_or_refused(config, lease):
        return
    install_fixture_binary(config, "parentdeath")
    bind_lease(config, lease)
    local_file, lease_file = tmp_path / "local.json", tmp_path / "lease.json"
    local_file.write_text(json.dumps(config))
    lease_file.write_text(json.dumps(lease))
    directory = (
        Path(config["workRoot"]) / f"runtime-scan-{lease['jobId']}-{lease['attemptId']}"
    )
    pid_path = directory / "report.json.pid"
    code = "import json,sys,threading;from pathlib import Path;from repocheck_collector.runtime_scanner import execute;execute(json.loads(Path(sys.argv[1]).read_text()),json.loads(Path(sys.argv[2]).read_text()),threading.Event())"
    environment = {
        **os.environ,
        "PYTHONPATH": str(
            Path(__file__).resolve().parents[3] / "apps" / "collector" / "src"
        ),
    }
    scanner_pid = None
    with socket_fixture(config):
        parent = subprocess.Popen(  # noqa: S603 - owned Python fixture and fixed source; no real scanner or daemon
            [sys.executable, "-c", code, str(local_file), str(lease_file)],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 10
            while not pid_path.exists() and time.monotonic() < deadline:
                assert parent.poll() is None
                time.sleep(0.02)
            assert pid_path.exists()
            scanner_pid = int(pid_path.read_text())
            assert scanner_pid > 1 and scanner_pid != os.getpid()
            parent.kill()
            parent.wait(timeout=5)
            deadline = time.monotonic() + 5
            stopped = False
            while time.monotonic() < deadline:
                try:
                    state = (
                        Path(f"/proc/{scanner_pid}/stat")
                        .read_text()
                        .rpartition(")")[2]
                        .split()[0]
                    )
                except FileNotFoundError:
                    stopped = True
                    break
                if state == "Z":
                    stopped = True
                    break
                time.sleep(0.02)
            assert stopped, "The parent-death fence must stop the owned scanner."
            with pytest.raises(
                runner.RuntimeScanError, match="RUNTIME_SCAN_PENDING_INVALID"
            ):
                runner.recover_execution(config, lease)
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait(timeout=5)
            if scanner_pid is not None:
                get_group, kill_group = (
                    getattr(os, "getpgid", None),
                    getattr(os, "killpg", None),
                )
                if callable(get_group) and callable(kill_group):
                    try:
                        group = get_group(scanner_pid)
                        assert group != get_group(os.getpid())
                        kill_group(group, 9)
                    except ProcessLookupError:
                        pass
            if directory.exists():
                runner.cleanup_execution(
                    directory / "report.json", Path(config["workRoot"])
                )
