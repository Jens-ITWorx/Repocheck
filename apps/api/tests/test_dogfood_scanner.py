from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
from dataclasses import replace
from enum import IntEnum
from pathlib import Path

import pytest

_SCRIPTS_DIRECTORY = Path(__file__).resolve().parents[3] / "scripts"
sys.path.insert(0, str(_SCRIPTS_DIRECTORY))

import dogfood_scanner  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_scanner_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    # These cases exercise the legacy scanner boundary with controlled inputs;
    # native preparation has its own context-bound positive/negative suite.
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)


class _FallbackSignal(IntEnum):
    SIGKILL = 9


def _managed_env(**overrides: str) -> dict[str, str]:
    values = {
        "GITEA_ACTIONS": "true",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_SERVICES": "1",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-12345-2",
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("GITEA_ACTIONS", "false"),
        ("REQUESTED_PROFILE", "test"),
        ("REPOCHECK_TEST_SERVICES", "0"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "local"),
    ],
)
def test_preflight_rejects_non_managed_context_before_side_effects(
    monkeypatch: pytest.MonkeyPatch, field: str, value: str
) -> None:
    def unexpected(*args: object, **kwargs: object) -> object:
        pytest.fail("preflight performed a side effect")

    monkeypatch.setattr(dogfood_scanner.tempfile, "TemporaryDirectory", unexpected)
    monkeypatch.setattr(dogfood_scanner.subprocess, "Popen", unexpected)
    monkeypatch.setattr(dogfood_scanner, "build_opener", unexpected)

    env = _managed_env(**{field: value})
    monkeypatch.setattr(dogfood_scanner.sys, "platform", "linux")
    for name, item in env.items():
        monkeypatch.setenv(name, item)
    with pytest.raises(dogfood_scanner.ScannerPreflightError):
        dogfood_scanner.prepare_dogfood_scan(
            Path("/not-a-real-checkout"),
            expected_revision="a" * 40,
            source_ref="refs/heads/validation/safe",
        )


def test_preflight_requires_linux_and_bounded_run_attempt() -> None:
    with pytest.raises(dogfood_scanner.ScannerPreflightError):
        dogfood_scanner.require_managed_context(env=_managed_env(), platform="win32")

    with pytest.raises(dogfood_scanner.ScannerPreflightError):
        dogfood_scanner.require_managed_context(
            env=_managed_env(REPOCHECK_TEST_COMPOSE_PROJECT="vwevidence-1-0"),
            platform="linux",
        )


def test_profile_identity_matches_v2_repository_contract() -> None:
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))

    assert config.scanner_version == "0.75.0"
    assert config.enabled_analyzers == (
        "vulnerability_os",
        "vulnerability_library",
        "misconfiguration_config",
        "secret_filesystem",
        "license_package",
        "license_file",
    )
    assert config.scope_mode == "whole_subject"
    assert config.external_config_mode == "default_full"
    assert config.filters == {
        "includePaths": [],
        "excludePaths": [],
        "excludedRuleIds": [],
        "excludedPackageIds": [],
        "severityAllowlist": None,
        "ignoreUnfixed": False,
        "ignorePolicyDigest": None,
    }


def test_safe_manifest_and_result_repr_never_include_private_report_path(
    tmp_path: Path,
) -> None:
    private_report = tmp_path / "do-not-print-this-private-report.json"
    result = dogfood_scanner.DogfoodScanResult(
        source_revision="a" * 40,
        source_tree="b" * 40,
        source_archive_sha256="c" * 64,
        source_ref="refs/heads/validation/safe",
        scanner_version="0.75.0",
        scanner_artifact_digest="sha256:" + "d" * 64,
        enabled_analyzers=("vulnerability_os",),
        external_config_digest="sha256:" + "e" * 64,
        external_config_mode="default_full",
        report_path=private_report,
        report_sha256="f" * 64,
        report_size_bytes=12,
        started_at="2026-10-09T10:00:00Z",
        completed_at="2026-10-09T10:00:01Z",
        analyzer_outcomes=(("vulnerability_os", "complete"),),
        public_manifest={"report": {"sha256": "f" * 64, "sizeBytes": 12}},
    )

    encoded = json.dumps(result.public_manifest, sort_keys=True)
    assert str(private_report) not in repr(result)
    assert str(private_report) not in encoded
    assert "report_path" not in encoded


def test_archive_extraction_rejects_links_and_traversal(tmp_path: Path) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        member = tarfile.TarInfo("../escape")
        member.size = 1
        tar.addfile(member, io.BytesIO(b"x"))

    archive.seek(0)
    destination = tmp_path / "extract"
    destination.mkdir()
    with pytest.raises(dogfood_scanner.ScannerArchiveError):
        dogfood_scanner.extract_trivy_binary(archive, destination)

    assert not (tmp_path / "escape").exists()


def test_archive_extraction_writes_only_regular_trivy_binary(tmp_path: Path) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, payload in (("trivy", b"binary"), ("README.md", b"docs")):
            member = tarfile.TarInfo(name)
            member.mode = 0o755
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))

    archive.seek(0)
    destination = tmp_path / "extract"
    destination.mkdir()
    binary = dogfood_scanner.extract_trivy_binary(archive, destination)

    assert binary.read_bytes() == b"binary"
    assert sorted(item.name for item in destination.iterdir()) == ["trivy"]
    if os.name == "posix":
        assert binary.stat().st_mode & 0o111


def test_archive_extraction_rejects_symlink_binary(tmp_path: Path) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        member = tarfile.TarInfo("trivy")
        member.type = tarfile.SYMTYPE
        member.linkname = "outside"
        tar.addfile(member)

    archive.seek(0)
    destination = tmp_path / "extract"
    destination.mkdir()
    with pytest.raises(dogfood_scanner.ScannerArchiveError):
        dogfood_scanner.extract_trivy_binary(archive, destination)

    assert list(destination.iterdir()) == []


def test_source_archive_preserves_empty_tracked_file(tmp_path: Path) -> None:
    archive_path = tmp_path / "source.tar"
    with tarfile.open(archive_path, mode="w") as tar:
        member = tarfile.TarInfo("empty-config.yml")
        member.size = 0
        tar.addfile(member, io.BytesIO(b""))

    destination = tmp_path / "source"
    destination.mkdir()
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))
    dogfood_scanner._extract_source_archive(
        archive_path,
        destination,
        expected_paths={b"empty-config.yml"},
        config=config,
    )

    assert (destination / "empty-config.yml").read_bytes() == b""


def test_checksum_asset_must_match_both_pinned_hash_and_release_line() -> None:
    checksum_line = (
        b"c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
        b"  trivy_0.75.0_Linux-64bit.tar.gz\n"
    )
    checksum_bytes = checksum_line + b" " * (
        dogfood_scanner.CHECKSUMS_SIZE - len(checksum_line)
    )

    assert (
        dogfood_scanner.verify_checksum_asset(
            checksum_bytes,
            expected_asset_sha256=hashlib.sha256(checksum_bytes).hexdigest(),
        )
        == hashlib.sha256(checksum_bytes).hexdigest()
    )
    dogfood_scanner.verify_release_checksum_line(checksum_line.decode())

    with pytest.raises(dogfood_scanner.ScannerInputError):
        dogfood_scanner.verify_checksum_asset(
            checksum_bytes,
            expected_asset_sha256="0" * 64,
        )

    with pytest.raises(dogfood_scanner.ScannerInputError):
        dogfood_scanner.verify_release_checksum_line(
            checksum_line.decode(),
            expected_archive_sha256="0" * 64,
        )


def test_database_metadata_is_measured_and_malformed_metadata_fails_closed(
    tmp_path: Path,
) -> None:
    database = tmp_path / "db"
    database.mkdir()
    (database / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "NextUpdate": "2026-10-10T00:00:00.123456789Z",
                "UpdatedAt": "2026-10-09T00:00:00.987654321Z",
                "DownloadedAt": "2026-10-09T00:01:00.000000001Z",
            }
        ),
        encoding="utf-8",
    )
    (database / "trivy.db").write_bytes(b"db-bytes")

    metadata = dogfood_scanner.read_database_metadata(database)

    assert metadata.version == 2
    assert metadata.updated_at == "2026-10-09T00:00:00.987654321Z"
    assert (
        metadata.database_sha256 == "sha256:" + hashlib.sha256(b"db-bytes").hexdigest()
    )
    assert (
        metadata.metadata_sha256
        == "sha256:"
        + hashlib.sha256((database / "metadata.json").read_bytes()).hexdigest()
    )

    (database / "metadata.json").write_text('{"Version": "unknown"}', encoding="utf-8")
    with pytest.raises(dogfood_scanner.ScannerDatabaseError):
        dogfood_scanner.read_database_metadata(database)

    (database / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "NextUpdate": "2026-99-10T00:00:00Z",
                "UpdatedAt": "2026-10-09T00:00:00Z",
                "DownloadedAt": "2026-10-09T00:01:00Z",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(dogfood_scanner.ScannerDatabaseError):
        dogfood_scanner.read_database_metadata(database)


def test_trivy_environment_drops_inherited_credentials(tmp_path: Path) -> None:
    inherited = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/runner",
        "GITHUB_TOKEN": "must-not-cross-boundary",
        "TRIVY_TOKEN": "must-not-cross-boundary",
        "AWS_SECRET_ACCESS_KEY": "must-not-cross-boundary",
        "REPOCHECK_TEST_S3_SECRET_KEY": "must-not-cross-boundary",
    }

    safe = dogfood_scanner.scanner_environment(
        work_directory=tmp_path,
        inherited=inherited,
    )

    assert safe["HOME"] != "/runner"
    assert safe["TRIVY_CACHE_DIR"].startswith(str(tmp_path))
    assert not {
        "GITHUB_TOKEN",
        "TRIVY_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "REPOCHECK_TEST_S3_SECRET_KEY",
    }.intersection(safe)


def test_scan_command_disables_target_supplied_config_and_filters_nothing(
    tmp_path: Path,
) -> None:
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))
    argv = dogfood_scanner.build_scan_command(
        binary=tmp_path / "trivy",
        cache=tmp_path / "cache",
        target=tmp_path / "source",
        report=tmp_path / "report.json",
        config=config,
    )

    assert argv[:2] == [str(tmp_path / "trivy"), "fs"]
    assert "--config=" in argv
    assert "--ignorefile=" in argv
    assert "--secret-config=" in argv
    assert "--skip-db-update" in argv
    assert "--skip-java-db-update" in argv
    assert "--skip-check-update" in argv
    assert "--disable-telemetry" in argv
    assert "--ignore-unfixed" not in argv
    assert "--severity" not in argv
    assert "--skip-files" not in argv
    assert "--skip-dirs" not in argv


def test_every_trivy_subcommand_disables_telemetry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))
    commands: list[list[str | Path]] = []

    def fake_process(
        argv: list[str | Path], **kwargs: object
    ) -> dogfood_scanner._ProcessResult:
        del kwargs
        commands.append(argv)
        return dogfood_scanner._ProcessResult(
            returncode=0,
            stdout=b'{"Version":"0.75.0"}',
            stderr=b"",
            started_at="2026-10-09T10:00:00Z",
            completed_at="2026-10-09T10:00:01Z",
            output_overflow=False,
        )

    monkeypatch.setattr(dogfood_scanner, "_capture_process", fake_process)
    dogfood_scanner._run_version(
        tmp_path / "trivy",
        work_directory=tmp_path,
        environment={},
        config=config,
    )
    for java in (False, True):
        dogfood_scanner._run_database_update(
            tmp_path / "trivy",
            work_directory=tmp_path,
            cache_directory=tmp_path / "cache",
            environment={},
            config=config,
            java=java,
        )

    assert len(commands) == 3
    # Trivy 0.75 `version` rejects network-suppression flags and makes no request.
    version, *updates = commands
    assert version[1:] == ["version", "--format", "json"]
    assert all("--disable-telemetry" in argv for argv in updates)
    assert all("--skip-version-check" in argv for argv in updates)


def test_prepared_context_removes_private_workspace_when_closed(
    tmp_path: Path,
) -> None:
    workspace = tempfile.TemporaryDirectory(
        prefix="vulnweave-test-private-", dir=tmp_path
    )
    workspace_path = Path(workspace.name)
    prepared = _prepared_scan(workspace)

    with prepared:
        assert workspace_path.exists()

    assert not workspace_path.exists()


def test_scan_entry_rechecks_managed_context_before_mutation_or_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace = tempfile.TemporaryDirectory(
        prefix="vulnweave-test-private-", dir=tmp_path
    )
    prepared = _prepared_scan(workspace)
    guard_calls = 0

    def reject_context() -> None:
        nonlocal guard_calls
        guard_calls += 1
        raise dogfood_scanner.ScannerPreflightError

    def unexpected_process(*args: object, **kwargs: object) -> object:
        pytest.fail("scanner process started before managed-context check")

    monkeypatch.setattr(dogfood_scanner, "require_managed_context", reject_context)
    monkeypatch.setattr(dogfood_scanner.subprocess, "Popen", unexpected_process)

    with pytest.raises(dogfood_scanner.ScannerPreflightError):
        dogfood_scanner.run_dogfood_scan(prepared)

    assert guard_calls == 1
    assert not prepared._scan_started
    prepared.close()


def test_capture_process_cancellation_kills_and_reaps_owned_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    child = _FakeInterruptedChild(stdout=io.BytesIO(b""), stderr=io.BytesIO(b""))
    killed_groups: list[tuple[int, int]] = []
    _mock_linux_process_group(
        monkeypatch,
        child,
        killed_groups,
    )
    monkeypatch.setattr(
        dogfood_scanner.subprocess, "Popen", lambda *_args, **_kwargs: child
    )

    with pytest.raises(KeyboardInterrupt):
        dogfood_scanner._capture_process(
            ["scanner"],
            cwd=tmp_path,
            env={},
            timeout_seconds=30,
            maximum_output_bytes=1_024,
        )

    assert killed_groups == [(child.pid, _kill_signal_number())]
    assert isinstance(killed_groups[0][1], int)
    assert child.wait_calls == 1
    assert child.returncode is not None


def test_source_archive_cancellation_kills_and_reaps_owned_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    child = _FakeInterruptedChild(stdout=None, stderr=None)
    killed_groups: list[tuple[int, int]] = []
    _mock_linux_process_group(
        monkeypatch,
        child,
        killed_groups,
    )
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))

    def fake_git(
        _repository: Path,
        _work_directory: Path,
        args: list[str],
        *,
        config: dogfood_scanner.ScannerConfig,
        maximum_output_bytes: int = 4_096,
    ) -> bytes:
        del config, maximum_output_bytes
        if args[0] == "rev-parse" and args[-1] == "HEAD^{commit}":
            return b"a" * 40 + b"\n"
        if args[0] == "rev-parse" and args[-1] == "HEAD^{tree}":
            return b"b" * 40 + b"\n"
        if args[0] == "ls-tree":
            return b"100644 blob " + b"c" * 40 + b"\ttracked.txt\0"
        raise AssertionError("unexpected git command")

    monkeypatch.setattr(dogfood_scanner, "_run_git", fake_git)
    monkeypatch.setattr(
        dogfood_scanner,
        "_capture_process",
        lambda *_args, **_kwargs: dogfood_scanner._ProcessResult(
            returncode=0,
            stdout=b"",
            stderr=b"",
            started_at="2026-10-09T10:00:00Z",
            completed_at="2026-10-09T10:00:01Z",
            output_overflow=False,
        ),
    )
    monkeypatch.setattr(
        dogfood_scanner.shutil,
        "which",
        lambda *_args, **_kwargs: str(tmp_path / "git"),
    )
    monkeypatch.setattr(dogfood_scanner.subprocess, "Popen", lambda *_a, **_k: child)

    with pytest.raises(KeyboardInterrupt):
        dogfood_scanner._source_archive(
            tmp_path,
            tmp_path,
            revision="a" * 40,
            config=config,
        )

    assert killed_groups == [(child.pid, _kill_signal_number())]
    assert isinstance(killed_groups[0][1], int)
    assert child.wait_calls == 1
    assert child.returncode is not None


def test_capture_process_reaps_successful_unreaped_linux_leader(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    child = _FakeInterruptedChild(
        stdout=io.BytesIO(b"report"),
        stderr=io.BytesIO(b""),
        wait_returncode=0,
    )
    killed_groups: list[tuple[int, int]] = []
    _mock_linux_process_group(monkeypatch, child, killed_groups)
    monkeypatch.setattr(dogfood_scanner.os, "waitid", lambda *_args: object())
    monkeypatch.setattr(
        dogfood_scanner.subprocess, "Popen", lambda *_args, **_kwargs: child
    )

    result = dogfood_scanner._capture_process(
        ["scanner"],
        cwd=tmp_path,
        env={},
        timeout_seconds=30,
        maximum_output_bytes=1_024,
    )

    assert result.returncode == 0
    assert result.stdout == b"report"
    assert killed_groups == [(child.pid, _kill_signal_number())]
    assert isinstance(killed_groups[0][1], int)
    assert type(killed_groups[0][1]) is not int
    assert child.wait_calls == 1


@pytest.mark.parametrize(
    ("payload", "timeout_seconds"),
    [(b"", 0), (b"overflow", 30)],
)
def test_capture_process_timeout_and_output_overflow_stop_owned_group(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    payload: bytes,
    timeout_seconds: int,
) -> None:
    child = _FakeInterruptedChild(stdout=io.BytesIO(payload), stderr=io.BytesIO(b""))
    killed_groups: list[tuple[int, int]] = []
    _mock_linux_process_group(monkeypatch, child, killed_groups)
    monkeypatch.setattr(dogfood_scanner.os, "waitid", lambda *_args: None)
    monkeypatch.setattr(
        dogfood_scanner.subprocess, "Popen", lambda *_args, **_kwargs: child
    )

    with pytest.raises(dogfood_scanner.ScannerExecutionError):
        dogfood_scanner._capture_process(
            ["scanner"],
            cwd=tmp_path,
            env={},
            timeout_seconds=timeout_seconds,
            maximum_output_bytes=1,
        )

    assert killed_groups == [(child.pid, _kill_signal_number())]
    assert isinstance(killed_groups[0][1], int)
    assert child.wait_calls == 1
    assert child.returncode is not None


def test_source_archive_overflow_stops_and_reaps_owned_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    child = _FakeInterruptedChild(stdout=None, stderr=None)
    killed_groups: list[tuple[int, int]] = []
    _mock_linux_process_group(monkeypatch, child, killed_groups)
    monkeypatch.setattr(dogfood_scanner.os, "waitid", lambda *_args: None)
    config = replace(
        dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH)),
        maximum_source_archive_bytes=1,
    )

    def fake_git(
        _repository: Path,
        _work_directory: Path,
        args: list[str],
        *,
        config: dogfood_scanner.ScannerConfig,
        maximum_output_bytes: int = 4_096,
    ) -> bytes:
        del config, maximum_output_bytes
        if args[0] == "rev-parse" and args[-1] == "HEAD^{commit}":
            return b"a" * 40 + b"\n"
        if args[0] == "rev-parse" and args[-1] == "HEAD^{tree}":
            return b"b" * 40 + b"\n"
        raise AssertionError("unexpected git command")

    monkeypatch.setattr(dogfood_scanner, "_run_git", fake_git)
    monkeypatch.setattr(
        dogfood_scanner,
        "_capture_process",
        lambda *_args, **_kwargs: dogfood_scanner._ProcessResult(
            returncode=0,
            stdout=b"",
            stderr=b"",
            started_at="2026-10-09T10:00:00Z",
            completed_at="2026-10-09T10:00:01Z",
            output_overflow=False,
        ),
    )
    monkeypatch.setattr(
        dogfood_scanner.shutil,
        "which",
        lambda *_args, **_kwargs: str(tmp_path / "git"),
    )

    def fake_popen(*_args: object, **kwargs: object) -> _FakeInterruptedChild:
        archive = kwargs["stdout"]
        assert hasattr(archive, "write")
        archive.write(b"too large")
        return child

    monkeypatch.setattr(dogfood_scanner.subprocess, "Popen", fake_popen)

    with pytest.raises(dogfood_scanner.ScannerInputError):
        dogfood_scanner._source_archive(
            tmp_path,
            tmp_path,
            revision="a" * 40,
            config=config,
        )

    assert killed_groups == [(child.pid, _kill_signal_number())]
    assert isinstance(killed_groups[0][1], int)
    assert child.wait_calls == 1
    assert child.returncode is not None


class _FakeInterruptedChild:
    def __init__(
        self,
        *,
        stdout: object,
        stderr: object,
        wait_returncode: int = -9,
    ) -> None:
        self.pid = 4321
        self.stdout = stdout
        self.stderr = stderr
        self.wait_returncode = wait_returncode
        self.returncode: int | None = None
        self.wait_calls = 0
        self.kill_calls = 0

    def wait(self, *, timeout: int) -> int:
        assert timeout == 5
        self.wait_calls += 1
        self.returncode = self.wait_returncode
        return self.returncode

    def kill(self) -> None:
        self.kill_calls += 1


def _mock_linux_process_group(
    monkeypatch: pytest.MonkeyPatch,
    child: _FakeInterruptedChild,
    killed_groups: list[tuple[int, int]],
) -> None:
    monkeypatch.setattr(dogfood_scanner.sys, "platform", "linux")
    if not hasattr(dogfood_scanner.signal, "SIGKILL"):
        monkeypatch.setattr(
            dogfood_scanner.signal,
            "SIGKILL",
            _FallbackSignal.SIGKILL,
            raising=False,
        )
    monkeypatch.setattr(dogfood_scanner.os, "P_PID", 1, raising=False)
    monkeypatch.setattr(dogfood_scanner.os, "WEXITED", 2, raising=False)
    monkeypatch.setattr(dogfood_scanner.os, "WNOHANG", 4, raising=False)
    monkeypatch.setattr(dogfood_scanner.os, "WNOWAIT", 8, raising=False)
    monkeypatch.setattr(
        dogfood_scanner.os,
        "waitid",
        lambda *_args: (_ for _ in ()).throw(KeyboardInterrupt()),
        raising=False,
    )
    monkeypatch.setattr(
        dogfood_scanner.os,
        "killpg",
        lambda pid, sig: killed_groups.append((pid, sig)),
        raising=False,
    )


def _kill_signal_number() -> int:
    return int(getattr(dogfood_scanner.signal, "SIGKILL", _FallbackSignal.SIGKILL))


def _prepared_scan(
    workspace: tempfile.TemporaryDirectory[str],
) -> dogfood_scanner.PreparedDogfoodScan:
    workspace_path = Path(workspace.name)
    config = dogfood_scanner.load_config(Path(dogfood_scanner.CONFIG_PATH))
    database = dogfood_scanner.DatabaseMetadata(
        version=2,
        next_update="2026-10-10T00:00:00Z",
        updated_at="2026-10-09T00:00:00Z",
        downloaded_at="2026-10-09T00:01:00Z",
        database_sha256="sha256:" + "f" * 64,
        database_size_bytes=1,
        metadata_sha256="sha256:" + "e" * 64,
    )
    return dogfood_scanner.PreparedDogfoodScan(
        source_revision="a" * 40,
        source_tree="b" * 40,
        source_archive_sha256="c" * 64,
        source_ref="refs/heads/validation/safe",
        scanner_version="0.75.0",
        scanner_artifact_digest="sha256:" + "d" * 64,
        enabled_analyzers=("vulnerability_os",),
        external_config_digest="sha256:" + "e" * 64,
        external_config_mode="default_full",
        public_manifest={},
        _workspace=workspace,
        _scanner_binary=workspace_path / "trivy",
        _source_directory=workspace_path / "source",
        _cache_directory=workspace_path / "cache",
        _environment={},
        _config=config,
        _vulnerability_database=database,
        _java_database=database,
    )
