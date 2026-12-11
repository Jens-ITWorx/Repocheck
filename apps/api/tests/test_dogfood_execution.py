from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def execution(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    path = Path(__file__).resolve().parents[3] / "scripts/dogfood_acceptance.py"
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("dogfood_execution_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def test_public_provenance_log_is_single_line_and_matches_saved_digest(
    execution,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(execution, "ROOT", tmp_path)
    manifest = {"sourceRef": "review\nbranch-\u00e9", "imageCount": 6}
    digest = execution._save_manifest(manifest)
    raw = (tmp_path / ".git/evidence/dogfood-provenance.json").read_bytes()
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("REPOCHECK_PUBLIC_PROVENANCE ")
    logged = lines[0].removeprefix("REPOCHECK_PUBLIC_PROVENANCE ").encode("ascii")
    assert logged == raw
    assert hashlib.sha256(logged).hexdigest() == digest
    assert json.loads(logged) == manifest


def test_oversized_provenance_is_not_written_or_logged(
    execution,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(execution, "ROOT", tmp_path)
    with pytest.raises(RuntimeError):
        execution._save_manifest({"sourceRef": "x" * 65_536})
    assert capsys.readouterr().out == ""
    assert not (tmp_path / ".git/evidence").exists()


def test_native_public_provenance_uses_bound_output_without_git_writes(
    execution,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import qualification_context

    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
    )
    monkeypatch.setattr(execution, "ROOT", tmp_path)
    monkeypatch.setattr(
        qualification_context,
        "require_native_context",
        lambda: SimpleNamespace(schema_version="itworx.native-source-qualification/v2"),
    )
    observed = []
    monkeypatch.setattr(
        execution, "write_evidence", lambda *args: observed.append(args)
    )
    manifest = {"sourceRevision": "a" * 40, "images": 6}
    digest = execution._save_manifest(manifest)
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    assert observed == [("dogfood.public-provenance.json", manifest)]
    assert digest == hashlib.sha256(raw).hexdigest()
    assert capsys.readouterr().out == f"REPOCHECK_PUBLIC_PROVENANCE {raw.decode()}\n"
    assert list(tmp_path.iterdir()) == []


def test_native_public_provenance_binding_failure_never_logs_success(
    execution,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import qualification_context

    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
    )
    monkeypatch.setattr(
        qualification_context,
        "require_native_context",
        lambda: SimpleNamespace(schema_version="itworx.native-source-qualification/v2"),
    )

    def reject(*args):
        raise execution.StepReceiptError()

    monkeypatch.setattr(execution, "write_evidence", reject)
    with pytest.raises(execution.StepReceiptError):
        execution._save_manifest({"sourceRevision": "a" * 40})
    assert capsys.readouterr().out == ""


def test_release_checks_stop_on_failed_restore_without_scanning_images(
    execution, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def backup(*args, **kwargs):
        calls.append("restore")
        raise RuntimeError("private-backup-sentinel")

    def artifacts(*args):
        calls.append("images")
        raise AssertionError("must not scan after failed restore")

    monkeypatch.setattr(execution, "_managed_context_allowed", lambda: True)
    monkeypatch.setitem(
        sys.modules,
        "managed_backup_smoke",
        SimpleNamespace(run_backup_restore_smoke=backup),
    )
    monkeypatch.setitem(
        sys.modules,
        "managed_release_artifacts",
        SimpleNamespace(run_release_artifact_checks=artifacts),
    )
    with pytest.raises(RuntimeError, match="private-backup-sentinel"):
        execution._collect_release_evidence(
            execution._Phase(),
            services=object(),
            preparation=object(),
            organisation_id="org",
            scan_id="scan",
            source_revision="a" * 40,
        )
    assert calls == ["restore"]


@pytest.mark.parametrize("native", [False, True])
def test_release_evidence_preserves_actual_results_without_security_approval(
    execution, monkeypatch: pytest.MonkeyPatch, native: bool
) -> None:
    services, preparation = object(), object()
    backup_manifest = {"verifiedObjects": 3}
    artifact_manifest = {"imageCount": 6}
    calls: list[str] = []
    observed: list[str] = []
    monkeypatch.setattr(execution, "observed_check", observed.append)
    toolchain = object()
    if native:
        monkeypatch.setenv(
            "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
        )
        monkeypatch.setitem(
            sys.modules,
            "native_release_artifacts",
            SimpleNamespace(
                load_native_bundle=lambda: SimpleNamespace(
                    native_postgres_toolchain=lambda: toolchain
                )
            ),
        )

    def backup(source, **kwargs):
        assert source is services
        expected: dict[str, object] = {
            "organisation_id": "org",
            "scan_id": "scan",
            "source_revision": "a" * 40,
        }
        if native:
            expected.update(native_toolchain=toolchain, environ=execution.os.environ)
        assert kwargs == expected
        calls.append("restore")
        return SimpleNamespace(public_manifest=backup_manifest)

    def artifacts(source):
        assert source is preparation
        calls.append("images")
        return SimpleNamespace(public_manifest=artifact_manifest)

    monkeypatch.setattr(execution, "_managed_context_allowed", lambda: True)
    monkeypatch.setitem(
        sys.modules,
        "managed_backup_smoke",
        SimpleNamespace(run_backup_restore_smoke=backup),
    )
    monkeypatch.setitem(
        sys.modules,
        "managed_release_artifacts",
        SimpleNamespace(run_release_artifact_checks=artifacts),
    )
    result = execution._collect_release_evidence(
        execution._Phase(),
        services=services,
        preparation=preparation,
        organisation_id="org",
        scan_id="scan",
        source_revision="a" * 40,
    )
    assert calls == ["restore", "images"]
    assert observed == [
        "dogfood.live_restore_verified",
        "dogfood.six_image_archive_report_sbom_verified",
    ]
    assert result == {
        "backupRestore": backup_manifest,
        "artifacts": artifact_manifest,
        "securityApproved": False,
        "registryPublished": False,
        "productionDeployed": False,
    }


def test_release_gate_refuses_unmanaged_invocation_before_any_check(
    execution, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(execution, "_managed_context_allowed", lambda: False)

    def forbidden(*args, **kwargs):
        raise AssertionError("must refuse before service or scanner effects")

    monkeypatch.setattr(execution, "_run_acceptance", forbidden)
    assert execution.main(["--release-gate"]) == 2
    assert "requires isolated managed Linux FULL validation" in capsys.readouterr().err


def test_child_environment_does_not_inherit_operator_credentials(
    execution, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("REPOCHECK_OIDC_CLIENT_SECRET", "provider-secret-sentinel")
    monkeypatch.setenv("GIT_ASKPASS", "operator-askpass-sentinel")
    monkeypatch.setenv("GH_TOKEN", "github-secret-sentinel")
    monkeypatch.setenv("NODE_OPTIONS", "untrusted-node-injection-sentinel")
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", "disposable-db-sentinel")
    environment = execution._process_environment(tmp_path)
    assert environment["REPOCHECK_DATABASE_URL"] == "disposable-db-sentinel"
    assert environment["REPOCHECK_OIDC_ENABLED"] == "false"
    assert not {
        "REPOCHECK_OIDC_CLIENT_SECRET",
        "GIT_ASKPASS",
        "GH_TOKEN",
        "NODE_OPTIONS",
    }.intersection(environment)


def _retained_snapshot(payload: bytes) -> dict[str, object]:
    sha = hashlib.sha256(payload).hexdigest()
    return {
        "evidenceSha256": sha,
        "evidenceSize": len(payload),
        "organisationId": "own-org",
        "evidenceOrganisationId": "own-org",
        "evidenceImmutable": True,
        "retainedReportDigest": f"sha256:{sha}",
        "evidenceObjectKey": f"own-org/{sha[:2]}/{sha}",
        "originalReportDigest": f"sha256:{'a' * 64}",
    }


def test_web_child_cannot_inherit_backend_credentials(
    execution, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    private_keys = {
        "REPOCHECK_DATABASE_URL",
        "REPOCHECK_S3_ACCESS_KEY",
        "REPOCHECK_S3_SECRET_KEY",
        "REPOCHECK_REDIS_URL",
        "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX",
        "REPOCHECK_OIDC_CLIENT_SECRET",
    }
    for key in private_keys:
        monkeypatch.setenv(key, "private-backend-sentinel")
    environment = execution._web_environment(tmp_path, "http://127.0.0.1:18000")
    assert environment["REPOCHECK_API_BASE_URL"] == "http://127.0.0.1:18000"
    assert not private_keys.intersection(environment)
    assert "private-backend-sentinel" not in environment.values()


@pytest.mark.parametrize("failure", ["log_start", "body_cancel"])
def test_managed_child_is_stopped_and_reaped_on_startup_or_parent_failure(
    execution, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    calls: list[str] = []

    class Process:
        pid = 31415
        stdout = BytesIO()

        def poll(self):
            return None

        def wait(self, *, timeout):
            calls.append("reaped")
            return 0

    class Log:
        def __init__(self, stream):
            if failure == "log_start":
                raise OSError("private-log-error")

        def close(self):
            calls.append("log_closed")

    def signal_group(process_id, _signal):
        assert process_id == Process.pid
        calls.append("signalled")

    _mock_linux_waitid(execution, monkeypatch, lambda: True)

    monkeypatch.setitem(
        sys.modules, "worker_runtime_acceptance", SimpleNamespace(_BoundedLog=Log)
    )
    monkeypatch.setattr(execution.subprocess, "Popen", lambda *_args, **_kw: Process())
    monkeypatch.setattr(execution.os, "killpg", signal_group, raising=False)
    expected = OSError if failure == "log_start" else KeyboardInterrupt
    with pytest.raises(expected):
        with execution._managed_process(["reviewed-command"], {}):
            raise KeyboardInterrupt
    assert calls[:3] == ["signalled", "signalled", "reaped"]
    assert ("log_closed" in calls) == (failure == "body_cancel")


def _mock_linux_waitid(execution, monkeypatch: pytest.MonkeyPatch, exited) -> None:
    for name, value in {
        "P_PID": 1,
        "WEXITED": 2,
        "WNOHANG": 4,
        "WNOWAIT": 8,
        "CLD_EXITED": 1,
        "CLD_KILLED": 2,
        "CLD_DUMPED": 3,
    }.items():
        monkeypatch.setattr(execution.os, name, value, raising=False)
    monkeypatch.setattr(execution.signal, "SIGKILL", 9, raising=False)

    def waitid(kind, pid, flags):
        assert kind == 1 and pid == 31415
        assert flags == 2 | 4 | 8
        return SimpleNamespace(si_code=1, si_status=0) if exited() else None

    monkeypatch.setattr(execution.os, "waitid", waitid, raising=False)


@pytest.mark.parametrize("leader_exited", [True, False])
def test_private_descendants_are_killed_before_leader_is_reaped(
    execution, monkeypatch: pytest.MonkeyPatch, leader_exited: bool
) -> None:
    state = {"leader_exited": leader_exited, "descendant_alive": True}
    calls: list[str] = []

    class Process:
        pid = 31415
        stdout = BytesIO()

        def wait(self, *, timeout):
            assert not state["descendant_alive"]
            calls.append("reaped")
            return 0

    def signal_group(pid, sig):
        assert pid == Process.pid
        if sig == execution.signal.SIGTERM:
            state["leader_exited"] = True
            calls.append("term")
        else:
            assert sig == 9
            state["descendant_alive"] = False
            calls.append("kill")

    _mock_linux_waitid(execution, monkeypatch, lambda: state["leader_exited"])
    monkeypatch.setattr(execution.os, "killpg", signal_group, raising=False)
    monkeypatch.setattr(execution.subprocess, "Popen", lambda *_args, **_kw: Process())
    monkeypatch.setitem(
        sys.modules,
        "worker_runtime_acceptance",
        SimpleNamespace(
            _BoundedLog=lambda _stream: SimpleNamespace(
                close=lambda: calls.append("closed")
            )
        ),
    )
    with execution._managed_process(["reviewed-command"], {}) as child:
        assert child.poll() == (0 if leader_exited else None)
        assert "reaped" not in calls
    assert calls == ["term", "kill", "reaped", "closed"]


def test_actual_retained_bytes_are_hashed_independently_of_original_projection(
    execution,
) -> None:
    payload = b'{"SchemaVersion":2,"Results":[]}'
    calls: list[str] = []

    @contextmanager
    def get_verified(key: str, **_options):
        calls.append(key)
        yield BytesIO(payload)

    snapshot = _retained_snapshot(payload)
    execution._verify_evidence(
        SimpleNamespace(store=SimpleNamespace(get_verified=get_verified)), snapshot
    )
    assert calls == [snapshot["evidenceObjectKey"]]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("evidenceOrganisationId", "foreign-org"),
        ("evidenceImmutable", False),
        ("evidenceSize", True),
        ("evidenceSize", 104_857_601),
        ("evidenceObjectKey", "foreign-org/ab/key"),
        ("retainedReportDigest", f"sha256:{'b' * 64}"),
    ],
)
def test_foreign_mutable_or_mismatched_evidence_is_refused_before_object_read(
    execution, key: str, value: object
) -> None:
    snapshot = _retained_snapshot(b"retained-public-projection")
    snapshot[key] = value
    # No store attribute: reaching object access would fail the expected check.
    with pytest.raises(RuntimeError):
        execution._verify_evidence(SimpleNamespace(), snapshot)


def test_corrupted_actual_object_bytes_fail_even_when_metadata_matches(
    execution,
) -> None:
    @contextmanager
    def get_verified(_key: str, **_options):
        yield BytesIO(b"modified")

    with pytest.raises(RuntimeError):
        execution._verify_evidence(
            SimpleNamespace(store=SimpleNamespace(get_verified=get_verified)),
            _retained_snapshot(b"original"),
        )


def test_real_zero_finding_scan_can_complete_without_fabricated_findings(
    execution, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = {
        "status": "completed",
        "jobStatus": "completed",
        "jobAttempts": 1,
        "published": True,
        "findingIds": [],
        "observationCount": 0,
    }
    monkeypatch.setattr(execution, "_snapshot", lambda *_args: snapshot)
    services = SimpleNamespace(redis_client=SimpleNamespace(llen=lambda _key: 0))
    worker = SimpleNamespace(poll=lambda: None)
    assert execution._wait_completed(services, worker, "org", "scan") == snapshot


@pytest.mark.parametrize("published", [False, None])
def test_worker_completion_requires_actual_queue_publication(
    execution, monkeypatch: pytest.MonkeyPatch, published: object
) -> None:
    monkeypatch.setattr(
        execution,
        "_snapshot",
        lambda *_args: {
            "status": "completed",
            "jobStatus": "completed",
            "jobAttempts": 1,
            "published": published,
        },
    )
    services = SimpleNamespace(redis_client=SimpleNamespace(llen=lambda _key: 0))
    with pytest.raises(RuntimeError):
        execution._wait_completed(
            services, SimpleNamespace(poll=lambda: None), "org", "scan"
        )
