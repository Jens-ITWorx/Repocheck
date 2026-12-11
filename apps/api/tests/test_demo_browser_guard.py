from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
RUNNER_PATH = ROOT / "scripts" / "demo_browser_acceptance.py"
SPEC = importlib.util.spec_from_file_location("demo_browser_acceptance", RUNNER_PATH)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = runner
SPEC.loader.exec_module(runner)


@pytest.fixture(autouse=True)
def isolated_guard_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    monkeypatch.delenv("REPOCHECK_STANDALONE_DEMO_PROJECT", raising=False)


def test_unverified_standalone_project_is_refused_before_service_probe() -> None:
    environment = {"REPOCHECK_STANDALONE_DEMO_PROJECT": "vulnweave-qa-" + "0" * 24}
    calls: list[object] = []
    with pytest.raises(runner.ManagedBoundaryError, match="verified Compose services"):
        runner.require_managed_demo_boundary(
            environment, platform="linux", service_probe=calls.append
        )
    assert not calls


def test_historical_native_v1_is_refused_before_demo_service_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import qualification_context

    environment = _managed_environment()
    environment["REPOCHECK_QUALIFICATION_PROVIDER"] = (
        "itworx.native-source-qualification/v1"
    )
    monkeypatch.setattr(
        qualification_context,
        "require_native_context",
        lambda **kwargs: SimpleNamespace(
            schema_version="itworx.native-source-qualification/v1"
        ),
    )
    calls: list[object] = []
    with pytest.raises(runner.ManagedBoundaryError):
        runner.require_managed_demo_boundary(
            environment, platform="linux", service_probe=calls.append
        )
    assert calls == []


def _managed_environment() -> dict[str, str]:
    return {
        "GITEA_ACTIONS": "true",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_SERVICES": "1",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-12345-2",
        "REPOCHECK_TEST_DATABASE_URL": (
            "postgresql+psycopg://vulnweave_test:disposable@postgres:5432/"
            "vulnweave_validation_test"
        ),
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_S3_ACCESS_KEY": "disposable-access",
        "REPOCHECK_TEST_S3_SECRET_KEY": "disposable-secret",
        "REPOCHECK_TEST_REDIS_URL": "redis://redis:6379/0",
    }


def test_managed_full_boundary_accepts_and_probes_only_after_static_validation() -> (
    None
):
    calls: list[tuple[str, str]] = []

    def probe(environ) -> None:
        calls.append((environ["REPOCHECK_TEST_COMPOSE_PROJECT"], "readiness"))

    runner.require_managed_demo_boundary(
        _managed_environment(),
        platform="linux",
        service_probe=probe,
    )

    assert calls == [("vwevidence-12345-2", "readiness")]


@pytest.mark.parametrize(
    ("platform", "name", "value"),
    (
        ("win32", "GITEA_ACTIONS", "true"),
        ("linux", "GITEA_ACTIONS", "false"),
        ("linux", "REQUESTED_PROFILE", "test"),
        ("linux", "REPOCHECK_TEST_SERVICES", "0"),
        ("linux", "REPOCHECK_TEST_COMPOSE_PROJECT", "production"),
        (
            "linux",
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://user:secret@localhost:5432/vw_test",
        ),
        (
            "linux",
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://user:secret@postgres:5432/vw_production",
        ),
        (
            "linux",
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://user:secret@postgres:5432/vw_test?sslmode=disable",
        ),
        ("linux", "REPOCHECK_TEST_S3_ENDPOINT", "http://localhost:9000"),
        ("linux", "REPOCHECK_TEST_S3_ENDPOINT", "http://minio:9000/bucket"),
        ("linux", "REPOCHECK_TEST_REDIS_URL", "redis://localhost:6379/0"),
        ("linux", "REPOCHECK_TEST_REDIS_URL", "redis://redis:6379/1"),
        ("linux", "REPOCHECK_TEST_REDIS_URL", "redis://redis:6379/0?db=1"),
        ("linux", "REPOCHECK_TEST_S3_SECRET_KEY", ""),
    ),
)
def test_invalid_managed_boundary_is_rejected_before_any_service_probe(
    platform: str,
    name: str,
    value: str,
) -> None:
    environ = _managed_environment()
    environ[name] = value
    calls: list[None] = []

    with pytest.raises(runner.ManagedBoundaryError) as error:
        runner.require_managed_demo_boundary(
            environ,
            platform=platform,
            service_probe=lambda _environ: calls.append(None),
        )

    assert str(error.value) == "Managed demo acceptance boundary is required."
    assert calls == []


def test_unavailable_service_probe_is_sanitized_after_static_boundary_passes() -> None:
    def probe(_environ) -> None:
        raise OSError("postgres password and service address must not escape")

    with pytest.raises(runner.ManagedBoundaryError) as error:
        runner.require_managed_demo_boundary(
            _managed_environment(),
            platform="linux",
            service_probe=probe,
        )

    assert str(error.value) == "Managed demo acceptance services are unavailable."
    assert "password" not in str(error.value)
    assert error.value.__cause__ is None


def test_malformed_service_port_is_refused_without_probing() -> None:
    environ = _managed_environment()
    environ["REPOCHECK_TEST_S3_ENDPOINT"] = "http://minio:not-a-port"
    calls: list[None] = []

    with pytest.raises(runner.ManagedBoundaryError):
        runner.require_managed_demo_boundary(
            environ,
            platform="linux",
            service_probe=lambda _environ: calls.append(None),
        )

    assert calls == []


def _browser_identity() -> dict[str, str]:
    return {
        key: "fixture-value"
        for key in (
            "demo_token",
            "foreign_token",
            "foreign_organisation_name",
            "atlas_project_id",
            "horizon_project_id",
            "atlas_finding_id",
            "atlas_scan_id",
            "atlas_evidence_id",
            "horizon_secret_finding_id",
            "canary",
        )
    }


@pytest.mark.parametrize("failure", [None, "child", "invalid-png", "retention"])
def test_native_screenshot_uses_owned_temporary_bytes_and_cleans_on_every_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str | None
) -> None:
    import tempfile

    repository = tmp_path / "readonly-checkout"
    repository.mkdir()
    monkeypatch.setattr(runner, "ROOT", repository)
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
    )
    original_temporary = tempfile.TemporaryDirectory
    workspaces: list[Path] = []
    screenshots: list[Path] = []
    png = b"\x89PNG\r\n\x1a\nactual-image-payload"
    retained = tmp_path / "demo.overview.png"
    checks: list[str] = []

    def private_directory(**kwargs):
        assert kwargs["dir"] == "/tmp"  # noqa: S108 - verifies secure TemporaryDirectory parent, no file is opened here
        temporary = original_temporary(prefix=kwargs["prefix"], dir=tmp_path)
        workspaces.append(Path(temporary.name))
        return temporary

    class BrowserChild:
        returncode = 1 if failure == "child" else 0

        def __init__(self, command, *, env, **kwargs):
            screenshot = Path(env["REPOCHECK_DEMO_BROWSER_SCREENSHOT"])
            assert screenshot.is_relative_to(workspaces[-1])
            assert screenshot.parts[-3:] == (".git", "evidence", "demo-overview.png")
            screenshots.append(screenshot)
            screenshot.write_bytes(b"invalidpng" if failure == "invalid-png" else png)

        def communicate(self, *, timeout):
            return runner._SUCCESS_OUTPUT.encode(), None

    def retain(source, relative, *, maximum, required_magic):
        assert source == screenshots[-1]
        assert source.read_bytes() == png
        assert source.read_bytes().startswith(required_magic)
        assert relative == "demo.overview.png"
        if failure == "retention":
            raise runner.AcceptanceError("retention failed")
        retained.write_bytes(source.read_bytes())

    monkeypatch.setattr(runner.tempfile, "TemporaryDirectory", private_directory)
    monkeypatch.setattr(runner.shutil, "which", lambda command: "node")
    monkeypatch.setattr(runner, "native_browser_environment", dict)
    monkeypatch.setattr(runner, "read_native_browser_checks", lambda step: None)
    monkeypatch.setattr(runner, "observed_check", checks.append)
    monkeypatch.setattr(runner, "retain_native_binary_evidence", retain)
    monkeypatch.setattr(runner.subprocess, "Popen", BrowserChild)
    if failure is None:
        runner._run_browser(12345, _browser_identity())
        assert retained.read_bytes() == png
        assert checks == ["demo.screenshot.png"]
    else:
        with pytest.raises(runner.AcceptanceError):
            runner._run_browser(12345, _browser_identity())
        assert not retained.exists()
        assert checks == []
    assert len(workspaces) == 1
    assert not workspaces[0].exists()
    assert not (repository / ".git").exists()


def test_legacy_screenshot_still_uses_checkout_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repository = tmp_path / "checkout"
    (repository / ".git").mkdir(parents=True)
    monkeypatch.setattr(runner, "ROOT", repository)
    monkeypatch.setattr(runner.shutil, "which", lambda command: "node")
    monkeypatch.setattr(
        runner.tempfile,
        "TemporaryDirectory",
        lambda **kwargs: pytest.fail("legacy path must not change"),
    )
    paths: list[Path] = []
    monkeypatch.setattr(
        runner,
        "_run_browser_with_screenshot",
        lambda node, port, identity, screenshot: paths.append(screenshot),
    )
    runner._run_browser(12345, _browser_identity())
    assert paths == [repository / ".git/evidence/demo-overview.png"]
    assert (repository / ".git/evidence").is_dir()
