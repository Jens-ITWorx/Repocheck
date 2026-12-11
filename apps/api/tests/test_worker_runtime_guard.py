from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


@pytest.fixture
def runtime_guard(monkeypatch: pytest.MonkeyPatch):
    path = Path(__file__).resolve().parents[3] / "scripts/worker_runtime_acceptance.py"
    monkeypatch.syspath_prepend(str(path.parent))
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    monkeypatch.delenv("REPOCHECK_STANDALONE_DEMO_PROJECT", raising=False)
    spec = importlib.util.spec_from_file_location("worker_runtime_guard_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.sys, "platform", "linux")
    for name, value in {
        "REPOCHECK_TEST_SERVICES": "1",
        "GITEA_ACTIONS": "true",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-123-1",
        "REPOCHECK_TEST_DATABASE_URL": "postgresql+psycopg://test:dummy@postgres/fixture_test",
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_REDIS_URL": "redis://redis:6379/0",
    }.items():
        monkeypatch.setenv(name, value)
    return module


def test_worker_runtime_guard_accepts_only_configured_managed_service_aliases(
    runtime_guard,
) -> None:
    # Only inspect the guard; never execute the process/service fixture locally.
    assert runtime_guard._managed_context_allowed() is True


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("REPOCHECK_TEST_REDIS_URL", "redis://127.0.0.1:6379/0"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://localhost:6379/0"),
        ("REPOCHECK_TEST_DATABASE_URL", "postgresql+psycopg://localhost/fixture_test"),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://localhost:9000"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://[malformed"),
        ("GITEA_ACTIONS", "false"),
        ("REQUESTED_PROFILE", "test"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "another-project"),
    ],
)
def test_worker_runtime_guard_refuses_local_or_unconfigured_context(
    runtime_guard, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert runtime_guard._managed_context_allowed() is False


def test_native_worker_denies_invalid_context_before_process_or_cleanup(
    runtime_guard, monkeypatch, capsys
):
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown-provider")

    def unexpected_execution(_phase):
        pytest.fail("an invalid native context must not start the worker fixture")

    monkeypatch.setattr(runtime_guard, "_run_acceptance", unexpected_execution)
    assert runtime_guard.main() == 2
    assert "requires managed or native" in capsys.readouterr().err


def test_standalone_worker_denies_an_unverified_project_before_running(
    runtime_guard, monkeypatch, capsys
):
    monkeypatch.delenv("GITEA_ACTIONS")
    monkeypatch.setenv("REPOCHECK_STANDALONE_DEMO_PROJECT", "vulnweave-qa-" + "0" * 24)

    def unexpected_execution(_phase):
        pytest.fail("an unverified standalone project must not start a worker")

    monkeypatch.setattr(runtime_guard, "_run_acceptance", unexpected_execution)
    assert runtime_guard.main() == 2
    assert "verified standalone Compose project" in capsys.readouterr().err


def test_native_worker_rechecks_context_after_runtime_work(
    runtime_guard, monkeypatch, capsys
):
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v1"
    )
    checks = []
    executions = []

    def checked_context():
        checks.append(True)
        if len(checks) == 2:
            raise runtime_guard.QualificationContextError()

    monkeypatch.setattr(runtime_guard, "require_native_context", checked_context)
    monkeypatch.setattr(
        runtime_guard, "_run_acceptance", lambda phase: executions.append(phase.name)
    )
    assert runtime_guard.main() == 1
    captured = capsys.readouterr()
    assert executions == ["preflight"] and len(checks) == 2
    assert "context recheck" in captured.err and "PASS" not in captured.out
