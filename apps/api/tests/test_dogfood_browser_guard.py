from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


@pytest.fixture
def dogfood_guard(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    path = Path(__file__).resolve().parents[3] / "scripts/dogfood_acceptance.py"
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("dogfood_browser_guard_test", path)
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


def test_dogfood_guard_accepts_only_the_managed_full_service_aliases(
    dogfood_guard,
) -> None:
    assert dogfood_guard._managed_context_allowed() is True


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("REPOCHECK_TEST_REDIS_URL", "redis://127.0.0.1:6379/0"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://localhost:6379/0"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://redis:6379/1"),
        ("REPOCHECK_TEST_DATABASE_URL", "postgresql+psycopg://localhost/fixture_test"),
        ("REPOCHECK_TEST_DATABASE_URL", "postgresql+psycopg://postgres/production"),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://postgres/fixture_test?sslmode=disable",
        ),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://localhost:9000"),
        ("REPOCHECK_TEST_S3_ENDPOINT", "https://minio:9000"),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://minio:9001"),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://user:secret@minio:9000"),
        ("GITEA_ACTIONS", "false"),
        ("REQUESTED_PROFILE", "test"),
        ("REPOCHECK_TEST_SERVICES", "0"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "another-project"),
    ],
)
def test_dogfood_guard_rejects_local_or_unconfigured_context(
    dogfood_guard,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    value: str,
) -> None:
    monkeypatch.setenv(name, value)
    assert dogfood_guard._managed_context_allowed() is False


def test_dogfood_main_refuses_before_acceptance_side_effects(
    dogfood_guard,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    called = False

    def acceptance_must_not_run() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(dogfood_guard, "_run_acceptance", acceptance_must_not_run)
    monkeypatch.setenv("GITEA_ACTIONS", "false")

    assert dogfood_guard.main() == 2
    assert called is False
    assert "requires isolated managed Linux FULL validation" in capsys.readouterr().err
