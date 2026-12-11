from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest


@pytest.fixture
def acceptance_modules(monkeypatch):
    scripts = Path(__file__).resolve().parents[3] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    modules = {}
    for name in ("browser_acceptance", "oidc_browser_acceptance", "validate"):
        spec = importlib.util.spec_from_file_location(
            "native_guard_test_" + name, scripts / (name + ".py")
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, spec.name, module)
        spec.loader.exec_module(module)
        modules[name] = module
        if name == "browser_acceptance":
            monkeypatch.setitem(sys.modules, name, module)
    return modules


def test_native_browser_requires_context_even_when_legacy_flags_are_set(
    acceptance_modules, monkeypatch
):
    browser = acceptance_modules["browser_acceptance"]
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown-provider")
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    monkeypatch.setenv("GITEA_ACTIONS", "true")
    with pytest.raises(SystemExit, match="Native qualification context is invalid"):
        browser._require_context(require_actions=True)


def test_native_oidc_refuses_before_constructing_tls_or_service_fixtures(
    acceptance_modules, monkeypatch
):
    oidc = acceptance_modules["oidc_browser_acceptance"]
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown-provider")
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    monkeypatch.setenv("GITEA_ACTIONS", "true")
    with pytest.raises(SystemExit, match="Native qualification context is invalid"):
        oidc.main()


def test_native_full_is_checked_before_any_validation_command(
    acceptance_modules, monkeypatch
):
    validation = acceptance_modules["validate"]
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown-provider")
    monkeypatch.setattr(sys, "argv", ["validate.py", "full"])
    commands: list[tuple[str, ...]] = []
    monkeypatch.setattr(
        validation, "run", lambda *args, **kwargs: commands.append(args)
    )
    with pytest.raises(SystemExit, match="Native qualification context is invalid"):
        validation.main()
    assert commands == []


@pytest.mark.parametrize("profile", ["test", "lint", "typecheck", "build", "security"])
def test_native_provider_cannot_turn_a_partial_profile_into_full(
    acceptance_modules, monkeypatch, profile
):
    validation = acceptance_modules["validate"]
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v1"
    )
    monkeypatch.setattr(sys, "argv", ["validate.py", profile])
    commands: list[tuple[str, ...]] = []
    monkeypatch.setattr(
        validation, "run", lambda *args, **kwargs: commands.append(args)
    )
    with pytest.raises(SystemExit, match="fixed full profile"):
        validation.main()
    assert commands == []


def test_legacy_browser_still_requires_disposable_services(
    acceptance_modules, monkeypatch
):
    monkeypatch.delenv("REPOCHECK_TEST_SERVICES", raising=False)
    with pytest.raises(SystemExit, match="isolated"):
        acceptance_modules["browser_acceptance"]._require_context()


def test_legacy_oidc_guard_requires_actions_but_does_not_fabricate_it(
    acceptance_modules, monkeypatch
):
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    monkeypatch.delenv("GITEA_ACTIONS", raising=False)
    with pytest.raises(SystemExit, match="isolated"):
        acceptance_modules["browser_acceptance"]._require_context(require_actions=True)
    assert "GITEA_ACTIONS" not in os.environ


def test_native_validation_rechecks_source_after_commands(
    acceptance_modules, monkeypatch
):
    validation = acceptance_modules["validate"]
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v1"
    )
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    monkeypatch.setattr(sys, "argv", ["validate.py", "full"])
    checks = []
    commands: list[tuple[str, ...]] = []

    def checked_context():
        checks.append(len(commands))
        if len(checks) == 2:
            raise validation.QualificationContextError()

    monkeypatch.setattr(validation, "require_native_context", checked_context)
    monkeypatch.setattr(
        validation, "run", lambda *args, **kwargs: commands.append(args)
    )
    monkeypatch.setattr(
        validation, "run_npm", lambda *args: commands.append(("npm", *args))
    )
    with pytest.raises(SystemExit, match="Native qualification context is invalid"):
        validation.main()
    assert checks[0] == 0 and checks[1] == len(commands) and len(commands) > 4


def test_native_full_records_fixed_unfiltered_commands_and_rechecks_context(
    acceptance_modules, monkeypatch, tmp_path
):
    validation = acceptance_modules["validate"]
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v1"
    )
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    monkeypatch.setattr(sys, "argv", ["validate.py", "full"])
    context = object()
    checked: list[int] = []
    steps: list[tuple[str, list[str], Path]] = []

    def require():
        checked.append(len(steps))
        return context

    class Recorder:
        def __init__(self, value):
            assert value is context

        def run(self, step, command, *, cwd):
            steps.append((step, command, cwd))

    monkeypatch.setattr(validation, "require_native_context", require)
    monkeypatch.setattr(validation, "Recorder", Recorder)
    monkeypatch.setattr(validation, "run", lambda *a, **k: None)
    monkeypatch.setattr(validation.shutil, "which", lambda name: str(tmp_path / name))
    validation.main()
    assert checked == [0, 4]
    assert [entry[0] for entry in steps] == [
        "api-tests",
        "web-tests",
        "web-typecheck",
        "web-build",
    ]
    api = steps[0][1]
    assert api[-1] == "apps/api/tests" and api.count("apps/api/tests") == 1
    assert api[api.index("-p") + 1] == "scripts.qualification_pytest"
    assert not any(arg in {"-k", "-m", "--ignore", "--deselect"} for arg in api[3:])
    assert steps[1][1][-1] == "tests/*.test.ts"
    assert "--test-reporter=junit" in steps[1][1]
    assert steps[1][2] == validation.ROOT / "apps" / "web"


def test_native_receipt_failure_stops_before_later_substeps(
    acceptance_modules, monkeypatch
):
    validation = acceptance_modules["validate"]
    monkeypatch.setattr(sys, "argv", ["validate.py", "full"])
    monkeypatch.setattr(
        validation, "_require_native_full_context", lambda profile: object()
    )
    monkeypatch.setattr(validation, "native_requested", lambda: False)
    monkeypatch.setenv("REPOCHECK_TEST_SERVICES", "1")
    steps: list[str] = []

    class Recorder:
        def __init__(self, context):
            pass

        def run(self, step, command, *, cwd):
            steps.append(step)
            raise validation.ReceiptError()

    monkeypatch.setattr(validation, "Recorder", Recorder)
    monkeypatch.setattr(validation, "run", lambda *a, **k: None)
    with pytest.raises(validation.ReceiptError):
        validation.main()
    assert steps == ["api-tests"]
