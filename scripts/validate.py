from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from contextlib import nullcontext
from contextvars import ContextVar
from pathlib import Path

import qualification_v2_wire as wire
from qualification_context import (
    NativeQualificationContext,
    QualificationContextError,
    native_requested,
    require_native_context,
)
from qualification_receipts import OUTPUT, ReceiptError, Recorder
from qualification_repository_report import record_repository_validation
from qualification_step_receipts import StepReceiptError, StepRecorder, record_check

_VALIDATION_CONTEXT: ContextVar[NativeQualificationContext | None] = ContextVar(
    "validation_context", default=None
)

ROOT = Path(__file__).resolve().parents[1]
PROFILES = {"test", "lint", "typecheck", "build", "security", "full"}


def run(*command: str, cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    _verify_validation_context()
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)
    _verify_validation_context()
    if _VALIDATION_CONTEXT.get() is not None:
        record_check(
            "static-command-"
            + hashlib.sha256(wire.canonical_json(list(command))).hexdigest()
        )


def _verify_validation_context() -> None:
    expected = _VALIDATION_CONTEXT.get()
    if expected is not None and require_native_context() != expected:
        raise StepReceiptError()


def _run_substep(
    recorder: Recorder, step: str, command: list[str], *, cwd: Path
) -> None:
    _verify_validation_context()
    recorder.run(step, command, cwd=cwd)
    _verify_validation_context()
    if _VALIDATION_CONTEXT.get() is not None and step not in {"api-tests", "web-tests"}:
        record_check("static-" + step)


def npm_command(*arguments: str) -> list[str]:
    executable = shutil.which("npm") or shutil.which("npm.cmd")
    if executable is None:
        raise SystemExit("npm was not found on PATH")
    command = [executable, *arguments]
    if os.name == "nt" and Path(executable).suffix.lower() in {".cmd", ".bat"}:
        # Run npm's JavaScript entry point directly. Passing a quoted batch path
        # through subprocess's additional cmd.exe quoting fails under Program
        # Files and would also interpret shell metacharacters in arguments.
        node = shutil.which("node")
        npm_cli = (
            Path(executable).parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
        )
        if node is None or not npm_cli.is_file():
            raise SystemExit(
                "npm requires node and its installed npm-cli.js entry point"
            )
        command = [node, str(npm_cli), *arguments]
    return command


def run_npm(*arguments: str) -> None:
    run(*npm_command(*arguments))


def validate_test_services(profile: str) -> None:
    if (
        profile in {"test", "security", "full"}
        and os.environ.get("REPOCHECK_TEST_SERVICES") != "1"
    ):
        raise SystemExit(
            f"{profile} validation requires REPOCHECK_TEST_SERVICES=1 and isolated "
            "PostgreSQL/MinIO/Redis test settings"
        )


def _require_native_full_context(profile: str) -> NativeQualificationContext | None:
    if not native_requested():
        return None
    if profile != "full":
        raise SystemExit("Native source validation requires the fixed full profile.")
    try:
        return require_native_context()
    except QualificationContextError:
        raise SystemExit("Native qualification context is invalid.") from None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a bounded Repocheck validation profile"
    )
    parser.add_argument("profile", choices=sorted(PROFILES))
    profile = parser.parse_args().profile
    context = _require_native_full_context(profile)
    native_v2 = (
        context is not None
        and os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") == wire.PROVIDER
    )
    token = _VALIDATION_CONTEXT.set(context if native_v2 else None)
    try:
        with StepRecorder("repository-full") if native_v2 else nullcontext():
            _validate(profile, context)
            if native_v2 and context is not None:
                record_repository_validation(context)
    finally:
        _VALIDATION_CONTEXT.reset(token)


def _validate(profile: str, context: NativeQualificationContext | None) -> None:
    recorder = Recorder(context) if context is not None else None

    git_command = ["git"]
    git_env = None
    if native_requested():
        # Only this verified checkout is safe for a controller-owned snapshot;
        # do not trust another repository or the probe user's global config.
        git_command.extend(["-c", f"safe.directory={ROOT}"])
        git_env = os.environ.copy()
        git_env.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_SYSTEM": "/dev/null",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_TERMINAL_PROMPT": "0",
            }
        )
    run(*git_command, "diff", "--check", env=git_env)
    run(*git_command, "show", "--check", "--oneline", "HEAD", env=git_env)
    if profile in {"test", "full"}:
        validate_test_services(profile)
        if recorder is None:
            run(sys.executable, "-m", "pytest", "apps/api/tests")
        else:
            _run_substep(
                recorder,
                "api-tests",
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-p",
                    "scripts.qualification_pytest",
                    f"--junitxml={OUTPUT / 'api-junit.xml'}",
                    "-o",
                    "junit_family=xunit2",
                    "apps/api/tests",
                ],
                cwd=ROOT,
            )
    if profile == "security":
        validate_test_services(profile)
        run(
            sys.executable,
            "-m",
            "pytest",
            "apps/api/tests/test_identity.py",
            "apps/api/tests/test_oidc_settings.py",
            "apps/api/tests/test_oidc_provider.py",
            "apps/api/tests/test_browser_sessions.py",
            "apps/api/tests/test_oidc_provision.py",
            "apps/api/tests/test_oidc_api.py",
            "apps/api/tests/test_browser_identity_schema.py",
            "apps/api/tests/test_sla_core.py",
            "apps/api/tests/test_sla_service.py",
            "apps/api/tests/test_sla_migrations.py",
            "apps/api/tests/test_sla_api.py",
            "apps/api/tests/test_evidence_api.py",
            "apps/api/tests/test_evidence_service.py",
            "apps/api/tests/test_evidence_storage.py",
            "apps/api/tests/test_evidence_bucket_init.py",
            "apps/api/tests/test_evidence_integration.py",
            "apps/api/tests/test_evidence_migrations.py",
            "apps/api/tests/test_scan_schemas.py",
            "apps/api/tests/test_scan_api.py",
            "apps/api/tests/test_scan_service.py",
            "apps/api/tests/test_scan_jobs.py",
            "apps/api/tests/test_scan_integration.py",
            "apps/api/tests/test_scan_migrations.py",
            "apps/api/tests/test_adapter_sdk.py",
            "apps/api/tests/test_trivy_adapter.py",
            "apps/api/tests/test_trivy_adapter_unit.py",
            "apps/api/tests/test_observation_models.py",
            "apps/api/tests/test_observation_migrations.py",
            "apps/api/tests/test_observation_processing.py",
            "apps/api/tests/test_observation_integration.py",
            "apps/api/tests/test_observation_concurrency.py",
            "apps/api/tests/test_secret_manifest.py",
            "apps/api/tests/test_secret_projection.py",
            "apps/api/tests/test_secret_projection_models.py",
            "apps/api/tests/test_secret_projection_migrations.py",
            "apps/api/tests/test_scan_secret_settings.py",
            "apps/api/tests/test_scan_secret_ingest.py",
            "apps/api/tests/test_scan_secret_api.py",
            "apps/api/tests/test_secret_observation_integration.py",
        )
    if profile in {"test", "full"}:
        if recorder is None:
            run_npm("run", "web:test")
        else:
            node = shutil.which("node")
            if node is None:
                raise SystemExit("node was not found on PATH")
            _run_substep(
                recorder,
                "web-tests",
                [
                    node,
                    "--test",
                    "--test-reporter=spec",
                    "--test-reporter=junit",
                    "--test-reporter-destination=stdout",
                    f"--test-reporter-destination={OUTPUT / 'web-junit.xml'}",
                    "tests/*.test.ts",
                ],
                cwd=ROOT / "apps" / "web",
            )
    if profile in {"lint", "full"}:
        run(
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--config",
            "ruff.toml",
            "apps/api",
            "apps/collector",
            "apps/assessment",
            "apps/lab_executor",
            "services/worker",
            "scripts/validate.py",
            "scripts/standalone_deploy.py",
            "scripts/agent_mcp_stdio.py",
            "scripts/qualification_context.py",
            "scripts/qualification_v2_wire.py",
            "scripts/qualification_collection.py",
            "scripts/qualification_step_receipts.py",
            "scripts/qualification_browser_checks.py",
            "scripts/qualification_repository_report.py",
            "scripts/native_dogfood_preparation.py",
            "scripts/native_release_artifacts.py",
            "scripts/qualification_receipts.py",
            "scripts/qualification_pytest.py",
        )
        run(
            sys.executable,
            "-m",
            "ruff",
            "format",
            "--check",
            "--config",
            "ruff.toml",
            "apps/api",
            "apps/collector",
            "apps/assessment",
            "apps/lab_executor",
            "services/worker",
            "scripts/validate.py",
            "scripts/standalone_deploy.py",
            "scripts/agent_mcp_stdio.py",
            "scripts/qualification_context.py",
            "scripts/qualification_v2_wire.py",
            "scripts/qualification_collection.py",
            "scripts/qualification_step_receipts.py",
            "scripts/qualification_browser_checks.py",
            "scripts/qualification_repository_report.py",
            "scripts/native_dogfood_preparation.py",
            "scripts/native_release_artifacts.py",
            "scripts/qualification_receipts.py",
            "scripts/qualification_pytest.py",
        )
    if profile in {"typecheck", "full"}:
        run(
            sys.executable,
            "-m",
            "mypy",
            "--config-file",
            "mypy.ini",
            "apps/api/src/repocheck_api",
            "apps/api/tests",
            "apps/collector/src/repocheck_collector",
            "apps/assessment/src/repocheck_assessment",
            "apps/lab_executor/src/repocheck_lab_executor",
            "services/worker/src/repocheck_worker",
            "scripts/validate.py",
            "scripts/standalone_deploy.py",
            "scripts/agent_mcp_stdio.py",
            "scripts/qualification_context.py",
            "scripts/qualification_v2_wire.py",
            "scripts/qualification_collection.py",
            "scripts/qualification_step_receipts.py",
            "scripts/qualification_browser_checks.py",
            "scripts/qualification_repository_report.py",
            "scripts/native_dogfood_preparation.py",
            "scripts/native_release_artifacts.py",
            "scripts/qualification_receipts.py",
            "scripts/qualification_pytest.py",
        )
        if recorder is None:
            run_npm("run", "web:typecheck")
        else:
            _run_substep(
                recorder, "web-typecheck", npm_command("run", "web:typecheck"), cwd=ROOT
            )
    if profile in {"build", "full"}:
        if recorder is None:
            run_npm("run", "web:build")
        else:
            _run_substep(
                recorder, "web-build", npm_command("run", "web:build"), cwd=ROOT
            )
    _require_native_full_context(profile)


if __name__ == "__main__":
    try:
        main()
    except ReceiptError, StepReceiptError:
        raise SystemExit("Native substep receipt is invalid or unavailable.") from None
