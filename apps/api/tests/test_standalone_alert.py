from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy" / "standalone" / "alert.sh"

BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(
    BASH is None or os.name != "posix",
    reason="the alert script runs under bash on the Docker host",
)

_FAKE_CURL = """#!/usr/bin/env bash
# Record the request; fail when the test asks for a delivery outage.
log="$ALERT_TEST_LOG"
{
  printf 'ARGS'
  printf ' %q' "$@"
  printf '\\nSTDIN %s\\n' "$(cat)"
} >> "$log"
[[ -f "$ALERT_TEST_FAIL" ]] && exit 22
exit 0
"""


@pytest.fixture
def alert(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(_FAKE_CURL, encoding="utf-8")
    curl.chmod(0o755)
    password = tmp_path / "password"
    password.write_text("s3cret-value", encoding="utf-8")
    password.chmod(0o600)
    env_file = tmp_path / "alert.env"
    env_file.write_text(
        "REPOCHECK_ALERT_URL=https://ntfy.example.test:1265/repocheck-production-alerts\n"
        "REPOCHECK_ALERT_USER=repocheck-production-publisher\n"
        f"REPOCHECK_ALERT_PASSWORD_FILE={password}\n"
        f"REPOCHECK_ALERT_STATE_DIR={tmp_path / 'state'}\n"
        "REPOCHECK_ALERT_REPEAT_SECONDS=3600\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    log = tmp_path / "curl.log"
    fail_flag = tmp_path / "fail"

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "REPOCHECK_ALERT_ENV": str(env_file),
            "ALERT_TEST_LOG": str(log),
            "ALERT_TEST_FAIL": str(fail_flag),
        }
        return subprocess.run(  # noqa: S603 — fixed script under test
            [str(BASH), str(SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def requests() -> list[str]:
        if not log.exists():
            return []
        return [
            line for line in log.read_text().splitlines() if line.startswith("ARGS")
        ]

    return run, requests, fail_flag, env_file, log, tmp_path


def test_alerts_only_on_state_changes(alert) -> None:
    run, requests, *_ = alert
    assert run("health", "ok").returncode == 0
    assert requests() == []

    assert run("health", "fail", "api unhealthy").returncode == 0
    assert len(requests()) == 1
    assert "Repocheck:\\ health\\ failed" in requests()[0]
    assert "Priority:\\ high" in requests()[0]

    # Still failing within the repeat window: no second notification.
    assert run("health", "fail", "api unhealthy").returncode == 0
    assert len(requests()) == 1

    assert run("health", "ok").returncode == 0
    assert len(requests()) == 2
    assert "recovered" in requests()[1]

    assert run("health", "ok").returncode == 0
    assert len(requests()) == 2


def test_a_still_failing_check_repeats_after_the_window(alert) -> None:
    run, requests, _fail, _env, _log, tmp_path = alert
    assert run("backup", "fail").returncode == 0
    state = tmp_path / "state" / "backup.state"
    state.write_text("fail 1\n", encoding="utf-8")
    assert run("backup", "fail").returncode == 0
    assert len(requests()) == 2


def test_failed_delivery_keeps_the_state_for_a_retry(alert) -> None:
    run, requests, fail_flag, *_ = alert
    fail_flag.write_text("", encoding="utf-8")
    result = run("restore", "fail")
    assert result.returncode == 3
    fail_flag.unlink()
    assert run("restore", "fail").returncode == 0
    assert len(requests()) == 2


def test_password_stays_off_the_command_line(alert) -> None:
    run, _requests, _fail, _env, log, _tmp = alert
    assert run("--test").returncode == 0
    text = log.read_text()
    args_line = next(line for line in text.splitlines() if line.startswith("ARGS"))
    assert "s3cret-value" not in args_line
    assert 'user = "repocheck-production-publisher:s3cret-value"' in text


def test_refuses_a_readable_configuration(alert) -> None:
    run, _requests, _fail, env_file, *_ = alert
    env_file.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    result = run("health", "fail")
    assert result.returncode == 2
    assert "private" in result.stderr


@pytest.mark.parametrize(
    "args",
    [("Health", "fail"), ("health", "broken"), ("health",), ("../x", "ok")],
)
def test_rejects_invalid_arguments(alert, args: tuple[str, ...]) -> None:
    run, requests, *_ = alert
    assert run(*args).returncode == 2
    assert requests() == []
