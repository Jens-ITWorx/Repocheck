"""Run actual Redis health shell logic in an owned path-rebound test sandbox."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy/redis/healthcheck.sh"
BASH = shutil.which("bash")
if Path("C:/Program Files/Git/bin/bash.exe").is_file():
    BASH = "C:/Program Files/Git/bin/bash.exe"


def _sandbox(
    tmp_path: Path, *, response: str = "PONG", code: int = 0, stderr: str = ""
):
    credential = tmp_path / "production-credential"
    configuration = tmp_path / "native-redis.conf"
    auth = tmp_path / "observed-auth"
    arguments = tmp_path / "observed-arguments"
    inherited = tmp_path / "observed-environment"
    cli = tmp_path / "redis-cli"
    cli.write_text(
        "#!/bin/sh\n"
        f"printf '%s' \"${{REDISCLI_AUTH-}}\" > '{auth.as_posix()}'\n"
        f"printf '%s\\n' \"$@\" > '{arguments.as_posix()}'\n"
        f"env > '{inherited.as_posix()}'\n"
        f"printf '%s' {shlex.quote(stderr)} >&2\n"
        f"printf '%s\\n' '{response}'\nexit {code}\n",
        encoding="utf-8",
    )
    cli.chmod(0o700)
    env_arguments = tmp_path / "observed-env-arguments"
    shell_arguments = tmp_path / "observed-shell-arguments"
    environment_shim = tmp_path / "env-observer"
    shell_shim = tmp_path / "shell-observer"
    for shim, log, actual in (
        (environment_shim, env_arguments, "/usr/bin/env"),
        (shell_shim, shell_arguments, "/bin/sh"),
    ):
        shim.write_text(
            "#!/bin/sh\n"
            + "printf '%s\\n' \"$@\" > '"
            + log.as_posix()
            + "'\n"
            + "exec "
            + actual
            + ' "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o700)
    source = SCRIPT.read_text(encoding="utf-8")
    # This is a test-only filesystem rebinding, never a runtime path selector.
    source = source.replace(
        "/run/secrets/redis-health-credential", credential.as_posix()
    )
    source = source.replace("/run/itworx/redis.conf", configuration.as_posix())
    source = source.replace("/usr/local/bin/redis-cli", cli.as_posix())
    source = source.replace("/bin/busybox ", "")
    source = source.replace("/usr/bin/env", environment_shim.as_posix())
    source = source.replace("/bin/sh", shell_shim.as_posix())
    executable = tmp_path / "healthcheck.sh"
    executable.write_text(source, encoding="utf-8", newline="\n")
    return executable, credential, configuration, auth, arguments, inherited


def _run(path: Path):
    if BASH is None:
        pytest.fail("A POSIX shell is required to verify the Redis image contract")
    return subprocess.run(  # noqa: S603 - fixed test shell and owned test script, no shell interpolation
        [BASH, str(path)],
        env={
            **os.environ,
            "REDISCLI_AUTH": "ambient-credential-must-not-propagate",
            "REDIS_HEALTH_PASSWORD_FILE": "/arbitrary/path",
            "UNRELATED_SECRET": "must-not-propagate",
        },
        capture_output=True,
        timeout=60,
        check=False,
    )


def test_shell_syntax_and_fixed_credential_paths() -> None:
    if BASH is None:
        pytest.fail("A POSIX shell is required to verify the Redis image contract")
    result = subprocess.run(  # noqa: S603 - fixed discovered shell and repository script
        [BASH, "-n", str(SCRIPT)], capture_output=True, timeout=60, check=False
    )
    assert result.returncode == 0
    source = SCRIPT.read_text(encoding="utf-8")
    assert "credential=/run/secrets/redis-health-credential" in source
    assert "configuration=/run/itworx/redis.conf" in source
    assert "REDIS_HEALTH_PASSWORD_FILE" not in source
    assert "--pass" not in source and "--auth " not in source and " -a " not in source


@pytest.mark.parametrize("mode", ["production", "native", "no-auth"])
def test_actual_ping_uses_environment_auth_without_args_or_output_leaks(
    tmp_path: Path, mode: str
) -> None:
    executable, credential, configuration, auth, arguments, inherited = _sandbox(
        tmp_path
    )
    password = "ab" * 32
    if mode == "production":
        credential.write_text(password + "\n", encoding="ascii")
    elif mode == "native":
        configuration.write_text(
            "port 6379\nrequirepass " + password + "\nappendonly yes\n",
            encoding="ascii",
        )
    result = _run(executable)
    assert result.returncode == 0
    assert result.stdout == result.stderr == b""
    assert auth.read_text() == (password if mode != "no-auth" else "")
    argv = arguments.read_text().splitlines()
    assert argv == [
        "--no-auth-warning",
        "--raw",
        "-h",
        "127.0.0.1",
        "-p",
        "6379",
        "ping",
    ]
    assert password not in arguments.read_text()
    assert password not in (tmp_path / "observed-env-arguments").read_text()
    if mode != "no-auth":
        shell_argv = (tmp_path / "observed-shell-arguments").read_text()
        assert password not in shell_argv
        assert "IFS= read -r REDISCLI_AUTH" in shell_argv
    assert "UNRELATED_SECRET" not in inherited.read_text()
    assert "REDIS_HEALTH_PASSWORD_FILE" not in inherited.read_text()


@pytest.mark.parametrize(
    ("response", "code"),
    [
        ("NOAUTH Authentication required.", 0),
        ("WRONGPASS invalid password", 0),
        ("PONG", 1),
        ("unexpected", 0),
        ("PONG\\nerror", 0),
    ],
)
def test_non_pong_or_cli_failure_is_unhealthy_without_diagnostics(
    tmp_path: Path, response: str, code: int
) -> None:
    executable, credential, _, _, _, _ = _sandbox(
        tmp_path, response=response, code=code
    )
    credential.write_text("ab" * 32, encoding="ascii")
    result = _run(executable)
    assert result.returncode == 1
    assert result.stdout == result.stderr == b""


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "requirepass short\n",
        "requirepass " + "ab" * 32 + "\nrequirepass " + "cd" * 32 + "\n",
        "requirepass " + "zz" * 32 + "\n",
        "requirepass " + "ab" * 32 + " extra\n",
    ],
)
def test_invalid_native_credentials_fail_before_cli_without_fallback(
    tmp_path: Path, invalid: str
) -> None:
    executable, _, configuration, auth, _, _ = _sandbox(tmp_path)
    configuration.write_text(invalid, encoding="ascii")
    result = _run(executable)
    assert result.returncode == 1
    assert not auth.exists()
    assert result.stdout == result.stderr == b""


@pytest.mark.parametrize(
    "invalid", ["", "bad secret with spaces", "first\nsecond", "x" * 258]
)
def test_invalid_production_secret_never_falls_back_to_native(
    tmp_path: Path, invalid: str
) -> None:
    executable, credential, configuration, auth, _, _ = _sandbox(tmp_path)
    credential.write_text(invalid, encoding="ascii")
    configuration.write_text("requirepass " + "ab" * 32 + "\n", encoding="ascii")
    result = _run(executable)
    assert result.returncode == 1
    assert not auth.exists()
    assert result.stdout == result.stderr == b""


def test_redis_image_uses_clean_pinned_final_stage_and_only_measured_binaries() -> None:
    import re
    import shlex

    dockerfile = (ROOT / "deploy/redis/Dockerfile").read_text(encoding="utf-8")
    stages = re.findall(r"^FROM (.+)$", dockerfile, re.MULTILINE)
    assert stages == [
        "redis:8-alpine@sha256:3811787313eba226a2ef38658c6ccb91cd5e110edc89c37767de373120a0e5a0 AS redis-binaries",
        "alpine:3.23@sha256:ff7f0c727dd796aa36787bfcd9a64bf35a6ce72a73451b3359fde849b6703d63",
    ]
    copies = re.findall(
        r"^COPY --from=redis-binaries --chmod=0755 (.+)$", dockerfile, re.MULTILINE
    )
    assert copies == [
        "/usr/local/bin/redis-server /usr/local/bin/redis-server",
        "/usr/local/bin/redis-cli /usr/local/bin/redis-cli",
    ]
    apk = re.findall(r"\bapk\s+add\s+([^;]+);", dockerfile)
    assert [shlex.split(command.replace("\\\n", " ")) for command in apk] == [
        [
            "--no-cache",
            "--upgrade",
            "busybox=1.37.0-r31",
            "busybox-binsh=1.37.0-r31",
            "ssl_client=1.37.0-r31",
            "libssl3=3.5.10-r0",
            "libcrypto3=3.5.10-r0",
            "zlib=1.4-r0",
        ]
    ]
    assert not re.search(
        r"^VOLUME|^ADD |--from=redis-binaries\s+/\s", dockerfile, re.MULTILINE
    )


def test_redis_image_runs_and_probes_as_owned_non_root_identity() -> None:
    import json
    import re

    dockerfile = (ROOT / "deploy/redis/Dockerfile").read_text(encoding="utf-8")
    users = re.findall(r"^USER (.+)$", dockerfile, re.MULTILINE)
    assert users == ["10001:10001"]
    assert "chown 10001:10001 /data" in dockerfile
    assert "chmod 0750 /data" in dockerfile
    assert "WORKDIR /data" in dockerfile
    health = re.findall(r"^HEALTHCHECK .* CMD (.+)$", dockerfile, re.MULTILINE)
    assert len(health) == 1
    assert json.loads(health[0]) == ["/usr/local/bin/redis-healthcheck"]
    assert (
        "COPY --chmod=0755 healthcheck.sh /usr/local/bin/redis-healthcheck"
        in dockerfile
    )
    entrypoint = re.search(r"^ENTRYPOINT (.+)$", dockerfile, re.MULTILINE)
    command = re.search(r"^CMD (.+)$", dockerfile, re.MULTILINE)
    assert entrypoint is not None and command is not None
    assert json.loads(entrypoint[1]) == ["/usr/local/bin/redis-server"]
    assert json.loads(command[1]) == ["--appendonly", "yes"]
    verification = dockerfile.split("USER 10001:10001", 1)[1]
    assert "redis-server --version" in verification
    assert "redis-cli --version" in verification
    assert "'Redis server v=8.'*" in verification
    assert "'redis-cli 8.'*" in verification


def test_compose_redis_command_does_not_repeat_direct_image_entrypoint() -> None:
    import json
    import re

    dockerfile = (ROOT / "deploy/redis/Dockerfile").read_text(encoding="utf-8")
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    service = compose.split("\n  redis:\n", 1)[1].split("\n  minio:\n", 1)[0]
    entrypoint = re.search(r"^ENTRYPOINT (.+)$", dockerfile, re.MULTILINE)
    command = re.search(r"^    command: (.+)$", service, re.MULTILINE)
    assert entrypoint is not None and command is not None
    # Compose appends these arguments to the direct executable. Repeating the
    # executable here would make Redis treat "redis-server" as a config file.
    assert json.loads(entrypoint[1]) + json.loads(command[1]) == [
        "/usr/local/bin/redis-server",
        "--appendonly",
        "yes",
    ]


@pytest.mark.parametrize("mode", ["production", "native"])
def test_authentication_failure_on_stderr_with_pong_and_exit_zero_is_unhealthy(
    tmp_path: Path, mode: str
) -> None:
    password = "ab" * 32
    diagnostic = "AUTH failed: credential=" + password + " is not configured\n"
    executable, credential, configuration, _, arguments, _ = _sandbox(
        tmp_path, response="PONG", code=0, stderr=diagnostic
    )
    if mode == "production":
        credential.write_text(password + "\n", encoding="ascii")
    else:
        configuration.write_text("requirepass " + password + "\n", encoding="ascii")
    result = _run(executable)
    assert result.returncode == 1
    assert result.stdout == result.stderr == b""
    assert password not in arguments.read_text()
    assert password not in (tmp_path / "observed-env-arguments").read_text()
    assert password not in (tmp_path / "observed-shell-arguments").read_text()
