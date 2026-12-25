from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = "scripts/standalone_build.sh"
RECIPES = (
    "deploy/postgres/Dockerfile",
    "deploy/minio/Dockerfile",
    "deploy/redis/Dockerfile",
    "apps/api/Dockerfile",
    "services/worker/Dockerfile",
    "apps/web/Dockerfile",
)
DOCKER = """#!/bin/sh
if [ "$1" = buildx ]; then
  printf '%s\\n' "$*" >> "$BUILD_LOG"
else
  printf 'linux/amd64 sha256:%064d\\n' 0
fi
"""


@pytest.mark.skipif(
    sys.platform == "win32" and "MSYSTEM" not in os.environ,
    reason="needs a POSIX shell",
)
def test_unpinned_package_upgrades_never_come_from_the_build_cache(tmp_path):
    repository, tools, log = tmp_path / "repo", tmp_path / "bin", tmp_path / "builds"
    for name in (SCRIPT, *RECIPES):
        target = repository / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes().replace(b"\r\n", b"\n"))
    tools.mkdir()
    for name, body in (("docker", DOCKER), ("uname", "#!/bin/sh\necho Linux\n")):
        (tools / name).write_bytes(body.encode())
        (tools / name).chmod(0o755)

    def git(*args: str) -> str:
        identity = ("-c", "user.name=Test", "-c", "user.email=test@example.invalid")
        return subprocess.run(  # noqa: S603
            [  # noqa: S607
                "git",
                *identity,
                *args,
            ],
            cwd=repository,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-q")
    git("add", ".")
    git("commit", "-q", "-m", "fixture")
    bash = shutil.which("bash")
    assert bash is not None
    built = subprocess.run(  # noqa: S603
        [bash, SCRIPT, git("rev-parse", "HEAD")],
        cwd=repository,
        env={
            **os.environ,
            "PATH": os.pathsep.join((str(tools), os.environ["PATH"])),
            "BUILD_LOG": log.as_posix(),
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert built.returncode == 0, built.stderr
    assert built.stdout.count("REPOCHECK_IMAGE_") == len(RECIPES)

    uncached = {}
    for line in log.read_text().splitlines():
        recipe = re.search(r"--file \S+?/((?:apps|deploy|services)/\S+)", line)
        assert recipe is not None, line
        uncached[recipe[1]] = " --no-cache " in line
    assert uncached == {
        name: "apk upgrade" in (ROOT / name).read_text(encoding="utf-8")
        for name in RECIPES
    }
