from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy" / "standalone" / "prune-releases.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(
    BASH is None or os.name != "posix", reason="release retention runs on the host"
)


def _rev(n: int) -> str:
    return f"{n:040x}"


def _release(stack: Path, n: int, *, age: int, previous: int | None = None) -> Path:
    path = stack / "releases" / _rev(n)
    (path / "scan-cache" / "db").mkdir(parents=True)
    (path / "scan-cache" / "db" / "trivy.db").write_bytes(b"x" * 2048)
    (path / "standalone-images.tar.gz").write_bytes(b"images")
    if previous is not None:
        (path / "previous.env").write_text(
            f"REPOCHECK_RELEASE_REVISION={_rev(previous)}\n", encoding="utf-8"
        )
    stamp = 1_700_000_000 + age
    os.utime(path, (stamp, stamp))
    return path


@pytest.fixture
def stack(tmp_path: Path) -> Path:
    stack = tmp_path / "stack"
    (stack / "releases").mkdir(parents=True)
    # Release 2 is old but is the live release's rollback target.
    for n, age in ((1, 10), (2, 20), (3, 30), (4, 40), (5, 50), (6, 60)):
        _release(stack, n, age=age, previous=2 if n == 6 else None)
    (stack / "releases" / "not-a-release").mkdir()
    (stack / "stack.env").write_text(
        f"OTHER=1\nREPOCHECK_RELEASE_REVISION={_rev(6)}\n", encoding="utf-8"
    )
    return stack


def _run(stack: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 — fixed script under test
        [str(BASH), str(SCRIPT), "--stack-dir", str(stack), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _names(stack: Path) -> list[str]:
    return sorted(p.name for p in (stack / "releases").iterdir())


def test_dry_run_changes_nothing(stack: Path) -> None:
    before = _names(stack)
    result = _run(stack, "--keep", "2")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "would remove " + _rev(1) in result.stdout
    assert _names(stack) == before
    assert (stack / "releases" / _rev(5) / "scan-cache").exists()


def test_apply_keeps_live_rollback_and_newest(stack: Path) -> None:
    result = _run(stack, "--keep", "2", "--apply")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _names(stack) == sorted([_rev(2), _rev(5), _rev(6), "not-a-release"])
    releases = stack / "releases"
    assert (releases / _rev(6) / "scan-cache").exists()
    assert not (releases / _rev(5) / "scan-cache").exists()
    assert not (releases / _rev(2) / "scan-cache").exists()
    assert (releases / _rev(2) / "standalone-images.tar.gz").exists()


def test_refuses_when_the_live_release_is_missing(stack: Path) -> None:
    shutil.rmtree(stack / "releases" / _rev(6))
    result = _run(stack, "--apply")
    assert result.returncode == 1
    assert "live release directory" in result.stdout
    assert len(_names(stack)) == 6


def test_rejects_invalid_retention(stack: Path) -> None:
    assert _run(stack, "--keep", "0").returncode == 1
    assert _run(stack, "--bogus").returncode == 2
