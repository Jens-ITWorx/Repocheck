from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy" / "backup" / "repocheck-offsite.sh"
BASH = shutil.which("bash")
RCLONE = shutil.which("rclone")

pytestmark = pytest.mark.skipif(
    BASH is None or RCLONE is None or os.name != "posix",
    reason="the off-host copy needs bash and rclone on the backup host",
)


def _snapshot(directory: Path, *, evidence: bytes = b"evidence-object") -> None:
    (directory / "evidence" / "bucket").mkdir(parents=True)
    (directory / "evidence" / "bucket" / "object").write_bytes(evidence)
    (directory / "database.dump.enc").write_bytes(b"encrypted-dump")
    (directory / "manifest.json").write_text('{"schema":"v3"}', encoding="utf-8")
    sums = "".join(
        f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n"
        for name in ("database.dump.enc", "manifest.json")
    )
    (directory / "SHA256SUMS").write_text(sums, encoding="utf-8")


def _obscure(value: str) -> str:
    return subprocess.check_output(  # noqa: S603 — fixed rclone helper
        [str(RCLONE), "obscure", value], text=True
    ).strip()


@pytest.fixture
def offsite(tmp_path: Path):
    backups = tmp_path / "live"
    _snapshot(backups / "daily" / "20261209T033000Z")
    _snapshot(backups / "daily" / "20261210T033000Z")
    _snapshot(backups / "monthly" / "202612")
    remote = tmp_path / "remote"
    remote.mkdir()
    config = tmp_path / "rclone.conf"
    config.write_text(
        "[base]\ntype = local\n\n"
        f"[sealed]\ntype = crypt\nremote = base:{remote}\n"
        f"password = {_obscure('first-test-secret')}\n"
        f"password2 = {_obscure('second-test-secret')}\n",
        encoding="utf-8",
    )
    config.chmod(0o600)
    status = tmp_path / "status.json"

    def run(**overrides: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ["PATH"],
            "BACKUP_ROOT": str(backups),
            "OFFSITE_REMOTE": "sealed:",
            "RCLONE_CONFIG": str(config),
            "OFFSITE_KEEP_DAILY": "2",
            "OFFSITE_STATUS": str(status),
            "TMPDIR": str(tmp_path),
            **overrides,
        }
        return subprocess.run(  # noqa: S603 — fixed script under test
            [str(BASH), str(SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def listing(path: str) -> list[str]:
        out = subprocess.check_output(  # noqa: S603 — fixed rclone helper
            [str(RCLONE), "--config", str(config), "lsf", f"sealed:{path}"],
            text=True,
        )
        return sorted(line.rstrip("/") for line in out.splitlines())

    return run, listing, remote, status, config


def test_uploads_newest_daily_and_monthly_then_verifies(offsite) -> None:
    run, listing, remote, status, _config = offsite
    result = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert listing("daily/") == ["20261210T033000Z"]
    assert listing("monthly/") == ["202612"]
    receipt = json.loads(status.read_text(encoding="utf-8"))
    assert receipt["snapshot"] == "20261210T033000Z"
    # File names leave the host encrypted.
    stored = [path.name for path in remote.rglob("*")]
    assert "manifest.json" not in stored and "20261210T033000Z" not in stored


def test_prunes_remote_daily_copies_beyond_the_retention(offsite) -> None:
    run, listing, _remote, _status, config = offsite
    for stamp in ("20261201T000000Z", "20261202T000000Z", "20261203T000000Z"):
        subprocess.check_call(  # noqa: S603 — fixed rclone helper
            [str(RCLONE), "--config", str(config), "mkdir", f"sealed:daily/{stamp}"]
        )
        subprocess.check_call(  # noqa: S603 — fixed rclone helper
            [
                str(RCLONE),
                "--config",
                str(config),
                "copyto",
                str(SCRIPT),
                f"sealed:daily/{stamp}/marker",
            ]
        )
    assert run().returncode == 0
    assert listing("daily/") == ["20261203T000000Z", "20261210T033000Z"]


def test_refuses_a_shared_rclone_configuration(offsite) -> None:
    run, _listing, _remote, status, config = offsite
    config.chmod(0o644)
    result = run()
    assert result.returncode == 1
    assert "mode 0600" in result.stdout
    assert not status.exists()


def test_does_not_record_success_for_an_incomplete_backup(offsite, tmp_path) -> None:
    run, _listing, _remote, status, _config = offsite
    (tmp_path / "live" / "daily" / "20261210T033000Z" / "SHA256SUMS").unlink()
    result = run()
    assert result.returncode == 1
    assert "incomplete" in result.stdout
    assert not status.exists()
