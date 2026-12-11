from __future__ import annotations

import ast
import hashlib
import json
import runpy
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3] / "deploy/backup/repocheck-backup-status.py"
)


def test_backup_monitor_parses_on_python_3_11():
    ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 11))


def write_backup(
    root: Path, at: datetime, *, fingerprint: str | None = None, version: str = "v2"
) -> str:
    stamp = at.strftime("%Y%m%dT%H%M%SZ")
    backup = root / "daily" / stamp
    (backup / "evidence").mkdir(parents=True)
    dump = b"fixture encrypted dump"
    (backup / "database.dump.enc").write_bytes(dump)
    digest = hashlib.sha256(dump).hexdigest()
    manifest = json.dumps(
        {
            "schemaVersion": "vulnweave-backup-v1"
            if fingerprint is None
            else f"vulnweave-backup-{version}",
            "createdAt": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "database": {"file": "database.dump.enc", "sha256": digest},
            "evidence": {
                "directory": "evidence",
                **(
                    {"snapshotFingerprint": fingerprint}
                    if fingerprint is not None
                    else {}
                ),
            },
        },
    ).encode()
    (backup / "manifest.json").write_bytes(manifest)
    (backup / "SHA256SUMS").write_text(
        f"{digest}  database.dump.enc\n"
        f"{hashlib.sha256(manifest).hexdigest()}  manifest.json\n",
        encoding="ascii",
    )
    return stamp


def write_receipt(
    root: Path, at: datetime, snapshot: str, *, failed: bool = False
) -> Path:
    path = root / "receipts" / at.strftime("restore-%Y%m%dT%H%M%SZ.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schemaVersion": "vulnweave-restore-test-v1",
                "testedAt": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "backup": snapshot,
                "result": "failed" if failed else "passed",
                "reason": "restore_failed" if failed else "restored_and_complete",
                "counts": {"organisations": 1, "findings": 3, "evidenceObjects": 2},
                "evidence": {"listed": 2, "missing": 0},
            },
        ),
        encoding="utf-8",
    )
    return path


def test_backup_health_uses_latest_restore_receipt_and_ignores_partial_runs(
    tmp_path, capsys, monkeypatch
):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime.now(UTC)
    stamp = write_backup(tmp_path, now - timedelta(hours=4))
    write_receipt(tmp_path, now - timedelta(hours=2), stamp)
    (tmp_path / "daily" / "99991231T000000Z.partial").mkdir()
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--backup-root", str(tmp_path)])
    assert probe["main"]() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "healthy"
    assert result["backup"]["status"] == result["restore"]["status"] == "fresh"
    assert result["backup"]["withinRecoveryPointTarget"] is True
    assert result["backup"]["backup"] == result["restore"]["backup"] == stamp
    assert result["restore"]["durationMilliseconds"] is None

    receipt = next((tmp_path / "receipts").iterdir())
    data = json.loads(receipt.read_text(encoding="utf-8"))
    data["durationMilliseconds"] = 3_210
    data["evidence"].update(snapshotPresent=1, verifiedRetired=1)
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert probe["main"]() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["restore"]["status"] == "fresh"
    assert result["restore"]["durationMilliseconds"] == 3_210
    data["durationMilliseconds"] = True
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert probe["main"]() == 1
    assert json.loads(capsys.readouterr().out)["restore"]["status"] == "invalid"
    data["durationMilliseconds"] = 3_210
    data["evidence"]["verifiedRetired"] = 2
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert probe["main"]() == 1
    assert json.loads(capsys.readouterr().out)["restore"]["status"] == "invalid"
    receipt = write_receipt(tmp_path, now - timedelta(hours=1), stamp, failed=True)
    assert probe["main"]() == 1
    assert json.loads(capsys.readouterr().out)["restore"]["status"] == "failed"

    receipt.write_text('{"result":"passed","result":"passed"}', encoding="utf-8")
    assert probe["main"]() == 1
    assert json.loads(capsys.readouterr().out)["restore"]["status"] == "invalid"

    monkeypatch.setattr(
        sys, "argv", [str(SCRIPT), "--backup-root", str(tmp_path / "missing")]
    )
    assert probe["main"]() == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


def test_recovery_point_target_is_separate_from_the_alert_window(
    tmp_path, capsys, monkeypatch
):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime(2026, 11, 18, 20, tzinfo=UTC)
    write_backup(tmp_path, now - timedelta(hours=24))
    exact = probe["backup_status"](tmp_path, now, timedelta(hours=26))
    assert exact["withinRecoveryPointTarget"] is True
    assert exact["recoveryPointTargetSeconds"] == 86_400
    over = probe["backup_status"](
        tmp_path, now + timedelta(milliseconds=100), timedelta(hours=26)
    )
    assert over["status"] == "fresh"
    assert over["withinRecoveryPointTarget"] is False

    recent_root = tmp_path / "recent"
    recent_now = datetime.now(UTC)
    stamp = write_backup(recent_root, recent_now - timedelta(hours=25))
    write_receipt(recent_root, recent_now - timedelta(hours=1), stamp)
    argv = [str(SCRIPT), "--backup-root", str(recent_root)]
    monkeypatch.setattr(sys, "argv", argv)
    assert probe["main"]() == 0
    ordinary = json.loads(capsys.readouterr().out)
    monkeypatch.setattr(sys, "argv", [*argv, "--require-recovery-point-target"])
    assert probe["main"]() == 1
    strict = json.loads(capsys.readouterr().out)
    assert ordinary["status"] == "healthy"
    assert strict["status"] == "attention"
    assert strict["backup"]["status"] == "fresh"
    assert strict["backup"]["withinRecoveryPointTarget"] is False
    assert strict["restore"]["status"] == "fresh"


def test_weekly_restore_window_is_opt_in_and_inclusive(tmp_path, capsys, monkeypatch):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime(2026, 12, 6, 6, tzinfo=UTC)
    tested = now - timedelta(hours=170)
    older = write_backup(tmp_path, tested - timedelta(hours=1))
    write_receipt(tmp_path, tested, older)
    write_backup(tmp_path, now - timedelta(hours=1))

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setitem(probe["main"].__globals__, "datetime", Clock)
    argv = [
        str(SCRIPT),
        "--backup-root",
        str(tmp_path),
        "--require-recovery-point-target",
    ]
    monkeypatch.setattr(sys, "argv", [*argv, "--max-restore-age-hours", "170"])
    assert probe["main"]() == 0
    restore = json.loads(capsys.readouterr().out)["restore"]
    assert restore["ageSeconds"] == restore["maxAgeSeconds"] == 170 * 3600
    now += timedelta(seconds=1)
    assert probe["main"]() == 1
    stale = json.loads(capsys.readouterr().out)
    assert stale["status"] == "attention"
    assert stale["restore"]["status"] == "stale"
    monkeypatch.setattr(sys, "argv", argv)
    assert probe["main"]() == 0
    legacy = json.loads(capsys.readouterr().out)
    assert "capacity" not in legacy
    assert "maxAgeSeconds" not in legacy["restore"]


def test_capacity_is_ordered_read_only_and_redacts_paths(tmp_path, capsys, monkeypatch):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime.now(UTC)
    stamp = write_backup(tmp_path, now - timedelta(hours=2))
    write_receipt(tmp_path, now - timedelta(hours=1), stamp)
    other = tmp_path / "private-volume"
    other.mkdir()
    argv = [str(SCRIPT), "--backup-root", str(tmp_path), "--min-free-bytes", "100"]
    monkeypatch.setattr(sys, "argv", [*argv, "--check-filesystem", str(other)])
    assert probe["main"]() == 0
    assert json.loads(capsys.readouterr().out)["capacity"]["minimumBytes"] == 100
    assert not list(other.iterdir())

    def disk_usage(path):
        return SimpleNamespace(free=100 if path == tmp_path else 99)

    monkeypatch.setattr(shutil, "disk_usage", disk_usage)
    assert probe["main"]() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "attention"
    assert result["capacity"]["filesystems"] == [
        {"status": "ok", "availableBytes": 100},
        {"status": "low", "availableBytes": 99},
    ]
    other.rmdir()
    assert probe["main"]() == 1
    captured = capsys.readouterr()
    assert other.name not in captured.out + captured.err
    assert json.loads(captured.out)["capacity"]["filesystems"][1] == {
        "status": "unavailable"
    }
    assert not other.exists()


@pytest.mark.parametrize(
    "flags",
    [
        ["--max-restore-age-hours", "0"],
        ["--max-restore-age-hours", "841"],
        ["--min-free-bytes", "-1"],
        ["--check-filesystem", "/data"],
        ["--min-free-bytes", "1", *(["--check-filesystem", "/data"] * 9)],
    ],
)
def test_invalid_monitor_limits_are_rejected(tmp_path, monkeypatch, flags):
    probe = runpy.run_path(str(SCRIPT))
    monkeypatch.setattr(
        sys, "argv", [str(SCRIPT), "--backup-root", str(tmp_path), *flags]
    )
    with pytest.raises(SystemExit) as error:
        probe["main"]()
    assert error.value.code == 2


def test_stale_backups_and_inconsistent_checksums_never_pass(tmp_path):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime(2026, 11, 17, 18, tzinfo=UTC)
    stamp = write_backup(tmp_path, now - timedelta(days=40))
    write_receipt(tmp_path, now - timedelta(days=36), stamp)
    checks = probe["check_status"]
    assert (
        checks(probe["backup_status"], tmp_path, now, timedelta(hours=26))["status"]
        == "stale"
    )
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "stale"
    )

    path = tmp_path / "daily" / stamp / "manifest.json"
    path.write_bytes(path.read_bytes() + b" ")
    assert (
        checks(probe["backup_status"], tmp_path, now, timedelta(hours=26))["status"]
        == "invalid"
    )


@pytest.mark.parametrize("version", ["v2", "v3"])
def test_receipt_is_bound_to_the_retained_snapshot_manifest(tmp_path, version):
    probe = runpy.run_path(str(SCRIPT))
    now = datetime(2026, 11, 17, 18, tzinfo=UTC)
    fingerprint = "a" * 64
    stamp = write_backup(
        tmp_path, now - timedelta(hours=3), fingerprint=fingerprint, version=version
    )
    manifest = tmp_path / "daily" / stamp / "manifest.json"
    receipt = write_receipt(tmp_path, now - timedelta(hours=1), stamp)
    data = json.loads(receipt.read_text(encoding="utf-8"))
    checks = probe["check_status"]
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
    data["backupManifestSha256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
    data["snapshotFingerprint"] = fingerprint
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["backup_status"], tmp_path, now, timedelta(hours=26))["status"]
        == "fresh"
    )
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "fresh"
    )

    data["snapshotFingerprint"] = "b" * 64
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
    data["snapshotFingerprint"] = fingerprint
    data["backupSchemaVersion"] = "vulnweave-backup-v1"
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
    data["backupSchemaVersion"] = (
        "vulnweave-backup-v3" if version == "v2" else "vulnweave-backup-v2"
    )
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
    data["backupSchemaVersion"] = f"vulnweave-backup-{version}"
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "fresh"
    )
    manifest.write_bytes(manifest.read_bytes() + b" ")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )

    manifest.parent.rename(manifest.parent.with_name("expired"))
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "fresh"
    )
    del data["snapshotFingerprint"]
    receipt.write_text(json.dumps(data), encoding="utf-8")
    assert (
        checks(probe["restore_status"], tmp_path, now, timedelta(days=35))["status"]
        == "invalid"
    )
