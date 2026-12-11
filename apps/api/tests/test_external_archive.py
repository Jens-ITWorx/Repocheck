from __future__ import annotations

import io
import sys
import tarfile
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps/assessment/src"))
from repocheck_assessment import archive  # noqa: E402


def packed(tmp_path, entries):
    path = tmp_path / "source.tar.gz"
    with tarfile.open(path, "w:gz") as handle:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            info.linkname = (
                "../../outside" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
            )
            handle.addfile(info, io.BytesIO(data))
    return path


def test_extract_manifest_is_sorted_and_content_bound(tmp_path):
    source = packed(
        tmp_path,
        [
            ("repo-sha/b.txt", b"B", tarfile.REGTYPE),
            ("repo-sha/a.txt", b"A", tarfile.REGTYPE),
        ],
    )
    result = archive.extract_archive(source, tmp_path / "work")
    assert [item["path"] for item in result["files"]] == ["a.txt", "b.txt"]
    assert result["fileCount"] == 2 and result["totalBytes"] == 2
    assert (tmp_path / "work/a.txt").read_bytes() == b"A"


@pytest.mark.parametrize(
    "name,kind",
    [
        ("repo/../../escape", tarfile.REGTYPE),
        ("/absolute", tarfile.REGTYPE),
        ("repo/link", tarfile.SYMTYPE),
        ("repo/link", tarfile.LNKTYPE),
        ("repo/device", tarfile.CHRTYPE),
        ("repo/a\\b", tarfile.REGTYPE),
        ("other/a", tarfile.REGTYPE),
    ],
)
def test_unsafe_archive_rejected_and_workspace_destroyed(tmp_path, name, kind):
    source = packed(
        tmp_path, [("repo/good", b"ok", tarfile.REGTYPE), (name, b"bad", kind)]
    )
    work = tmp_path / "work"
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, work)
    assert not work.exists()


@pytest.mark.parametrize("second", ["repo/A.txt", "repo/a.txt", "repo/a.txt/child"])
def test_path_collisions_rejected(tmp_path, second):
    source = packed(
        tmp_path,
        [("repo/a.txt", b"one", tarfile.REGTYPE), (second, b"two", tarfile.REGTYPE)],
    )
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, tmp_path / "work")


def test_budget_and_existing_workspace_are_fail_closed(tmp_path, monkeypatch):
    source = packed(tmp_path, [("repo/a", b"12345", tarfile.REGTYPE)])
    monkeypatch.setattr(archive, "MAX_TOTAL_BYTES", 4)
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, tmp_path / "work")
    work = tmp_path / "owned-by-someone-else"
    work.mkdir()
    (work / "keep").write_text("keep")
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, work)
    assert (work / "keep").read_text() == "keep"


def test_unicode_normalization_collision_rejected(tmp_path):
    source = packed(
        tmp_path,
        [
            ("repo/caf\u00e9.txt", b"one", tarfile.REGTYPE),
            ("repo/cafe\u0301.txt", b"two", tarfile.REGTYPE),
        ],
    )
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, tmp_path / "work")


def test_pax_long_paths_and_github_global_comment(tmp_path):
    source = tmp_path / "pax.tar.gz"
    name = "x" * 110
    with tarfile.open(
        source, "w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": "a" * 40}
    ) as handle:
        info = tarfile.TarInfo(f"repo/{name}")
        info.size = 1
        handle.addfile(info, io.BytesIO(b"A"))
    result = archive.extract_archive(source, tmp_path / "work")
    assert result["files"][0]["path"] == name
    assert not (tmp_path / "work/.vulnweave-assessment-owner").exists()


def test_sparse_metadata_and_truncated_archives_rejected(tmp_path):
    source = tmp_path / "sparse.tar.gz"
    with tarfile.open(source, "w:gz", format=tarfile.PAX_FORMAT) as handle:
        info = tarfile.TarInfo("repo/file")
        info.size = 1
        info.pax_headers = {"GNU.sparse.size": "1000000000000"}
        handle.addfile(info, io.BytesIO(b"A"))
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, tmp_path / "work")
    source.write_bytes(source.read_bytes()[:-10])
    with pytest.raises(archive.ArchiveError):
        archive.extract_archive(source, tmp_path / "truncated")


def test_cancel_cleans_own_workspace(tmp_path):
    source = packed(tmp_path, [("repo/file", b"one", tarfile.REGTYPE)])
    event = threading.Event()
    event.set()
    work = tmp_path / "work"
    with pytest.raises(archive.ArchiveError, match="CANCELLED"):
        archive.extract_archive(source, work, cancel=event)
    assert not work.exists()


def test_file_entry_depth_and_compressed_budgets(tmp_path, monkeypatch):
    source = packed(tmp_path, [("repo/a/b", b"12345", tarfile.REGTYPE)])
    for constant, value in [
        ("MAX_FILE_BYTES", 4),
        ("MAX_ENTRIES", 0),
        ("MAX_DEPTH", 1),
        ("MAX_COMPRESSED_BYTES", 1),
    ]:
        with monkeypatch.context() as local:
            local.setattr(archive, constant, value)
            with pytest.raises(archive.ArchiveError):
                archive.extract_archive(source, tmp_path / "work")
            assert not (tmp_path / "work").exists()
