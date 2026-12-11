"""Bounded GitHub tar.gz extraction; hostile source remains inert data.

Only regular files/directories are accepted. A small explicit PAX subset supports
GitHub's commit comment and long paths without trusting tar extraction helpers.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import time
import unicodedata
from pathlib import Path
from typing import Any

MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_DEPTH = 32
MAX_PATH_BYTES = 512
MAX_METADATA_BYTES = 8192
TIMEOUT_SECONDS = 120
_MARKER = ".vulnweave-assessment-owner"


class ArchiveError(Exception):
    def __init__(self, code: str = "ASSESSMENT_ARCHIVE_REJECTED") -> None:
        self.code = code
        super().__init__(code)


def canonical_digest(value: object) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        ).hexdigest()
    )


def _check(deadline: float, cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise ArchiveError("ASSESSMENT_CANCELLED")
    if time.monotonic() >= deadline:
        raise ArchiveError("ASSESSMENT_ARCHIVE_TIMEOUT")


def _parts(name: str) -> list[str]:
    if (
        not isinstance(name, str)
        or not name
        or len(name.encode("utf-8")) > MAX_PATH_BYTES
        or "\\" in name
        or name.startswith("/")
        or any(ord(c) < 32 or ord(c) == 127 for c in name)
        or unicodedata.normalize("NFC", name) != name
    ):
        raise ArchiveError()
    parts = name.removesuffix("/").split("/")
    if len(parts) > MAX_DEPTH + 1 or any(
        not p
        or p in {".", ".."}
        or ":" in p
        or p.endswith((".", " "))
        or len(p.encode("utf-8")) > 255
        or re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", p)
        for p in parts
    ):
        raise ArchiveError()
    return parts


def _pax(data: bytes) -> dict[str, str]:
    values = {}
    while data:
        separator = data.find(b" ")
        if separator < 1 or separator > 6 or not data[:separator].isdigit():
            raise ArchiveError()
        size = int(data[:separator])
        if size <= separator + 3 or size > len(data) or data[size - 1 : size] != b"\n":
            raise ArchiveError()
        entry = data[separator + 1 : size - 1].decode("utf-8", "strict")
        if "=" not in entry:
            raise ArchiveError()
        key, value = entry.split("=", 1)
        if (
            key not in {"path", "comment", "mtime", "atime", "ctime"}
            or key in values
            or "\x00" in value
        ):
            raise ArchiveError()
        values[key] = value
        data = data[size:]
    return values


def extract_archive(
    archive_path: Path, workspace: Path, *, cancel=None
) -> dict[str, Any]:
    """Create a fresh 0700 workspace and remove only that directory on failure.

    Caller owns the parent directory and must keep it private from other users.
    Source files never supply executable permissions, ownership, or timestamps.
    """
    deadline = time.monotonic() + TIMEOUT_SECONDS
    marker = os.urandom(32).hex()
    created = False
    identity = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(archive_path, flags)
        with os.fdopen(fd, "rb") as compressed:
            source_stat = os.fstat(compressed.fileno())
            if (
                not stat.S_ISREG(source_stat.st_mode)
                or source_stat.st_size > MAX_COMPRESSED_BYTES
            ):
                raise ArchiveError("ASSESSMENT_ARCHIVE_BUDGET")
            workspace.mkdir(mode=0o700)
            created = True
            identity = workspace.lstat()
            (workspace / _MARKER).write_text(marker, encoding="ascii")
            expanded = 0
            files: list[dict[str, Any]] = []
            total = 0
            entries = 0
            paths: dict[str, tuple[str, bool]] = {}
            explicit: set[str] = set()
            root = None
            pending: dict[str, str] | None = None
            with gzip.GzipFile(fileobj=compressed, mode="rb") as stream:

                def read(size: int) -> bytes:
                    nonlocal expanded
                    _check(deadline, cancel)
                    # Header, payload, padding and metadata all consume budget.
                    if expanded + size > MAX_TOTAL_BYTES + MAX_ENTRIES * 2048:
                        raise ArchiveError("ASSESSMENT_ARCHIVE_BUDGET")
                    value = stream.read(size)
                    expanded += len(value)
                    _check(deadline, cancel)
                    if len(value) != size:
                        raise ArchiveError("ASSESSMENT_ARCHIVE_TRUNCATED")
                    return value

                while True:
                    block = read(512)
                    if block == b"\0" * 512:
                        if pending is not None or read(512) != b"\0" * 512:
                            raise ArchiveError()
                        # Drain gzip trailer/CRC and reject appended tar data.
                        while True:
                            _check(deadline, cancel)
                            tail = stream.read(65536)
                            expanded += len(tail)
                            if expanded > MAX_TOTAL_BYTES + MAX_ENTRIES * 2048 or any(
                                tail
                            ):
                                raise ArchiveError("ASSESSMENT_ARCHIVE_BUDGET")
                            if not tail:
                                break
                        break
                    info = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
                    entries += 1
                    if entries > MAX_ENTRIES or info.size < 0:
                        raise ArchiveError("ASSESSMENT_ARCHIVE_BUDGET")
                    if info.type in {tarfile.XHDTYPE, tarfile.XGLTYPE}:
                        if pending is not None or info.size > MAX_METADATA_BYTES:
                            raise ArchiveError()
                        pax = _pax(read(info.size))
                        if info.type == tarfile.XGLTYPE:
                            if "path" in pax:
                                raise ArchiveError()
                        else:
                            pending = pax
                        read((-info.size) % 512)
                        continue
                    if (
                        info.type
                        not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}
                        or info.sparse is not None
                        or info.linkname
                        or info.size > MAX_FILE_BYTES
                        or info.isdir()
                        and info.size != 0
                    ):
                        raise ArchiveError()
                    name = (pending or {}).get("path", info.name)
                    pending = None
                    parts = _parts(name)
                    if root is None:
                        root = parts[0]
                    if parts[0] != root:
                        raise ArchiveError()
                    if len(parts) == 1:
                        if not info.isdir() or "" in explicit:
                            raise ArchiveError()
                        explicit.add("")
                        continue
                    parts = parts[1:]
                    path = "/".join(parts)
                    if parts[0].casefold() == _MARKER.casefold():
                        raise ArchiveError()
                    for index in range(1, len(parts) + 1):
                        spelling = "/".join(parts[:index])
                        key = unicodedata.normalize("NFC", spelling).casefold()
                        is_dir = index < len(parts) or info.isdir()
                        old = paths.get(key)
                        if old is not None and (old[0] != spelling or old[1] != is_dir):
                            raise ArchiveError()
                        paths[key] = (spelling, is_dir)
                    if path in explicit:
                        raise ArchiveError()
                    explicit.add(path)
                    target = workspace.joinpath(*parts)
                    if info.isdir():
                        target.mkdir(mode=0o700, parents=True, exist_ok=True)
                        continue
                    total += info.size
                    if total > MAX_TOTAL_BYTES:
                        raise ArchiveError("ASSESSMENT_ARCHIVE_BUDGET")
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    output_fd = os.open(
                        target,
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                    )
                    hasher = hashlib.sha256()
                    with os.fdopen(output_fd, "wb") as output:
                        remaining = info.size
                        while remaining:
                            chunk = read(min(65536, remaining))
                            output.write(chunk)
                            hasher.update(chunk)
                            remaining -= len(chunk)
                        output.flush()
                        os.fsync(output.fileno())
                    read((-info.size) % 512)
                    files.append(
                        {
                            "path": path,
                            "bytes": info.size,
                            "sha256": "sha256:" + hasher.hexdigest(),
                        }
                    )
            if root is None:
                raise ArchiveError()
            value = {
                "schemaVersion": "assessment-tree-v1",
                "files": sorted(files, key=lambda item: item["path"]),
                "fileCount": len(files),
                "totalBytes": total,
            }
            result = {**value, "treeDigest": canonical_digest(value)}
            # The scanner sees exactly source files, not the ownership marker.
            (workspace / _MARKER).unlink()
            return result
    except BaseException as exc:
        if created and identity is not None:
            try:
                current = workspace.lstat()
                if (
                    stat.S_ISDIR(current.st_mode)
                    and (current.st_dev, current.st_ino)
                    == (identity.st_dev, identity.st_ino)
                    and (workspace / _MARKER).read_text(encoding="ascii") == marker
                ):
                    shutil.rmtree(workspace)
            except OSError:
                pass
        if isinstance(
            exc, (OSError, EOFError, UnicodeError, ValueError, tarfile.TarError)
        ):
            raise ArchiveError() from None
        raise
