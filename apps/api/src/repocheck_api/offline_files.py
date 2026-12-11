"""Bounded input and exclusive publication for offline evidence commands."""

import os
import stat
import tempfile
from pathlib import Path


def read_regular_file(path: Path, limit: int) -> bytes:
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError("Expected a regular input file")
    # On POSIX a concurrent replacement with a FIFO must not block open.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= limit:
            raise OSError("Invalid input file type or size")
        data = source.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise OSError("Invalid input file size")
    return data


def publish_new_file(path: Path, content: bytes) -> None:
    # The same-directory link refuses an existing destination and publishes
    # only the complete bytes, including when two processes race to publish.
    descriptor, temporary = tempfile.mkstemp(
        prefix=".vulnweave-proof-", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
