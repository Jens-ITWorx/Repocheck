"""Private Linux executor state, atomic writes and one crash-released writer."""

from __future__ import annotations

import importlib
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from .profile import AssessmentExecutionError, canonical, read_json


def _native() -> int:
    uid = getattr(os, "geteuid", None)
    if sys.platform != "linux" or not callable(uid) or int(uid()) == 0:
        raise AssessmentExecutionError("ASSESSMENT_PLATFORM_UNSUPPORTED")
    return int(uid())


def safe_path(path: Path) -> None:
    _native()
    if not path.is_absolute() or any(
        item.is_symlink() for item in (path, *path.parents)
    ):
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")


def private_directory(path: Path, *, create: bool = True) -> None:
    uid = _native()
    safe_path(path)
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    facts = path.stat()
    if (
        not stat.S_ISDIR(facts.st_mode)
        or facts.st_uid != uid
        or stat.S_IMODE(facts.st_mode) & 0o077
    ):
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")


def _file(path: Path):
    safe_path(path)
    facts = path.stat(follow_symlinks=False)
    if (
        not stat.S_ISREG(facts.st_mode)
        or facts.st_uid != _native()
        or facts.st_nlink != 1
        or stat.S_IMODE(facts.st_mode) & 0o077
    ):
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")
    return facts


def read_private_json(path: Path, maximum: int = 65536):
    descriptor = -1
    try:
        before = _file(path)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (
            before.st_dev,
            before.st_ino,
        ) or not 0 < opened.st_size <= maximum:
            raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")
        with os.fdopen(descriptor, "rb") as source:
            descriptor = -1
            raw = source.read(maximum + 1)
        if len(raw) != opened.st_size or len(raw) > maximum:
            raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")
        return read_json(raw)
    except OSError:
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def atomic_json(path: Path, value: object, maximum: int = 65536) -> None:
    # An asynchronous guardian must never recreate a workspace already removed
    # by recovery. All artifact/state parents are established by their owner.
    private_directory(path.parent, create=False)
    safe_path(path)
    raw = canonical(value)
    if len(raw) > maximum:
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")
    if path.exists():
        _file(path)
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    descriptor = -1
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb") as destination:
            descriptor = -1
            destination.write(raw)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except OSError:
        raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary.exists():
            temporary.unlink()


@contextmanager
def state_lock(path: Path, *, create_parent: bool = True):
    private_directory(path.parent, create=create_parent)
    fcntl = importlib.import_module("fcntl")

    lock = path.with_name(path.name + ".lock")
    safe_path(lock)
    descriptor = -1
    try:
        descriptor = os.open(
            lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
        before = _file(lock)
        opened = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise AssessmentExecutionError("ASSESSMENT_STATE_INVALID")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except OSError:
        raise AssessmentExecutionError("ASSESSMENT_STATE_LOCKED") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
