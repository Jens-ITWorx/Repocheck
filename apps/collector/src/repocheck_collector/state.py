"""Atomic private local state and a crash-released single-process lock."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

MAX_STATE_BYTES = 1024 * 1024 + 16384


class StateError(Exception):
    def __init__(self) -> None:
        super().__init__("COLLECTOR_STATE_UNAVAILABLE")


def _private(path: Path) -> None:
    if sys.platform != "win32":
        os.chmod(path, 0o600)
        return
    # Windows chmod does not protect confidentiality. Install a protected DACL
    # allowing only the file owner and LocalSystem, or fail closed.
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    descriptor = ctypes.c_void_p()
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    convert.restype = wintypes.BOOL
    set_security = advapi.SetFileSecurityW
    set_security.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    set_security.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    if not convert("D:P(A;;FA;;;OW)(A;;FA;;;SY)", 1, ctypes.byref(descriptor), None):
        raise StateError()
    try:
        if not set_security(str(path), 0x80000004, descriptor):
            raise StateError()
    finally:
        kernel.LocalFree(descriptor)


def _safe_path(path: Path) -> None:
    if not path.is_absolute():
        raise StateError()
    for ancestor in (path, *path.parents):
        if ancestor.is_symlink():
            raise StateError()
        if (
            ancestor.exists()
            and getattr(ancestor.lstat(), "st_file_attributes", 0) & 0x400
        ):
            raise StateError()  # Windows reparse points, including junctions.
    if path.exists():
        facts = path.stat()
        if not stat.S_ISREG(facts.st_mode) or facts.st_nlink != 1:
            raise StateError()
        if sys.platform != "win32" and (
            facts.st_uid != os.geteuid() or stat.S_IMODE(facts.st_mode) & 0o077
        ):
            raise StateError()
        if sys.platform == "win32":
            _verify_windows_acl(path)


def _verify_windows_acl(path: Path) -> None:
    if sys.platform != "win32":
        raise StateError()
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_security = advapi.GetFileSecurityW
    get_security.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    get_security.restype = wintypes.BOOL
    needed = wintypes.DWORD()
    get_security(str(path), 4, None, 0, ctypes.byref(needed))
    if not 0 < needed.value <= 65536:
        raise StateError()
    descriptor = ctypes.create_string_buffer(needed.value)
    if not get_security(str(path), 4, descriptor, needed.value, ctypes.byref(needed)):
        raise StateError()
    convert = advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW
    convert.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    convert.restype = wintypes.BOOL
    converted = ctypes.c_void_p()
    if not convert(descriptor, 1, 4, ctypes.byref(converted), None):
        raise StateError()
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    try:
        sddl = ctypes.wstring_at(converted)
        entries = re.findall(r"\([^)]*\)", sddl)
        if (
            not sddl.startswith("D:P")
            or len(entries) != 2
            or set(entries) != {"(A;;FA;;;OW)", "(A;;FA;;;SY)"}
            or sddl != "D:P" + "".join(entries)
        ):
            raise StateError()
    finally:
        kernel.LocalFree(converted)


def validate_state(value: object) -> dict[str, object]:
    if (
        not isinstance(value, dict)
        or value.get("schemaVersion") != "collector-state-v1"
    ):
        raise StateError()
    if not set(value) <= {
        "schemaVersion",
        "hostIdentity",
        "server",
        "collectorId",
        "credential",
        "sequence",
        "allowLoopbackHttp",
        "inventoryProfile",
        "credentialGeneration",
        "inventorySequence",
        "pendingInventory",
        "scanCredential",
        "scanGrantId",
        "scanProfileId",
        "scanProfileDigest",
        "scanManifestDigest",
        "pendingScan",
    }:
        raise StateError()
    if (
        not isinstance(value.get("hostIdentity"), str)
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value["hostIdentity"])
        is None
        or type(value.get("sequence")) is not int
        or not 0 <= value["sequence"] <= 9007199254740991
    ):
        raise StateError()
    if "credential" in value:
        if (
            not isinstance(value["credential"], str)
            or re.fullmatch(r"vwc[ci]_[A-Za-z0-9_-]{43}", value["credential"]) is None
            or not isinstance(value.get("collectorId"), str)
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                value["collectorId"],
            )
            is None
            or not isinstance(value.get("server"), str)
            or type(value.get("allowLoopbackHttp")) is not bool
        ):
            raise StateError()
    inventory = value.get("inventoryProfile")
    if inventory is not None:
        if (
            inventory != "docker-list-v1"
            or not isinstance(value.get("credential"), str)
            or not value["credential"].startswith("vwci_")
            or not isinstance(value.get("credentialGeneration"), str)
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                value["credentialGeneration"],
            )
            is None
            or type(value.get("inventorySequence")) is not int
            or not 0 <= value["inventorySequence"] <= 9007199254740991
        ):
            raise StateError()
        pending = value.get("pendingInventory")
        if pending is not None:
            if (
                not isinstance(pending, dict)
                or pending.get("schemaVersion") != "collector-inventory-v1"
                or pending.get("hostIdentity") != value["hostIdentity"]
                or pending.get("credentialGeneration") != value["credentialGeneration"]
                or type(pending.get("sequence")) is not int
                or pending.get("sequence") != value["inventorySequence"]
                or len(
                    json.dumps(pending, separators=(",", ":"), allow_nan=False).encode(
                        "utf-8"
                    )
                )
                > 1024 * 1024
            ):
                raise StateError()
    elif (
        any(
            key in value
            for key in ("credentialGeneration", "inventorySequence", "pendingInventory")
        )
        or isinstance(value.get("credential"), str)
        and value["credential"].startswith("vwci_")
    ):
        raise StateError()
    scan = value.get("scanCredential")
    if scan is not None:
        if (
            not isinstance(scan, str)
            or re.fullmatch(r"vwcs_[A-Za-z0-9_-]{43}", scan) is None
            or inventory != "docker-list-v1"
        ):
            raise StateError()
        for key in ("scanGrantId", "scanProfileId"):
            if (
                not isinstance(value.get(key), str)
                or re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    value[key],
                )
                is None
            ):
                raise StateError()
        for key in ("scanProfileDigest", "scanManifestDigest"):
            if (
                not isinstance(value.get(key), str)
                or re.fullmatch(r"sha256:[a-f0-9]{64}", value[key]) is None
            ):
                raise StateError()
        pending = value.get("pendingScan")
        if pending is not None and (
            not isinstance(pending, dict)
            or set(pending) - {"lease", "execution", "reportPath", "disposition"}
            or not isinstance(pending.get("lease"), dict)
            or len(json.dumps(pending).encode()) > 16384
        ):
            raise StateError()
    elif any(
        key in value
        for key in (
            "scanGrantId",
            "scanProfileId",
            "scanProfileDigest",
            "scanManifestDigest",
            "pendingScan",
        )
    ):
        raise StateError()
    return value


def load_state(path: Path) -> dict[str, object]:
    try:
        _safe_path(path)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(MAX_STATE_BYTES + 1)
        if len(raw) > MAX_STATE_BYTES:
            raise StateError()
        return validate_state(json.loads(raw))
    except OSError, ValueError, RecursionError:
        raise StateError() from None


def save_state(path: Path, state: dict[str, object]) -> None:
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        _safe_path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if sys.platform != "win32":
            facts = path.parent.stat()
            if facts.st_uid != os.geteuid() or stat.S_IMODE(facts.st_mode) & 0o022:
                raise StateError()
        encoded = json.dumps(
            validate_state(state),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if len(encoded) > MAX_STATE_BYTES:
            raise StateError()
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            _private(temporary)
            with os.fdopen(descriptor, "wb") as destination:
                descriptor = -1
                destination.write(encoded)
                destination.flush()
                os.fsync(destination.fileno())
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        _safe_path(path)
        os.replace(temporary, path)
        if sys.platform != "win32":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    except OSError, ValueError:
        raise StateError() from None
    finally:
        if temporary.exists():
            temporary.unlink()


def identity(path: Path) -> dict[str, object]:
    if path.exists():
        return load_state(path)
    state: dict[str, object] = {
        "schemaVersion": "collector-state-v1",
        "hostIdentity": str(uuid4()),
        "sequence": 0,
    }
    save_state(path, state)
    return state


@contextmanager
def locked_state(path: Path):
    lock = path.with_name(path.name + ".lock")
    descriptor = -1
    try:
        _safe_path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _safe_path(lock)
        descriptor = os.open(
            lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
        _private(lock)
        if os.fstat(descriptor).st_size == 0:
            os.write(descriptor, b"0")
        os.lseek(descriptor, 0, os.SEEK_SET)
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except OSError:
        raise StateError() from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
