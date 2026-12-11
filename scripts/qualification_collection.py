"""Exact Git source-suite inventory; separate from actual runtime test counts.

This nonsecret observation never approves a source or establishes qualification.
Root independently checks the exact input and actual execution evidence.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

import qualification_v2_wire as wire
from qualification_context import _git, context_to_wire, require_native_context

DOMAIN = b"vulnweave-native-source-collection/v2\0"
PREFIXES = ("apps/api/tests/", "apps/web/", "scripts/")
MAX_FILES = 20000
MAX_TOTAL_BLOB_BYTES = 128 * 1024 * 1024


def _invalid() -> ValueError:
    return ValueError("native_v2_collection_invalid")


def collection_payload(
    revision: str, tree: str, files: list[dict[str, str]]
) -> dict[str, Any]:
    if any(
        type(value) is not str or re.fullmatch(r"[0-9a-f]{40}", value) is None
        for value in (revision, tree)
    ):
        raise _invalid()
    if type(files) is not list or not 0 < len(files) <= MAX_FILES:
        raise _invalid()
    paths = []
    for item in files:
        if type(item) is not dict or set(item) != {"path", "sha256"}:
            raise _invalid()
        path, digest = item["path"], item["sha256"]
        if (
            type(path) is not str
            or not path.isascii()
            or not path.startswith(PREFIXES)
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or type(digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            raise _invalid()
        paths.append(path)
    if paths != sorted(set(paths)) or not all(
        any(path.startswith(prefix) for path in paths) for prefix in PREFIXES
    ):
        raise _invalid()
    return {
        "sourceRevision": revision,
        "sourceTree": tree,
        "commands": wire.command_set_wire(),
        "files": [dict(item) for item in files],
    }


def collection_sha256(revision: str, tree: str, files: list[dict[str, str]]) -> str:
    return hashlib.sha256(
        DOMAIN + wire.canonical_json(collection_payload(revision, tree, files))
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class SourceInventory:
    sha256: str
    payload: dict[str, Any]
    file_count: int


def collect_source_inventory() -> SourceInventory:
    """Read only the exact verified Git tree, never caller-supplied paths.

    _git bounds each output to 1MiB and its fixed subprocess lifetime. The
    inventory additionally bounds file count and total bytes. Large unsupported
    inputs fail; they never become a partial successful source inventory.
    """
    try:
        context = require_native_context()
        if context.schema_version != wire.PROVIDER:
            raise _invalid()
        listing = _git(
            "ls-tree", "-rz", "--full-tree", context.source_revision, "--", *PREFIXES
        )
        if not listing.endswith(b"\0"):
            raise _invalid()
        records = listing[:-1].split(b"\0")
        if not 0 < len(records) <= MAX_FILES:
            raise _invalid()
        identities: list[tuple[str, str]] = []
        for record in records:
            metadata, path_raw = record.split(b"\t", 1)
            mode, kind, oid_raw = metadata.split(b" ")
            if (
                mode not in {b"100644", b"100755"}
                or kind != b"blob"
                or re.fullmatch(rb"[0-9a-f]{40}", oid_raw) is None
            ):
                raise _invalid()
            path = path_raw.decode("ascii")
            identities.append((path, oid_raw.decode("ascii")))
        paths = [path for path, _ in identities]
        if len(paths) != len(set(paths)):
            raise _invalid()
        files: list[dict[str, str]] = []
        total = 0
        for path, object_id in sorted(identities):
            # Validate lexical shape before any further object lookup.
            if (
                not path.startswith(PREFIXES)
                or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))
            ):
                raise _invalid()
            raw = _git("cat-file", "blob", object_id)
            total += len(raw)
            if total > MAX_TOTAL_BLOB_BYTES:
                raise _invalid()
            files.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest()})
        payload = collection_payload(
            context.source_revision, context.source_tree, files
        )
        digest = collection_sha256(context.source_revision, context.source_tree, files)
        # Recheck immutable context, environment, original one-pack and full tree
        # after all reads. A changed context or source never yields an inventory.
        after = require_native_context()
        if context_to_wire(after) != context_to_wire(context):
            raise _invalid()
        return SourceInventory(digest, payload, len(files))
    except Exception:
        raise _invalid() from None
