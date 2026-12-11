"""Shared, bounded building blocks for the SBOM adapters (S01/S02).

Every adapter turns untrusted bytes into the same ``ParsedSbom`` projection.
Limits live here so all formats are bounded alike.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_COMPONENTS = 20_000
MAX_DEPENDENCY_EDGES = 100_000
MAX_COMPONENT_NESTING = 16
MAX_JSON_DEPTH = 64
MAX_LICENSES = 10
MAX_WARNINGS = 50
TEXT_LIMITS = {"name": 256, "group": 256, "version": 256, "purl": 1024, "ref": 512}
_PURL = re.compile(r"pkg:([A-Za-z][A-Za-z0-9.+-]{0,63})/\S{1,1015}\Z")
_PYPI_SEPARATORS = re.compile(r"[-_.]+")


class SbomError(Exception):
    """A document-level rejection with a stable, non-echoing code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ParsedComponent:
    bom_ref: str
    identity_key: str
    purl: str | None
    ecosystem: str
    group: str | None
    name: str
    version: str | None
    scope: str | None
    licenses: tuple[str, ...]
    is_root: bool


@dataclass(slots=True)
class ParsedSbom:
    format: str
    spec_version: str
    adapter_version: str
    serial_number: str | None
    components: list[ParsedComponent] = field(default_factory=list)
    edges: list[tuple[str, str]] = field(default_factory=list)
    direct_refs: frozenset[str] | None = None
    skipped: int = 0
    ignored: int = 0
    cycles: int = 0
    warnings: list[str] = field(default_factory=list)

    def warn(self, code: str) -> None:
        if code not in self.warnings and len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(code)


def strict_json(data: bytes) -> dict[str, object]:
    """Strict UTF-8 JSON object: no duplicate keys, no NaN/Infinity, bounded depth."""
    if not 1 <= len(data) <= MAX_DOCUMENT_BYTES:
        raise SbomError("SBOM_LIMIT_EXCEEDED")

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len({key for key, _ in pairs}) != len(pairs):
            raise SbomError("SBOM_DUPLICATE_KEY")
        return dict(pairs)

    def reject_constant(value: str) -> float:
        # NaN and Infinity are not JSON.
        raise SbomError("SBOM_INVALID_JSON")

    try:
        document = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except SbomError:
        raise
    except UnicodeDecodeError, ValueError, RecursionError:
        raise SbomError("SBOM_INVALID_JSON") from None
    if not isinstance(document, dict) or not _depth_ok(document):
        raise SbomError("SBOM_INVALID_DOCUMENT")
    return document


def _depth_ok(value: object) -> bool:
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            return False
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return True


def bounded_text(
    raw: dict[str, object], key: str, limit_key: str | None = None
) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise SbomError("SBOM_INVALID_COMPONENT")
    value = value.strip()
    if not value:
        return None
    if len(value) > TEXT_LIMITS[limit_key or key] or any(
        ord(char) < 32 for char in value
    ):
        raise SbomError("SBOM_LIMIT_EXCEEDED")
    return value


def canonical_purl(purl: str) -> str:
    """Normalise the parts of a PURL the spec defines as case-insensitive.

    The type is lower-cased; qualifiers are sorted by lower-cased key; a pypi
    name is lower-cased with runs of ``-``, ``_`` and ``.`` collapsed to ``-``
    (PEP 503). Everything else is kept exactly.
    """
    if _PURL.fullmatch(purl) is None:
        raise SbomError("SBOM_INVALID_COMPONENT")
    body = purl[len("pkg:") :]
    body, _, subpath = body.partition("#")
    body, _, qualifiers = body.partition("?")
    package_type, _, path = body.partition("/")
    path, at, version = path.rpartition("@") if "@" in path else (path, "", "")
    namespace, _, name = path.rpartition("/")
    package_type = package_type.lower()
    if not name:
        raise SbomError("SBOM_INVALID_COMPONENT")
    if package_type == "pypi":
        name = _PYPI_SEPARATORS.sub("-", name).lower()
    canonical = (
        "pkg:" + package_type + "/" + (namespace + "/" if namespace else "") + name
    )
    if at:
        canonical += "@" + version
    if qualifiers:
        pairs = []
        for item in qualifiers.split("&"):
            key, _, value = item.partition("=")
            if key and value:
                pairs.append((key.lower(), value))
        if pairs:
            canonical += "?" + "&".join(
                f"{key}={value}" for key, value in sorted(pairs)
            )
    if subpath:
        canonical += "#" + subpath
    if len(canonical) > TEXT_LIMITS["purl"]:
        raise SbomError("SBOM_LIMIT_EXCEEDED")
    return canonical


def identity(
    purl: str | None, group: str | None, name: str | None, version: str | None
) -> tuple[str, str, str]:
    """Return (identity_key, ecosystem, display name) for a PURL or a name."""
    if purl is not None:
        match = _PURL.fullmatch(purl)
        if match is None:
            raise SbomError("SBOM_INVALID_COMPONENT")
        ecosystem = match.group(1).lower()
        if name is None:
            # pkg:type/namespace/name@version?qualifiers#subpath -> name
            tail = purl[len("pkg:") + len(ecosystem) + 1 :]
            name = tail.split("?", 1)[0].split("#", 1)[0].split("@", 1)[0]
            name = name.rsplit("/", 1)[-1][:256] or "unnamed"
        source = "purl\0" + purl
    elif name is None:
        raise SbomError("SBOM_INVALID_COMPONENT")
    else:
        ecosystem = "unknown"
        source = "name\0" + (group or "") + "\0" + name + "\0" + (version or "")
    return hashlib.sha256(source.encode("utf-8")).hexdigest(), ecosystem, name


def finish_graph(
    sbom: ParsedSbom, edges: set[tuple[str, str]], root_children: set[str] | None
) -> None:
    sbom.edges = sorted(edges)
    # A root that declares no dependencies says nothing about what is direct.
    sbom.direct_refs = frozenset(root_children) if root_children else None
    sbom.cycles = count_cycles({c.bom_ref for c in sbom.components}, sbom.edges)
    if sbom.cycles:
        sbom.warn("dependency_cycle")


def count_cycles(nodes: set[str], edges: list[tuple[str, str]]) -> int:
    """Number of back edges in an iterative DFS: 0 means the graph is acyclic."""
    adjacency: dict[str, list[str]] = {node: [] for node in nodes}
    for source, target in edges:
        adjacency[source].append(target)
    state: dict[str, int] = {}  # 1 = on stack, 2 = done
    back_edges = 0
    for start in sorted(nodes):
        if start in state:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            node, position = stack[-1]
            children = adjacency[node]
            if position < len(children):
                stack[-1] = (node, position + 1)
                child = children[position]
                if state.get(child) == 1:
                    back_edges += 1
                elif child not in state:
                    state[child] = 1
                    stack.append((child, 0))
            else:
                state[node] = 2
                stack.pop()
    return back_edges
