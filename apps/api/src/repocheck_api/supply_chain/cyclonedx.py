"""Bounded CycloneDX JSON readers ``cyclonedx-json-v1`` and ``cyclonedx-json-v2``.

Pure and deterministic: bytes in, a validated inventory projection out, no I/O.
Supported spec versions are exactly those proven by the real fixtures in
``tests/fixtures/cyclonedx`` (1.4, 1.5, 1.6). The document is untrusted input:
duplicate JSON keys, duplicate ``bom-ref`` values, unknown versions and
anything beyond the limits reject the whole document; a component without any
identity is skipped and counted; dependency cycles are kept and counted.

v2 (S02) differs from v1 in exactly two documented ways so CycloneDX and SPDX
of the same software meet: PURLs are canonicalised before they become the
identity, and ``type: file`` components (other than the root) are ignored and
counted, as SPDX keeps files outside its packages.
"""

from __future__ import annotations

from collections import deque

from repocheck_api.supply_chain import common
from repocheck_api.supply_chain.common import (
    ParsedComponent,
    ParsedSbom,
    SbomError,
    bounded_text,
    canonical_purl,
    finish_graph,
    identity,
    strict_json,
)

ADAPTER_V1 = "cyclonedx-json-v1"
ADAPTER_V2 = "cyclonedx-json-v2"
ADAPTER_VERSION = ADAPTER_V1
ADAPTERS = (ADAPTER_V1, ADAPTER_V2)
SUPPORTED_SPEC_VERSIONS = frozenset({"1.4", "1.5", "1.6"})
_SCOPES = frozenset({"required", "optional", "excluded"})


def _licenses(raw: dict[str, object], sbom: ParsedSbom) -> tuple[str, ...]:
    entries = raw.get("licenses")
    if not isinstance(entries, list):
        return ()
    found: list[str] = []
    for entry in entries[: common.MAX_LICENSES]:
        if not isinstance(entry, dict):
            continue
        expression = entry.get("expression")
        license_ = entry.get("license")
        value: object = expression
        if value is None and isinstance(license_, dict):
            value = license_.get("id") or license_.get("name")
        if isinstance(value, str) and 0 < len(value.strip()) <= 256:
            found.append(value.strip())
    if len(entries) > common.MAX_LICENSES:
        sbom.warn("licenses_truncated")
    return tuple(found)


def _component(
    raw: object, sbom: ParsedSbom, *, is_root: bool, index: int, v2: bool
) -> ParsedComponent | None:
    if not isinstance(raw, dict):
        raise SbomError("SBOM_INVALID_COMPONENT")
    if v2 and not is_root and raw.get("type") == "file":
        sbom.ignored += 1
        sbom.warn("file_components_ignored")
        return None
    purl = bounded_text(raw, "purl")
    name = bounded_text(raw, "name")
    group = bounded_text(raw, "group")
    version = bounded_text(raw, "version")
    bom_ref = bounded_text(raw, "bom-ref", "ref")
    if purl is None and name is None:
        sbom.skipped += 1
        sbom.warn("component_missing_identity")
        return None
    if v2 and purl is not None:
        purl = canonical_purl(purl)
    scope = raw.get("scope")
    if scope is not None and scope not in _SCOPES:
        raise SbomError("SBOM_INVALID_COMPONENT")
    identity_key, ecosystem, display = identity(purl, group, name, version)
    return ParsedComponent(
        # Components without a bom-ref cannot take part in the graph; a
        # synthetic reference keeps them as occurrences only.
        bom_ref=bom_ref if bom_ref is not None else f"#vulnweave-{index}",
        identity_key=identity_key,
        purl=purl,
        ecosystem=ecosystem,
        group=group,
        name=display,
        version=version,
        scope=scope if isinstance(scope, str) else None,
        licenses=_licenses(raw, sbom),
        is_root=is_root,
    )


def _walk_components(
    document: dict[str, object], sbom: ParsedSbom, v2: bool
) -> set[str]:
    """Collect components; return the bom-refs that v2 deliberately ignored."""
    metadata = document.get("metadata")
    queue: deque[tuple[object, int, bool]] = deque()
    if isinstance(metadata, dict) and metadata.get("component") is not None:
        queue.append((metadata["component"], 1, True))
    components = document.get("components", [])
    if not isinstance(components, list):
        raise SbomError("SBOM_INVALID_DOCUMENT")
    queue.extend((item, 1, False) for item in components)
    seen_refs: set[str] = set()
    ignored_refs: set[str] = set()
    index = 0
    while queue:
        raw, depth, is_root = queue.popleft()
        if depth > common.MAX_COMPONENT_NESTING:
            raise SbomError("SBOM_LIMIT_EXCEEDED")
        index += 1
        if index > common.MAX_COMPONENTS:
            raise SbomError("SBOM_LIMIT_EXCEEDED")
        ignored_before = sbom.ignored
        parsed = _component(raw, sbom, is_root=is_root, index=index, v2=v2)
        if isinstance(raw, dict):
            if sbom.ignored > ignored_before and isinstance(raw.get("bom-ref"), str):
                ignored_refs.add(raw["bom-ref"])
            nested = raw.get("components")
            if nested is not None:
                if not isinstance(nested, list):
                    raise SbomError("SBOM_INVALID_COMPONENT")
                queue.extend((item, depth + 1, False) for item in nested)
        if parsed is None:
            continue
        if parsed.bom_ref in seen_refs:
            raise SbomError("SBOM_DUPLICATE_REF")
        seen_refs.add(parsed.bom_ref)
        sbom.components.append(parsed)
    return ignored_refs


def _walk_dependencies(
    document: dict[str, object], sbom: ParsedSbom, ignored_refs: set[str]
) -> None:
    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise SbomError("SBOM_INVALID_DOCUMENT")
    known = {component.bom_ref for component in sbom.components}
    root = next((c.bom_ref for c in sbom.components if c.is_root), None)
    edges: set[tuple[str, str]] = set()
    declared: set[str] = set()
    root_children: set[str] = set()
    for entry in dependencies:
        if not isinstance(entry, dict) or not isinstance(entry.get("ref"), str):
            raise SbomError("SBOM_INVALID_DOCUMENT")
        ref = entry["ref"]
        if ref in declared:
            raise SbomError("SBOM_DUPLICATE_REF")
        declared.add(ref)
        targets = entry.get("dependsOn", [])
        if not isinstance(targets, list) or not all(
            isinstance(t, str) for t in targets
        ):
            raise SbomError("SBOM_INVALID_DOCUMENT")
        for target in targets:
            if ref not in known or target not in known:
                # Edges to deliberately ignored file components are expected.
                if ref not in ignored_refs and target not in ignored_refs:
                    sbom.warn("dependency_unknown_ref")
                continue
            edges.add((ref, target))
            if len(edges) > common.MAX_DEPENDENCY_EDGES:
                raise SbomError("SBOM_LIMIT_EXCEEDED")
            if ref == root:
                root_children.add(target)
    finish_graph(sbom, edges, root_children if root is not None else None)


def parse_cyclonedx(data: bytes, adapter: str = ADAPTER_V1) -> ParsedSbom:
    return parse_cyclonedx_document(strict_json(data), adapter)


def parse_cyclonedx_document(
    document: dict[str, object], adapter: str = ADAPTER_V1
) -> ParsedSbom:
    if adapter not in ADAPTERS:
        raise SbomError("SBOM_ADAPTER_UNAVAILABLE")
    if document.get("bomFormat") != "CycloneDX":
        raise SbomError("SBOM_NOT_CYCLONEDX")
    spec_version = document.get("specVersion")
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        raise SbomError("SBOM_UNSUPPORTED_VERSION")
    serial = document.get("serialNumber")
    sbom = ParsedSbom(
        format="cyclonedx-json",
        spec_version=spec_version,
        adapter_version=adapter,
        serial_number=serial
        if isinstance(serial, str) and len(serial) <= 256
        else None,
    )
    ignored_refs = _walk_components(document, sbom, adapter == ADAPTER_V2)
    _walk_dependencies(document, sbom, ignored_refs)
    return sbom


__all__ = [
    "ADAPTERS",
    "ADAPTER_V1",
    "ADAPTER_V2",
    "ADAPTER_VERSION",
    "SUPPORTED_SPEC_VERSIONS",
    "ParsedComponent",
    "ParsedSbom",
    "SbomError",
    "parse_cyclonedx",
    "parse_cyclonedx_document",
]
