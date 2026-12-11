"""Bounded SPDX JSON reader ``spdx-json-v1`` (S02).

Maps SPDX packages onto the same inventory projection as CycloneDX, without
inventing scanner semantics:

- every package is a component; the identity is its purl ``externalRef``
  (canonicalised exactly as in ``cyclonedx-json-v2``), else name/version;
- packages the document ``DESCRIBES`` are roots;
- only ``DEPENDS_ON`` (a -> b) and ``DEPENDENCY_OF`` (a is a dependency of b,
  so b -> a) become edges; every other relationship (``CONTAINS``,
  ``OTHER``, ...) is not a dependency and is ignored;
- ``licenseDeclared`` and ``licenseConcluded`` are kept unless ``NOASSERTION``
  or ``NONE``; files are not components and are counted as ignored.

Supported versions are exactly those proven by the real fixtures in
``tests/fixtures/spdx``: SPDX-2.2 and SPDX-2.3.
"""

from __future__ import annotations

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

ADAPTER_V1 = "spdx-json-v1"
ADAPTERS = (ADAPTER_V1,)
SUPPORTED_SPEC_VERSIONS = frozenset({"SPDX-2.2", "SPDX-2.3"})
_DOCUMENT = "SPDXRef-DOCUMENT"
_NO_LICENSE = frozenset({"NOASSERTION", "NONE"})


def _purl(raw: dict[str, object], sbom: ParsedSbom) -> str | None:
    refs = raw.get("externalRefs", [])
    if not isinstance(refs, list):
        raise SbomError("SBOM_INVALID_COMPONENT")
    purls: list[str] = []
    for ref in refs:
        if not isinstance(ref, dict):
            raise SbomError("SBOM_INVALID_COMPONENT")
        if ref.get("referenceType") == "purl":
            locator = bounded_text(ref, "referenceLocator", "purl")
            if locator is not None:
                purls.append(canonical_purl(locator))
    if len(set(purls)) > 1:
        sbom.warn("package_multiple_purls")
    return sorted(purls)[0] if purls else None


def _licenses(raw: dict[str, object]) -> tuple[str, ...]:
    found: list[str] = []
    for key in ("licenseDeclared", "licenseConcluded"):
        value = raw.get(key)
        if (
            isinstance(value, str)
            and value.strip() not in _NO_LICENSE
            and 0 < len(value.strip()) <= 256
            and value.strip() not in found
        ):
            found.append(value.strip())
    return tuple(found[: common.MAX_LICENSES])


def _package(raw: object, sbom: ParsedSbom, roots: set[str]) -> ParsedComponent | None:
    if not isinstance(raw, dict):
        raise SbomError("SBOM_INVALID_COMPONENT")
    spdx_id = bounded_text(raw, "SPDXID", "ref")
    if spdx_id is None or not spdx_id.startswith("SPDXRef-"):
        raise SbomError("SBOM_INVALID_COMPONENT")
    purl = _purl(raw, sbom)
    name = bounded_text(raw, "name")
    version = bounded_text(raw, "versionInfo", "version")
    if purl is None and name is None:
        sbom.skipped += 1
        sbom.warn("component_missing_identity")
        return None
    identity_key, ecosystem, display = identity(purl, None, name, version)
    return ParsedComponent(
        bom_ref=spdx_id,
        identity_key=identity_key,
        purl=purl,
        ecosystem=ecosystem,
        group=None,
        name=display,
        version=version,
        scope=None,
        licenses=_licenses(raw),
        is_root=spdx_id in roots,
    )


def _roots(document: dict[str, object], relationships: list[object]) -> set[str]:
    roots: set[str] = set()
    described = document.get("documentDescribes", [])
    if isinstance(described, list):
        roots.update(item for item in described if isinstance(item, str))
    for entry in relationships:
        if (
            isinstance(entry, dict)
            and entry.get("relationshipType") == "DESCRIBES"
            and entry.get("spdxElementId") == _DOCUMENT
            and isinstance(entry.get("relatedSpdxElement"), str)
        ):
            roots.add(entry["relatedSpdxElement"])
    return roots


def parse_spdx(data: bytes, adapter: str = ADAPTER_V1) -> ParsedSbom:
    return parse_spdx_document(strict_json(data), adapter)


def parse_spdx_document(
    document: dict[str, object], adapter: str = ADAPTER_V1
) -> ParsedSbom:
    if adapter not in ADAPTERS:
        raise SbomError("SBOM_ADAPTER_UNAVAILABLE")
    spec_version = document.get("spdxVersion")
    if not isinstance(spec_version, str) or not spec_version.startswith("SPDX-"):
        raise SbomError("SBOM_NOT_SPDX")
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        raise SbomError("SBOM_UNSUPPORTED_VERSION")
    packages = document.get("packages", [])
    relationships = document.get("relationships", [])
    files = document.get("files", [])
    if not isinstance(packages, list) or not isinstance(relationships, list):
        raise SbomError("SBOM_INVALID_DOCUMENT")
    if len(packages) > common.MAX_COMPONENTS:
        raise SbomError("SBOM_LIMIT_EXCEEDED")
    namespace = document.get("documentNamespace")
    sbom = ParsedSbom(
        format="spdx-json",
        spec_version=spec_version,
        adapter_version=adapter,
        serial_number=namespace
        if isinstance(namespace, str) and len(namespace) <= 256
        else None,
    )
    if isinstance(files, list) and files:
        sbom.ignored += len(files)
        sbom.warn("file_components_ignored")
    roots = _roots(document, relationships)
    seen: set[str] = set()
    for raw in packages:
        parsed = _package(raw, sbom, roots)
        if parsed is None:
            continue
        if parsed.bom_ref in seen:
            raise SbomError("SBOM_DUPLICATE_REF")
        seen.add(parsed.bom_ref)
        sbom.components.append(parsed)

    edges: set[tuple[str, str]] = set()
    root_children: set[str] = set()
    for entry in relationships:
        if not isinstance(entry, dict):
            raise SbomError("SBOM_INVALID_DOCUMENT")
        kind = entry.get("relationshipType")
        element, related = entry.get("spdxElementId"), entry.get("relatedSpdxElement")
        if kind not in ("DEPENDS_ON", "DEPENDENCY_OF"):
            continue
        if not isinstance(element, str) or not isinstance(related, str):
            raise SbomError("SBOM_INVALID_DOCUMENT")
        source, target = (
            (element, related) if kind == "DEPENDS_ON" else (related, element)
        )
        if source not in seen or target not in seen:
            sbom.warn("dependency_unknown_ref")
            continue
        edges.add((source, target))
        if len(edges) > common.MAX_DEPENDENCY_EDGES:
            raise SbomError("SBOM_LIMIT_EXCEEDED")
        if source in roots:
            root_children.add(target)
    finish_graph(sbom, edges, root_children if roots & seen else None)
    return sbom


__all__ = [
    "ADAPTERS",
    "ADAPTER_V1",
    "SUPPORTED_SPEC_VERSIONS",
    "parse_spdx",
    "parse_spdx_document",
]
