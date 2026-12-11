"""Which SBOM adapter reads a document, and which version is current (S02).

The format is recognised from the document itself; the adapter version is the
newest one the deployment enables for that format. Disabling a version (via
``REPOCHECK_SBOM_ADAPTERS``) makes new registrations and reprocessing fall back
to the previous one; projections it already produced stay as they are.
"""

from __future__ import annotations

from repocheck_api.supply_chain.common import ParsedSbom, SbomError, strict_json
from repocheck_api.supply_chain.cyclonedx import (
    ADAPTER_V1 as CYCLONEDX_V1,
)
from repocheck_api.supply_chain.cyclonedx import (
    ADAPTER_V2 as CYCLONEDX_V2,
)
from repocheck_api.supply_chain.cyclonedx import parse_cyclonedx_document
from repocheck_api.supply_chain.spdx import ADAPTER_V1 as SPDX_V1
from repocheck_api.supply_chain.spdx import parse_spdx_document

# Newest first, per format.
PREFERENCE: dict[str, tuple[str, ...]] = {
    "cyclonedx-json": (CYCLONEDX_V2, CYCLONEDX_V1),
    "spdx-json": (SPDX_V1,),
}
ALL_ADAPTERS = frozenset(
    version for versions in PREFERENCE.values() for version in versions
)
DEFAULT_ENABLED = (CYCLONEDX_V2, CYCLONEDX_V1, SPDX_V1)


def detect_format(document: dict[str, object]) -> str:
    if "bomFormat" in document:
        return "cyclonedx-json"
    if "spdxVersion" in document:
        return "spdx-json"
    raise SbomError("SBOM_UNSUPPORTED_FORMAT")


def current_adapter(document_format: str, enabled: tuple[str, ...]) -> str:
    for version in PREFERENCE.get(document_format, ()):
        if version in enabled:
            return version
    raise SbomError("SBOM_ADAPTER_UNAVAILABLE")


def parse_with(data: bytes, adapter: str) -> ParsedSbom:
    document = strict_json(data)
    document_format = detect_format(document)
    if adapter not in PREFERENCE[document_format]:
        raise SbomError("SBOM_ADAPTER_UNAVAILABLE")
    if document_format == "spdx-json":
        return parse_spdx_document(document, adapter)
    return parse_cyclonedx_document(document, adapter)


def parse_current(data: bytes, enabled: tuple[str, ...]) -> ParsedSbom:
    document = strict_json(data)
    document_format = detect_format(document)
    adapter = current_adapter(document_format, enabled)
    if document_format == "spdx-json":
        return parse_spdx_document(document, adapter)
    return parse_cyclonedx_document(document, adapter)


__all__ = [
    "ALL_ADAPTERS",
    "DEFAULT_ENABLED",
    "PREFERENCE",
    "current_adapter",
    "detect_format",
    "parse_current",
    "parse_with",
]
