from __future__ import annotations

MAX_EVIDENCE_BYTES = 100 * 1024 * 1024

ALLOWED_EVIDENCE_CLASSES = frozenset(
    {
        "raw_scan_report",
        "sbom",
        "attestation",
        "provenance",
        "export",
    }
)

ALLOWED_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/octet-stream",
        "application/sarif+json",
        "application/vnd.cyclonedx+json",
        "application/spdx+json",
    }
)


class EvidenceError(Exception):
    """An evidence request failure with a safe, stable API error."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class EvidenceStoreError(EvidenceError):
    """A safe object-storage failure; underlying SDK details are never exposed."""


class EvidencePersistenceError(EvidenceError):
    """Safe persistence failure with a retry signal for the transaction owner."""

    def __init__(self, *, transaction_aborted: bool) -> None:
        super().__init__(
            "EVIDENCE_PERSISTENCE_FAILED",
            "Evidence metadata could not be persisted.",
            500,
        )
        self.transaction_aborted = transaction_aborted


__all__ = [
    "ALLOWED_CONTENT_TYPES",
    "ALLOWED_EVIDENCE_CLASSES",
    "EvidenceError",
    "EvidencePersistenceError",
    "EvidenceStoreError",
    "MAX_EVIDENCE_BYTES",
]
