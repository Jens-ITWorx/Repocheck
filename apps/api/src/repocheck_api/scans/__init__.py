from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from repocheck_api.models import Scan


class ScanError(Exception):
    """A scan-ingest failure with a stable, safe API error envelope."""

    def __init__(self, code: str, message: str, status_code: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class ScanIngestResult:
    scan: Scan
    deduplicated: bool


__all__ = ["ScanError", "ScanIngestResult"]
