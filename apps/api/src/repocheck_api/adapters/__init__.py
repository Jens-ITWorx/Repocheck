"""Public scanner-adapter SDK types."""

from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterError,
    AdapterResult,
    FindingType,
    NormalizedObservation,
    ObservationLocation,
    ScanCapabilities,
    ScannerAdapter,
    SecretProjectionRecord,
    Severity,
    observation_fingerprint,
    secret_observation_fingerprint,
)

__all__ = [
    "AdapterContext",
    "AdapterError",
    "AdapterResult",
    "FindingType",
    "NormalizedObservation",
    "ObservationLocation",
    "ScanCapabilities",
    "SecretProjectionRecord",
    "ScannerAdapter",
    "Severity",
    "observation_fingerprint",
    "secret_observation_fingerprint",
]
