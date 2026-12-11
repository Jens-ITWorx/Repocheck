from __future__ import annotations

import json
from hashlib import sha256
from typing import cast

from repocheck_api.scans.schemas import IngestEnvelope

REQUEST_DIGEST_VERSION = "scan-request-v1"
SCOPE_FINGERPRINT_VERSION = "scan-scope-v1"
EXECUTION_FINGERPRINT_VERSION = "scan-execution-v1"


def canonical_json_bytes(value: object) -> bytes:
    """Return the stable UTF-8 JSON representation used for scan fingerprints."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _fingerprint(value: object) -> str:
    return sha256(canonical_json_bytes(value)).hexdigest()


def _envelope_dict(envelope: IngestEnvelope) -> dict[str, object]:
    dumped = envelope.model_dump(
        mode="json",
        by_alias=True,
        exclude_none=True,
    )
    if not isinstance(dumped, dict):
        raise ValueError("validated envelope did not serialize as an object")
    return cast(dict[str, object], dumped)


def scan_request_digest(
    envelope: IngestEnvelope,
    *,
    verified_report_digest: str,
    verified_report_size: int,
) -> str:
    """Hash the validated semantic envelope and the independently checked bytes."""
    return _fingerprint(
        {
            "version": REQUEST_DIGEST_VERSION,
            "envelope": _envelope_dict(envelope),
            "verifiedReport": {
                "sha256": verified_report_digest,
                "size": verified_report_size,
            },
        }
    )


def scan_scope_fingerprint(envelope: IngestEnvelope) -> str:
    """Fingerprint scanner capability and target scope, excluding run/display data."""
    return _fingerprint(
        {
            "version": SCOPE_FINGERPRINT_VERSION,
            "source": {
                "kind": envelope.source.kind,
                "version": envelope.source.version,
                "adapterHint": envelope.source.adapter_hint,
            },
            "reportFormat": envelope.report.format,
            "target": {
                "type": envelope.subject.type,
                "identity": envelope.target_identity,
            },
        }
    )


def scan_execution_fingerprint(
    envelope: IngestEnvelope,
    *,
    organisation_id: str,
    source_identity: str,
    scope_fingerprint: str,
) -> str | None:
    """Fingerprint an explicit scanner run ID; absent IDs do not deduplicate."""
    run_id = envelope.execution.run_id
    if run_id is None:
        return None
    return _fingerprint(
        {
            "version": EXECUTION_FINGERPRINT_VERSION,
            "organisationId": organisation_id,
            "sourceIdentity": source_identity,
            "runId": run_id,
            "target": {
                "type": envelope.subject.type,
                "identity": envelope.target_identity,
            },
            "scopeFingerprint": scope_fingerprint,
        }
    )
