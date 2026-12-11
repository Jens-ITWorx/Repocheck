from __future__ import annotations

import re
from hashlib import sha256
from typing import cast
from uuid import UUID

from repocheck_api.scans.report import canonical_json_bytes
from repocheck_api.scans.schemas import MAX_REPORT_BYTES
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2

REQUEST_DIGEST_V2_VERSION = "scan-request-v2"
SNAPSHOT_SCOPE_V2_VERSION = "scan-snapshot-scope-v2"
COVERAGE_EQUIVALENCE_V1_VERSION = "scan-coverage-equivalence-v1"
EXECUTION_FINGERPRINT_V2_VERSION = "scan-execution-v2"

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_PROFILE_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_GIT_REVISION_PATTERN = re.compile(r"^git:sha(?:1:[0-9a-f]{40}|256:[0-9a-f]{64})$")
_IMMUTABLE_TARGET_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


def _fingerprint(value: object) -> str:
    return sha256(canonical_json_bytes(value)).hexdigest()


def _envelope_dict(envelope: IngestEnvelopeV2) -> dict[str, object]:
    dumped = envelope.model_dump(
        mode="json",
        by_alias=True,
        exclude_none=True,
    )
    if not isinstance(dumped, dict):
        raise ValueError("validated v2 envelope did not serialize as an object")
    return cast(dict[str, object], dumped)


def _canonical_uuid(value: str) -> str:
    if type(value) is not str:
        raise ValueError("canonical UUID required")
    try:
        canonical = str(UUID(value))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("canonical UUID required") from exc
    if canonical != value:
        raise ValueError("canonical UUID required")
    return canonical


def _profile_digest(value: str) -> str:
    if type(value) is not str or _PROFILE_DIGEST_PATTERN.fullmatch(value) is None:
        raise ValueError("canonical profile digest required")
    return value


def scan_request_digest_v2(
    envelope: IngestEnvelopeV2,
    *,
    original_report_digest: str,
    original_report_size_bytes: int,
) -> str:
    """Fingerprint v2 semantic metadata and independently verified original bytes."""
    if (
        type(original_report_digest) is not str
        or _SHA256_PATTERN.fullmatch(original_report_digest) is None
        or type(original_report_size_bytes) is not int
        or not 1 <= original_report_size_bytes <= MAX_REPORT_BYTES
    ):
        raise ValueError("verified report identity required")
    return _fingerprint(
        {
            "version": REQUEST_DIGEST_V2_VERSION,
            "envelope": _envelope_dict(envelope),
            "originalReport": {
                "sha256": original_report_digest,
                "sizeBytes": original_report_size_bytes,
            },
        }
    )


def scan_snapshot_scope_fingerprint_v2(
    envelope: IngestEnvelopeV2,
    *,
    profile_digest: str,
) -> str:
    """Bind scanner capability and the exact immutable subject snapshot."""
    target: dict[str, object] = {
        "type": envelope.subject.type,
        "identity": envelope.subject.target_identity,
    }
    if envelope.subject.project_id is not None:
        target["projectId"] = envelope.subject.project_id
    if envelope.subject.repository_id is not None:
        target["repositoryId"] = envelope.subject.repository_id
    return _fingerprint(
        {
            "version": SNAPSHOT_SCOPE_V2_VERSION,
            "source": {
                "kind": envelope.source.kind,
                "version": envelope.source.version,
                "adapterHint": envelope.source.adapter_hint,
            },
            "reportFormat": envelope.report.format,
            "profileDigest": _profile_digest(profile_digest),
            "target": target,
        }
    )


def scan_coverage_equivalence_fingerprint_v2(
    *,
    organisation_id: str,
    profile_digest: str,
    subject_type: str,
    target_identity: str,
    repository_id: str | None = None,
    branch_id: str | None = None,
) -> str:
    """Bind logical source lineage, or an immutable target when lineage is absent.

    Verified repository scans omit revision and branch generation so revisions
    on one repository branch can share a coverage-equivalence identity. Targets
    without verified source lineage remain digest-bound.
    """
    organisation_id = _canonical_uuid(organisation_id)
    profile_digest = _profile_digest(profile_digest)
    if type(subject_type) is not str:
        raise ValueError("supported subject type required")
    if subject_type in {"repository", "filesystem"}:
        repository_id = _canonical_uuid(repository_id or "")
        branch_id = _canonical_uuid(branch_id or "")
        if (
            type(target_identity) is not str
            or _GIT_REVISION_PATTERN.fullmatch(target_identity) is None
        ):
            raise ValueError("verified revision identity required")
        scope: dict[str, object] = {
            "type": subject_type,
            "repositoryId": repository_id,
            "branchId": branch_id,
        }
    elif subject_type in {
        "artifact",
        "image",
        "sbom",
        "runtime_image",
        "assessment_source",
    }:
        if repository_id is not None or branch_id is not None:
            raise ValueError("immutable target cannot carry source lineage")
        if (
            type(target_identity) is not str
            or _IMMUTABLE_TARGET_PATTERN.fullmatch(target_identity) is None
        ):
            raise ValueError("immutable digest target required")
        scope = {"type": subject_type, "identity": target_identity}
    else:
        raise ValueError("supported subject type required")
    return _fingerprint(
        {
            "version": COVERAGE_EQUIVALENCE_V1_VERSION,
            "organisationId": organisation_id,
            "profileDigest": profile_digest,
            "scope": scope,
        }
    )


def scan_execution_fingerprint_v2(
    *,
    issued_run_id: str,
    organisation_id: str,
    producer_identity: str,
) -> str:
    """Bind one server-issued run to its tenant and registered producer."""
    run_id = _canonical_uuid(issued_run_id)
    tenant_id = _canonical_uuid(organisation_id)
    if (
        type(producer_identity) is not str
        or not producer_identity.startswith("service:")
        or _canonical_uuid(producer_identity.removeprefix("service:"))
        != producer_identity.removeprefix("service:")
    ):
        raise ValueError("canonical producer identity required")
    return _fingerprint(
        {
            "version": EXECUTION_FINGERPRINT_V2_VERSION,
            "issuedRunId": run_id,
            "organisationId": tenant_id,
            "producerIdentity": producer_identity,
        }
    )


__all__ = [
    "COVERAGE_EQUIVALENCE_V1_VERSION",
    "EXECUTION_FINGERPRINT_V2_VERSION",
    "REQUEST_DIGEST_V2_VERSION",
    "SNAPSHOT_SCOPE_V2_VERSION",
    "scan_coverage_equivalence_fingerprint_v2",
    "scan_execution_fingerprint_v2",
    "scan_request_digest_v2",
    "scan_snapshot_scope_fingerprint_v2",
]
