"""Bind safe secret records to server-owned Scan and retained evidence identity."""

from __future__ import annotations

import re
from uuid import UUID

from repocheck_api.adapters.sdk import SecretProjectionRecord
from repocheck_api.evidence import MAX_EVIDENCE_BYTES

MANIFEST_VERSION = "trivy-secret-manifest-v1"
TRANSFORM_VERSION = "trivy-secret-projection-v1"
_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_MAX_RECORDS = 4096


def _invalid() -> ValueError:
    return ValueError("invalid secret manifest")


def _binding(
    *,
    organisation_id: str,
    scan_id: str,
    evidence_id: str,
    original_report_digest: str,
    original_report_size_bytes: int,
    retained_report_digest: str,
    retained_report_size_bytes: int,
    transform_version: str,
    key_id: str,
) -> dict[str, object]:
    try:
        for identity in (organisation_id, scan_id, evidence_id):
            if type(identity) is not str or str(UUID(identity)) != identity:
                raise _invalid()
        for digest in (original_report_digest, retained_report_digest):
            if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
                raise _invalid()
        for size in (original_report_size_bytes, retained_report_size_bytes):
            if type(size) is not int or not 1 <= size <= MAX_EVIDENCE_BYTES:
                raise _invalid()
        if (
            transform_version != TRANSFORM_VERSION
            or type(key_id) is not str
            or _KEY_ID.fullmatch(key_id) is None
        ):
            raise _invalid()
    except AttributeError, TypeError, ValueError:
        raise _invalid() from None
    return {
        "schemaVersion": MANIFEST_VERSION,
        "organisationId": organisation_id,
        "scanId": scan_id,
        "evidenceId": evidence_id,
        "originalReportDigest": original_report_digest,
        "originalReportSizeBytes": original_report_size_bytes,
        "retainedReportDigest": retained_report_digest,
        "retainedReportSizeBytes": retained_report_size_bytes,
        "transformVersion": transform_version,
        "keyId": key_id,
    }


def build_secret_manifest(
    *,
    organisation_id: str,
    scan_id: str,
    evidence_id: str,
    original_report_digest: str,
    original_report_size_bytes: int,
    retained_report_digest: str,
    retained_report_size_bytes: int,
    transform_version: str,
    key_id: str,
    records: tuple[SecretProjectionRecord, ...],
) -> dict[str, object]:
    manifest = _binding(
        organisation_id=organisation_id,
        scan_id=scan_id,
        evidence_id=evidence_id,
        original_report_digest=original_report_digest,
        original_report_size_bytes=original_report_size_bytes,
        retained_report_digest=retained_report_digest,
        retained_report_size_bytes=retained_report_size_bytes,
        transform_version=transform_version,
        key_id=key_id,
    )
    if type(records) is not tuple or not 1 <= len(records) <= _MAX_RECORDS:
        raise _invalid()
    if any(
        type(record) is not SecretProjectionRecord or record.key_id != key_id
        for record in records
    ):
        raise _invalid()
    manifest["records"] = [record.as_dict() for record in records]
    return manifest


def validate_secret_manifest(
    manifest: object,
    *,
    organisation_id: str,
    scan_id: str,
    evidence_id: str,
    original_report_digest: str,
    original_report_size_bytes: int,
    retained_report_digest: str,
    retained_report_size_bytes: int,
    transform_version: str,
    key_id: str,
) -> tuple[SecretProjectionRecord, ...]:
    expected = _binding(
        organisation_id=organisation_id,
        scan_id=scan_id,
        evidence_id=evidence_id,
        original_report_digest=original_report_digest,
        original_report_size_bytes=original_report_size_bytes,
        retained_report_digest=retained_report_digest,
        retained_report_size_bytes=retained_report_size_bytes,
        transform_version=transform_version,
        key_id=key_id,
    )
    if type(manifest) is not dict or set(manifest) != set(expected) | {"records"}:
        raise _invalid()
    for name, value in expected.items():
        actual = manifest[name]
        if type(actual) is not type(value) or actual != value:
            raise _invalid()
    raw_records = manifest["records"]
    if type(raw_records) is not list or not 1 <= len(raw_records) <= _MAX_RECORDS:
        raise _invalid()
    try:
        records = tuple(SecretProjectionRecord.from_dict(raw) for raw in raw_records)
        if any(record.key_id != key_id for record in records):
            raise _invalid()
    except AttributeError, KeyError, TypeError, ValueError:
        raise _invalid() from None
    return records


def report_secret_records(
    *,
    organisation_id: str,
    scan_id: str,
    evidence_id: str,
    original_report_digest: str,
    original_report_size_bytes: int,
    retained_report_digest: str,
    retained_report_size_bytes: int,
    transform_version: str | None,
    manifest: object,
) -> tuple[SecretProjectionRecord, ...]:
    """Identity reports have no manifest; transformed reports require a binding."""
    if transform_version is None:
        if (
            manifest is not None
            or original_report_digest != retained_report_digest
            or type(original_report_size_bytes) is not int
            or type(retained_report_size_bytes) is not int
            or original_report_size_bytes != retained_report_size_bytes
            or not 1 <= original_report_size_bytes <= MAX_EVIDENCE_BYTES
        ):
            raise _invalid()
        return ()
    if type(manifest) is not dict or type(manifest.get("keyId")) is not str:
        raise _invalid()
    return validate_secret_manifest(
        manifest,
        organisation_id=organisation_id,
        scan_id=scan_id,
        evidence_id=evidence_id,
        original_report_digest=original_report_digest,
        original_report_size_bytes=original_report_size_bytes,
        retained_report_digest=retained_report_digest,
        retained_report_size_bytes=retained_report_size_bytes,
        transform_version=transform_version,
        key_id=manifest["keyId"],
    )
