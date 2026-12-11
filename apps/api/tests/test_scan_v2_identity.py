from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

import pytest
from repocheck_api.scan_provenance.core import (
    FilterSetV1,
    ScanProfileV1,
    scan_profile_digest,
)
from repocheck_api.scans.report_v2 import (
    scan_coverage_equivalence_fingerprint_v2,
    scan_execution_fingerprint_v2,
    scan_request_digest_v2,
    scan_snapshot_scope_fingerprint_v2,
)
from repocheck_api.scans.schemas_v2 import (
    IngestEnvelopeV2,
    IngestEnvelopeV2Error,
    parse_envelope_v2,
)

ORG_ID = "4da7ab7e-1d57-4539-bb5f-e0be9f5221af"
REPO_ID = "4772ed2d-9a18-488f-b2ae-3f83da92420b"
RUN_ID = "5c3d0e80-e8ce-4ad2-8a40-934e78d56c17"
RECEIPT_ID = "eeaf8705-fda6-437f-a68b-9c3c8bf181a4"
PRODUCER_ID = "service:3bc4d85b-0137-4d72-bf38-296226ebc0ce"
PROFILE_DIGEST = "a" * 64
REPORT_BYTES = b'{"SchemaVersion":2,"Results":[{"Vulnerabilities":[]}]}'


def _envelope_dict() -> dict[str, Any]:
    return {
        "schemaVersion": "2",
        "scanRunId": RUN_ID,
        "receiptId": RECEIPT_ID,
        "source": {"kind": "trivy", "version": "0.58.0", "adapterHint": "trivy-json"},
        "subject": {
            "type": "repository",
            "projectId": None,
            "repositoryId": REPO_ID,
            "revision": "b" * 40,
            "artifactDigest": None,
            "imageReference": None,
            "externalAssessmentId": None,
            "runtimeHostId": None,
        },
        "execution": {
            "runId": "ci-run-17",
            "pipeline": "build-17",
            "environment": "ci",
            "startedAt": "2026-09-30T10:00:00Z",
            "completedAt": "2026-09-30T10:01:00Z",
        },
        "report": {
            "format": "trivy-json",
            "sha256": hashlib.sha256(REPORT_BYTES).hexdigest(),
            "size": len(REPORT_BYTES),
        },
    }


def _envelope() -> IngestEnvelopeV2:
    return parse_envelope_v2(json.dumps(_envelope_dict()).encode())


def test_v2_parser_normalizes_aliases_and_target_identity() -> None:
    envelope = _envelope()
    assert envelope.target_identity == f"git:sha1:{'b' * 40}"
    assert (
        envelope.model_dump(mode="json", by_alias=True, exclude_none=True)[
            "schemaVersion"
        ]
        == "2"
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda body: body.update(schemaVersion="1"),
        lambda body: body.update(extra="not allowed"),
        lambda body: body.update(scanRunId="5C3D0E80-E8CE-4AD2-8A40-934E78D56C17"),
        lambda body: body["subject"].update(repositoryId="not-a-uuid"),
        lambda body: body["subject"].update(artifactDigest="sha256:" + "A" * 64),
        lambda body: body["subject"].update(projectId="not-a-uuid"),
    ],
)
def test_v2_parser_rejects_invalid_identity_shapes(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    body = deepcopy(_envelope_dict())
    mutate(body)
    with pytest.raises(IngestEnvelopeV2Error):
        parse_envelope_v2(json.dumps(body).encode())


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schemaVersion":"2","schemaVersion":"2"}',
        b'{"schemaVersion":"2","x":NaN}',
        b'{"schemaVersion":"2","\\ud800":1}',
        b"\xff",
        b"{" + b"[" * 65 + b"]" * 65 + b"}",
    ],
)
def test_v2_parser_rejects_duplicate_nonfinite_encoding_and_depth(raw: bytes) -> None:
    with pytest.raises(IngestEnvelopeV2Error):
        parse_envelope_v2(raw)


def test_request_identity_binds_v2_references_and_original_bytes() -> None:
    envelope = _envelope()
    report_digest = hashlib.sha256(REPORT_BYTES).hexdigest()
    digest = scan_request_digest_v2(
        envelope,
        original_report_digest=report_digest,
        original_report_size_bytes=len(REPORT_BYTES),
    )
    changed = deepcopy(_envelope_dict())
    changed["receiptId"] = "0bfa90a5-7c76-4b99-871d-f25a1497c76a"
    assert digest != scan_request_digest_v2(
        parse_envelope_v2(json.dumps(changed).encode()),
        original_report_digest=report_digest,
        original_report_size_bytes=len(REPORT_BYTES),
    )
    assert digest != scan_request_digest_v2(
        envelope,
        original_report_digest="0" * 64,
        original_report_size_bytes=len(REPORT_BYTES),
    )
    assert digest != scan_request_digest_v2(
        envelope,
        original_report_digest=report_digest,
        original_report_size_bytes=len(REPORT_BYTES) + 1,
    )


def test_snapshot_scope_binds_exact_target_and_profile_not_run_or_time() -> None:
    envelope = _envelope()
    expected = scan_snapshot_scope_fingerprint_v2(
        envelope,
        profile_digest=PROFILE_DIGEST,
    )
    another_run = deepcopy(_envelope_dict())
    another_run["scanRunId"] = "0bfa90a5-7c76-4b99-871d-f25a1497c76a"
    another_run["execution"]["startedAt"] = "2026-09-30T12:00:00Z"  # type: ignore[index]
    another_run["execution"]["completedAt"] = "2026-09-30T12:01:00Z"  # type: ignore[index]
    assert expected == scan_snapshot_scope_fingerprint_v2(
        parse_envelope_v2(json.dumps(another_run).encode()),
        profile_digest=PROFILE_DIGEST,
    )
    assert expected != scan_snapshot_scope_fingerprint_v2(
        envelope,
        profile_digest="c" * 64,
    )
    changed_target = deepcopy(_envelope_dict())
    changed_target["subject"]["revision"] = "c" * 40  # type: ignore[index]
    assert expected != scan_snapshot_scope_fingerprint_v2(
        parse_envelope_v2(json.dumps(changed_target).encode()),
        profile_digest=PROFILE_DIGEST,
    )


def test_coverage_equivalence_binds_source_lineage_but_not_revision() -> None:
    first = scan_coverage_equivalence_fingerprint_v2(
        organisation_id=ORG_ID,
        profile_digest=PROFILE_DIGEST,
        subject_type="repository",
        target_identity=f"git:sha1:{'b' * 40}",
        repository_id=REPO_ID,
        branch_id="6c8a65b0-337f-4e94-a590-12970471977d",
    )
    later_revision = scan_coverage_equivalence_fingerprint_v2(
        organisation_id=ORG_ID,
        profile_digest=PROFILE_DIGEST,
        subject_type="repository",
        target_identity=f"git:sha1:{'c' * 40}",
        repository_id=REPO_ID,
        branch_id="6c8a65b0-337f-4e94-a590-12970471977d",
    )
    assert first == later_revision
    assert first != scan_coverage_equivalence_fingerprint_v2(
        organisation_id=ORG_ID,
        profile_digest=PROFILE_DIGEST,
        subject_type="repository",
        target_identity=f"git:sha1:{'b' * 40}",
        repository_id=REPO_ID,
        branch_id="e3f319ba-a1b2-4410-9b88-a2abcaa25ce1",
    )
    assert first != scan_coverage_equivalence_fingerprint_v2(
        organisation_id="99d5b4f6-9754-43b4-9a11-f49d66d62644",
        profile_digest=PROFILE_DIGEST,
        subject_type="repository",
        target_identity=f"git:sha1:{'b' * 40}",
        repository_id=REPO_ID,
        branch_id="6c8a65b0-337f-4e94-a590-12970471977d",
    )


def test_artifact_coverage_equivalence_stays_digest_bound() -> None:
    left = scan_coverage_equivalence_fingerprint_v2(
        organisation_id=ORG_ID,
        profile_digest=PROFILE_DIGEST,
        subject_type="image",
        target_identity="sha256:" + "d" * 64,
    )
    right = scan_coverage_equivalence_fingerprint_v2(
        organisation_id=ORG_ID,
        profile_digest=PROFILE_DIGEST,
        subject_type="image",
        target_identity="sha256:" + "e" * 64,
    )
    assert left != right


def test_v2_fingerprint_accepts_core_canonical_profile_digest() -> None:
    profile = ScanProfileV1(
        schemaVersion="trivy-scan-profile-v1",
        scannerKind="trivy",
        scannerVersion="0.58.0",
        scannerArtifactDigest="sha256:" + "f" * 64,
        adapterId="trivy-json",
        adapterVersion="1",
        normalizerVersion="scan-normalization-v1",
        reportFormat="trivy-json",
        reportSchema=2,
        subjectType="repository",
        scopeMode="whole_subject",
        enabledAnalyzers=("vulnerability_os",),
        filters=FilterSetV1(),
        externalConfigMode="default_full",
    )
    profile_digest = scan_profile_digest(profile)
    assert len(profile_digest) == 64
    assert not profile_digest.startswith("sha256:")
    assert scan_snapshot_scope_fingerprint_v2(
        _envelope(),
        profile_digest=profile_digest,
    )


def test_execution_identity_is_bound_only_to_server_run_tenant_and_producer() -> None:
    first = scan_execution_fingerprint_v2(
        issued_run_id=RUN_ID,
        organisation_id=ORG_ID,
        producer_identity=PRODUCER_ID,
    )
    assert first == scan_execution_fingerprint_v2(
        issued_run_id=RUN_ID,
        organisation_id=ORG_ID,
        producer_identity=PRODUCER_ID,
    )
    assert first != scan_execution_fingerprint_v2(
        issued_run_id="0bfa90a5-7c76-4b99-871d-f25a1497c76a",
        organisation_id=ORG_ID,
        producer_identity=PRODUCER_ID,
    )
    assert first != scan_execution_fingerprint_v2(
        issued_run_id=RUN_ID,
        organisation_id=ORG_ID,
        producer_identity="service:4da7ab7e-1d57-4539-bb5f-e0be9f5221af",
    )
