from __future__ import annotations

import pytest
from pydantic import ValidationError
from repocheck_api.scan_provenance.core import (
    CoverageProofV1,
    CoverageStatus,
    ScanProfileV1,
    ScanProvenanceError,
    TrustedRunReceiptV1,
    capture_trivy_report_shape,
    classify_scan_coverage,
    parse_bounded_trivy_report,
    receipt_digest,
    scan_profile_digest,
    verify_coverage_proof,
)

ORG_ID = "11111111-1111-4111-8111-111111111111"
RUN_ID = "22222222-2222-4222-8222-222222222222"
RECEIPT_ID = "33333333-3333-4333-8333-333333333333"
PRODUCER_ID = "44444444-4444-4444-8444-444444444444"
REPOSITORY_ID = "55555555-5555-4555-8555-555555555555"
REVISION_ID = "66666666-6666-4666-8666-666666666666"
BRANCH_ID = "77777777-7777-4777-8777-777777777777"
REVISION = "a" * 40
REPORT_SHA256 = "b" * 64
SUBJECT_IDENTITY = f"git:sha1:{REVISION}"

FULL_REPOSITORY_ANALYZERS = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "license_package",
    "license_file",
)


def profile_payload(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schemaVersion": "trivy-scan-profile-v1",
        "scannerKind": "trivy",
        "scannerVersion": "0.57.1",
        "scannerArtifactDigest": f"sha256:{'c' * 64}",
        "adapterId": "trivy-json",
        "adapterVersion": "1",
        "normalizerVersion": "scan-normalization-v1",
        "reportFormat": "trivy-json",
        "reportSchema": 2,
        "subjectType": "repository",
        "scopeMode": "whole_subject",
        "enabledAnalyzers": list(FULL_REPOSITORY_ANALYZERS),
        "filters": {
            "includePaths": [],
            "excludePaths": [],
            "excludedRuleIds": [],
            "excludedPackageIds": [],
            "severityAllowlist": None,
            "ignoreUnfixed": False,
            "ignorePolicyDigest": None,
        },
        "externalConfigDigest": None,
        "externalConfigMode": "default_full",
    }
    value.update(overrides)
    return value


def make_profile(**overrides: object) -> ScanProfileV1:
    return ScanProfileV1.model_validate(profile_payload(**overrides))


def make_run(profile: ScanProfileV1, **overrides: object):
    from repocheck_api.scan_provenance.core import IssuedScanRunV1

    value: dict[str, object] = {
        "schemaVersion": "issued-scan-run-v1",
        "organizationId": ORG_ID,
        "runId": RUN_ID,
        "profile": profile,
        "profileDigest": scan_profile_digest(profile),
        "receiptProducerId": PRODUCER_ID,
        "repositoryId": REPOSITORY_ID,
        "revisionId": REVISION_ID,
        "branchId": BRANCH_ID,
        "branchGeneration": 7,
        "assessmentSequence": 12,
        "subjectType": "repository",
        "subjectIdentity": SUBJECT_IDENTITY,
        "issuedAt": "2026-10-01T10:00:00Z",
        "expiresAt": "2026-10-01T11:00:00Z",
    }
    value.update(overrides)
    return IssuedScanRunV1.model_validate(value)


def make_receipt(
    profile: ScanProfileV1,
    run: object,
    *,
    analyzer_overrides: dict[str, str] | None = None,
    extra_overrides: dict[str, object] | None = None,
    **overrides: object,
) -> TrustedRunReceiptV1:
    analyzer_overrides = analyzer_overrides or {}
    value: dict[str, object] = {
        "schemaVersion": "trusted-run-receipt-v1",
        "receiptId": RECEIPT_ID,
        "organizationId": ORG_ID,
        "runId": RUN_ID,
        "producerId": PRODUCER_ID,
        "profileDigest": scan_profile_digest(profile),
        "subjectType": "repository",
        "subjectIdentity": SUBJECT_IDENTITY,
        "reportSha256": REPORT_SHA256,
        "reportSizeBytes": 123,
        "startedAt": "2026-10-01T10:01:00Z",
        "completedAt": "2026-10-01T10:02:00Z",
        "outcome": "succeeded",
        "analyzerOutcomes": [
            {
                "analyzer": analyzer,
                "outcome": analyzer_overrides.get(analyzer, "complete"),
            }
            for analyzer in profile.enabled_analyzers
        ],
    }
    value.update(extra_overrides or {})
    value.update(overrides)
    return TrustedRunReceiptV1.model_validate(value)


def make_shape(report: dict[str, object] | None = None):
    if report is None:
        report = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "licenses",
                    "Class": "license-file",
                    "Licenses": [],
                }
            ],
        }
    return capture_trivy_report_shape(report, REPORT_SHA256, 123)


def coverage_by_type(proof: CoverageProofV1) -> dict[str, CoverageStatus]:
    return {item.finding_type: item.status for item in proof.coverage}


def test_profile_digest_is_canonical_and_binds_external_config_mode() -> None:
    profile = make_profile()
    reordered = make_profile(enabledAnalyzers=list(reversed(FULL_REPOSITORY_ANALYZERS)))

    assert scan_profile_digest(profile) == scan_profile_digest(reordered)
    assert scan_profile_digest(profile) != scan_profile_digest(
        make_profile(
            externalConfigDigest=f"sha256:{'d' * 64}",
            externalConfigMode="restrictive",
        )
    )


def test_profile_rejects_duplicates_unknown_fields_and_invalid_types() -> None:
    duplicate = profile_payload(
        enabledAnalyzers=[*FULL_REPOSITORY_ANALYZERS, "secret_filesystem"]
    )
    unknown = profile_payload(unexpected="value")
    bad_bool = profile_payload(
        filters={
            "includePaths": [],
            "excludePaths": [],
            "excludedRuleIds": [],
            "excludedPackageIds": [],
            "severityAllowlist": None,
            "ignoreUnfixed": 1,
            "ignorePolicyDigest": None,
        }
    )

    for payload in (duplicate, unknown, bad_bool):
        with pytest.raises(ValidationError):
            ScanProfileV1.model_validate(payload)


def test_receipt_digest_excludes_assigned_id_but_binds_claims() -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run)
    reassigned_id = receipt.model_copy(
        update={"receipt_id": "88888888-8888-4888-8888-888888888888"}
    )
    partial_secret = make_receipt(
        profile,
        run,
        analyzer_overrides={"secret_filesystem": "partial"},
    )

    assert receipt_digest(receipt) == receipt_digest(reassigned_id)
    assert receipt_digest(receipt) != receipt_digest(partial_secret)


def test_clean_license_shell_can_support_receipt_complete_secret_coverage() -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run)
    shape = make_shape()

    assert shape.results_count == 1
    assert shape.unknown_or_missing_class_count == 0
    assert shape.class_counts[0].result_class == "license-file"
    proof = classify_scan_coverage(profile, run, receipt, shape)

    assert coverage_by_type(proof)["secret"] == "complete_candidate"


@pytest.mark.parametrize(
    ("subject_type", "analyzers", "expected"),
    [
        (
            "repository",
            FULL_REPOSITORY_ANALYZERS,
            {
                "vulnerability": "complete_candidate",
                "secret": "complete_candidate",
                "misconfiguration": "complete_candidate",
                "license": "complete_candidate",
            },
        ),
        (
            "filesystem",
            FULL_REPOSITORY_ANALYZERS,
            {
                "vulnerability": "complete_candidate",
                "secret": "complete_candidate",
                "misconfiguration": "complete_candidate",
                "license": "complete_candidate",
            },
        ),
        (
            "image",
            (
                "vulnerability_os",
                "vulnerability_library",
                "secret_image_layer",
                "secret_image_config",
                "license_package",
                "license_file",
                "misconfiguration_config",
            ),
            {
                "vulnerability": "complete_candidate",
                "secret": "complete_candidate",
                "misconfiguration": "unproven",
                "license": "complete_candidate",
            },
        ),
        (
            "artifact",
            (
                "vulnerability_library",
                "license_package",
                "license_file",
                "secret_filesystem",
                "misconfiguration_config",
            ),
            {
                "vulnerability": "complete_candidate",
                "secret": "unproven",
                "misconfiguration": "unproven",
                "license": "complete_candidate",
            },
        ),
        (
            "sbom",
            (
                "vulnerability_os",
                "vulnerability_library",
                "license_package",
                "secret_filesystem",
                "misconfiguration_config",
            ),
            {
                "vulnerability": "complete_candidate",
                "secret": "disabled",
                "misconfiguration": "disabled",
                "license": "complete_candidate",
            },
        ),
    ],
)
def test_target_type_uses_explicit_required_analyzer_matrix(
    subject_type: str,
    analyzers: tuple[str, ...],
    expected: dict[str, str],
) -> None:
    profile = make_profile(
        subjectType=subject_type,
        enabledAnalyzers=list(analyzers),
    )
    identity = (
        SUBJECT_IDENTITY
        if subject_type in {"repository", "filesystem"}
        else f"sha256:{'e' * 64}"
    )
    run = make_run(
        profile,
        subjectType=subject_type,
        subjectIdentity=identity,
        repositoryId=REPOSITORY_ID
        if subject_type in {"repository", "filesystem"}
        else None,
        revisionId=REVISION_ID
        if subject_type in {"repository", "filesystem"}
        else None,
        branchId=BRANCH_ID if subject_type in {"repository", "filesystem"} else None,
        branchGeneration=7 if subject_type in {"repository", "filesystem"} else None,
    )
    receipt = make_receipt(
        profile,
        run,
        subjectType=subject_type,
        subjectIdentity=identity,
    )

    proof = classify_scan_coverage(profile, run, receipt, make_shape())

    assert coverage_by_type(proof) == expected


def test_unsupported_and_inherently_disabled_types_stay_bounded_under_filters() -> None:
    sbom_profile = make_profile(
        subjectType="sbom",
        scopeMode="filtered",
        enabledAnalyzers=[
            "vulnerability_os",
            "vulnerability_library",
            "license_package",
        ],
    )
    sbom_run = make_run(
        sbom_profile,
        subjectType="sbom",
        subjectIdentity=f"sha256:{'e' * 64}",
        repositoryId=None,
        revisionId=None,
        branchId=None,
        branchGeneration=None,
    )
    sbom_receipt = make_receipt(
        sbom_profile,
        sbom_run,
        subjectType="sbom",
        subjectIdentity=f"sha256:{'e' * 64}",
    )
    image_profile = make_profile(
        subjectType="image",
        scopeMode="filtered",
        enabledAnalyzers=[
            "vulnerability_os",
            "vulnerability_library",
            "misconfiguration_config",
            "secret_image_layer",
            "secret_image_config",
            "license_package",
            "license_file",
        ],
    )
    image_run = make_run(
        image_profile,
        subjectType="image",
        subjectIdentity=f"sha256:{'f' * 64}",
        repositoryId=None,
        revisionId=None,
        branchId=None,
        branchGeneration=None,
    )
    image_receipt = make_receipt(
        image_profile,
        image_run,
        subjectType="image",
        subjectIdentity=f"sha256:{'f' * 64}",
    )

    sbom_proof = classify_scan_coverage(
        sbom_profile, sbom_run, sbom_receipt, make_shape()
    )
    image_proof = classify_scan_coverage(
        image_profile, image_run, image_receipt, make_shape()
    )

    assert coverage_by_type(sbom_proof)["secret"] == "disabled"
    assert coverage_by_type(sbom_proof)["misconfiguration"] == "disabled"
    assert coverage_by_type(image_proof)["misconfiguration"] == "unproven"


@pytest.mark.parametrize(
    ("report", "expected_reason"),
    [
        ({"SchemaVersion": 2}, "results_missing"),
        ({"SchemaVersion": 2, "Results": []}, "results_empty"),
        (
            {"SchemaVersion": 2, "Results": [{"Class": "future-class"}]},
            "result_class_unrecognized",
        ),
        (
            {"SchemaVersion": 2, "Results": [{"Target": "no-class"}]},
            "result_class_unrecognized",
        ),
    ],
)
def test_global_result_shell_gate_blocks_all_type_authority(
    report: dict[str, object], expected_reason: str
) -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run)

    proof = classify_scan_coverage(profile, run, receipt, make_shape(report))

    assert set(coverage_by_type(proof).values()) == {"unproven"}
    assert expected_reason in {
        reason for item in proof.coverage for reason in item.reasons
    }


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"scopeMode": "filtered"}, "partial"),
        ({"externalConfigMode": "restrictive"}, "partial"),
        (
            {
                "filters": {
                    "includePaths": ["src/**"],
                    "excludePaths": [],
                    "excludedRuleIds": [],
                    "excludedPackageIds": [],
                    "severityAllowlist": None,
                    "ignoreUnfixed": False,
                    "ignorePolicyDigest": None,
                }
            },
            "partial",
        ),
        (
            {
                "filters": {
                    "includePaths": [],
                    "excludePaths": [],
                    "excludedRuleIds": [],
                    "excludedPackageIds": [],
                    "severityAllowlist": ["HIGH"],
                    "ignoreUnfixed": False,
                    "ignorePolicyDigest": None,
                }
            },
            "partial",
        ),
    ],
)
def test_any_scope_or_filter_restriction_prevents_complete_candidates(
    overrides: dict[str, object], expected: str
) -> None:
    profile = make_profile(**overrides)
    run = make_run(profile)
    receipt = make_receipt(profile, run)

    proof = classify_scan_coverage(profile, run, receipt, make_shape())

    assert set(coverage_by_type(proof).values()) == {expected}


def test_partial_analyzer_only_blocks_its_finding_type() -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(
        profile,
        run,
        analyzer_overrides={"secret_filesystem": "partial"},
    )

    proof = classify_scan_coverage(profile, run, receipt, make_shape())

    statuses = coverage_by_type(proof)
    assert statuses["secret"] == "partial"
    assert statuses["vulnerability"] == "complete_candidate"


@pytest.mark.parametrize(
    ("analyzer_outcome", "expected"),
    [
        ("disabled", "disabled"),
        ("failed", "failed"),
        ("unknown", "unproven"),
    ],
)
def test_noncomplete_analyzer_outcome_never_becomes_a_candidate(
    analyzer_outcome: str,
    expected: str,
) -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(
        profile,
        run,
        analyzer_overrides={"vulnerability_os": analyzer_outcome},
    )

    proof = classify_scan_coverage(profile, run, receipt, make_shape())

    assert coverage_by_type(proof)["vulnerability"] == expected
    assert coverage_by_type(proof)["secret"] == "complete_candidate"


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [("partial", "partial"), ("failed", "failed")],
)
def test_global_receipt_outcome_blocks_all_candidates(
    outcome: str,
    expected: str,
) -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run, outcome=outcome)

    proof = classify_scan_coverage(profile, run, receipt, make_shape())

    assert set(coverage_by_type(proof).values()) == {expected}


def test_receipt_must_fall_within_issued_run_time_window() -> None:
    profile = make_profile()
    run = make_run(profile)
    starts_before_issuance = make_receipt(
        profile,
        run,
        startedAt="2026-10-01T09:59:00Z",
    )
    completes_after_expiry = make_receipt(
        profile,
        run,
        completedAt="2026-10-01T11:01:00Z",
    )

    for receipt in (starts_before_issuance, completes_after_expiry):
        with pytest.raises(ScanProvenanceError):
            classify_scan_coverage(profile, run, receipt, make_shape())


def test_receipt_cannot_claim_an_analyzer_missing_from_the_profile() -> None:
    profile = make_profile()
    run = make_run(profile)
    analyzer_outcomes = [
        {"analyzer": analyzer, "outcome": "complete"}
        for analyzer in profile.enabled_analyzers
    ]
    analyzer_outcomes.append({"analyzer": "secret_image_config", "outcome": "complete"})
    receipt = make_receipt(profile, run, analyzerOutcomes=analyzer_outcomes)

    with pytest.raises(ScanProvenanceError):
        classify_scan_coverage(profile, run, receipt, make_shape())


@pytest.mark.parametrize(
    "receipt_overrides",
    [
        {"producerId": "99999999-9999-4999-8999-999999999999"},
        {"profileDigest": "f" * 64},
        {"subjectIdentity": f"git:sha1:{'d' * 40}"},
        {"reportSha256": "f" * 64},
        {"reportSizeBytes": 124},
        {"organizationId": "99999999-9999-4999-8999-999999999999"},
    ],
)
def test_receipt_binding_mismatch_is_rejected_not_downgraded(
    receipt_overrides: dict[str, object],
) -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run, extra_overrides=receipt_overrides)

    with pytest.raises(ScanProvenanceError):
        classify_scan_coverage(profile, run, receipt, make_shape())


def test_coverage_proof_is_canonical_and_verifiable() -> None:
    profile = make_profile()
    run = make_run(profile)
    receipt = make_receipt(profile, run)
    shape = make_shape()
    proof = classify_scan_coverage(profile, run, receipt, shape)

    assert verify_coverage_proof(proof, profile, run, receipt, shape) is True
    altered = proof.model_copy(update={"proof_digest": "f" * 64})
    with pytest.raises(ScanProvenanceError):
        verify_coverage_proof(altered, profile, run, receipt, shape)


def test_capture_rejects_malformed_results_without_echoing_report_data() -> None:
    with pytest.raises(ScanProvenanceError) as raised:
        capture_trivy_report_shape(
            {"SchemaVersion": 2, "Results": "never-echo-this"},
            REPORT_SHA256,
            123,
        )

    assert "never-echo-this" not in str(raised.value)


@pytest.mark.parametrize(
    ("subject_type", "identity", "lineage"),
    [
        ("repository", f"sha256:{'e' * 64}", True),
        ("filesystem", SUBJECT_IDENTITY, False),
        ("image", SUBJECT_IDENTITY, False),
        ("artifact", SUBJECT_IDENTITY, False),
        ("sbom", SUBJECT_IDENTITY, False),
    ],
)
def test_run_subject_identity_and_lineage_shape_are_type_bound(
    subject_type: str,
    identity: str,
    lineage: bool,
) -> None:
    profile = make_profile(subjectType=subject_type)
    lineage_fields = (
        {
            "repositoryId": REPOSITORY_ID,
            "revisionId": REVISION_ID,
            "branchId": BRANCH_ID,
            "branchGeneration": 7,
        }
        if lineage
        else {
            "repositoryId": None,
            "revisionId": None,
            "branchId": None,
            "branchGeneration": None,
        }
    )
    with pytest.raises(ValidationError):
        make_run(
            profile,
            subjectType=subject_type,
            subjectIdentity=identity,
            **lineage_fields,
        )


def test_parse_bounded_trivy_report_returns_the_original_shape_document() -> None:
    raw = (
        b'{"SchemaVersion":2,"Results":[{"Class":"secret",'
        b'"Secrets":[{"Match":"synthetic-canary"}]}]}'
    )

    parsed = parse_bounded_trivy_report(raw)

    results = parsed["Results"]
    assert isinstance(results, list)
    result = results[0]
    assert isinstance(result, dict)
    secrets = result["Secrets"]
    assert isinstance(secrets, list)
    secret = secrets[0]
    assert isinstance(secret, dict)
    assert secret["Match"] == "synthetic-canary"
    assert (
        capture_trivy_report_shape(parsed, REPORT_SHA256, len(raw))
        .class_counts[0]
        .result_class
        == "secret"
    )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"SchemaVersion":2,"SchemaVersion":2,"Results":[]}',
        b'{"SchemaVersion":2,"Results":[NaN]}',
        b'{"SchemaVersion":2,"Results":' + (b"[" * 65) + b"0" + (b"]" * 65) + b"}",
    ],
)
def test_parse_bounded_trivy_report_rejects_unsafe_json_without_echoing(
    raw: bytes,
) -> None:
    with pytest.raises(ScanProvenanceError):
        parse_bounded_trivy_report(raw)


def test_parse_bounded_trivy_report_enforces_report_byte_limit() -> None:
    with pytest.raises(ScanProvenanceError):
        parse_bounded_trivy_report(b" " * (100 * 1024 * 1024 + 1))
