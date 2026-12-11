from __future__ import annotations

import hashlib
import io
import json

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterError
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.evidence.json_preflight import MAX_JSON_STRUCTURAL_ENTRIES

_ORG = "01900000-abcd-7000-8000-000000000001"
_SCAN = "01900000-0000-7000-8000-000000000002"
_EVIDENCE = "01900000-0000-7000-8000-000000000003"
_SUBJECT = f"sha256:{'a' * 64}"
_VERSION = "0.58.2"
_ADAPTER = TrivyJsonAdapter()
_DEFAULT_RESULTS = object()


def _context(
    payload: bytes,
    *,
    scanner_version: str = _VERSION,
    subject_type: str = "image",
    subject_identity: str = _SUBJECT,
) -> AdapterContext:
    return AdapterContext(
        organisation_id=_ORG,
        scan_id=_SCAN,
        evidence_id=_EVIDENCE,
        scanner_version=scanner_version,
        subject_type=subject_type,
        subject_identity=subject_identity,
        report_digest=f"sha256:{hashlib.sha256(payload).hexdigest()}",
    )


def _encode(document: object) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _document(
    *, results: object = _DEFAULT_RESULTS, version: str | None = _VERSION
) -> dict[str, object]:
    document: dict[str, object] = {"SchemaVersion": 2}
    document["Results"] = [] if results is _DEFAULT_RESULTS else results
    if version is not None:
        document["Trivy"] = {"Version": version}
    return document


def _parse(
    document: object,
    *,
    subject_type: str = "image",
    subject_identity: str = _SUBJECT,
):
    payload = _encode(document)
    return _ADAPTER.parse(
        io.BytesIO(payload),
        _context(payload, subject_type=subject_type, subject_identity=subject_identity),
    )


def _parse_raw(payload: bytes, *, context: AdapterContext | None = None):
    return _ADAPTER.parse(io.BytesIO(payload), context or _context(payload))


def _vulnerability(
    *,
    rule_id: str = "CVE-2026-1234",
    purl: str
    | None = "pkg:DEB/debian/openssl@3.0.14-1~deb12u1?distro=debian-12&arch=amd64",
    package_name: str = "libssl3",
    severity: str = "HIGH",
    title: str = "A synthetic vulnerability",
    fixed_version: str = "3.0.14-1~deb12u2",
    installed_version: str = "3.0.14-1~deb12u1",
) -> dict[str, object]:
    finding: dict[str, object] = {
        "VulnerabilityID": rule_id,
        "PkgName": package_name,
        "InstalledVersion": installed_version,
        "FixedVersion": fixed_version,
        "Severity": severity,
        "Title": title,
        "Description": "First line.\n\tSecond line.",
        "PrimaryURL": "https://nvd.example.test/CVE-2026-1234",
        "References": [
            "https://vendor.example.test/advisory",
            "https://nvd.example.test/CVE-2026-1234",
        ],
    }
    if purl is not None:
        finding["PkgIdentifier"] = {"PURL": purl}
    return finding


def test_vulnerability_maps_purl_and_safe_fields_without_os_target_identity() -> None:
    document = _document(
        results=[
            {
                "Target": "registry.example.test/team/api:release-tag",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [_vulnerability()],
            }
        ]
    )
    result = _parse(document)

    assert result.adapter_id == "trivy-json"
    assert result.adapter_version == "1"
    assert result.scanner_kind == "trivy"
    assert result.scanner_version == _VERSION
    assert result.capabilities.supported_types == (
        "license",
        "misconfiguration",
        "secret",
        "vulnerability",
    )
    assert result.capabilities.authoritative_types == ()
    assert result.capabilities.observed_types == ("vulnerability",)
    assert len(result.observations) == 1
    finding = result.observations[0]
    assert finding.rule_id == "CVE-2026-1234"
    assert (
        finding.component_identity
        == "purl:pkg:deb/debian/openssl@3.0.14-1~deb12u1?arch=amd64&distro=debian-12"
    )
    assert finding.installed_version == "3.0.14-1~deb12u1"
    assert finding.location.path is None
    assert finding.scanner_severity == "HIGH"
    assert finding.fixed_versions == ("3.0.14-1~deb12u2",)
    assert finding.references == (
        "https://nvd.example.test/CVE-2026-1234",
        "https://vendor.example.test/advisory",
    )
    assert finding.description == "First line.\n\tSecond line."
    assert "coverage_unproven" in result.diagnostics
    assert "release-tag" not in json.dumps(result.as_dict())


def test_large_advisory_reference_lists_keep_the_finding_and_bound_metadata() -> None:
    references = [f"https://vendor.example.test/advisory/{i:03d}" for i in range(106)]
    record = {**_vulnerability(), "References": references}
    result = {
        "Target": "package-lock.json",
        "Class": "lang-pkgs",
        "Type": "npm",
        "Vulnerabilities": [
            record,
            {
                **record,
                "References": [ref.replace("vendor", "zeta") for ref in references],
            },
        ],
    }
    observations = _parse(_document(results=[result])).observations

    assert len(observations) == 1
    assert observations[0].rule_id == record["VulnerabilityID"]
    assert observations[0].references == (
        record["PrimaryURL"],
        *references[:19],
    )


@pytest.mark.parametrize("field", ["References", "PrimaryURL"])
def test_excessive_raw_vulnerability_references_still_fail_closed(field: str) -> None:
    record = {**_vulnerability(), field: ["https://vendor.example.test"] * 514}
    document = _document(
        results=[
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [record],
            }
        ]
    )

    with pytest.raises(AdapterError) as raised:
        _parse(document)

    assert raised.value.code == "resource_limit"


def test_invalid_purl_falls_back_to_exact_ecosystem_and_package_name() -> None:
    record = _vulnerability(purl="pkg:???bad", package_name="Exact_Package.Name")
    result = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "PyPI",
                    "Target": "requirements.lock",
                    "Vulnerabilities": [record],
                }
            ]
        )
    )
    finding = result.observations[0]
    assert finding.component_identity == "ecosystem:PyPI;name:Exact_Package.Name"
    assert finding.location.path == "requirements.lock"


def test_explicit_purl_version_must_match_installed_version() -> None:
    record = _vulnerability(purl="pkg:deb/debian/openssl@3.0.14-1~deb12u2?arch=amd64")
    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "os-pkgs",
                        "Type": "debian",
                        "Vulnerabilities": [record],
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"


def test_fallback_component_identity_preserves_exact_ecosystem_spelling() -> None:
    record = _vulnerability(purl=None, package_name="Some_Package")
    result = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "Poetry",
                    "Vulnerabilities": [record],
                }
            ]
        )
    )
    assert (
        result.observations[0].component_identity
        == "ecosystem:Poetry;name:Some_Package"
    )


def test_fallback_identity_escapes_delimiters_and_requires_ecosystem() -> None:
    record = _vulnerability(purl=None, package_name="a;name:b")
    result = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm;name:other",
                    "Vulnerabilities": [record],
                }
            ]
        )
    )
    assert (
        result.observations[0].component_identity
        == "ecosystem:npm%3Bname%3Aother;name:a%3Bname%3Ab"
    )

    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "lang-pkgs",
                        "Vulnerabilities": [record],
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"


def test_identity_fields_preserve_legal_leading_and_trailing_spaces() -> None:
    def parse_record(*, package_name: str, installed_version: str, package_path: str):
        return _parse(
            _document(
                results=[
                    {
                        "Class": "lang-pkgs",
                        "Type": "npm",
                        "Target": "manifest.lock",
                        "Vulnerabilities": [
                            {
                                **_vulnerability(
                                    purl=None,
                                    package_name=package_name,
                                    installed_version=installed_version,
                                ),
                                "PkgPath": package_path,
                            }
                        ],
                    }
                ]
            )
        ).observations[0]

    ordinary = parse_record(
        package_name="pkg", installed_version="1.0", package_path="vendor/pkg.lock"
    )
    spaced_name = parse_record(
        package_name=" pkg", installed_version="1.0", package_path="vendor/pkg.lock"
    )
    spaced_version = parse_record(
        package_name="pkg", installed_version=" 1.0", package_path="vendor/pkg.lock"
    )
    spaced_path = parse_record(
        package_name="pkg", installed_version="1.0", package_path=" vendor/pkg.lock"
    )

    assert ordinary.component_identity == "ecosystem:npm;name:pkg"
    assert spaced_name.component_identity == "ecosystem:npm;name:%20pkg"
    assert spaced_version.installed_version == " 1.0"
    assert spaced_path.location.path == " vendor/pkg.lock"
    assert (
        len(
            {
                ordinary.fingerprint,
                spaced_name.fingerprint,
                spaced_version.fingerprint,
                spaced_path.fingerprint,
            }
        )
        == 4
    )


def test_purl_version_and_fallback_ecosystem_keep_exact_spacing() -> None:
    purl_record = _vulnerability(
        purl="pkg:npm/pkg@1.0%20",
        package_name="pkg",
        installed_version="1.0 ",
    )
    purl_result = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Vulnerabilities": [purl_record],
                }
            ]
        )
    ).observations[0]
    assert purl_result.installed_version == "1.0 "
    assert purl_result.component_identity == "purl:pkg:npm/pkg@1.0%20"

    fallback_record = _vulnerability(purl=None, package_name="pkg")
    fallback_result = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": " npm ",
                    "Vulnerabilities": [fallback_record],
                }
            ]
        )
    ).observations[0]
    assert fallback_result.component_identity == "ecosystem:%20npm%20;name:pkg"


def test_duplicate_findings_merge_conservatively_and_independent_of_order() -> None:
    less = _vulnerability(severity="LOW", title="Z title", fixed_version="2.0, 1.9")
    more = _vulnerability(severity="CRITICAL", title="A title", fixed_version="2.1")
    report_a = _document(
        results=[{"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [less, more]}]
    )
    report_b = _document(
        results=[{"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [more, less]}]
    )
    left = _parse(report_a)
    right = _parse(report_b)
    assert len(left.observations) == len(right.observations) == 1
    a = left.observations[0]
    b = right.observations[0]
    assert a.fingerprint == b.fingerprint
    assert a.scanner_severity == b.scanner_severity == "CRITICAL"
    assert a.title == b.title == "A title"
    assert (
        a.fixed_versions
        == b.fixed_versions
        == (
            "1.9",
            "2.0",
            "2.1",
        )
    )
    assert a.evidence_locator == b.evidence_locator == "/Results/0/Vulnerabilities/0"


def test_reordering_independent_findings_preserves_semantic_records() -> None:
    first = _vulnerability(rule_id="CVE-2026-0001", purl=None, package_name="one")
    second = _vulnerability(rule_id="CVE-2026-0002", purl=None, package_name="two")
    forward = _parse(
        _document(
            results=[
                {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [first]},
                {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [second]},
            ]
        )
    )
    reverse = _parse(
        _document(
            results=[
                {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [second]},
                {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [first]},
            ]
        )
    )

    def semantic(result) -> list[tuple[str, str | None, str, str]]:
        return sorted(
            (
                item.fingerprint,
                item.component_identity,
                item.rule_id,
                item.title,
            )
            for item in result.observations
        )

    assert semantic(forward) == semantic(reverse)
    forward_by_rule = {item.rule_id: item for item in forward.observations}
    reverse_by_rule = {item.rule_id: item for item in reverse.observations}
    assert {rule: item.evidence_locator for rule, item in forward_by_rule.items()} != {
        rule: item.evidence_locator for rule, item in reverse_by_rule.items()
    }


def test_fingerprint_excludes_mutable_severity_title_and_fix_metadata() -> None:
    low = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Target": "lock.json",
                    "Vulnerabilities": [
                        _vulnerability(
                            severity="LOW", title="Old title", fixed_version="1.0"
                        )
                    ],
                }
            ]
        )
    ).observations[0]
    critical = _parse(
        _document(
            results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Target": "lock.json",
                    "Vulnerabilities": [
                        _vulnerability(
                            severity="CRITICAL", title="New title", fixed_version="2.0"
                        )
                    ],
                }
            ]
        )
    ).observations[0]
    assert low.fingerprint == critical.fingerprint


def test_misconfiguration_keeps_only_failed_safe_fields_and_lines() -> None:
    result = _parse(
        _document(
            results=[
                {
                    "Target": "deploy/service.yaml",
                    "Class": "config",
                    "Type": "kubernetes",
                    "Misconfigurations": [
                        {
                            "ID": "AVD-KSV-0014",
                            "AVDID": "AVD-KSV-0014",
                            "Status": "FAIL",
                            "Title": "Drop unnecessary capabilities",
                            "Description": "The policy failed.\nReview configuration.",
                            "Message": "MESSAGE_CANARY",
                            "Severity": "MEDIUM",
                            "CauseMetadata": {
                                "Resource": "Deployment/api",
                                "StartLine": 8,
                                "EndLine": 12,
                                "Code": {"Lines": [{"Content": "CODE_CANARY"}]},
                            },
                            "Traces": ["TRACE_CANARY"],
                            "References": ["https://avd.example.test/rule"],
                        },
                        {
                            "ID": "AVD-KSV-0001",
                            "Status": "PASS",
                            "Title": "Passing rule",
                        },
                        {
                            "ID": "AVD-KSV-0002",
                            "Status": "EXCEPTION",
                            "Title": "Excepted rule",
                        },
                    ],
                }
            ]
        )
    )
    assert len(result.observations) == 1
    finding = result.observations[0]
    assert finding.finding_type == "misconfiguration"
    assert finding.rule_id == "AVD-KSV-0014"
    assert finding.location.path == "deploy/service.yaml"
    assert finding.location.resource == "Deployment/api"
    assert (finding.location.start_line, finding.location.end_line) == (8, 12)
    encoded = json.dumps(finding.as_dict())
    assert "MESSAGE_CANARY" not in encoded
    assert "CODE_CANARY" not in encoded
    assert "TRACE_CANARY" not in encoded


def test_unknown_misconfiguration_status_is_not_silently_treated_as_clean() -> None:
    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "config",
                        "Misconfigurations": [
                            {"ID": "AVD-TEST-1", "Status": "MAYBE", "Title": "Unknown"}
                        ],
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"


def test_license_records_drop_full_text_and_keep_package_or_file_identity() -> None:
    result = _parse(
        _document(
            results=[
                {
                    "Target": "requirements.lock",
                    "Class": "license",
                    "Type": "python",
                    "Licenses": [
                        {
                            "Name": "GPL-3.0-only",
                            "PkgName": "Example_Package",
                            "Severity": "MEDIUM",
                            "Text": "LICENSE_TEXT_CANARY",
                            "Link": "https://spdx.example.test/GPL-3.0-only",
                        }
                    ],
                },
                {
                    "Target": "LICENSES/NOTICE.txt",
                    "Class": "license-file",
                    "Type": "text",
                    "Licenses": [
                        {
                            "Name": "Apache-2.0",
                            "FilePath": "LICENSES/NOTICE.txt",
                            "Text": "LICENSE_FILE_TEXT_CANARY",
                        }
                    ],
                },
            ]
        )
    )
    assert {item.finding_type for item in result.observations} == {"license"}
    by_rule = {item.rule_id: item for item in result.observations}
    package = by_rule["GPL-3.0-only"]
    file_record = by_rule["Apache-2.0"]
    assert package.component_identity == "ecosystem:python;name:Example_Package"
    assert package.location.path is None
    assert package.references == ("https://spdx.example.test/GPL-3.0-only",)
    assert package.description is None
    assert file_record.component_identity is None
    assert file_record.location.path == "LICENSES/NOTICE.txt"
    encoded = json.dumps(result.as_dict())
    assert "LICENSE_TEXT_CANARY" not in encoded
    assert "LICENSE_FILE_TEXT_CANARY" not in encoded


def test_package_license_uses_immutable_subject_for_target_location_policy() -> None:
    report = _document(
        results=[
            {
                "Target": "vendor/dependencies.lock",
                "Class": "license",
                "Type": "python",
                "Licenses": [{"Name": "MIT", "PkgName": "pkg"}],
            }
        ]
    )
    image = _parse(report).observations[0]
    repository = _parse(
        report,
        subject_type="repository",
        subject_identity=f"git:sha1:{'b' * 40}",
    ).observations[0]
    assert image.location.path is None
    assert repository.location.path == "vendor/dependencies.lock"
    assert image.fingerprint != repository.fingerprint


def test_license_package_identity_separates_same_name_across_ecosystems() -> None:
    result = _parse(
        _document(
            results=[
                {
                    "Class": "license",
                    "Type": "python",
                    "Licenses": [{"Name": "MIT", "PkgName": "pkg"}],
                },
                {
                    "Class": "license",
                    "Type": "golang",
                    "Licenses": [{"Name": "MIT", "PkgName": "pkg"}],
                },
            ]
        )
    )

    by_component = {item.component_identity: item for item in result.observations}
    python_license = by_component["ecosystem:python;name:pkg"]
    go_license = by_component["ecosystem:golang;name:pkg"]
    assert python_license.installed_version is None
    assert go_license.installed_version is None
    assert python_license.fingerprint != go_license.fingerprint


def test_package_license_without_ecosystem_requires_real_file_path_fallback() -> None:
    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "license",
                        "Licenses": [{"Name": "MIT", "PkgName": "pkg"}],
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"

    first = _parse(
        _document(
            results=[
                {
                    "Class": "license",
                    "Target": "registry.example.test/app:mutable-a",
                    "Licenses": [
                        {
                            "Name": "MIT",
                            "PkgName": "pkg",
                            "FilePath": "/usr/share/licenses/pkg/LICENSE",
                        }
                    ],
                }
            ]
        )
    ).observations[0]
    second = _parse(
        _document(
            results=[
                {
                    "Class": "license",
                    "Target": "registry.example.test/app:mutable-b",
                    "Licenses": [
                        {
                            "Name": "MIT",
                            "PkgName": "pkg",
                            "FilePath": "/usr/share/licenses/pkg/LICENSE",
                        }
                    ],
                }
            ]
        )
    ).observations[0]
    assert first.component_identity is None
    assert first.installed_version is None
    assert first.location.path == "/usr/share/licenses/pkg/LICENSE"
    assert first.fingerprint == second.fingerprint


def test_license_record_without_package_or_file_identity_is_rejected() -> None:
    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "license",
                        "Licenses": [{"Name": "MIT"}],
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"


def test_missing_results_is_empty_but_never_claims_clean_coverage() -> None:
    result = _parse({"SchemaVersion": 2, "Trivy": {"Version": _VERSION}})
    assert result.observations == ()
    assert result.capabilities.observed_types == ()
    assert result.capabilities.authoritative_types == ()
    assert result.diagnostics == ("coverage_unproven", "results_missing")


def test_missing_scanner_version_uses_server_context_and_fixed_diagnostic() -> None:
    result = _parse({"SchemaVersion": 2})
    assert result.scanner_version == _VERSION
    assert result.diagnostics == (
        "coverage_unproven",
        "results_missing",
        "scanner_version_missing",
    )


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (b'{"SchemaVersion":3,"Results":[]}', "unsupported_version"),
        (b'{"SchemaVersion":true,"Results":[]}', "malformed_report"),
        (b'{"SchemaVersion":2,"Results":null}', "malformed_report"),
        (b'{"SchemaVersion":2,"Results":[],"SchemaVersion":2}', "malformed_report"),
        (b'{"SchemaVersion":2,"Results":[],"x":NaN}', "malformed_report"),
        (b'{"SchemaVersion":2,"Results":[', "malformed_report"),
        (b'{"SchemaVersion":2,"Results":[],"x":1e9999}', "malformed_report"),
    ],
)
def test_strict_json_and_schema_errors_are_stable(payload: bytes, code: str) -> None:
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == code
    assert payload.decode("utf-8", errors="ignore") not in str(raised.value)


def test_secret_collection_is_rejected_without_echoing_secret_text() -> None:
    payload = _encode(
        _document(
            results=[
                {
                    "Class": "secret",
                    "Secrets": [{"RuleID": "generic", "Match": "DUMMY_SECRET_CANARY"}],
                }
            ]
        )
    )
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "unsafe_content"
    assert "DUMMY_SECRET_CANARY" not in str(raised.value)


def test_secret_collection_cannot_be_hidden_by_duplicate_keys() -> None:
    payload = (
        b'{"SchemaVersion":2,"Trivy":{"Version":"0.58.2"},"Results":[],'
        b'"Secrets":[{"Match":"DUMMY_DUPLICATE_SECRET"}],"Secrets":[]}'
    )
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "malformed_report"
    assert "DUMMY_DUPLICATE_SECRET" not in str(raised.value)


def test_present_null_known_collection_is_rejected() -> None:
    with pytest.raises(AdapterError) as raised:
        _parse(
            _document(
                results=[
                    {
                        "Class": "lang-pkgs",
                        "Type": "python",
                        "Vulnerabilities": None,
                    }
                ]
            )
        )
    assert raised.value.code == "malformed_report"


@pytest.mark.parametrize("depth", [65, 70])
def test_nesting_limit_fails_before_json_materialization(depth: int) -> None:
    payload = (
        b'{"SchemaVersion":2,"Results":' + (b"[" * depth) + b"0" + (b"]" * depth) + b"}"
    )
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "resource_limit"


def test_structural_limit_fails_before_materializing_large_collections() -> None:
    values = b",".join([b"0"] * (MAX_JSON_STRUCTURAL_ENTRIES + 1))
    payload = b'{"SchemaVersion":2,"Results":[],"unused":[' + values + b"]}"
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "resource_limit"


def test_image_report_with_thousands_of_findings_is_accepted() -> None:
    # A real image scan can list several thousand vulnerabilities; the old
    # structural fence refused anything past roughly 1,500.
    vulnerabilities = []
    for index in range(5_000):
        vulnerability = _vulnerability(
            rule_id=f"CVE-2026-{index:05d}",
            package_name=f"pkg{index % 700}",
            purl=f"pkg:deb/debian/pkg{index % 700}@1.{index % 40}.0?distro=debian-12",
            installed_version=f"1.{index % 40}.0",
            fixed_version=f"1.{index % 40}.1",
        )
        vulnerability["References"] = [
            f"https://vendor.example.test/advisory/{index}/{item}" for item in range(8)
        ]
        vulnerability["CVSS"] = {
            "nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        }
        vulnerabilities.append(vulnerability)
    document = _document(
        results=[
            {
                "Target": "registry.example.test/team/api:release-tag",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": vulnerabilities,
            }
        ]
    )

    result = _parse(document)

    assert len(result.observations) == 5_000


def test_overlong_json_integer_becomes_a_safe_malformed_report() -> None:
    payload = b'{"SchemaVersion":2,"Results":[],"unused":' + (b"9" * 5_000) + b"}"
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "malformed_report"
    assert "999999" not in str(raised.value)


def test_report_digest_is_verified_and_stream_cursor_is_restored() -> None:
    payload = _encode(_document(results=[]))
    stream = io.BytesIO(payload)
    stream.seek(3)
    result = _ADAPTER.parse(stream, _context(payload))
    assert result.observations == ()
    assert stream.tell() == 3

    wrong_context = _context(payload[:-1] + b" ")
    with pytest.raises(AdapterError) as raised:
        _ADAPTER.parse(io.BytesIO(payload), wrong_context)
    assert raised.value.code == "malformed_report"


def test_report_size_limit_is_not_silently_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("repocheck_api.adapters.trivy._MAX_REPORT_BYTES", 8)
    payload = b'{"x":123}'
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "resource_limit"


def test_scanner_version_mismatch_fails_closed() -> None:
    payload = _encode(_document(results=[], version="0.58.1"))
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload, context=_context(payload, scanner_version="0.58.2"))
    assert raised.value.code == "malformed_report"


def test_invalid_content_never_appears_in_error_message() -> None:
    payload = b"PRIVATE_REPORT_CANARY"
    with pytest.raises(AdapterError) as raised:
        _parse_raw(payload)
    assert raised.value.code == "malformed_report"
    assert "PRIVATE_REPORT_CANARY" not in str(raised.value)


def test_stream_failure_is_mapped_to_fixed_internal_error() -> None:
    class BrokenStream(io.BytesIO):
        def read(self, _size: int | None = -1) -> bytes:
            raise OSError("STREAM_FAILURE_CANARY")

    stream = BrokenStream(b"report")
    context = _context(b"report")
    with pytest.raises(AdapterError) as raised:
        _ADAPTER.parse(stream, context)
    assert raised.value.code == "internal_adapter_error"
    assert "STREAM_FAILURE_CANARY" not in str(raised.value)


def test_worker_parses_the_verified_report_once(monkeypatch) -> None:
    payload = _encode(_document(results=[]))
    real_loads = json.loads
    parses = []

    def counting_loads(value, *args, **kwargs):
        text = value.decode() if isinstance(value, bytes) else value
        if text == payload.decode():
            parses.append(1)
        return real_loads(value, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counting_loads)

    result = _parse_raw(payload)

    assert result.observations == ()
    assert len(parses) == 1


def test_evidence_fence_still_runs_on_the_reused_parse() -> None:
    document = _document(
        results=[{"Target": "app", "Class": "secret", "Secrets": [{"x": 1}]}]
    )
    with pytest.raises(AdapterError) as raised:
        _parse(document)
    assert raised.value.code == "unsafe_content"
