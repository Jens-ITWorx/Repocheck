"""Pure, immutable contracts for trusted Trivy scan provenance.

The types in this module describe accepted server-side bindings. They do not
execute a scanner or independently verify the trusted integration's claims.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from repocheck_api.evidence import MAX_EVIDENCE_BYTES
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_DEPTH as MAX_REPORT_DEPTH,
)
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_STRUCTURAL_ENTRIES,
    ParsedJson,
    preflight_json,
)

FindingType = Literal["vulnerability", "secret", "misconfiguration", "license"]
SubjectType = Literal[
    "repository",
    "image",
    "artifact",
    "filesystem",
    "sbom",
    "runtime_image",
    "assessment_source",
]
TrivyAnalyzer = Literal[
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "secret_image_layer",
    "secret_image_config",
    "license_package",
    "license_file",
]
AnalyzerStatus = Literal["complete", "partial", "disabled", "failed", "unknown"]
RunOutcome = Literal["succeeded", "partial", "failed"]
CoverageStatus = Literal[
    "unproven",
    "disabled",
    "partial",
    "failed",
    "complete_candidate",
]
CoverageReason = Literal[
    "results_missing",
    "results_empty",
    "result_class_unrecognized",
    "scope_filtered",
    "external_config_restrictive",
    "required_analyzer_disabled",
    "analyzer_disabled",
    "analyzer_partial",
    "analyzer_failed",
    "analyzer_outcome_unknown",
    "scan_failed",
    "scan_partial",
    "unsupported_target_type",
    "target_type_disabled",
]
TrivyResultClass = Literal[
    "os-pkgs",
    "lang-pkgs",
    "config",
    "secret",
    "license",
    "license-file",
]
Severity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

_FINDING_TYPES: tuple[FindingType, ...] = (
    "vulnerability",
    "secret",
    "misconfiguration",
    "license",
)
_SUBJECT_TYPES: tuple[str, ...] = (
    "runtime_image",
    "assessment_source",
    "repository",
    "image",
    "artifact",
    "filesystem",
    "sbom",
)
_ANALYZERS: tuple[TrivyAnalyzer, ...] = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "secret_image_layer",
    "secret_image_config",
    "license_package",
    "license_file",
)
_ANALYZER_STATUSES: tuple[str, ...] = (
    "complete",
    "partial",
    "disabled",
    "failed",
    "unknown",
)
_RESULT_CLASSES: tuple[TrivyResultClass, ...] = (
    "os-pkgs",
    "lang-pkgs",
    "config",
    "secret",
    "license",
    "license-file",
)
_SEVERITIES: tuple[Severity, ...] = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256_SUBJECT = re.compile(r"sha256:([0-9a-f]{64})\Z")
_GIT_SUBJECT = re.compile(r"git:sha(1|256):([0-9a-f]+)\Z")
_RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)


class ScanProvenanceError(ValueError):
    """A fixed-message failure that never incorporates untrusted field data."""

    code = "SCAN_PROVENANCE_INVALID"
    message = "Scan provenance is invalid."

    def __init__(self) -> None:
        super().__init__(self.message)


class _DuplicateJSONKey(ValueError):
    pass


class _FrozenModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        populate_by_name=True,
        strict=True,
    )


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except TypeError, ValueError, UnicodeEncodeError:
        raise ScanProvenanceError from None


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _model_dict(model: BaseModel) -> dict[str, object]:
    value = model.model_dump(mode="json", by_alias=True, exclude_none=False)
    if type(value) is not dict:
        raise ScanProvenanceError
    return value


def _canonical_uuid(value: object) -> str:
    if type(value) is not str:
        raise ValueError("invalid identifier")
    try:
        parsed = UUID(value)
    except ValueError, AttributeError:
        raise ValueError("invalid identifier") from None
    if str(parsed) != value:
        raise ValueError("invalid identifier")
    return value


def _sha256(value: object, *, prefixed: bool = False) -> str:
    if type(value) is not str:
        raise ValueError("invalid digest")
    checked = value.removeprefix("sha256:") if prefixed else value
    if _SHA256.fullmatch(checked) is None:
        raise ValueError("invalid digest")
    return f"sha256:{checked}" if prefixed else checked


def _printable(value: object, maximum: int) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > maximum
        or not value.isprintable()
    ):
        raise ValueError("invalid text")
    return value


def _canonical_values(
    value: object,
    *,
    allowed: tuple[str, ...] | None = None,
    maximum_items: int = 64,
    maximum_text: int = 512,
    paths: bool = False,
) -> tuple[str, ...]:
    items = _sequence(value, maximum_items)
    checked: list[str] = []
    for item in items:
        text = _printable(item, maximum_text)
        if allowed is not None and text not in allowed:
            raise ValueError("invalid enum value")
        if paths:
            if (
                text.startswith("/")
                or "\\" in text
                or any(part in {"", ".", ".."} for part in text.split("/"))
            ):
                raise ValueError("invalid path pattern")
        checked.append(text)
    if len(set(checked)) != len(checked):
        raise ValueError("duplicate collection value")
    return tuple(sorted(checked))


def _sequence(value: object, maximum_items: int) -> tuple[object, ...]:
    if type(value) not in (list, tuple):
        raise ValueError("invalid collection")
    items = cast(Sequence[object], value)
    if len(items) > maximum_items:
        raise ValueError("invalid collection")
    return tuple(items)


def _timestamp(value: object) -> datetime:
    if type(value) is datetime:
        parsed = value
    elif type(value) is str and _RFC3339.fullmatch(value) is not None:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("invalid timestamp") from None
    else:
        raise ValueError("invalid timestamp")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("invalid timestamp")
    try:
        return parsed.astimezone(UTC)
    except OverflowError, ValueError:
        raise ValueError("invalid timestamp") from None


class FilterSetV1(_FrozenModel):
    include_paths: tuple[StrictStr, ...] = Field(default=(), alias="includePaths")
    exclude_paths: tuple[StrictStr, ...] = Field(default=(), alias="excludePaths")
    excluded_rule_ids: tuple[StrictStr, ...] = Field(
        default=(), alias="excludedRuleIds"
    )
    excluded_package_ids: tuple[StrictStr, ...] = Field(
        default=(), alias="excludedPackageIds"
    )
    severity_allowlist: tuple[StrictStr, ...] | None = Field(
        default=None, alias="severityAllowlist"
    )
    ignore_unfixed: StrictBool = Field(default=False, alias="ignoreUnfixed")
    ignore_policy_digest: StrictStr | None = Field(
        default=None, alias="ignorePolicyDigest"
    )

    @field_validator("include_paths", "exclude_paths", mode="before")
    @classmethod
    def validate_paths(cls, value: object) -> tuple[str, ...]:
        return _canonical_values(
            value, maximum_items=4096, maximum_text=1024, paths=True
        )

    @field_validator("excluded_rule_ids", mode="before")
    @classmethod
    def validate_rule_ids(cls, value: object) -> tuple[str, ...]:
        return _canonical_values(value, maximum_items=4096, maximum_text=256)

    @field_validator("excluded_package_ids", mode="before")
    @classmethod
    def validate_package_ids(cls, value: object) -> tuple[str, ...]:
        return _canonical_values(value, maximum_items=4096, maximum_text=512)

    @field_validator("severity_allowlist", mode="before")
    @classmethod
    def validate_severities(cls, value: object) -> tuple[str, ...] | None:
        if value is None:
            return None
        return _canonical_values(
            value, allowed=_SEVERITIES, maximum_items=5, maximum_text=16
        )

    @field_validator("ignore_policy_digest")
    @classmethod
    def validate_ignore_policy_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _sha256(value, prefixed=True)

    @property
    def has_restrictions(self) -> bool:
        return bool(
            self.include_paths
            or self.exclude_paths
            or self.excluded_rule_ids
            or self.excluded_package_ids
            or self.severity_allowlist is not None
            or self.ignore_unfixed
            or self.ignore_policy_digest is not None
        )


class ScanProfileV1(_FrozenModel):
    schema_version: Literal["trivy-scan-profile-v1"] = Field(alias="schemaVersion")
    scanner_kind: Literal["trivy"] = Field(alias="scannerKind")
    scanner_version: StrictStr = Field(
        alias="scannerVersion", min_length=1, max_length=128
    )
    scanner_artifact_digest: StrictStr = Field(alias="scannerArtifactDigest")
    adapter_id: Literal["trivy-json"] = Field(alias="adapterId")
    adapter_version: Literal["1"] = Field(alias="adapterVersion")
    normalizer_version: Literal["scan-normalization-v1"] = Field(
        alias="normalizerVersion"
    )
    report_format: Literal["trivy-json"] = Field(alias="reportFormat")
    report_schema: Literal[2] = Field(alias="reportSchema")
    subject_type: SubjectType = Field(alias="subjectType")
    scope_mode: Literal["whole_subject", "filtered"] = Field(alias="scopeMode")
    enabled_analyzers: tuple[TrivyAnalyzer, ...] = Field(alias="enabledAnalyzers")
    filters: FilterSetV1
    external_config_digest: StrictStr | None = Field(
        default=None, alias="externalConfigDigest"
    )
    external_config_mode: Literal["default_full", "restrictive"] = Field(
        alias="externalConfigMode"
    )

    @field_validator("scanner_version")
    @classmethod
    def validate_scanner_version(cls, value: str) -> str:
        return _printable(value, 128)

    @field_validator("scanner_artifact_digest")
    @classmethod
    def validate_scanner_artifact_digest(cls, value: str) -> str:
        return _sha256(value, prefixed=True)

    @field_validator("enabled_analyzers", mode="before")
    @classmethod
    def validate_enabled_analyzers(cls, value: object) -> tuple[str, ...]:
        return _canonical_values(
            value, allowed=_ANALYZERS, maximum_items=8, maximum_text=64
        )

    @field_validator("external_config_digest")
    @classmethod
    def validate_external_config_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _sha256(value, prefixed=True)


class AnalyzerResultV1(_FrozenModel):
    analyzer: TrivyAnalyzer
    outcome: AnalyzerStatus


class IssuedScanRunV1(_FrozenModel):
    schema_version: Literal["issued-scan-run-v1"] = Field(alias="schemaVersion")
    organization_id: StrictStr = Field(alias="organizationId")
    run_id: StrictStr = Field(alias="runId")
    profile: ScanProfileV1
    profile_digest: StrictStr = Field(alias="profileDigest")
    receipt_producer_id: StrictStr = Field(alias="receiptProducerId")
    repository_id: StrictStr | None = Field(default=None, alias="repositoryId")
    revision_id: StrictStr | None = Field(default=None, alias="revisionId")
    branch_id: StrictStr | None = Field(default=None, alias="branchId")
    branch_generation: StrictInt | None = Field(default=None, alias="branchGeneration")
    assessment_sequence: Annotated[StrictInt, Field(ge=1)] = Field(
        alias="assessmentSequence"
    )
    subject_type: SubjectType = Field(alias="subjectType")
    subject_identity: StrictStr = Field(alias="subjectIdentity")
    issued_at: datetime = Field(alias="issuedAt")
    expires_at: datetime = Field(alias="expiresAt")

    @field_validator("organization_id", "run_id", "receipt_producer_id", mode="before")
    @classmethod
    def validate_required_uuids(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("repository_id", "revision_id", "branch_id", mode="before")
    @classmethod
    def validate_optional_uuids(cls, value: object) -> str | None:
        return None if value is None else _canonical_uuid(value)

    @field_validator("profile_digest")
    @classmethod
    def validate_profile_digest(cls, value: str) -> str:
        return _sha256(value)

    @field_validator("subject_identity")
    @classmethod
    def validate_subject_identity(cls, value: str) -> str:
        return _subject_identity(value)

    @field_validator("issued_at", "expires_at", mode="before")
    @classmethod
    def validate_timestamps(cls, value: object) -> datetime:
        return _timestamp(value)

    @model_validator(mode="after")
    def validate_binding(self) -> IssuedScanRunV1:
        lineage = (self.repository_id, self.revision_id, self.branch_id)
        present = tuple(value is not None for value in lineage)
        if any(present) and not all(present):
            raise ValueError("incomplete source lineage")
        if self.subject_type == "repository" and not all(present):
            raise ValueError("repository run requires verified lineage")
        if all(present):
            if self.branch_generation is None or self.branch_generation < 1:
                raise ValueError("invalid branch generation")
        elif self.branch_generation is not None:
            raise ValueError("branch generation requires verified lineage")
        if self.subject_type != self.profile.subject_type:
            raise ValueError("profile target mismatch")
        _validate_subject_identity_for_type(self.subject_type, self.subject_identity)
        if all(present) != (self.subject_type in {"repository", "filesystem"}):
            raise ValueError("source lineage must match subject type")
        if self.profile_digest != scan_profile_digest(self.profile):
            raise ValueError("profile digest mismatch")
        if self.expires_at <= self.issued_at:
            raise ValueError("invalid run time order")
        return self


class TrustedRunReceiptV1(_FrozenModel):
    schema_version: Literal["trusted-run-receipt-v1"] = Field(alias="schemaVersion")
    receipt_id: StrictStr = Field(alias="receiptId")
    organization_id: StrictStr = Field(alias="organizationId")
    run_id: StrictStr = Field(alias="runId")
    producer_id: StrictStr = Field(alias="producerId")
    profile_digest: StrictStr = Field(alias="profileDigest")
    subject_type: SubjectType = Field(alias="subjectType")
    subject_identity: StrictStr = Field(alias="subjectIdentity")
    report_sha256: StrictStr = Field(alias="reportSha256")
    report_size_bytes: Annotated[StrictInt, Field(ge=1, le=MAX_EVIDENCE_BYTES)] = Field(
        alias="reportSizeBytes"
    )
    started_at: datetime = Field(alias="startedAt")
    completed_at: datetime = Field(alias="completedAt")
    outcome: RunOutcome
    analyzer_outcomes: tuple[AnalyzerResultV1, ...] = Field(alias="analyzerOutcomes")

    @field_validator(
        "receipt_id", "organization_id", "run_id", "producer_id", mode="before"
    )
    @classmethod
    def validate_uuids(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("profile_digest", "report_sha256")
    @classmethod
    def validate_hex_digests(cls, value: str) -> str:
        return _sha256(value)

    @field_validator("subject_identity")
    @classmethod
    def validate_receipt_subject_identity(cls, value: str) -> str:
        return _subject_identity(value)

    @field_validator("started_at", "completed_at", mode="before")
    @classmethod
    def validate_receipt_timestamps(cls, value: object) -> datetime:
        return _timestamp(value)

    @field_validator("analyzer_outcomes", mode="before")
    @classmethod
    def validate_analyzer_outcomes(cls, value: object) -> tuple[object, ...]:
        items = _sequence(value, len(_ANALYZERS))
        analyzers: list[str] = []
        checked: list[AnalyzerResultV1] = []
        for item in items:
            result = (
                item
                if type(item) is AnalyzerResultV1
                else AnalyzerResultV1.model_validate(item)
            )
            if result.analyzer in analyzers:
                raise ValueError("duplicate analyzer outcome")
            analyzers.append(result.analyzer)
            checked.append(result)
        return tuple(sorted(checked, key=lambda item: item.analyzer))

    @model_validator(mode="after")
    def validate_time_order(self) -> TrustedRunReceiptV1:
        if self.completed_at < self.started_at:
            raise ValueError("invalid receipt time order")
        _validate_subject_identity_for_type(self.subject_type, self.subject_identity)
        return self


class ResultClassCountV1(_FrozenModel):
    result_class: TrivyResultClass = Field(alias="resultClass")
    count: Annotated[StrictInt, Field(ge=1, le=MAX_JSON_STRUCTURAL_ENTRIES)]


class TrivyReportShapeV1(_FrozenModel):
    original_sha256: StrictStr = Field(alias="originalSha256")
    original_size_bytes: Annotated[StrictInt, Field(ge=1, le=MAX_EVIDENCE_BYTES)] = (
        Field(alias="originalSizeBytes")
    )
    schema_version: Literal[2] = Field(alias="schemaVersion")
    results_present: StrictBool = Field(alias="resultsPresent")
    results_count: Annotated[StrictInt, Field(ge=0, le=MAX_JSON_STRUCTURAL_ENTRIES)] = (
        Field(alias="resultsCount")
    )
    class_counts: tuple[ResultClassCountV1, ...] = Field(alias="classCounts")
    unknown_or_missing_class_count: Annotated[
        StrictInt, Field(ge=0, le=MAX_JSON_STRUCTURAL_ENTRIES)
    ] = Field(alias="unknownOrMissingClassCount")

    @field_validator("original_sha256")
    @classmethod
    def validate_original_sha256(cls, value: str) -> str:
        return _sha256(value)

    @field_validator("class_counts", mode="before")
    @classmethod
    def validate_class_counts(cls, value: object) -> tuple[object, ...]:
        items = _sequence(value, len(_RESULT_CLASSES))
        entries: list[ResultClassCountV1] = []
        seen: set[str] = set()
        for item in items:
            entry = (
                item
                if type(item) is ResultClassCountV1
                else ResultClassCountV1.model_validate(item)
            )
            if entry.result_class in seen:
                raise ValueError("duplicate result class")
            seen.add(entry.result_class)
            entries.append(entry)
        return tuple(sorted(entries, key=lambda item: item.result_class))

    @model_validator(mode="after")
    def validate_shape_counts(self) -> TrivyReportShapeV1:
        recognized_count = sum(item.count for item in self.class_counts)
        if recognized_count + self.unknown_or_missing_class_count != self.results_count:
            raise ValueError("result class count mismatch")
        if not self.results_present and self.results_count != 0:
            raise ValueError("missing results cannot have entries")
        return self


class TypeCoverageV1(_FrozenModel):
    finding_type: FindingType = Field(alias="findingType")
    status: CoverageStatus
    reasons: tuple[CoverageReason, ...] = ()
    required_analyzers: tuple[TrivyAnalyzer, ...] = Field(
        default=(), alias="requiredAnalyzers"
    )

    @field_validator("reasons", mode="before")
    @classmethod
    def validate_reasons(cls, value: object) -> tuple[str, ...]:
        allowed = (
            "results_missing",
            "results_empty",
            "result_class_unrecognized",
            "scope_filtered",
            "external_config_restrictive",
            "required_analyzer_disabled",
            "analyzer_disabled",
            "analyzer_partial",
            "analyzer_failed",
            "analyzer_outcome_unknown",
            "scan_failed",
            "scan_partial",
            "unsupported_target_type",
            "target_type_disabled",
        )
        return _canonical_values(
            value, allowed=allowed, maximum_items=14, maximum_text=64
        )

    @field_validator("required_analyzers", mode="before")
    @classmethod
    def validate_required_analyzers(cls, value: object) -> tuple[str, ...]:
        return _canonical_values(
            value, allowed=_ANALYZERS, maximum_items=8, maximum_text=64
        )


class CoverageProofV1(_FrozenModel):
    schema_version: Literal["scan-coverage-proof-v1"] = Field(alias="schemaVersion")
    organization_id: StrictStr = Field(alias="organizationId")
    run_id: StrictStr = Field(alias="runId")
    receipt_id: StrictStr = Field(alias="receiptId")
    receipt_producer_id: StrictStr = Field(alias="receiptProducerId")
    profile_digest: StrictStr = Field(alias="profileDigest")
    receipt_digest: StrictStr = Field(alias="receiptDigest")
    report_sha256: StrictStr = Field(alias="reportSha256")
    report_size_bytes: Annotated[StrictInt, Field(ge=1, le=MAX_EVIDENCE_BYTES)] = Field(
        alias="reportSizeBytes"
    )
    report_shape_digest: StrictStr = Field(alias="reportShapeDigest")
    subject_type: SubjectType = Field(alias="subjectType")
    subject_identity: StrictStr = Field(alias="subjectIdentity")
    repository_id: StrictStr | None = Field(default=None, alias="repositoryId")
    revision_id: StrictStr | None = Field(default=None, alias="revisionId")
    branch_id: StrictStr | None = Field(default=None, alias="branchId")
    branch_generation: StrictInt | None = Field(default=None, alias="branchGeneration")
    assessment_sequence: Annotated[StrictInt, Field(ge=1)] = Field(
        alias="assessmentSequence"
    )
    coverage: tuple[TypeCoverageV1, ...]
    proof_digest: StrictStr = Field(alias="proofDigest")

    @field_validator(
        "organization_id", "run_id", "receipt_id", "receipt_producer_id", mode="before"
    )
    @classmethod
    def validate_proof_uuids(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator(
        "profile_digest",
        "receipt_digest",
        "report_sha256",
        "report_shape_digest",
        "proof_digest",
    )
    @classmethod
    def validate_proof_digests(cls, value: str) -> str:
        return _sha256(value)

    @field_validator("repository_id", "revision_id", "branch_id", mode="before")
    @classmethod
    def validate_optional_proof_uuids(cls, value: object) -> str | None:
        return None if value is None else _canonical_uuid(value)

    @field_validator("subject_identity")
    @classmethod
    def validate_proof_subject_identity(cls, value: str) -> str:
        return _subject_identity(value)

    @field_validator("coverage", mode="before")
    @classmethod
    def validate_coverage(cls, value: object) -> tuple[object, ...]:
        items = _sequence(value, len(_FINDING_TYPES))
        if len(items) != len(_FINDING_TYPES):
            raise ValueError("invalid finding coverage")
        entries: list[TypeCoverageV1] = []
        for item in items:
            entry = (
                item
                if type(item) is TypeCoverageV1
                else TypeCoverageV1.model_validate(item)
            )
            entries.append(entry)
        if len({item.finding_type for item in entries}) != len(_FINDING_TYPES):
            raise ValueError("duplicate finding coverage")
        return tuple(sorted(entries, key=lambda item: item.finding_type))

    @model_validator(mode="after")
    def validate_subject_lineage(self) -> CoverageProofV1:
        _validate_subject_identity_for_type(self.subject_type, self.subject_identity)
        lineage = (self.repository_id, self.revision_id, self.branch_id)
        present = tuple(value is not None for value in lineage)
        if any(present) and not all(present):
            raise ValueError("incomplete proof lineage")
        source_target = self.subject_type in {"repository", "filesystem"}
        if all(present) != source_target:
            raise ValueError("proof lineage must match subject type")
        if source_target != (self.branch_generation is not None):
            raise ValueError("proof branch generation must match lineage")
        return self


def _subject_identity(value: object) -> str:
    if type(value) is not str:
        raise ValueError("invalid subject identity")
    digest_match = _SHA256_SUBJECT.fullmatch(value)
    if digest_match is not None:
        return value
    git_match = _GIT_SUBJECT.fullmatch(value)
    if git_match is None:
        raise ValueError("invalid subject identity")
    algorithm, digest = git_match.groups()
    expected_size = 40 if algorithm == "1" else 64
    if len(digest) != expected_size or re.fullmatch(r"[0-9a-f]+", digest) is None:
        raise ValueError("invalid subject identity")
    return value


def _validate_subject_identity_for_type(subject_type: str, identity: str) -> None:
    is_git_identity = _GIT_SUBJECT.fullmatch(identity) is not None
    if (subject_type in {"repository", "filesystem"}) != is_git_identity:
        raise ValueError("subject identity does not match subject type")


def _validated_model[ModelT: BaseModel](
    model: object, model_type: type[ModelT]
) -> ModelT:
    if type(model) is not model_type:
        raise ScanProvenanceError
    try:
        return model_type.model_validate(model.model_dump(mode="python", by_alias=True))
    except AttributeError, TypeError, ValueError:
        raise ScanProvenanceError from None


def scan_profile_digest(profile: ScanProfileV1) -> str:
    checked = _validated_model(profile, ScanProfileV1)
    return _digest(_canonical_json(_model_dict(checked)))


def receipt_digest(receipt: TrustedRunReceiptV1) -> str:
    checked = _validated_model(receipt, TrustedRunReceiptV1)
    value = _model_dict(checked)
    value.pop("receiptId", None)
    return _digest(_canonical_json(value))


def _check_report_complexity(root: object) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    entries = 0
    while stack:
        value, depth = stack.pop()
        entries += 1
        if entries > MAX_JSON_STRUCTURAL_ENTRIES or depth > MAX_REPORT_DEPTH:
            raise ScanProvenanceError
        if type(value) is dict:
            for key, nested in value.items():
                if type(key) is not str:
                    raise ScanProvenanceError
                entries += 1
                if entries > MAX_JSON_STRUCTURAL_ENTRIES:
                    raise ScanProvenanceError
                stack.append((nested, depth + 1))
        elif type(value) is list:
            stack.extend((nested, depth + 1) for nested in value)
        elif type(value) is float and not math.isfinite(value):
            raise ScanProvenanceError
        elif value is None or type(value) in (str, int, float, bool):
            continue
        else:
            raise ScanProvenanceError


def _preflight_report_bytes(payload: bytes) -> None:
    if preflight_json(payload) != "ok":
        raise ScanProvenanceError


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJSONKey
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> object:
    raise ValueError("non-JSON numeric constant")


def _finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def parse_bounded_trivy_report(
    payload: bytes, *, parsed: ParsedJson | None = None
) -> dict[str, object]:
    """Parse original Trivy bytes with strict structural bounds.

    The returned document is transient input for shape capture before secret
    projection. Callers must not persist or log it. ``parsed`` lets the same
    admission reuse its single strict parse of exactly ``payload``.
    """

    try:
        if type(payload) is not bytes or not 1 <= len(payload) <= MAX_EVIDENCE_BYTES:
            raise ScanProvenanceError
        if payload.startswith(
            (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")
        ):
            raise ScanProvenanceError
        value = None if parsed is None else parsed.document_for(payload)
        if value is None:
            _preflight_report_bytes(payload)
            text = payload.decode("utf-8-sig", errors="strict")
            value = json.loads(
                text,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
                parse_float=_finite_json_float,
            )
        if type(value) is not dict:
            raise ScanProvenanceError
        schema_version = value.get("SchemaVersion")
        if type(schema_version) is not int or schema_version != 2:
            raise ScanProvenanceError
        if "Results" in value and type(value["Results"]) is not list:
            raise ScanProvenanceError
        return value
    except ScanProvenanceError:
        raise
    except UnicodeDecodeError, ValueError, RecursionError, OverflowError:
        raise ScanProvenanceError from None


def capture_trivy_report_shape(
    validated_report: object,
    original_sha256: str,
    original_size_bytes: int,
) -> TrivyReportShapeV1:
    """Capture safe structural facts from an already parsed bounded report."""

    try:
        checked_sha = _sha256(original_sha256)
        if (
            type(original_size_bytes) is not int
            or not 1 <= original_size_bytes <= MAX_EVIDENCE_BYTES
        ):
            raise ScanProvenanceError
        _check_report_complexity(validated_report)
        if (
            type(validated_report) is not dict
            or validated_report.get("SchemaVersion") != 2
        ):
            raise ScanProvenanceError
        if type(validated_report.get("SchemaVersion")) is not int:
            raise ScanProvenanceError
        results_present = "Results" in validated_report
        if not results_present:
            results: list[object] = []
        else:
            raw_results = validated_report["Results"]
            if type(raw_results) is not list:
                raise ScanProvenanceError
            results = raw_results
        counts: dict[TrivyResultClass, int] = {}
        unknown_count = 0
        for result in results:
            if type(result) is not dict:
                unknown_count += 1
                continue
            result_class = result.get("Class")
            if type(result_class) is str and result_class in _RESULT_CLASSES:
                checked_class = cast(TrivyResultClass, result_class)
                counts[checked_class] = counts.get(checked_class, 0) + 1
            else:
                unknown_count += 1
        class_counts = tuple(
            ResultClassCountV1(resultClass=result_class, count=count)
            for result_class, count in sorted(counts.items())
        )
        return TrivyReportShapeV1(
            originalSha256=checked_sha,
            originalSizeBytes=original_size_bytes,
            schemaVersion=2,
            resultsPresent=results_present,
            resultsCount=len(results),
            classCounts=class_counts,
            unknownOrMissingClassCount=unknown_count,
        )
    except ScanProvenanceError:
        raise
    except TypeError, ValueError, OverflowError:
        raise ScanProvenanceError from None


_REQUIRED_ANALYZERS: dict[
    SubjectType, dict[FindingType, tuple[TrivyAnalyzer, ...] | None]
] = {
    "repository": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        "misconfiguration": ("misconfiguration_config",),
        "secret": ("secret_filesystem",),
        "license": ("license_package", "license_file"),
    },
    "filesystem": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        "misconfiguration": ("misconfiguration_config",),
        "secret": ("secret_filesystem",),
        "license": ("license_package", "license_file"),
    },
    "assessment_source": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        "misconfiguration": ("misconfiguration_config",),
        "secret": ("secret_filesystem",),
        "license": ("license_package", "license_file"),
    },
    "runtime_image": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        "misconfiguration": None,
        "secret": ("secret_image_layer", "secret_image_config"),
        "license": ("license_package", "license_file"),
    },
    "image": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        # Complete image configuration scanning needs a separately reviewed Trivy mapping.
        "misconfiguration": None,
        "secret": ("secret_image_layer", "secret_image_config"),
        "license": ("license_package", "license_file"),
    },
    "artifact": {
        "vulnerability": ("vulnerability_library",),
        "misconfiguration": None,
        "secret": None,
        "license": ("license_package", "license_file"),
    },
    "sbom": {
        "vulnerability": ("vulnerability_os", "vulnerability_library"),
        "misconfiguration": (),
        "secret": (),
        "license": ("license_package",),
    },
}


def _shape_digest(shape: TrivyReportShapeV1) -> str:
    return _digest(_canonical_json(_model_dict(shape)))


def _validate_bindings(
    profile: ScanProfileV1,
    run: IssuedScanRunV1,
    receipt: TrustedRunReceiptV1,
    shape: TrivyReportShapeV1,
) -> tuple[ScanProfileV1, IssuedScanRunV1, TrustedRunReceiptV1, TrivyReportShapeV1]:
    checked_profile = _validated_model(profile, ScanProfileV1)
    checked_run = _validated_model(run, IssuedScanRunV1)
    checked_receipt = _validated_model(receipt, TrustedRunReceiptV1)
    checked_shape = _validated_model(shape, TrivyReportShapeV1)

    if (
        checked_run.profile_digest != scan_profile_digest(checked_profile)
        or _canonical_json(_model_dict(checked_run.profile))
        != _canonical_json(_model_dict(checked_profile))
        or checked_run.organization_id != checked_receipt.organization_id
        or checked_run.run_id != checked_receipt.run_id
        or checked_run.receipt_producer_id != checked_receipt.producer_id
        or checked_run.profile_digest != checked_receipt.profile_digest
        or checked_run.subject_type != checked_receipt.subject_type
        or checked_run.subject_identity != checked_receipt.subject_identity
        or checked_receipt.report_sha256 != checked_shape.original_sha256
        or checked_receipt.report_size_bytes != checked_shape.original_size_bytes
        or checked_receipt.started_at < checked_run.issued_at
        or checked_receipt.completed_at > checked_run.expires_at
        or checked_profile.subject_type != checked_run.subject_type
        or any(
            item.analyzer not in checked_profile.enabled_analyzers
            for item in checked_receipt.analyzer_outcomes
        )
    ):
        raise ScanProvenanceError
    return checked_profile, checked_run, checked_receipt, checked_shape


def _global_shape_reason(shape: TrivyReportShapeV1) -> CoverageReason | None:
    if not shape.results_present:
        return "results_missing"
    if shape.results_count == 0:
        return "results_empty"
    if (
        shape.unknown_or_missing_class_count > 0
        or sum(item.count for item in shape.class_counts) != shape.results_count
    ):
        return "result_class_unrecognized"
    return None


def _type_coverage(
    finding_type: FindingType,
    *,
    profile: ScanProfileV1,
    receipt: TrustedRunReceiptV1,
    shape_reason: CoverageReason | None,
) -> TypeCoverageV1:
    if shape_reason is not None:
        return TypeCoverageV1(
            findingType=finding_type,
            status="unproven",
            reasons=(shape_reason,),
        )
    required = _REQUIRED_ANALYZERS[profile.subject_type][finding_type]
    if required is None:
        return TypeCoverageV1(
            findingType=finding_type,
            status="unproven",
            reasons=("unsupported_target_type",),
        )
    if not required:
        return TypeCoverageV1(
            findingType=finding_type,
            status="disabled",
            reasons=("target_type_disabled",),
        )
    enabled = set(profile.enabled_analyzers)
    missing = tuple(analyzer for analyzer in required if analyzer not in enabled)
    if missing:
        return TypeCoverageV1(
            findingType=finding_type,
            status="disabled",
            reasons=("required_analyzer_disabled",),
            requiredAnalyzers=required,
        )
    if receipt.outcome == "failed":
        return TypeCoverageV1(
            findingType=finding_type, status="failed", reasons=("scan_failed",)
        )
    if receipt.outcome == "partial":
        return TypeCoverageV1(
            findingType=finding_type, status="partial", reasons=("scan_partial",)
        )
    if profile.scope_mode == "filtered" or profile.filters.has_restrictions:
        return TypeCoverageV1(
            findingType=finding_type, status="partial", reasons=("scope_filtered",)
        )
    if profile.external_config_mode == "restrictive":
        return TypeCoverageV1(
            findingType=finding_type,
            status="partial",
            reasons=("external_config_restrictive",),
        )

    outcomes: dict[TrivyAnalyzer, AnalyzerStatus] = {
        item.analyzer: item.outcome for item in receipt.analyzer_outcomes
    }
    statuses = tuple(outcomes.get(analyzer, "unknown") for analyzer in required)
    if "failed" in statuses:
        status: CoverageStatus = "failed"
        reason: CoverageReason = "analyzer_failed"
    elif "disabled" in statuses:
        status = "disabled"
        reason = "analyzer_disabled"
    elif "partial" in statuses:
        status = "partial"
        reason = "analyzer_partial"
    elif "unknown" in statuses:
        status = "unproven"
        reason = "analyzer_outcome_unknown"
    else:
        return TypeCoverageV1(
            findingType=finding_type,
            status="complete_candidate",
            requiredAnalyzers=required,
        )
    return TypeCoverageV1(
        findingType=finding_type,
        status=status,
        reasons=(reason,),
        requiredAnalyzers=required,
    )


def _proof_payload(proof: CoverageProofV1) -> dict[str, object]:
    value = _model_dict(proof)
    value.pop("proofDigest", None)
    return value


def classify_scan_coverage(
    profile: ScanProfileV1,
    run: IssuedScanRunV1,
    receipt: TrustedRunReceiptV1,
    shape: TrivyReportShapeV1,
) -> CoverageProofV1:
    checked_profile, checked_run, checked_receipt, checked_shape = _validate_bindings(
        profile, run, receipt, shape
    )
    global_reason = _global_shape_reason(checked_shape)
    coverage = tuple(
        _type_coverage(
            finding_type,
            profile=checked_profile,
            receipt=checked_receipt,
            shape_reason=global_reason,
        )
        for finding_type in _FINDING_TYPES
    )
    proof_without_digest = CoverageProofV1(
        schemaVersion="scan-coverage-proof-v1",
        organizationId=checked_run.organization_id,
        runId=checked_run.run_id,
        receiptId=checked_receipt.receipt_id,
        receiptProducerId=checked_receipt.producer_id,
        profileDigest=checked_run.profile_digest,
        receiptDigest=receipt_digest(checked_receipt),
        reportSha256=checked_shape.original_sha256,
        reportSizeBytes=checked_shape.original_size_bytes,
        reportShapeDigest=_shape_digest(checked_shape),
        subjectType=checked_run.subject_type,
        subjectIdentity=checked_run.subject_identity,
        repositoryId=checked_run.repository_id,
        revisionId=checked_run.revision_id,
        branchId=checked_run.branch_id,
        branchGeneration=checked_run.branch_generation,
        assessmentSequence=checked_run.assessment_sequence,
        coverage=coverage,
        proofDigest="0" * 64,
    )
    proof_digest_value = _digest(_canonical_json(_proof_payload(proof_without_digest)))
    proof_values = proof_without_digest.model_dump(mode="python", by_alias=True)
    proof_values["proofDigest"] = proof_digest_value
    return CoverageProofV1(
        **proof_values,
    )


def verify_coverage_proof(
    proof: CoverageProofV1,
    profile: ScanProfileV1,
    run: IssuedScanRunV1,
    receipt: TrustedRunReceiptV1,
    shape: TrivyReportShapeV1,
) -> bool:
    checked_proof = _validated_model(proof, CoverageProofV1)
    expected = classify_scan_coverage(profile, run, receipt, shape)
    if _canonical_json(_model_dict(checked_proof)) != _canonical_json(
        _model_dict(expected)
    ):
        raise ScanProvenanceError
    return True


__all__ = [
    "AnalyzerResultV1",
    "AnalyzerStatus",
    "CoverageProofV1",
    "CoverageReason",
    "CoverageStatus",
    "FilterSetV1",
    "FindingType",
    "IssuedScanRunV1",
    "RunOutcome",
    "ScanProfileV1",
    "ScanProvenanceError",
    "SubjectType",
    "TrivyAnalyzer",
    "TrivyReportShapeV1",
    "TrivyResultClass",
    "TrustedRunReceiptV1",
    "TypeCoverageV1",
    "ResultClassCountV1",
    "capture_trivy_report_shape",
    "classify_scan_coverage",
    "parse_bounded_trivy_report",
    "receipt_digest",
    "scan_profile_digest",
    "verify_coverage_proof",
]
