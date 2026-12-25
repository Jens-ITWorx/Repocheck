"""Small, immutable contracts shared by built-in scanner adapters.

Scanner strings are untrusted. Validation errors in this module therefore name
only the field and never interpolate its value.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import IO, Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID

FindingType = Literal["vulnerability", "secret", "misconfiguration", "license"]
Severity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

FINDING_TYPES: tuple[FindingType, ...] = (
    "vulnerability",
    "secret",
    "misconfiguration",
    "license",
)
SEVERITIES: tuple[Severity, ...] = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_NORMALIZED_OBSERVATIONS = 10_000

_HEX_40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256_SUBJECT = re.compile(r"sha256:([0-9a-f]{64})\Z")
_GIT_SUBJECT = re.compile(r"git:sha(1|256):([0-9a-f]+)\Z")
_SECRET_SOURCE_LOCATOR = re.compile(
    r"/Results/(?:0|[1-9][0-9]{0,5})/Secrets/(?:0|[1-9][0-9]{0,5})\Z"
)
_FINGERPRINT_VERSION: dict[str, str] = {
    "vulnerability": "vulnerability-v1",
    "misconfiguration": "misconfiguration-v1",
    "license": "license-v1",
    # Reserved for the future reviewed secret-normalization pipeline; Part A
    # rejects secret observations before accepting any fingerprint.
    "secret": "secret-v1",  # repopulse:allow-secret (finding kind)
}
_ERRORS: dict[str, tuple[str, int]] = {
    "unsupported_format": ("Scanner report format is not supported.", 415),
    "malformed_report": ("Scanner report is malformed.", 422),
    "unsupported_version": ("Scanner report version is not supported.", 422),
    "resource_limit": ("Scanner report exceeds configured limits.", 413),
    "unsafe_content": ("Scanner report contains unsafe content.", 422),
    "internal_adapter_error": ("Scanner adapter failed safely.", 500),
}
_DIAGNOSTICS = frozenset(
    {"scanner_version_missing", "coverage_unproven", "results_missing"}
)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


def _text(
    value: object, name: str, maximum: int, *, optional: bool = False
) -> str | None:
    if optional and value is None:
        return None
    if (
        type(value) is not str
        or not value
        or len(value) > maximum
        or not value.isprintable()
    ):
        raise ValueError(f"invalid {name}")
    return value


def _description(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str or not value or len(value) > 4096:
        raise ValueError("invalid description")
    printable = value.replace("\r", "").replace("\n", "").replace("\t", "")
    if not printable.isprintable():
        raise ValueError("invalid description")
    return value


def _tuple_of_text(
    value: object,
    name: str,
    maximum_items: int,
    maximum_text: int,
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum_items:
        raise ValueError(f"invalid {name}")
    result: list[str] = []
    for item in value:
        checked = _text(item, name, maximum_text)
        if checked is None:
            raise ValueError(f"invalid {name}")
        result.append(checked)
    return tuple(result)


def _canonical_uuid(value: object, name: str) -> str:
    if type(value) is not str:
        raise ValueError(f"invalid {name}")
    try:
        parsed = UUID(value)
    except ValueError, AttributeError:
        raise ValueError(f"invalid {name}") from None
    if str(parsed) != value:
        raise ValueError(f"invalid {name}")
    return value


def _subject(subject_type: object, subject_identity: object) -> tuple[str, str]:
    checked_type = _text(subject_type, "subject_type", 32)
    checked_identity = _text(subject_identity, "subject_identity", 512)
    if checked_type is None or checked_identity is None:
        raise ValueError("invalid immutable subject")
    if checked_type in {
        "image",
        "artifact",
        "sbom",
        "runtime_image",
        "assessment_source",
    }:
        if _SHA256_SUBJECT.fullmatch(checked_identity) is None:
            raise ValueError("invalid immutable subject identity")
    elif checked_type in {"repository", "filesystem"}:
        match = _GIT_SUBJECT.fullmatch(checked_identity)
        if match is None:
            raise ValueError("invalid immutable subject identity")
        algorithm, digest = match.groups()
        if (algorithm == "1" and _HEX_40.fullmatch(digest) is None) or (
            algorithm == "256" and _HEX_64.fullmatch(digest) is None
        ):
            raise ValueError("invalid immutable subject identity")
    else:
        raise ValueError("invalid subject_type")
    return checked_type, checked_identity


def _finding_type(value: object, name: str = "finding_type") -> FindingType:
    if type(value) is not str or value not in FINDING_TYPES:
        raise ValueError(f"invalid {name}")
    return value  # type: ignore[return-value]


def _severity(value: object) -> Severity:
    if type(value) is not str or value not in SEVERITIES:
        raise ValueError("invalid scanner_severity")
    return value  # type: ignore[return-value]


def _reference(value: object) -> str:
    checked = _text(value, "reference", 2048)
    if checked is None:
        raise ValueError("invalid reference")
    if any(character.isspace() or character == "\\" for character in checked):
        raise ValueError("invalid reference")
    try:
        parsed = urlsplit(checked)
        hostname = parsed.hostname
        # Accessing .port validates malformed/non-numeric ports as well.
        _ = parsed.port
    except ValueError:
        raise ValueError("invalid reference") from None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("invalid reference")
    return checked


class AdapterError(Exception):
    """A safe, stable adapter failure; raw parser details never enter the error."""

    def __init__(
        self,
        code: str,
        *,
        adapter_id: str = "unknown",
        adapter_version: str = "unknown",
    ) -> None:
        if type(code) is not str or code not in _ERRORS:
            raise ValueError("invalid adapter error code")
        for value, name in (
            (adapter_id, "adapter_id"),
            (adapter_version, "adapter_version"),
        ):
            if type(value) is not str or _TOKEN.fullmatch(value) is None:
                raise ValueError(f"invalid {name}")
        self.code = code
        self.adapter_id = adapter_id
        self.adapter_version = adapter_version
        super().__init__(self.message)

    @property
    def message(self) -> str:
        return _ERRORS[self.code][0]

    @property
    def status_code(self) -> int:
        return _ERRORS[self.code][1]

    def as_dict(self) -> dict[str, str | int]:
        return {
            "code": self.code,
            "message": self.message,
            "adapterId": self.adapter_id,
            "adapterVersion": self.adapter_version,
        }


@dataclass(frozen=True, slots=True)
class AdapterContext:
    """Server-owned immutable scan/evidence context supplied to a parser."""

    organisation_id: str
    scan_id: str
    evidence_id: str
    scanner_version: str
    subject_type: str
    subject_identity: str
    report_digest: str
    original_report_digest: str | None = None
    original_report_size_bytes: int | None = None
    evidence_transform_version: str | None = None
    secret_projection: tuple[SecretProjectionRecord, ...] = ()

    def __post_init__(self) -> None:
        _canonical_uuid(self.organisation_id, "organisation_id")
        _canonical_uuid(self.scan_id, "scan_id")
        _canonical_uuid(self.evidence_id, "evidence_id")
        _text(self.scanner_version, "scanner_version", 256)
        _subject(self.subject_type, self.subject_identity)
        if (
            type(self.report_digest) is not str
            or re.fullmatch(r"sha256:[0-9a-f]{64}", self.report_digest) is None
        ):
            raise ValueError("invalid report_digest")
        if (
            type(self.secret_projection) is not tuple
            or len(self.secret_projection) > 4096
        ):
            raise ValueError("invalid secret_projection")
        if any(
            type(item) is not SecretProjectionRecord for item in self.secret_projection
        ):
            raise ValueError("invalid secret_projection record")
        if (self.original_report_digest is None) != (
            self.original_report_size_bytes is None
        ):
            raise ValueError("invalid original report identity")
        if self.original_report_digest is not None:
            if (
                type(self.original_report_digest) is not str
                or re.fullmatch(r"sha256:[0-9a-f]{64}", self.original_report_digest)
                is None
            ):
                raise ValueError("invalid original_report_digest")
            if (
                type(self.original_report_size_bytes) is not int
                or not 1 <= self.original_report_size_bytes <= 100 * 1024 * 1024
            ):
                raise ValueError("invalid original_report_size_bytes")
        if self.secret_projection:
            if (
                self.original_report_digest is None
                or self.evidence_transform_version != "trivy-secret-projection-v1"
                or len({record.key_id for record in self.secret_projection}) != 1
            ):
                raise ValueError("invalid transformed secret context")
        elif self.evidence_transform_version is not None:
            raise ValueError("secret transform requires projection records")
        elif (
            self.original_report_digest is not None
            and self.original_report_digest != self.report_digest
        ):
            raise ValueError("untransformed report digests must match")


@dataclass(frozen=True, slots=True)
class ObservationLocation:
    """Lexical scanner location hints; paths are never opened or resolved."""

    path: str | None = None
    resource: str | None = None
    start_line: int | None = None
    end_line: int | None = None

    def __post_init__(self) -> None:
        _text(self.path, "location.path", 1024, optional=True)
        _text(self.resource, "location.resource", 1024, optional=True)
        for value, name in (
            (self.start_line, "start_line"),
            (self.end_line, "end_line"),
        ):
            if value is not None and (
                type(value) is not int or value < 1 or value > 2**31 - 1
            ):
                raise ValueError(f"invalid {name}")
        if (
            self.start_line is not None
            and self.end_line is not None
            and self.end_line < self.start_line
        ):
            raise ValueError("invalid line range")

    def fingerprint_dict(self) -> dict[str, str | None]:
        return {"path": self.path, "resource": self.resource}

    def as_dict(self) -> dict[str, str | int | None]:
        return {
            "path": self.path,
            "resource": self.resource,
            "startLine": self.start_line,
            "endLine": self.end_line,
        }


@dataclass(frozen=True, slots=True)
class SecretProjectionRecord:
    """Server-produced secret metadata; the candidate value is never present."""

    rule_id: str
    category: str
    severity: Severity
    location: ObservationLocation
    value_hmac_sha256: str
    key_id: str
    source_locator: str

    def __post_init__(self) -> None:
        _text(self.rule_id, "rule_id", 128)
        _text(self.category, "category", 128)
        _severity(self.severity)
        if type(self.location) is not ObservationLocation:
            raise ValueError("invalid secret location")
        if (
            type(self.value_hmac_sha256) is not str
            or _HEX_64.fullmatch(self.value_hmac_sha256) is None
        ):
            raise ValueError("invalid secret value HMAC")
        if type(self.key_id) is not str or _TOKEN.fullmatch(self.key_id) is None:
            raise ValueError("invalid secret HMAC key ID")
        if (
            type(self.source_locator) is not str
            or _SECRET_SOURCE_LOCATOR.fullmatch(self.source_locator) is None
        ):
            raise ValueError("invalid secret source locator")

    def as_dict(self) -> dict[str, object]:
        return {
            "ruleId": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "location": self.location.as_dict(),
            "valueHmacSha256": self.value_hmac_sha256,
            "keyId": self.key_id,
            "sourceLocator": self.source_locator,
        }

    @classmethod
    def from_dict(cls, value: object) -> SecretProjectionRecord:
        expected = {
            "ruleId",
            "category",
            "severity",
            "location",
            "valueHmacSha256",
            "keyId",
            "sourceLocator",
        }
        if type(value) is not dict or set(value) != expected:
            raise ValueError("invalid secret projection record")
        raw_location = value["location"]
        location_keys = {"path", "resource", "startLine", "endLine"}
        if type(raw_location) is not dict or set(raw_location) != location_keys:
            raise ValueError("invalid secret projection location")
        return cls(
            rule_id=value["ruleId"],
            category=value["category"],
            severity=value["severity"],
            location=ObservationLocation(
                path=raw_location["path"],
                resource=raw_location["resource"],
                start_line=raw_location["startLine"],
                end_line=raw_location["endLine"],
            ),
            value_hmac_sha256=value["valueHmacSha256"],
            key_id=value["keyId"],
            source_locator=value["sourceLocator"],
        )


def observation_fingerprint(
    *,
    finding_type: FindingType,
    rule_id: str,
    component_identity: str | None,
    installed_version: str | None,
    subject_type: str,
    subject_identity: str,
    location: ObservationLocation,
) -> tuple[str, str]:
    """Return the frozen identity version and lowercase SHA-256 fingerprint."""

    kind = _finding_type(finding_type)
    if kind == "secret":
        raise ValueError(
            "secret fingerprints require the secret normalization pipeline"
        )
    checked_rule = _text(rule_id, "rule_id", 128)
    checked_component = _text(
        component_identity, "component_identity", 2048, optional=True
    )
    checked_version = _text(installed_version, "installed_version", 256, optional=True)
    checked_subject_type, checked_subject_identity = _subject(
        subject_type, subject_identity
    )
    if type(location) is not ObservationLocation:
        raise ValueError("invalid location")
    if checked_rule is None:
        raise ValueError("invalid rule_id")
    fingerprint_version = _FINGERPRINT_VERSION[kind]
    payload = {
        "version": fingerprint_version,
        "findingType": kind,
        "ruleId": checked_rule,
        "componentIdentity": checked_component,
        "installedVersion": checked_version,
        "subject": {"type": checked_subject_type, "identity": checked_subject_identity},
        "location": location.fingerprint_dict(),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return fingerprint_version, hashlib.sha256(encoded).hexdigest()


def secret_observation_fingerprint(
    *,
    organisation_id: str,
    rule_id: str,
    category: str,
    value_hmac_sha256: str,
    key_id: str,
    subject_type: str,
    subject_identity: str,
    location: ObservationLocation,
) -> tuple[str, str]:
    """Return a tenant-scoped secret identity, excluding line hints."""

    checked_org = _canonical_uuid(organisation_id, "organisation_id")
    checked_rule = _text(rule_id, "rule_id", 128)
    checked_category = _text(category, "category", 128)
    if (
        type(value_hmac_sha256) is not str
        or _HEX_64.fullmatch(value_hmac_sha256) is None
        or type(key_id) is not str
        or _TOKEN.fullmatch(key_id) is None
        or checked_rule is None
        or checked_category is None
        or type(location) is not ObservationLocation
    ):
        raise ValueError("invalid secret identity")
    checked_subject_type, checked_subject_identity = _subject(
        subject_type, subject_identity
    )
    payload = {
        "version": "secret-v1",
        "findingType": "secret",
        "organisationId": checked_org,
        "ruleId": checked_rule,
        "category": checked_category,
        "valueHmacSha256": value_hmac_sha256,
        "keyId": key_id,
        "subject": {
            "type": checked_subject_type,
            "identity": checked_subject_identity,
        },
        "location": location.fingerprint_dict(),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "secret-v1", hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class NormalizedObservation:
    finding_type: FindingType
    rule_id: str
    component_identity: str | None
    installed_version: str | None
    subject_type: str
    subject_identity: str
    location: ObservationLocation
    scanner_severity: Severity
    title: str
    description: str | None
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]
    fingerprint_version: str
    fingerprint: str
    evidence_id: str
    evidence_locator: str
    secret_category: str | None = None
    secret_value_hmac_sha256: str | None = None
    secret_key_id: str | None = None
    secret_scope_organisation_id: str | None = None
    original_report_digest: str | None = None
    source_locator: str | None = None

    def __post_init__(self) -> None:
        kind = _finding_type(self.finding_type)
        _text(self.rule_id, "rule_id", 128)
        _text(self.component_identity, "component_identity", 2048, optional=True)
        _text(self.installed_version, "installed_version", 256, optional=True)
        _subject(self.subject_type, self.subject_identity)
        if type(self.location) is not ObservationLocation:
            raise ValueError("invalid location")
        _severity(self.scanner_severity)
        _text(self.title, "title", 512)
        _description(self.description)
        versions = _tuple_of_text(self.fixed_versions, "fixed_versions", 16, 256)
        references = _tuple_of_text(self.references, "references", 20, 2048)
        for reference in references:
            _reference(reference)
        if kind == "secret":
            if (
                self.component_identity is not None
                or self.installed_version is not None
                or self.title != "Detected secret"
                or self.description is not None
                or versions
                or references
                or self.secret_category is None
                or self.secret_value_hmac_sha256 is None
                or self.secret_key_id is None
                or self.secret_scope_organisation_id is None
                or self.original_report_digest is None
                or self.source_locator is None
            ):
                raise ValueError("invalid secret observation fields")
            actual_version, actual_fingerprint = secret_observation_fingerprint(
                organisation_id=self.secret_scope_organisation_id,
                rule_id=self.rule_id,
                category=self.secret_category,
                value_hmac_sha256=self.secret_value_hmac_sha256,
                key_id=self.secret_key_id,
                subject_type=self.subject_type,
                subject_identity=self.subject_identity,
                location=self.location,
            )
            if (
                type(self.original_report_digest) is not str
                or re.fullmatch(r"sha256:[0-9a-f]{64}", self.original_report_digest)
                is None
                or type(self.source_locator) is not str
                or _SECRET_SOURCE_LOCATOR.fullmatch(self.source_locator) is None
                or type(self.evidence_locator) is not str
                or re.fullmatch(
                    r"manifest:/records/(?:0|[1-9][0-9]{0,3})",
                    self.evidence_locator,
                )
                is None
            ):
                raise ValueError("invalid secret source identity")
        else:
            if any(
                value is not None
                for value in (
                    self.secret_category,
                    self.secret_value_hmac_sha256,
                    self.secret_key_id,
                    self.secret_scope_organisation_id,
                    self.original_report_digest,
                    self.source_locator,
                )
            ):
                raise ValueError(
                    "secret metadata is only valid for secret observations"
                )
            expected_version = _FINGERPRINT_VERSION[kind]
            if self.fingerprint_version != expected_version:
                raise ValueError("invalid fingerprint_version")
            actual_version, actual_fingerprint = observation_fingerprint(
                finding_type=kind,
                rule_id=self.rule_id,
                component_identity=self.component_identity,
                installed_version=self.installed_version,
                subject_type=self.subject_type,
                subject_identity=self.subject_identity,
                location=self.location,
            )
        if (
            type(self.fingerprint) is not str
            or _HEX_64.fullmatch(self.fingerprint) is None
        ):
            raise ValueError("invalid fingerprint")
        if (self.fingerprint_version, self.fingerprint) != (
            actual_version,
            actual_fingerprint,
        ):
            raise ValueError("fingerprint does not match identity fields")
        _canonical_uuid(self.evidence_id, "evidence_id")
        _text(self.evidence_locator, "evidence_locator", 2048)
        # Values are already tuples, but rebinding to a fresh tuple guarantees
        # no mutable tuple subclass can leak through a frozen SDK object.
        object.__setattr__(self, "fixed_versions", tuple(sorted(set(versions))))
        object.__setattr__(self, "references", tuple(sorted(set(references))))

    def as_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "schemaVersion": "normalized-observation-v1",
            "findingType": self.finding_type,
            "ruleId": self.rule_id,
            "componentIdentity": self.component_identity,
            "installedVersion": self.installed_version,
            "subjectType": self.subject_type,
            "subjectIdentity": self.subject_identity,
            "location": self.location.as_dict(),
            "scannerSeverity": self.scanner_severity,
            "title": self.title,
            "description": self.description,
            "fixedVersions": list(self.fixed_versions),
            "references": list(self.references),
            "fingerprintVersion": self.fingerprint_version,
            "fingerprint": self.fingerprint,
            "evidenceId": self.evidence_id,
            "evidenceLocator": self.evidence_locator,
        }
        if self.finding_type == "secret":
            result.update(
                {
                    "secretCategory": self.secret_category,
                    "secretValueHmacSha256": self.secret_value_hmac_sha256,
                    "secretKeyId": self.secret_key_id,
                    "organisationId": self.secret_scope_organisation_id,
                    "originalReportDigest": self.original_report_digest,
                    "sourceLocator": self.source_locator,
                }
            )
        return result


@dataclass(frozen=True, slots=True)
class ScanCapabilities:
    supported_types: tuple[FindingType, ...]
    observed_types: tuple[FindingType, ...]
    authoritative_types: tuple[FindingType, ...] = ()

    def __post_init__(self) -> None:
        collections = (
            (self.supported_types, "supported_types"),
            (self.observed_types, "observed_types"),
            (self.authoritative_types, "authoritative_types"),
        )
        canonical: list[tuple[FindingType, ...]] = []
        for values, name in collections:
            if type(values) is not tuple:
                raise ValueError(f"invalid {name}")
            checked = {_finding_type(value, name) for value in values}
            canonical.append(tuple(sorted(checked)))
        supported, observed, authoritative = canonical
        if not set(observed).issubset(supported):
            raise ValueError("observed_types must be supported")
        if authoritative:
            raise ValueError("authoritative_types must be empty in this SDK version")
        object.__setattr__(self, "supported_types", supported)
        object.__setattr__(self, "observed_types", observed)
        object.__setattr__(self, "authoritative_types", authoritative)

    def as_dict(self) -> dict[str, list[str]]:
        return {
            "supportedTypes": list(self.supported_types),
            "observedTypes": list(self.observed_types),
            "authoritativeTypes": list(self.authoritative_types),
        }


def _severity_rank(value: Severity) -> int:
    return {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[value]


def _canonical_observation_key(
    observation: NormalizedObservation,
) -> tuple[str, int, str, str, str, str, str]:
    semantic_dict = observation.as_dict()
    semantic_dict.pop("evidenceId")
    semantic_dict.pop("evidenceLocator")
    semantic_dict.pop("originalReportDigest", None)
    semantic_dict.pop("sourceLocator", None)
    canonical = json.dumps(
        semantic_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    # If scanner records collide semantically, retain the most severe metadata;
    # use canonical JSON as a deterministic tie-breaker for the remaining fields.
    return (
        observation.fingerprint,
        -_severity_rank(observation.scanner_severity),
        canonical,
        observation.evidence_locator,
        observation.evidence_id,
        observation.source_locator or "",
        observation.original_report_digest or "",
    )


@dataclass(frozen=True, slots=True)
class AdapterResult:
    adapter_id: str
    adapter_version: str
    scanner_kind: str
    scanner_version: str
    capabilities: ScanCapabilities
    observations: tuple[NormalizedObservation, ...]
    diagnostics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            type(self.adapter_id) is not str
            or _TOKEN.fullmatch(self.adapter_id) is None
        ):
            raise ValueError("invalid adapter_id")
        if (
            type(self.adapter_version) is not str
            or _TOKEN.fullmatch(self.adapter_version) is None
        ):
            raise ValueError("invalid adapter_version")
        if (
            type(self.scanner_kind) is not str
            or _IDENTIFIER.fullmatch(self.scanner_kind) is None
        ):
            raise ValueError("invalid scanner_kind")
        _text(self.scanner_version, "scanner_version", 256)
        if type(self.capabilities) is not ScanCapabilities:
            raise ValueError("invalid capabilities")
        if type(self.observations) is not tuple:
            raise ValueError("observations must be an immutable tuple")
        if len(self.observations) > MAX_NORMALIZED_OBSERVATIONS:
            raise ValueError("normalized observation limit exceeded")
        if any(type(item) is not NormalizedObservation for item in self.observations):
            raise ValueError("invalid observation")
        if type(self.diagnostics) is not tuple or len(self.diagnostics) > 100:
            raise ValueError("invalid diagnostics")
        for diagnostic in self.diagnostics:
            if type(diagnostic) is not str or diagnostic not in _DIAGNOSTICS:
                raise ValueError("invalid diagnostic code")

        ordered = sorted(self.observations, key=_canonical_observation_key)
        unique: list[NormalizedObservation] = []
        seen: set[str] = set()
        for observation in ordered:
            if observation.fingerprint not in seen:
                seen.add(observation.fingerprint)
                unique.append(observation)
        actual_types = {item.finding_type for item in unique}
        if actual_types != set(self.capabilities.observed_types):
            raise ValueError("observed_types must match emitted observations")
        object.__setattr__(self, "observations", tuple(unique))
        object.__setattr__(self, "diagnostics", tuple(sorted(set(self.diagnostics))))

    def as_dict(self) -> dict[str, object]:
        return {
            "schemaVersion": "adapter-result-v1",
            "adapterId": self.adapter_id,
            "adapterVersion": self.adapter_version,
            "scannerKind": self.scanner_kind,
            "scannerVersion": self.scanner_version,
            "capabilities": self.capabilities.as_dict(),
            "observations": [item.as_dict() for item in self.observations],
            "diagnostics": list(self.diagnostics),
        }


class ScannerAdapter(Protocol):
    adapter_id: str
    adapter_version: str

    def parse(self, report: IO[bytes], context: AdapterContext) -> AdapterResult:
        """Validate and normalize one retained report without external effects."""
