"""Transient, bounded projection for Trivy secret findings.

This admission step accepts only scanner-reported ``Match`` values as opaque
candidates. It never evaluates scanner rules, stores candidate text, or claims
to discover secrets that Trivy did not report.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections import deque
from dataclasses import dataclass
from typing import Literal, cast
from uuid import UUID

from repocheck_api.adapters.sdk import ObservationLocation, SecretProjectionRecord
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_DEPTH as MAX_REPORT_DEPTH,
)
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_STRUCTURAL_ENTRIES,
    ParsedJson,
    StrictJsonError,
    parse_strict_json,
)

TRANSFORM_VERSION = "trivy-secret-projection-v1"
MAX_REPORT_BYTES = 100 * 1024 * 1024
MIN_CANDIDATE_BYTES = 16
MAX_CANDIDATE_BYTES = 4096
MAX_SECRET_FINDINGS = 4096
MAX_UNIQUE_CANDIDATE_BYTES = 1024 * 1024
MAX_REFLECTION_STATES = 100_000

_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_SAFE_MESSAGES = {
    "malformed_report": ("Scanner report is malformed.", 422),
    "resource_limit": ("Scanner report exceeds configured limits.", 413),
    "unsafe_content": ("Scanner report contains unsafe content.", 422),
    "key_unavailable": ("Secret normalization is temporarily unavailable.", 503),
}
_VULNERABILITY_FIELDS = {
    "VulnerabilityID",
    "PkgName",
    "InstalledVersion",
    "PkgPath",
    "FixedVersion",
    "Severity",
    "Title",
    "Description",
    "PrimaryURL",
    "References",
    "PkgIdentifier",
}
_MISCONFIGURATION_FIELDS = {
    "ID",
    "AVDID",
    "Status",
    "Severity",
    "Title",
    "Description",
    "PrimaryURL",
    "References",
    "CauseMetadata",
}
_CAUSE_FIELDS = {"Resource", "StartLine", "EndLine"}
_LICENSE_FIELDS = {
    "Name",
    "PkgName",
    "FilePath",
    "Severity",
    "Link",
    "PrimaryURL",
    "References",
}
_COLLECTION_SCALAR_FIELDS = {
    "Vulnerabilities": {
        "VulnerabilityID",
        "PkgName",
        "InstalledVersion",
        "PkgPath",
        "FixedVersion",
        "Severity",
        "Title",
        "Description",
        "PrimaryURL",
    },
    "Misconfigurations": {
        "ID",
        "AVDID",
        "Status",
        "Severity",
        "Title",
        "Description",
        "PrimaryURL",
    },
    "Licenses": {
        "Name",
        "PkgName",
        "FilePath",
        "Severity",
        "Link",
        "PrimaryURL",
    },
}
_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_SecretErrorCode = Literal[
    "malformed_report", "resource_limit", "unsafe_content", "key_unavailable"
]


class SecretProjectionError(Exception):
    """Fixed-message projection failure; scanner values are never interpolated."""

    code: _SecretErrorCode

    def __init__(self, code: _SecretErrorCode) -> None:
        if type(code) is not str or code not in _SAFE_MESSAGES:
            raise ValueError("invalid secret projection error code")
        self.code = code
        self.message, self.status_code = _SAFE_MESSAGES[code]
        super().__init__(self.message)


@dataclass(frozen=True, slots=True)
class SecretProjectionResult:
    retained_payload: bytes
    transform_version: str | None
    records: tuple[SecretProjectionRecord, ...]
    key_id: str | None

    def __post_init__(self) -> None:
        if type(self.retained_payload) is not bytes:
            raise ValueError("invalid retained payload")
        if type(self.records) is not tuple or any(
            type(record) is not SecretProjectionRecord for record in self.records
        ):
            raise ValueError("invalid secret projection records")
        if self.transform_version is None:
            if self.records or self.key_id is not None:
                raise ValueError("untransformed result contains secret metadata")
        elif (
            self.transform_version != TRANSFORM_VERSION
            or not self.records
            or self.key_id is None
            or any(record.key_id != self.key_id for record in self.records)
        ):
            raise ValueError("invalid transformed result")


@dataclass(frozen=True, slots=True)
class _SecretInput:
    candidate: bytes
    rule_id: str
    category: str
    severity: str
    location: ObservationLocation
    source_locator: str


@dataclass(frozen=True, slots=True)
class _ProjectionPlan:
    positive: bool
    retained_payload: bytes
    secrets: tuple[_SecretInput, ...]


def parse_projection_report(payload: bytes) -> ParsedJson:
    """Parse original report bytes once under the projection's limits.

    The result may be passed to the other admission checks of the same
    request so they reuse this parse; it is never stored or logged.
    """

    if type(payload) is not bytes:
        raise SecretProjectionError("malformed_report")
    if not payload or len(payload) > MAX_REPORT_BYTES:
        raise SecretProjectionError("resource_limit")
    try:
        return parse_strict_json(payload)
    except StrictJsonError as exc:
        raise SecretProjectionError(
            "resource_limit"
            if exc.reason in {"too_complex", "too_deep"}
            else "malformed_report"
        ) from None


def inspect_secret_projection(
    payload: bytes,
    *,
    envelope_data: dict[str, object],
    parsed: ParsedJson | None = None,
) -> bool:
    """Validate and classify a report without returning or keying candidates.

    The service calls this before idempotency resolution so replay does not
    require the active HMAC key. It returns only whether positive findings
    exist; candidate strings remain function-local. ``parsed`` is reused only
    when it was parsed from exactly ``payload``.
    """

    plan = _plan_projection(payload, envelope_data, parsed)
    return plan.positive


def prepare_secret_projection(
    payload: bytes,
    *,
    organisation_id: str,
    envelope_data: dict[str, object],
    hmac_key: bytes | None,
    key_id: str | None,
    parsed: ParsedJson | None = None,
) -> SecretProjectionResult:
    """Project a Trivy report and HMAC positive ``Match`` candidates.

    Non-secret reports retain their exact uploaded bytes and do not need key
    configuration. Positive reports retain only an allowlisted report
    projection and safe server-generated records.
    """

    plan = _plan_projection(payload, envelope_data, parsed)
    if not plan.positive:
        return SecretProjectionResult(payload, None, (), None)

    organisation = _canonical_organisation(organisation_id)
    if (
        type(hmac_key) is not bytes
        or len(hmac_key) < 32
        or type(key_id) is not str
        or _KEY_ID.fullmatch(key_id) is None
    ):
        raise SecretProjectionError("key_unavailable")
    _reject_reflections(
        {item.candidate for item in plan.secrets},
        (key_id,),
    )

    records: list[SecretProjectionRecord] = []
    for item in plan.secrets:
        message = (
            b"vulnweave:trivy-secret-match:v1\x00"
            + organisation.bytes
            + len(item.candidate).to_bytes(4, "big")
            + item.candidate
        )
        value_hmac = hmac.new(hmac_key, message, hashlib.sha256).hexdigest()
        records.append(
            SecretProjectionRecord(
                rule_id=item.rule_id,
                category=item.category,
                severity=cast(
                    Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    item.severity,
                ),
                location=item.location,
                value_hmac_sha256=value_hmac,
                key_id=key_id,
                source_locator=item.source_locator,
            )
        )
    return SecretProjectionResult(
        retained_payload=plan.retained_payload,
        transform_version=TRANSFORM_VERSION,
        records=tuple(records),
        key_id=key_id,
    )


def _plan_projection(
    payload: bytes,
    envelope_data: dict[str, object],
    parsed: ParsedJson | None = None,
) -> _ProjectionPlan:
    if type(envelope_data) is not dict:
        raise SecretProjectionError("malformed_report")
    if type(payload) is not bytes:
        raise SecretProjectionError("malformed_report")
    if not payload or len(payload) > MAX_REPORT_BYTES:
        raise SecretProjectionError("resource_limit")
    document = None if parsed is None else parsed.document_for(payload)
    if document is None:
        document = parse_projection_report(payload).document_for(payload)
    _check_reserved_markers(document)
    _validate_string_scalars(document)
    _validate_json_value(envelope_data)

    if type(document) is not dict:
        raise SecretProjectionError("malformed_report")
    schema_version = document.get("SchemaVersion")
    if type(schema_version) is not int:
        raise SecretProjectionError("malformed_report")
    if schema_version != 2:
        raise SecretProjectionError("malformed_report")
    if "Results" in document and type(document["Results"]) is not list:
        raise SecretProjectionError("malformed_report")
    results = document.get("Results", [])
    if type(results) is not list:
        raise SecretProjectionError("malformed_report")
    if "Trivy" in document and type(document["Trivy"]) is not dict:
        raise SecretProjectionError("malformed_report")

    for result in results:
        if type(result) is not dict:
            raise SecretProjectionError("malformed_report")
    _check_secret_key_locations(document, results)

    secrets: list[_SecretInput] = []
    unique_candidates: set[bytes] = set()
    candidate_byte_total = 0
    _validate_envelope_subject(envelope_data)
    subject = cast(dict[str, object], envelope_data["subject"])
    for result_index, result in enumerate(results):
        if "Secrets" not in result:
            continue
        collection = result["Secrets"]
        if type(collection) is not list:
            raise SecretProjectionError("malformed_report")
        if not collection:
            continue
        if result.get("Class") != "secret":
            raise SecretProjectionError("malformed_report")
        if len(secrets) + len(collection) > MAX_SECRET_FINDINGS:
            raise SecretProjectionError("resource_limit")
        target = result.get("Target")
        if (
            type(target) is not str
            or not target
            or len(target) > 1024
            or not target.isprintable()
        ):
            raise SecretProjectionError("malformed_report")
        # At pinned Trivy SHA 3683d7d, Service.secretsToResults sets Target
        # from secret.FilePath. mergeSecrets assigns ArtifactName for the
        # image-config pseudo-file because it has no real source file.
        artifact_name = document.get("ArtifactName")
        location_path = (
            None
            if subject["type"] in {"image", "runtime_image"}
            and type(artifact_name) is str
            and target == artifact_name
            else target
        )
        for finding_index, raw_finding in enumerate(collection):
            if type(raw_finding) is not dict:
                raise SecretProjectionError("malformed_report")
            candidate_text = raw_finding.get("Match")
            if type(candidate_text) is not str:
                raise SecretProjectionError("malformed_report")
            try:
                candidate = candidate_text.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise SecretProjectionError("malformed_report") from None
            if (
                len(candidate) < MIN_CANDIDATE_BYTES
                or len(candidate) > MAX_CANDIDATE_BYTES
                or not candidate_text
                or candidate_text.isspace()
            ):
                code: _SecretErrorCode = (
                    "resource_limit"
                    if len(candidate) > MAX_CANDIDATE_BYTES
                    else "malformed_report"
                )
                raise SecretProjectionError(code)
            if candidate not in unique_candidates:
                candidate_byte_total += len(candidate)
                if candidate_byte_total > MAX_UNIQUE_CANDIDATE_BYTES:
                    raise SecretProjectionError("resource_limit")
                unique_candidates.add(candidate)
            rule_id = _required_safe_text(raw_finding.get("RuleID"), 128)
            category = _required_safe_text(raw_finding.get("Category"), 128)
            severity = _severity(raw_finding.get("Severity"))
            start_line = _optional_line(raw_finding, "StartLine")
            end_line = _optional_line(raw_finding, "EndLine")
            try:
                location = ObservationLocation(
                    path=location_path,
                    start_line=start_line,
                    end_line=end_line,
                )
            except ValueError:
                raise SecretProjectionError("malformed_report") from None
            secrets.append(
                _SecretInput(
                    candidate=candidate,
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    location=location,
                    source_locator=(f"/Results/{result_index}/Secrets/{finding_index}"),
                )
            )

    if not secrets:
        return _ProjectionPlan(False, payload, ())

    _validate_allowlisted_shapes(document, results)
    retained_document = _allowlisted_report(document, results)
    safe_record_strings = [
        value
        for item in secrets
        for value in (
            item.rule_id,
            item.category,
            item.severity,
            item.location.path,
            item.location.resource,
            item.source_locator,
        )
        if value is not None
    ]
    _reject_reflections(
        unique_candidates,
        (retained_document, envelope_data, safe_record_strings),
    )
    try:
        retained_payload = json.dumps(
            retained_document,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8", errors="strict")
    except UnicodeEncodeError, TypeError, ValueError:
        raise SecretProjectionError("malformed_report") from None
    if len(retained_payload) > MAX_REPORT_BYTES:
        raise SecretProjectionError("resource_limit")
    return _ProjectionPlan(True, retained_payload, tuple(secrets))


def _check_reserved_markers(document: object) -> None:
    if type(document) is dict and any(
        type(key) is str and key.casefold() == "vulnweavesecretmanifest"
        for key in document
    ):
        raise SecretProjectionError("unsafe_content")


def _check_secret_key_locations(
    document: dict[str, object], results: list[object]
) -> None:
    allowed_parents = {id(result) for result in results}
    stack: list[tuple[object, int, bool]] = [(document, 0, True)]
    while stack:
        value, depth, is_root = stack.pop()
        if depth > MAX_REPORT_DEPTH:
            raise SecretProjectionError("resource_limit")
        if type(value) is dict:
            for key, child in value.items():
                if key.casefold() == "secrets" and (
                    id(value) not in allowed_parents or key != "Secrets"
                ):
                    raise SecretProjectionError("malformed_report")
                if is_root and key.casefold() == "vulnweavesecretmanifest":
                    raise SecretProjectionError("unsafe_content")
                stack.append((child, depth + 1, False))
        elif type(value) is list:
            stack.extend((child, depth + 1, False) for child in value)


def _validate_string_scalars(value: object) -> None:
    for text in _iter_strings(value):
        try:
            text.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise SecretProjectionError("malformed_report") from None


def _validate_json_value(value: object) -> None:
    entries = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_REPORT_DEPTH:
            raise SecretProjectionError("resource_limit")
        if type(item) is str:
            try:
                item.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise SecretProjectionError("malformed_report") from None
        elif type(item) is dict:
            entries += len(item)
            if entries > MAX_JSON_STRUCTURAL_ENTRIES:
                raise SecretProjectionError("resource_limit")
            for key, child in item.items():
                if type(key) is not str:
                    raise SecretProjectionError("malformed_report")
                stack.append((key, depth + 1))
                stack.append((child, depth + 1))
        elif type(item) is list:
            entries += len(item)
            if entries > MAX_JSON_STRUCTURAL_ENTRIES:
                raise SecretProjectionError("resource_limit")
            stack.extend((child, depth + 1) for child in item)
        elif item is None or type(item) in {bool, int}:
            continue
        elif type(item) is float and math.isfinite(item):
            continue
        else:
            raise SecretProjectionError("malformed_report")


def _iter_strings(value: object):
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_REPORT_DEPTH:
            raise SecretProjectionError("resource_limit")
        if type(item) is str:
            yield item
        elif type(item) is dict:
            for key, child in item.items():
                yield key
                stack.append((child, depth + 1))
        elif type(item) is list:
            stack.extend((child, depth + 1) for child in item)


def _validate_envelope_subject(envelope_data: dict[str, object]) -> None:
    subject = envelope_data.get("subject")
    if type(subject) is not dict or type(subject.get("type")) is not str:
        raise SecretProjectionError("malformed_report")
    subject_type = cast(str, subject["type"])
    if subject_type not in {
        "repository",
        "filesystem",
        "image",
        "artifact",
        "sbom",
        "runtime_image",
        "assessment_source",
    }:
        raise SecretProjectionError("malformed_report")


def _required_safe_text(value: object, maximum: int) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > maximum
        or not value.isprintable()
        or value.isspace()
    ):
        raise SecretProjectionError("malformed_report")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise SecretProjectionError("malformed_report") from None
    return value


def _severity(value: object) -> str:
    if value is None or value == "":
        return "UNKNOWN"
    if type(value) is not str or len(value) > 32 or not value.isprintable():
        raise SecretProjectionError("malformed_report")
    normalized = value.upper()
    return normalized if normalized in _SEVERITIES else "UNKNOWN"


def _optional_line(value: dict[str, object], key: str) -> int | None:
    if key not in value or value[key] is None:
        return None
    line = value[key]
    if type(line) is not int or not 1 <= line <= 2**31 - 1:
        raise SecretProjectionError("malformed_report")
    return line


def _allowlisted_report(
    document: dict[str, object], results: list[object]
) -> dict[str, object]:
    output: dict[str, object] = {"SchemaVersion": 2}
    trivy = document.get("Trivy")
    if type(trivy) is dict:
        if "Version" in trivy:
            output["Trivy"] = {"Version": trivy["Version"]}
        else:
            output["Trivy"] = {}
    if "Results" in document:
        output["Results"] = [
            _allowlisted_result(cast(dict[str, object], item)) for item in results
        ]
    return output


def _validate_allowlisted_shapes(
    document: dict[str, object], results: list[object]
) -> None:
    """Reject malformed known values before the transformed report is stored."""

    artifact_name = document.get("ArtifactName")
    if "ArtifactName" in document and type(artifact_name) is not str:
        raise SecretProjectionError("malformed_report")
    trivy = document.get("Trivy")
    if type(trivy) is dict and "Version" in trivy and type(trivy["Version"]) is not str:
        raise SecretProjectionError("malformed_report")

    for raw_result in results:
        result = cast(dict[str, object], raw_result)
        for field in ("Target", "Class", "Type"):
            if field in result and type(result[field]) is not str:
                raise SecretProjectionError("malformed_report")
        for collection, scalar_fields in _COLLECTION_SCALAR_FIELDS.items():
            if collection not in result:
                continue
            findings = result[collection]
            if type(findings) is not list:
                raise SecretProjectionError("malformed_report")
            for raw_finding in findings:
                if type(raw_finding) is not dict:
                    raise SecretProjectionError("malformed_report")
                finding = cast(dict[str, object], raw_finding)
                for field in scalar_fields:
                    if field in finding and type(finding[field]) is not str:
                        raise SecretProjectionError("malformed_report")
                if "References" in finding:
                    references = finding["References"]
                    if type(references) is not list or any(
                        type(reference) is not str for reference in references
                    ):
                        raise SecretProjectionError("malformed_report")
                if collection == "Vulnerabilities" and "PkgIdentifier" in finding:
                    identifier = finding["PkgIdentifier"]
                    if type(identifier) is not dict:
                        raise SecretProjectionError("malformed_report")
                    if "PURL" in identifier and type(identifier["PURL"]) is not str:
                        raise SecretProjectionError("malformed_report")
                if collection == "Misconfigurations" and "CauseMetadata" in finding:
                    cause = finding["CauseMetadata"]
                    if type(cause) is not dict:
                        raise SecretProjectionError("malformed_report")
                    if "Resource" in cause and type(cause["Resource"]) is not str:
                        raise SecretProjectionError("malformed_report")
                    for field in ("StartLine", "EndLine"):
                        if field in cause and (
                            type(cause[field]) is not int
                            or not 1 <= cast(int, cause[field]) <= 2**31 - 1
                        ):
                            raise SecretProjectionError("malformed_report")
                    if (
                        "StartLine" in cause
                        and "EndLine" in cause
                        and cast(int, cause["EndLine"]) < cast(int, cause["StartLine"])
                    ):
                        raise SecretProjectionError("malformed_report")


def _allowlisted_result(result: dict[str, object]) -> dict[str, object]:
    output: dict[str, object] = {
        key: result[key] for key in ("Target", "Class", "Type") if key in result
    }
    for field, allowed in (
        ("Vulnerabilities", _VULNERABILITY_FIELDS),
        ("Misconfigurations", _MISCONFIGURATION_FIELDS),
        ("Licenses", _LICENSE_FIELDS),
    ):
        if field not in result:
            continue
        collection = result[field]
        if type(collection) is not list:
            raise SecretProjectionError("malformed_report")
        output[field] = [
            _allowlisted_finding(item, allowed, field) for item in collection
        ]
    return output


def _allowlisted_finding(value: object, allowed: set[str], collection: str) -> object:
    if type(value) is not dict:
        raise SecretProjectionError("malformed_report")
    output = {key: value[key] for key in allowed if key in value}
    if collection == "Vulnerabilities" and "PkgIdentifier" in output:
        identifier = output["PkgIdentifier"]
        if type(identifier) is dict:
            output["PkgIdentifier"] = (
                {"PURL": identifier["PURL"]} if "PURL" in identifier else {}
            )
    if collection == "Misconfigurations" and "CauseMetadata" in output:
        cause = output["CauseMetadata"]
        if type(cause) is dict:
            output["CauseMetadata"] = {
                key: cause[key] for key in _CAUSE_FIELDS if key in cause
            }
    return output


def _reject_reflections(candidates: set[bytes], documents: tuple[object, ...]) -> None:
    transitions: list[dict[int, int]] = [{}]
    terminal: list[bool] = [False]
    for candidate in candidates:
        state = 0
        for byte in candidate:
            next_state = transitions[state].get(byte)
            if next_state is None:
                if len(transitions) >= MAX_REFLECTION_STATES:
                    raise SecretProjectionError("resource_limit")
                next_state = len(transitions)
                transitions[state][byte] = next_state
                transitions.append({})
                terminal.append(False)
            state = next_state
        terminal[state] = True

    failures = [0] * len(transitions)
    queue: deque[int] = deque()
    for child in transitions[0].values():
        queue.append(child)
    while queue:
        state = queue.popleft()
        for byte, child in transitions[state].items():
            queue.append(child)
            fallback = failures[state]
            while fallback and byte not in transitions[fallback]:
                fallback = failures[fallback]
            failures[child] = transitions[fallback].get(byte, 0)
            terminal[child] = terminal[child] or terminal[failures[child]]

    for document in documents:
        for text in _iter_strings(document):
            try:
                encoded = text.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise SecretProjectionError("malformed_report") from None
            state = 0
            for byte in encoded:
                while state and byte not in transitions[state]:
                    state = failures[state]
                state = transitions[state].get(byte, 0)
                if terminal[state]:
                    raise SecretProjectionError("unsafe_content")


def _canonical_organisation(value: str) -> UUID:
    if type(value) is not str:
        raise SecretProjectionError("malformed_report")
    try:
        parsed = UUID(value)
    except AttributeError, TypeError, ValueError:
        raise SecretProjectionError("malformed_report") from None
    if str(parsed) != value:
        raise SecretProjectionError("malformed_report")
    return parsed
