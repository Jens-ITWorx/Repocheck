from __future__ import annotations

import json
import math
import re
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from repocheck_api.scans.schemas import (
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_METADATA_BYTES,
    Execution,
    Report,
    Source,
)

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_REVISION_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-fA-F]{64}$")


class IngestEnvelopeV2Error(ValueError):
    """Safe validation failure for untrusted v2 scan metadata."""

    code = "SCAN_INVALID_METADATA"
    message = "The scan metadata envelope is invalid."

    def __init__(self) -> None:
        super().__init__(self.message)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, strict=True)


def _canonical_uuid(value: str | None) -> str | None:
    if value is None:
        return None
    if _UUID_PATTERN.fullmatch(value) is None:
        raise ValueError("canonical UUID required")
    try:
        if str(UUID(value)) != value:
            raise ValueError("canonical UUID required")
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("canonical UUID required") from exc
    return value


class SubjectV2(_StrictModel):
    type: Literal[
        "repository",
        "artifact",
        "image",
        "filesystem",
        "sbom",
        "runtime_image",
        "assessment_source",
    ]
    project_id: str | None = Field(
        default=None, alias="projectId", min_length=36, max_length=36
    )
    repository_id: str | None = Field(
        default=None, alias="repositoryId", min_length=36, max_length=36
    )
    revision: str | None = Field(default=None, pattern=_REVISION_PATTERN.pattern)
    artifact_digest: str | None = Field(
        default=None,
        alias="artifactDigest",
        pattern=_DIGEST_PATTERN.pattern,
    )
    image_reference: str | None = Field(
        default=None,
        alias="imageReference",
        max_length=512,
    )
    external_assessment_id: str | None = Field(
        default=None, alias="externalAssessmentId", min_length=36, max_length=36
    )
    assessment_source_digest: str | None = Field(
        default=None, alias="assessmentSourceDigest", pattern=_DIGEST_PATTERN.pattern
    )
    runtime_host_id: str | None = Field(
        default=None, alias="runtimeHostId", min_length=36, max_length=36
    )

    @field_validator("project_id", "repository_id")
    @classmethod
    def validate_ids(cls, value: str | None) -> str | None:
        return _canonical_uuid(value)

    @field_validator("revision")
    @classmethod
    def normalize_revision(cls, value: str | None) -> str | None:
        return value.lower() if value is not None else None

    @field_validator("artifact_digest")
    @classmethod
    def normalize_artifact_digest(cls, value: str | None) -> str | None:
        return value.lower() if value is not None else None

    @field_validator("image_reference")
    @classmethod
    def validate_image_reference(cls, value: str | None) -> str | None:
        if value is not None and (
            not value or len(value) > 512 or not value.isprintable()
        ):
            raise ValueError("invalid image reference")
        return value

    @model_validator(mode="after")
    def validate_target_shape(self) -> SubjectV2:
        if self.type == "runtime_image":
            _canonical_uuid(self.runtime_host_id)
            if self.runtime_host_id is None:
                raise ValueError("runtime host binding required")
        elif self.runtime_host_id is not None:
            raise ValueError("runtime binding is not permitted")
        if self.type == "assessment_source":
            if (
                self.external_assessment_id is None
                or self.assessment_source_digest is None
                or any(
                    value is not None
                    for value in (
                        self.artifact_digest,
                        self.project_id,
                        self.repository_id,
                        self.revision,
                        self.image_reference,
                        self.runtime_host_id,
                    )
                )
            ):
                raise ValueError("Exact assessment binding required")
            _canonical_uuid(self.external_assessment_id)
            return self
        if (
            self.external_assessment_id is not None
            or self.assessment_source_digest is not None
        ):
            raise ValueError("Assessment binding not permitted")
        if self.type in {"repository", "filesystem"}:
            if (
                self.repository_id is None
                or self.revision is None
                or self.artifact_digest is not None
                or self.image_reference is not None
            ):
                raise ValueError("verified source target required")
        elif (
            self.artifact_digest is None
            or self.revision is not None
            or self.project_id is not None
            or self.repository_id is not None
            or (self.image_reference is not None and self.type != "image")
        ):
            raise ValueError("immutable artifact target required")
        return self

    @property
    def target_identity(self) -> str:
        if (
            self.type == "assessment_source"
            and self.assessment_source_digest is not None
        ):
            return self.assessment_source_digest
        if self.revision is not None:
            algorithm = "sha1" if len(self.revision) == 40 else "sha256"
            return f"git:{algorithm}:{self.revision}"
        if self.artifact_digest is None:
            raise IngestEnvelopeV2Error
        return self.artifact_digest


class IngestEnvelopeV2(_StrictModel):
    schema_version: Literal["2"] = Field(alias="schemaVersion")
    scan_run_id: str = Field(alias="scanRunId", min_length=36, max_length=36)
    receipt_id: str = Field(alias="receiptId", min_length=36, max_length=36)
    source: Source
    subject: SubjectV2
    execution: Execution
    report: Report

    @field_validator("scan_run_id", "receipt_id")
    @classmethod
    def validate_ids(cls, value: str) -> str:
        return _canonical_uuid(value) or value

    @property
    def target_identity(self) -> str:
        return self.subject.target_identity


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _check_nesting(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting limit exceeded")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("invalid JSON nesting")


def _check_structure(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            raise ValueError("JSON structure limit exceeded")
        if isinstance(current, dict):
            nodes += len(current)
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON structure limit exceeded")
            for key, nested in current.items():
                key.encode("utf-8")
                stack.append((nested, depth + 1))
        elif isinstance(current, list):
            stack.extend((nested, depth + 1) for nested in current)
        elif isinstance(current, str):
            current.encode("utf-8")
        elif isinstance(current, float) and not math.isfinite(current):
            raise ValueError("non-finite JSON number")


def parse_envelope_v2(raw: bytes) -> IngestEnvelopeV2:
    """Parse the bounded, strict v2 JSON envelope without exposing input text."""
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_METADATA_BYTES:
            raise ValueError("metadata limit exceeded")
        text = raw.decode("utf-8", errors="strict")
        _check_nesting(text)
        decoded = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        if not isinstance(decoded, dict):
            raise ValueError("metadata must be an object")
        _check_structure(decoded)
        return IngestEnvelopeV2.model_validate(decoded)
    except IngestEnvelopeV2Error:
        raise
    except (
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        OverflowError,
        ValueError,
        TypeError,
        ValidationError,
    ):
        raise IngestEnvelopeV2Error from None


__all__ = ["IngestEnvelopeV2", "IngestEnvelopeV2Error", "parse_envelope_v2"]
