from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    ValidationError,
    field_validator,
    model_validator,
)

MAX_METADATA_BYTES = 256 * 1024
MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 20_000

_REVISION_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_RFC3339_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)


class IngestEnvelopeError(ValueError):
    """Safe validation failure for untrusted scan metadata."""

    code = "SCAN_INVALID_METADATA"
    message = "The scan metadata envelope is invalid."

    def __init__(self) -> None:
        super().__init__(self.message)


class _StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        strict=True,
    )


def _printable_bounded(value: str | None, maximum: int) -> str | None:
    if value is None:
        return None
    if not value or len(value) > maximum or not value.isprintable():
        raise ValueError("invalid printable identifier")
    return value


class Source(_StrictModel):
    kind: Literal["trivy"]
    version: str = Field(min_length=1, max_length=128)
    adapter_hint: Literal["trivy-json"] = Field(alias="adapterHint")

    @field_validator("version")
    @classmethod
    def validate_version(cls, value: str) -> str:
        return _printable_bounded(value, 128) or value


class Subject(_StrictModel):
    type: Literal["repository", "artifact", "image", "filesystem", "sbom"]
    project_id: None = Field(default=None, alias="projectId")
    repository_id: None = Field(default=None, alias="repositoryId")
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
    external_assessment_id: None = Field(default=None, alias="externalAssessmentId")
    runtime_host_id: None = Field(default=None, alias="runtimeHostId")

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
        return _printable_bounded(value, 512)

    @model_validator(mode="after")
    def validate_target_shape(self) -> Subject:
        if self.type in {"repository", "filesystem"}:
            if self.revision is None or self.artifact_digest is not None:
                raise ValueError("revision target required")
            if self.image_reference is not None:
                raise ValueError("image reference conflicts with revision target")
        else:
            if self.artifact_digest is None or self.revision is not None:
                raise ValueError("artifact digest target required")
            if self.image_reference is not None and self.type != "image":
                raise ValueError("image reference conflicts with subject type")
        return self


class Execution(_StrictModel):
    run_id: str | None = Field(default=None, alias="runId", max_length=256)
    pipeline: str | None = Field(default=None, max_length=256)
    environment: Literal[
        "ci", "development", "test", "staging", "production", "external"
    ]
    started_at: datetime = Field(alias="startedAt")
    completed_at: datetime = Field(alias="completedAt")

    @field_validator("run_id", "pipeline")
    @classmethod
    def validate_execution_text(cls, value: str | None) -> str | None:
        return _printable_bounded(value, 256)

    @field_validator("started_at", "completed_at", mode="before")
    @classmethod
    def parse_rfc3339(cls, value: object) -> datetime:
        if not isinstance(value, str) or not _RFC3339_PATTERN.fullmatch(value):
            raise ValueError("RFC 3339 timestamp with timezone required")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("invalid RFC 3339 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timestamp timezone required")
        try:
            return parsed.astimezone(UTC)
        except (OverflowError, ValueError) as exc:
            raise ValueError("timestamp is outside the supported range") from exc

    @model_validator(mode="after")
    def validate_time_order(self) -> Execution:
        if self.completed_at < self.started_at:
            raise ValueError("execution times are not ordered")
        return self


class Report(_StrictModel):
    format: Literal["trivy-json"]
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    size: Annotated[StrictInt, Field(ge=1, le=MAX_REPORT_BYTES)]

    @field_validator("sha256")
    @classmethod
    def normalize_sha256(cls, value: str) -> str:
        return value.lower()


class IngestEnvelope(_StrictModel):
    schema_version: Literal["1"] = Field(alias="schemaVersion")
    source: Source
    subject: Subject
    execution: Execution
    report: Report

    @property
    def target_identity(self) -> str:
        if self.subject.revision is not None:
            algorithm = "sha1" if len(self.subject.revision) == 40 else "sha256"
            return f"git:{algorithm}:{self.subject.revision}"
        digest = self.subject.artifact_digest
        if digest is None:
            raise IngestEnvelopeError
        return digest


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


def parse_envelope(raw: bytes) -> IngestEnvelope:
    """Parse and strictly validate a bounded, untrusted scan envelope."""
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
        return IngestEnvelope.model_validate(decoded)
    except IngestEnvelopeError:
        raise
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        OverflowError,
        ValueError,
        TypeError,
        ValidationError,
    ):
        raise IngestEnvelopeError from None


__all__ = ["IngestEnvelope", "IngestEnvelopeError", "parse_envelope"]
