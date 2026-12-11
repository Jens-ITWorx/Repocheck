"""Allowlisted provenance parsing: in-toto Statements with SLSA predicates (E01).

Pure and bounded. Accepted inputs are a bare in-toto Statement or a DSSE
envelope carrying one. Only the listed statement and predicate types are
understood; anything else is refused with a fixed code and the evidence stays
untouched. Signatures are not verified here (E02), so every parsed statement
is ``unverified``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast

PARSER_VERSION = "provenance-v1"
MAX_BYTES = 4 * 1024 * 1024
MAX_SUBJECTS_KEPT = 200
MAX_MATERIALS = 500
MAX_DEPTH = 64
STATEMENT_TYPES = (
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v0.1",
)
PREDICATE_TYPES = ("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2")
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
_HEX = re.compile(r"[0-9a-f]{64}\Z")


class ProvenanceError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Subject:
    name: str | None
    sha256: str


@dataclass(frozen=True, slots=True)
class Material:
    uri: str | None
    sha256: str | None


@dataclass(frozen=True, slots=True)
class ParsedProvenance:
    envelope: str
    statement_type: str
    predicate_type: str
    statement_sha256: str
    subjects: tuple[Subject, ...]
    subject_count: int
    builder_id: str | None
    build_type: str | None
    invocation_id: str | None
    started_on: datetime | None
    finished_on: datetime | None
    materials: tuple[Material, ...]
    materials_truncated: bool


def _strict_json(data: bytes) -> object:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len({key for key, _ in pairs}) != len(pairs):
            raise ProvenanceError("PROVENANCE_INVALID")
        return dict(pairs)

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except UnicodeDecodeError, ValueError, RecursionError:
        raise ProvenanceError("PROVENANCE_INVALID") from None
    _depth(value, 0)
    return value


def _depth(value: object, level: int) -> None:
    if level > MAX_DEPTH:
        raise ProvenanceError("PROVENANCE_LIMIT_EXCEEDED")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)


def _text(value: object, limit: int = 2048) -> str | None:
    if value is None or value == "":
        return None
    if type(value) is not str or len(value) > limit or not value.isprintable():
        raise ProvenanceError("PROVENANCE_INVALID")
    return value


def _time(value: object) -> datetime | None:
    text = _text(value, 64)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ProvenanceError("PROVENANCE_INVALID") from None
    if parsed.tzinfo is None:
        raise ProvenanceError("PROVENANCE_INVALID")
    return parsed.astimezone(UTC)


def _record(value: object) -> dict[str, object]:
    if type(value) is not dict:
        raise ProvenanceError("PROVENANCE_INVALID")
    return cast(dict[str, object], value)


def _sha256(digest_set: object, *, required: bool) -> str | None:
    if digest_set is None and not required:
        return None
    digests = _record(digest_set)
    value = digests.get("sha256")
    if value is None and not required:
        return None
    if type(value) is not str or not _HEX.fullmatch(value):
        raise ProvenanceError("PROVENANCE_INVALID")
    return value


def _unwrap(document: object) -> tuple[str, dict[str, object], bytes]:
    root = _record(document)
    if "payloadType" in root:
        if set(root) - {"payloadType", "payload", "signatures"}:
            raise ProvenanceError("PROVENANCE_INVALID")
        if root["payloadType"] != DSSE_PAYLOAD_TYPE:
            raise ProvenanceError("PROVENANCE_UNSUPPORTED")
        payload = root.get("payload")
        if type(payload) is not str or not payload:
            raise ProvenanceError("PROVENANCE_INVALID")
        try:
            raw = base64.b64decode(payload, validate=True)
        except binascii.Error, ValueError:
            raise ProvenanceError("PROVENANCE_INVALID") from None
        if len(raw) > MAX_BYTES:
            raise ProvenanceError("PROVENANCE_LIMIT_EXCEEDED")
        # Signatures are kept in the raw evidence and verified only in E02.
        return "dsse", _record(_strict_json(raw)), raw
    return "statement", root, b""


def parse_provenance(data: bytes) -> ParsedProvenance:
    if len(data) > MAX_BYTES:
        raise ProvenanceError("PROVENANCE_LIMIT_EXCEEDED")
    envelope, statement, payload = _unwrap(_strict_json(data))
    statement_bytes = payload or data
    statement_type = statement.get("_type")
    predicate_type = statement.get("predicateType")
    if statement_type not in STATEMENT_TYPES or predicate_type not in PREDICATE_TYPES:
        raise ProvenanceError("PROVENANCE_UNSUPPORTED")
    raw_subjects = statement.get("subject", [])
    if type(raw_subjects) is not list:
        raise ProvenanceError("PROVENANCE_INVALID")
    subjects = []
    for item in raw_subjects:
        entry = _record(item)
        subjects.append(
            Subject(
                name=_text(entry.get("name"), 1024),
                sha256=cast(str, _sha256(entry.get("digest"), required=True)),
            )
        )
    predicate = _record(statement.get("predicate"))
    if predicate_type == "https://slsa.dev/provenance/v1":
        definition = _record(predicate.get("buildDefinition"))
        run = _record(predicate.get("runDetails"))
        builder = _record(run.get("builder", {}))
        metadata = _record(run.get("metadata", {}))
        build_type = _text(definition.get("buildType"))
        raw_materials = definition.get("resolvedDependencies", [])
        invocation = _text(metadata.get("invocationId"), 256)
        started, finished = (
            _time(metadata.get("startedOn")),
            _time(metadata.get("finishedOn")),
        )
    else:
        builder = _record(predicate.get("builder", {}))
        metadata = _record(predicate.get("metadata", {}))
        build_type = _text(predicate.get("buildType"))
        raw_materials = predicate.get("materials", [])
        invocation = _text(metadata.get("buildInvocationID"), 256)
        started = _time(metadata.get("buildStartedOn"))
        finished = _time(metadata.get("buildFinishedOn"))
    if type(raw_materials) is not list:
        raise ProvenanceError("PROVENANCE_INVALID")
    materials = []
    for item in raw_materials[:MAX_MATERIALS]:
        entry = _record(item)
        materials.append(
            Material(
                uri=_text(entry.get("uri")),
                sha256=_sha256(entry.get("digest"), required=False),
            )
        )
    unique_subjects = sorted(
        {(item.name or "", item.sha256): item for item in subjects}.values(),
        key=lambda item: (item.sha256, item.name or ""),
    )
    return ParsedProvenance(
        envelope=envelope,
        statement_type=cast(str, statement_type),
        predicate_type=cast(str, predicate_type),
        statement_sha256=hashlib.sha256(statement_bytes).hexdigest(),
        subjects=tuple(unique_subjects[:MAX_SUBJECTS_KEPT]),
        subject_count=len(unique_subjects),
        builder_id=_text(builder.get("id")),
        build_type=build_type,
        invocation_id=invocation,
        started_on=started,
        finished_on=finished,
        materials=tuple(materials),
        materials_truncated=len(raw_materials) > MAX_MATERIALS,
    )
