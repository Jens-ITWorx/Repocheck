from __future__ import annotations

import json
import math
from typing import Any, Literal

from repocheck_api.evidence import ALLOWED_CONTENT_TYPES, EvidenceError
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_DEPTH as MAX_REPORT_DEPTH,
)
from repocheck_api.evidence.json_preflight import ParsedJson, preflight_json

_JSON_CONTENT_TYPES = ALLOWED_CONTENT_TYPES - {"application/octet-stream"}


class _InvalidJSON(ValueError):
    pass


def validate_evidence_json(
    payload: bytes,
    content_type: str,
    *,
    require_trivy: bool = False,
    parsed: ParsedJson | None = None,
) -> None:
    """Reject known secret collections in bounded JSON evidence.

    JSON-like bodies are preflighted for nesting and structural complexity
    before ``json.loads`` materializes them. Duplicate keys, non-JSON numeric
    constants and non-empty ``Secrets`` keys (case-insensitive, including
    escaped JSON keys) are rejected. The exact accepted bytes are retained.
    This is an admission fence, not a general-purpose secret scanner.

    ``parsed`` is a strict parse of exactly ``payload`` made earlier in the
    same request or job; it replaces only the preflight and parse, never the
    encoding, secret-collection or Trivy shape checks below.
    """
    json_like = content_type in _JSON_CONTENT_TYPES or _starts_like_json(payload)
    if not require_trivy and not json_like:
        return
    if _has_non_utf8_json_encoding(payload):
        _unsupported_report()

    document: Any = None if parsed is None else parsed.document_for(payload)
    if document is None:
        try:
            _preflight_json(payload)
            document = json.loads(
                payload,
                object_pairs_hook=_object_without_duplicate_keys,
                parse_constant=_reject_non_json_constant,
                parse_float=_finite_json_float,
            )
        except UnicodeDecodeError, ValueError, RecursionError:
            _unsupported_report()

    _check_secret_collections(document)

    if require_trivy:
        if not isinstance(document, dict):
            _unsupported_report()
        schema_version = document.get("SchemaVersion")
        # Trivy omits this collection when there are no result sections. Its
        # absence is compatible input; an explicit null or mistyped collection
        # remains malformed and never establishes authoritative coverage.
        results = document.get("Results", [])
        if (
            isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or not isinstance(results, list)
        ):
            _unsupported_report()


def _starts_like_json(payload: bytes) -> bool:
    if payload.startswith(
        (
            b"\xff\xfe",
            b"\xfe\xff",
            b"\x00\x00\xfe\xff",
            b"\xff\xfe\x00\x00",
        )
    ):
        return True
    if _starts_like_utf16_or_utf32_json(payload):
        return True

    if payload.startswith(b"\xef\xbb\xbf"):
        payload = payload[3:]
    for byte in payload:
        if byte in b" \t\r\n":
            continue
        return byte in (ord("{"), ord("["))
    return False


def _starts_like_utf16_or_utf32_json(payload: bytes) -> bool:
    # JSON sent as application/octet-stream must still pass through the JSON
    # admission fence if it is encoded as UTF-16/32 rather than UTF-8.
    for unit_size, little_endian in ((4, True), (4, False), (2, True), (2, False)):
        start = 0
        while start + unit_size <= len(payload):
            unit = payload[start : start + unit_size]
            if unit == _encode_json_char(" ", unit_size, little_endian) or unit in {
                _encode_json_char("\t", unit_size, little_endian),
                _encode_json_char("\r", unit_size, little_endian),
                _encode_json_char("\n", unit_size, little_endian),
            }:
                start += unit_size
                continue
            if unit in {
                _encode_json_char("{", unit_size, little_endian),
                _encode_json_char("[", unit_size, little_endian),
            }:
                return True
            break
    return False


def _encode_json_char(character: str, size: int, little_endian: bool) -> bytes:
    byteorder: Literal["little", "big"] = "little" if little_endian else "big"
    return ord(character).to_bytes(size, byteorder=byteorder)


def _has_non_utf8_json_encoding(payload: bytes) -> bool:
    if payload.startswith(
        (
            b"\xff\xfe",
            b"\xfe\xff",
            b"\x00\x00\xfe\xff",
            b"\xff\xfe\x00\x00",
        )
    ):
        return True
    if payload.startswith(b"\xef\xbb\xbf"):
        return False
    return _starts_like_utf16_or_utf32_json(payload)


def _preflight_json(payload: bytes) -> None:
    if preflight_json(payload) != "ok":
        _unsupported_report()


def _object_without_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJSON
        result[key] = value
    return result


def _reject_non_json_constant(_value: str) -> object:
    raise _InvalidJSON


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise _InvalidJSON
    return number


def _check_secret_collections(document: object) -> None:
    stack: list[tuple[object, int]] = [(document, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > MAX_REPORT_DEPTH:
            _unsupported_report()

        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str) and key.casefold() == "secrets":
                    if child is None or child == []:
                        pass
                    elif isinstance(child, (list, dict, str)) and len(child) > 0:
                        raise EvidenceError(
                            "EVIDENCE_SECRET_CONTENT",
                            "Evidence containing discovered secret data is not accepted.",
                            422,
                        )
                    else:
                        _unsupported_report()
                stack.append((child, depth + 1))
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _unsupported_report() -> None:
    raise EvidenceError(
        "EVIDENCE_UNSUPPORTED_REPORT",
        "The supplied JSON evidence is malformed or uses an unsupported format.",
        422,
    )
