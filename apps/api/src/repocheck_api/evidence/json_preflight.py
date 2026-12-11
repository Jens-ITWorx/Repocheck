"""Bounded structural preflight for untrusted JSON before it is materialised.

The scan runs in C-backed regex and byte operations instead of a Python loop
over every byte, so a report near the size limit is checked in well under a
second. Callers map the outcome to their own error vocabulary.
"""

from __future__ import annotations

import json
import math
import re
from typing import Literal

# The adapter SDK caps one report at 10,000 normalised observations. A Trivy
# vulnerability record carries roughly 40-90 structural entries (and somewhat
# more parsed nodes), so 2,000,000 admits a report at that cap with headroom
# while keeping the parsed document within the services' memory limits.
MAX_JSON_STRUCTURAL_ENTRIES = 2_000_000
MAX_JSON_DEPTH = 64

# One complete JSON string, written as an unrolled loop so matching stays
# linear: any run of plain characters, then escape pairs each followed by
# another plain run.
_JSON_STRING = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
_NOT_BRACKETS = bytes(b for b in range(256) if b not in b"{}[]")

PreflightOutcome = Literal["ok", "too_complex", "too_deep", "malformed"]


def preflight_json(
    payload: bytes,
    *,
    max_entries: int = MAX_JSON_STRUCTURAL_ENTRIES,
    max_depth: int = MAX_JSON_DEPTH,
) -> PreflightOutcome:
    """Classify the structure of ``payload`` without building any objects.

    Structural entries are opening brackets plus commas and colons outside
    strings. ``malformed`` means an unterminated string or unbalanced
    brackets; the full JSON parser still decides validity afterwards.
    """
    outside_strings = _JSON_STRING.sub(b"", payload)
    if b'"' in outside_strings:
        return "malformed"
    entries = (
        outside_strings.count(b"{")
        + outside_strings.count(b"[")
        + outside_strings.count(b",")
        + outside_strings.count(b":")
    )
    brackets = outside_strings.translate(None, _NOT_BRACKETS)
    del outside_strings

    depth = 0
    deepest = 0
    for byte in brackets:
        if byte == 0x7B or byte == 0x5B:  # { [
            depth += 1
            if depth > deepest:
                deepest = depth
        else:
            depth -= 1
            if depth < 0:
                return "malformed"
    if deepest > max_depth:
        return "too_deep"
    if entries > max_entries:
        return "too_complex"
    if depth != 0:
        return "malformed"
    return "ok"


class StrictJsonError(ValueError):
    """Fixed-reason parse failure; payload text is never interpolated."""

    def __init__(self, reason: PreflightOutcome) -> None:
        self.reason = reason
        super().__init__(reason)


_SEAL = object()


class ParsedJson:
    """One strict parse of untrusted JSON, bound to the exact bytes it came from.

    The parsed document lets later checks of the same request or job reuse the
    single parse instead of decoding the same bytes again. It is transient and
    never crosses a trust boundary: it is not persisted, queued or logged, and
    a worker re-parses the bytes it reads back from evidence storage. Only
    ``parse_strict_json`` can create one, and ``document_for`` returns the
    document only for byte-identical input, so a caller cannot pair a document
    with different bytes. Consumers must treat the document as read-only.
    """

    __slots__ = ("_document", "_payload")

    def __init__(self, payload: bytes, document: object, seal: object) -> None:
        if seal is not _SEAL or type(payload) is not bytes:
            raise TypeError("ParsedJson is created only by parse_strict_json")
        self._payload = payload
        self._document = document

    def document_for(self, payload: bytes) -> object | None:
        """Return the parsed document if ``payload`` is the parsed bytes."""
        if type(payload) is not bytes:
            return None
        if payload is self._payload or payload == self._payload:
            return self._document
        return None


def parse_strict_json(payload: bytes, *, utf8_bom: bool = False) -> ParsedJson:
    """Preflight and parse untrusted UTF-8 JSON once, with the shared rules.

    Rejects structure over the preflight bounds, invalid UTF-8 (and a UTF-8
    byte-order mark unless ``utf8_bom``), duplicate object keys, ``NaN`` and
    ``Infinity`` constants and non-finite numbers. Raises ``StrictJsonError``
    with ``too_complex``, ``too_deep`` or ``malformed``.
    """
    if type(payload) is not bytes:
        raise StrictJsonError("malformed")
    outcome = preflight_json(payload)
    if outcome != "ok":
        raise StrictJsonError(outcome)
    try:
        text = payload.decode("utf-8-sig" if utf8_bom else "utf-8", errors="strict")
        document = json.loads(
            text,
            object_pairs_hook=_object_without_duplicate_keys,
            parse_constant=_reject_non_json_constant,
            parse_float=_finite_json_float,
        )
    except RecursionError:
        raise StrictJsonError("too_deep") from None
    except UnicodeDecodeError, ValueError, OverflowError:
        raise StrictJsonError("malformed") from None
    return ParsedJson(payload, document, _SEAL)


def _object_without_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_non_json_constant(_value: str) -> object:
    raise ValueError("non-JSON numeric constant")


def _finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


__all__ = [
    "MAX_JSON_DEPTH",
    "MAX_JSON_STRUCTURAL_ENTRIES",
    "ParsedJson",
    "PreflightOutcome",
    "StrictJsonError",
    "parse_strict_json",
    "preflight_json",
]
