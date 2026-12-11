from __future__ import annotations

import json

import pytest
from repocheck_api.evidence.json_preflight import (
    MAX_JSON_DEPTH,
    MAX_JSON_STRUCTURAL_ENTRIES,
    ParsedJson,
    StrictJsonError,
    parse_strict_json,
    preflight_json,
)


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b'{"a":[1,2,{"b":"c"}]}', "ok"),
        # Brackets, commas and colons inside strings are not structure.
        (b'{"a":"[{,:}]","b":"\\"[{"}', "ok"),
        (b'{"a":"unterminated}', "malformed"),
        (b'{"a":1}}', "malformed"),
        (b'{"a":[1}', "malformed"),
        (b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1), "too_deep"),
        (b"[" * MAX_JSON_DEPTH + b"]" * MAX_JSON_DEPTH, "ok"),
    ],
)
def test_preflight_classifies_structure(payload: bytes, expected: str) -> None:
    assert preflight_json(payload) == expected


def test_preflight_counts_entries_against_the_limit() -> None:
    at_limit = b"[" + b"0," * (MAX_JSON_STRUCTURAL_ENTRIES - 1) + b"0]"
    assert preflight_json(at_limit) == "ok"
    over_limit = b"[" + b"0," * MAX_JSON_STRUCTURAL_ENTRIES + b"0]"
    assert preflight_json(over_limit) == "too_complex"


def test_preflight_matches_a_reference_scan_on_escaped_strings() -> None:
    document = {
        "text": 'quote " backslash \\ brackets [{}] , :',
        "nested": [{"k": '\\"'}, ["\u0022", "x"]],
    }
    payload = json.dumps(document).encode()
    assert preflight_json(payload) == "ok"
    assert preflight_json(payload, max_entries=10) == "ok"
    assert preflight_json(payload, max_entries=9) == "too_complex"


def test_strict_parse_returns_the_document_only_for_the_parsed_bytes() -> None:
    payload = b'{"SchemaVersion":2,"Results":[{"a":1.5}]}'
    parsed = parse_strict_json(payload)
    assert parsed.document_for(payload) == {
        "SchemaVersion": 2,
        "Results": [{"a": 1.5}],
    }
    # An equal copy (for example re-read from a spool) still matches.
    assert parsed.document_for(bytes(bytearray(payload))) is not None
    assert parsed.document_for(payload + b" ") is None
    assert parsed.document_for(b'{"SchemaVersion":2,"Results":[]}') is None
    assert parsed.document_for(bytearray(payload)) is None  # type: ignore[arg-type]


def test_parsed_json_cannot_pair_a_document_with_other_bytes() -> None:
    with pytest.raises(TypeError):
        ParsedJson(b"{}", {"forged": True}, object())


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b'{"a":1,"a":2}', "malformed"),
        (b'{"a":NaN}', "malformed"),
        (b'{"a":Infinity}', "malformed"),
        (b'{"a":1e999}', "malformed"),
        (b'{"a":"\xff"}', "malformed"),
        (b"\xef\xbb\xbf{}", "malformed"),
        (b'{"a":"unterminated}', "malformed"),
        (b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1), "too_deep"),
        (b"[" + b"0," * MAX_JSON_STRUCTURAL_ENTRIES + b"0]", "too_complex"),
    ],
)
def test_strict_parse_rejects_unsafe_json_with_a_fixed_reason(
    payload: bytes, reason: str
) -> None:
    with pytest.raises(StrictJsonError) as raised:
        parse_strict_json(payload)
    assert raised.value.reason == reason


def test_strict_parse_accepts_a_utf8_bom_only_when_allowed() -> None:
    parsed = parse_strict_json(b"\xef\xbb\xbf{}", utf8_bom=True)
    assert parsed.document_for(b"\xef\xbb\xbf{}") == {}
