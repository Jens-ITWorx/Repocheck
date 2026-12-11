"""JUnit conversion keeps all outcomes and existing registration authority."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.supply_chain.artifact_evidence import parse_statement
from repocheck_api.supply_chain.artifact_test_junit import (
    PROFILE,
    REPORT_LIMIT,
    JUnitConversionError,
    convert,
    main,
)
from test_artifact_evidence import subject as subject

AT = datetime(2026, 11, 17, tzinfo=UTC)
CASES = [
    '<testcase classname="tests.component" name="passed" time="0.01"><system-out>private log</system-out></testcase>',
    '<testcase classname="tests.component" name="failed"><failure message="private failure">private path</failure></testcase>',
    '<testcase classname="tests.component" name="errored"><error type="private exception">private trace</error></testcase>',
    '<testcase classname="tests.component" name="skipped"><skipped message="private reason"/></testcase>',
]


def report(cases=CASES, *, tests=4, failures=1, errors=1, skipped=1):
    return (
        '<?xml version="1.0" encoding="utf-8"?><testsuites name="pytest tests">'
        f'<testsuite name="pytest" tests="{tests}" failures="{failures}" errors="{errors}" skipped="{skipped}" timestamp="2026-01-01T00:00:00" time="1.0" hostname="private-host">'
        '<properties><property name="private-key" value="private-value"/></properties>'
        + "".join(cases)
        + "</testsuite></testsuites>"
    ).encode()


def binding(raw, document=None):
    values = document or {
        "artifactDigest": "sha256:" + "a" * 64,
        "repositoryId": str(uuid4()),
        "repositoryRevisionId": str(uuid4()),
        "provenanceId": str(uuid4()),
        "executionId": str(uuid4()),
        "startedAt": "2026-01-01T00:00:00Z",
        "finishedAt": "2026-01-01T00:01:00Z",
        "suiteVersionDigest": "sha256:" + "b" * 64,
    }
    values = {
        key: value
        for key, value in values.items()
        if key not in {"cases", "schemaVersion"}
    }
    return json.dumps(
        {
            **values,
            "schemaVersion": PROFILE,
            "reportSha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        }
    ).encode()


def test_deterministic_outcomes_and_no_raw_labels_or_logs():
    raw = report()
    bindings = binding(raw)
    encoded = convert(raw, bindings, at=AT)
    statement = parse_statement(encoded, at=AT)
    assert encoded == canonical_json(statement).encode()
    assert sorted(case["outcome"] for case in statement["cases"]) == [
        "error",
        "failed",
        "passed",
        "skipped",
    ]
    expected = (
        "junit-"
        + hashlib.sha256(
            canonical_json([PROFILE, "pytest", "tests.component", "passed"]).encode()
        ).hexdigest()
    )
    assert {"caseId": expected, "outcome": "passed"} in statement["cases"]
    assert all(
        value not in encoded
        for value in (b"private", b"tests.component", b"reportSha256", b"hostname")
    )
    reversed_report = report(list(reversed(CASES)))
    assert (
        convert(reversed_report, binding(reversed_report, json.loads(bindings)), at=AT)
        == encoded
    )


def test_malformed_counts_ambiguous_duplicate_unknown_or_empty_never_pass():
    invalid = [
        report(tests=5),
        report(errors=0),
        report([], tests=0, failures=0, errors=0, skipped=0),
        report(CASES + [CASES[0]], tests=5),
        report(
            [CASES[0].replace("</testcase>", "<error/><failure/></testcase>")],
            tests=1,
            failures=1,
            errors=1,
            skipped=0,
        ),
        report().replace(b"<testcase", b"<unknown", 1),
        report().replace(b'name="passed"', b'name="passed" result="ok"'),
        report().replace(b"</testsuite>", b"<testsuite/></testsuite>"),
        report().replace(
            b"<testsuites ", b'<testsuites xmlns="https://example.invalid/" '
        ),
        report().replace(b'name="passed"', b'name="' + b"a" * 4097 + b'"'),
        report().replace(b"<failure ", b"<failure><nested/></failure><failure "),
    ]
    for raw in invalid:
        with pytest.raises(JUnitConversionError, match="ARTIFACT_TEST_JUNIT_INVALID"):
            convert(raw, binding(raw), at=AT)


def test_dtd_entities_non_utf8_and_input_budgets_are_refused():
    inputs = [
        b'<!DOCTYPE testsuites [<!ENTITY attack "value">]>' + report(),
        b'<!DOCTYPE testsuites SYSTEM "file:///private">' + report(),
        report().decode().encode("utf-16"),
        report().replace(b"utf-8", b"iso-8859-1"),
        b"x" * (REPORT_LIMIT + 1),
    ]
    for raw in inputs:
        with pytest.raises(JUnitConversionError):
            convert(raw, binding(raw), at=AT)


def test_exact_binding_hash_fields_and_time_checks():
    raw = report()
    base = json.loads(binding(raw))
    changes: list[dict[str, object]] = [
        {"reportSha256": "sha256:" + "0" * 64},
        {"unknown": "ignored?"},
        {"finishedAt": "2099-01-01T00:01:00Z"},
        {"repositoryId": "foreign-invalid"},
        {"startedAt": "2026-02-01T00:01:00Z"},
        {"suiteVersionDigest": None},
    ]
    for change in changes:
        with pytest.raises(JUnitConversionError):
            convert(raw, json.dumps({**base, **change}).encode(), at=AT)
    with pytest.raises(JUnitConversionError):
        convert(
            raw,
            json.dumps(base)
            .replace('"schemaVersion":', '"schemaVersion":"duplicate","schemaVersion":')
            .encode(),
            at=AT,
        )


def test_cli_exclusive_output_and_fixed_diagnostics(tmp_path, capsys, monkeypatch):
    source, bindings, output = (
        tmp_path / name for name in ("report.xml", "binding.json", "statement.json")
    )
    raw = report()
    source.write_bytes(raw)
    bindings.write_bytes(binding(raw))
    args = [
        "--report",
        str(source),
        "--binding",
        str(bindings),
        "--output",
        str(output),
    ]
    assert main(args) == 0
    original = output.read_bytes()
    assert main(args) == 2 and output.read_bytes() == original
    output.unlink()

    def interrupted_write(_descriptor):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", interrupted_write)
        assert main(args) == 2 and not output.exists()
    assert set(tmp_path.iterdir()) == {source, bindings}
    assert main(["--report", str(tmp_path), *args[2:]]) == 2 and not output.exists()

    source.write_bytes(b"malformed private input")
    assert main(args) == 2 and not output.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private" not in captured.err and str(source) not in captured.err
    assert "simulated" not in captured.err


def test_converted_report_registers_through_real_api_without_new_authority(subject):
    client, _, headers, _, document, _ = subject
    raw = report()
    statement = convert(raw, binding(raw, document), at=AT).decode()
    response = client.post(
        "/api/v1/artifact-evidence/uploads",
        headers=headers,
        json={
            "schemaVersion": "artifact-evidence-upload-v1",
            "requestId": str(uuid4()),
            "provenanceId": document["provenanceId"],
            "statementUTF8": statement,
        },
    )
    assert response.status_code == 201, response.text
    claim = response.json()
    assert claim["counts"] == {
        "total": 4,
        "passed": 1,
        "failed": 1,
        "error": 1,
        "skipped": 1,
    }
    assert claim["authority"] == "authenticated_registration_claim"
    assert {gap["reason"] for gap in claim["gaps"]} == {
        "source_artifact_link_not_independently_verified",
        "test_execution_not_independently_verified",
    }
