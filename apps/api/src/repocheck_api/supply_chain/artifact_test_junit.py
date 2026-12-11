"""Offline, bounded pytest JUnit conversion; no independent execution authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.parsers import expat

from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.offline_files import publish_new_file, read_regular_file
from repocheck_api.supply_chain.artifact_evidence import (
    DIGEST,
    MAX_BYTES,
    ArtifactEvidenceError,
    parse_statement,
)

PROFILE = "pytest-junit-artifact-v1"
REPORT_LIMIT = 8 * 1024 * 1024
BINDING_LIMIT = 8192
_COUNTS = {"tests", "errors", "failures", "skipped"}
_FIELDS = {
    "artifactDigest",
    "repositoryId",
    "repositoryRevisionId",
    "provenanceId",
    "executionId",
    "startedAt",
    "finishedAt",
    "suiteVersionDigest",
}


class JUnitConversionError(ValueError):
    """A fixed diagnostic never containing XML, filenames or binding values."""


def _invalid() -> JUnitConversionError:
    return JUnitConversionError("ARTIFACT_TEST_JUNIT_INVALID")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise _invalid()
    return dict(pairs)


class _Report:
    def __init__(self) -> None:
        self.path: list[str] = []
        self.elements = 0
        self.suite_name: str | None = None
        self.counts: dict[str, int] = {}
        self.cases: dict[str, str] = {}
        self.current_id: str | None = None
        self.outcome: str | None = None

    def start(self, tag: str, attrs: dict[str, str]) -> None:
        self.elements += 1
        self.path.append(tag)
        if self.elements > 50000 or len(self.path) > 8:
            raise _invalid()
        path = self.path
        allowed: set[str]
        if path == ["testsuites"]:
            allowed = {"name"}
        elif path == ["testsuites", "testsuite"]:
            allowed = _COUNTS | {"name", "time", "timestamp", "hostname"}
            if self.suite_name is not None or not attrs.get("name"):
                raise _invalid()
            self.suite_name = attrs["name"]
            for field in _COUNTS:
                value = attrs.get(field, "")
                if not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})", value):
                    raise _invalid()
                self.counts[field] = int(value)
        elif path == ["testsuites", "testsuite", "testcase"]:
            allowed = {"classname", "name", "time", "file", "line"}
            if not attrs.get("name") or len(self.cases) >= 10000:
                raise _invalid()
            identity = [
                PROFILE,
                self.suite_name,
                attrs.get("classname", ""),
                attrs["name"],
            ]
            if any(type(part) is not str or len(part) > 4096 for part in identity):
                raise _invalid()
            self.current_id = (
                "junit-" + hashlib.sha256(canonical_json(identity).encode()).hexdigest()
            )
            if self.current_id in self.cases:
                raise _invalid()
            self.outcome = None
        elif path[:-1] == ["testsuites", "testsuite", "testcase"] and tag in {
            "failure",
            "error",
            "skipped",
        }:
            allowed = {"type", "message"}
            if self.outcome is not None:
                raise _invalid()
            self.outcome = {
                "failure": "failed",
                "error": "error",
                "skipped": "skipped",
            }[tag]
        elif path[:-1] in (
            ["testsuites", "testsuite"],
            ["testsuites", "testsuite", "testcase"],
        ) and tag in {"properties", "system-out", "system-err"}:
            allowed = set()
        elif (
            path[:-1]
            in (
                ["testsuites", "testsuite", "properties"],
                ["testsuites", "testsuite", "testcase", "properties"],
            )
            and tag == "property"
        ):
            allowed = {"name", "value"}
        else:
            raise _invalid()
        if set(attrs) - allowed:
            raise _invalid()

    def text(self, value: str) -> None:
        if value.strip() and (
            not self.path
            or self.path[-1]
            not in {
                "property",
                "system-out",
                "system-err",
                "failure",
                "error",
                "skipped",
            }
        ):
            raise _invalid()

    def end(self, tag: str) -> None:
        if tag == "testcase":
            if self.current_id is None:
                raise _invalid()
            self.cases[self.current_id] = self.outcome or "passed"
            self.current_id = None
        self.path.pop()

    def finish(self) -> list[dict[str, str]]:
        outcomes = Counter(self.cases.values())
        if (
            not self.cases
            or self.path
            or self.counts
            != {
                "tests": len(self.cases),
                "errors": outcomes["error"],
                "failures": outcomes["failed"],
                "skipped": outcomes["skipped"],
            }
        ):
            raise _invalid()
        return [
            {"caseId": key, "outcome": self.cases[key]} for key in sorted(self.cases)
        ]


def _cases(raw: bytes) -> list[dict[str, str]]:
    if type(raw) is not bytes or not raw or len(raw) > REPORT_LIMIT:
        raise _invalid()
    report = _Report()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = report.start
    parser.EndElementHandler = report.end
    parser.CharacterDataHandler = report.text

    def refuse(*_args: Any) -> None:
        raise _invalid()

    def declaration(_version: str, encoding: str | None, _standalone: int) -> None:
        if encoding is not None and encoding.lower() not in {"utf-8", "utf8"}:
            raise _invalid()

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = lambda *_: 0
    parser.XmlDeclHandler = declaration
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        # Predecode excludes UTF-16/legacy encodings, including without a declaration.
        text = raw.decode("utf-8")
        if "\x00" in text:
            raise _invalid()
        parser.Parse(text, True)
    except UnicodeError, expat.ExpatError, RecursionError:
        raise _invalid() from None
    return report.finish()


def convert(report: bytes, binding: bytes, *, at: datetime) -> bytes:
    """Return only the existing statement schema; preserve claim authority."""
    if type(binding) is not bytes or len(binding) > BINDING_LIMIT:
        raise _invalid()
    try:
        values = json.loads(binding.decode("utf-8"), object_pairs_hook=_unique)
        if (
            type(values) is not dict
            or set(values) != _FIELDS | {"schemaVersion", "reportSha256"}
            or values["schemaVersion"] != PROFILE
            or type(values["reportSha256"]) is not str
            or DIGEST.fullmatch(values["reportSha256"]) is None
            or type(report) is not bytes
            or len(report) > REPORT_LIMIT
            or values["reportSha256"] != "sha256:" + hashlib.sha256(report).hexdigest()
        ):
            raise _invalid()
        statement = {field: values[field] for field in _FIELDS}
        statement.update(schemaVersion="artifact-test-evidence-v1", cases=[])
        # Validate bindings before processing any report structure.
        parse_statement(canonical_json(statement).encode(), at=at)
        statement["cases"] = _cases(report)
        encoded = canonical_json(statement).encode()
        parse_statement(encoded, at=at)
        return encoded
    except ValueError, ArtifactEvidenceError, RecursionError:
        raise _invalid() from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        encoded = convert(
            read_regular_file(args.report, REPORT_LIMIT),
            read_regular_file(args.binding, BINDING_LIMIT),
            at=datetime.now(UTC),
        )
        if len(encoded) > MAX_BYTES:
            raise _invalid()
        publish_new_file(args.output, encoded)
    except JUnitConversionError, OSError:
        sys.stderr.write("ARTIFACT_TEST_JUNIT_CONVERSION_FAILED\n")
        return 2
    sys.stderr.write("ARTIFACT_TEST_STATEMENT_WRITTEN\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
