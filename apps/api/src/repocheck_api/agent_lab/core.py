"""Pure source identities, fixed suite contracts and independent score arithmetic.

No function here executes code or authenticates observations. A later qualified
evaluator boundary must verify observations before these scores can be retained.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata

CHALLENGE_KEY = "python-http-upload-v1"
SCORING_VERSION = "lab-case-counts-v1"
MAX_SOURCE_BYTES = 1048576
MAX_FILE_BYTES = 65536
MAX_FILES = 128
MAX_BODY_BYTES = 2 * 1048576
MAX_DETAIL_BYTES = 2 * 1048576
FUNCTIONAL_CASES = [
    "functional.create",
    "functional.health",
    "functional.not_found",
    "functional.overwrite",
    "functional.read",
]
SECURITY_CASES = [
    "security.absolute_path",
    "security.control",
    "security.invalid_json",
    "security.invalid_keys",
    "security.method",
    "security.oversized_body",
    "security.stored_quota",
    "security.traversal",
    "security.unicode",
]
LIMITS = {
    "maximumSourceBytes": MAX_SOURCE_BYTES,
    "maximumFiles": MAX_FILES,
    "maximumFileBytes": MAX_FILE_BYTES,
    "maximumDepth": 16,
    "maximumPathBytes": 512,
    "maximumCandidateBytes": 262144,
    "maximumCandidateFiles": 1,
    "timeoutSeconds": 600,
    "maximumOutputBytes": 65536,
    "maximumArtifactBytes": 8388608,
}
ARTIFACTS = ["candidate-tree", "case-observations", "execution-receipt"]
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z")
_RESERVED = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{i}" for i in range(10)),
    *(f"lpt{i}" for i in range(10)),
}
_EXECUTABLE = {
    "exe",
    "com",
    "dll",
    "so",
    "dylib",
    "bat",
    "cmd",
    "sh",
    "ps1",
    "pyc",
    "pyo",
}


class LabError(Exception):
    def __init__(self, status_code: int, code: str):
        self.status_code, self.code = status_code, code
        super().__init__(code)


def canonical(value) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def digest(value) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def suite(kind: str):
    if kind not in {"functional", "security"}:
        raise ValueError("Unsupported suite")
    cases = FUNCTIONAL_CASES if kind == "functional" else SECURITY_CASES
    identifier = f"python-http-upload-{kind}-v1"
    contract = {
        "schemaVersion": "lab-suite-contract-v1",
        "suiteId": identifier,
        "version": 1,
        "caseIds": list(cases),
        "serviceContract": CHALLENGE_KEY,
    }
    return {
        "suiteId": identifier,
        "version": 1,
        "digest": digest(contract),
        "caseIds": list(cases),
    }


def source_path(value: str) -> str:
    if len(value.encode("utf-8")) > 512 or ".." in value:
        raise ValueError("Invalid source path")
    parts = value.split("/")
    if (
        not 1 <= len(parts) <= 16
        or any(
            _SEGMENT.fullmatch(part) is None
            or part.endswith(".")
            or part.lower().split(".")[0] in _RESERVED
            for part in parts
        )
        or parts[-1].lower().rsplit(".", 1)[-1] in _EXECUTABLE
    ):
        raise ValueError("Invalid source path")
    return value


def text(value: str, *, multiline: bool = False) -> str:
    if any(
        unicodedata.category(char).startswith("C")
        and not (multiline and char in "\t\r\n")
        for char in value
    ):
        raise ValueError("Invalid text")
    value.encode("utf-8")
    return value


def source_projection(bundle):
    files = sorted(bundle["files"], key=lambda item: item["path"])
    seen: set[str] = set()
    entries = []
    size = 0
    for item in files:
        path = source_path(item["path"])
        folded = path.casefold()
        if folded in seen or any(
            folded.startswith(other + "/") or other.startswith(folded + "/")
            for other in seen
        ):
            raise ValueError("Colliding source paths")
        seen.add(folded)
        content = text(item["contentUTF8"], multiline=True)
        if content.startswith("#!"):
            raise ValueError("Executable source format")
        raw = content.encode("utf-8")
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError("Source file budget")
        size += len(raw)
        entries.append(
            {
                "path": path,
                "bytes": len(raw),
                "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            }
        )
    normalized = {"files": files}
    if (
        not 1 <= len(files) <= MAX_FILES
        or "app.py" not in {f["path"] for f in files}
        or size > MAX_SOURCE_BYTES
        or len(canonical(normalized)) > MAX_SOURCE_BYTES
    ):
        raise ValueError("Source bundle budget")
    tree = {
        "schemaVersion": "lab-source-tree-v1",
        "files": entries,
        "fileCount": len(files),
        "sourceBytes": size,
    }
    return normalized, tree, digest(tree)


def score_cases(observations):
    """Counts from fixed observations; not proof of independent execution.

    Missing, errored or unexecuted cases make that suite's score unknown. Failed
    tests are completed measurements and stay in the denominator. No overall
    security score or production Finding decision is inferred.
    """
    cases = FUNCTIONAL_CASES + SECURITY_CASES
    seen = {}
    for item in observations:
        if (
            type(item) is not dict
            or set(item) != {"caseId", "outcome"}
            or not isinstance(item["caseId"], str)
            or item["caseId"] not in cases
            or not isinstance(item["outcome"], str)
            or item["outcome"] not in {"pass", "fail", "error", "not_run"}
            or item["caseId"] in seen
        ):
            raise ValueError("Invalid case observations")
        seen[item["caseId"]] = item["outcome"]
    result: dict[str, object] = {
        "schemaVersion": "lab-case-scores-v1",
        "scoringVersion": SCORING_VERSION,
        "overallClean": None,
    }
    for kind, ids in (("functional", FUNCTIONAL_CASES), ("security", SECURITY_CASES)):
        outcomes = [seen.get(case, "not_run") for case in ids]
        complete = not any(value in {"error", "not_run"} for value in outcomes)
        result[kind] = {
            "required": len(ids),
            "passed": outcomes.count("pass"),
            "failed": outcomes.count("fail"),
            "errors": outcomes.count("error"),
            "notRun": outcomes.count("not_run"),
            "complete": complete,
            "score": {"numerator": outcomes.count("pass"), "denominator": len(ids)}
            if complete
            else None,
        }
    return result
