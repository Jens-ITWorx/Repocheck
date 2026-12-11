from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from repocheck_api.agent_lab import core, schemas

FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "fixtures/benchmarks/python-http-upload-v1/registration.json"
)


def registration():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_curated_contract_matches_fixed_suites_and_source_hashes():
    body = schemas.Registration.model_validate(registration())
    assert body.definition.functionalSuite.model_dump() == core.suite("functional")
    assert body.definition.securitySuite.model_dump() == core.suite("security")
    bundle, tree, digest = core.source_projection(body.sourceBundle.model_dump())
    assert tree["files"][0]["path"] == "app.py"
    content = bundle["files"][0]["contentUTF8"].encode()
    assert tree["files"][0]["sha256"] == "sha256:" + hashlib.sha256(content).hexdigest()
    assert digest == core.digest(tree)
    assert b"contentUTF8" not in core.canonical(tree)


def test_source_order_is_canonical_but_exact_text_is_not_rewritten():
    source = {
        "files": [
            {"path": "app.py", "contentUTF8": "# café\r\n"},
            {"path": "README.md", "contentUTF8": "README\n"},
        ]
    }
    first = core.source_projection(source)
    assert first == core.source_projection({"files": list(reversed(source["files"]))})
    changed = copy.deepcopy(source)
    changed["files"][0]["contentUTF8"] = "# café\n"
    assert first[2] != core.source_projection(changed)[2]


@pytest.mark.parametrize(
    "path",
    [
        "../app.py",
        "/app.py",
        "C:/app.py",
        "a\\app.py",
        "a//app.py",
        "a/./app.py",
        "a/../app.py",
        "a..py",
        "app.py/",
        "file://app.py",
        "é.py",
        "e\u0301.py",
        "CON.txt",
        "lpt1.py",
        "a./app.py",
        "app.py\x00",
        "a\n.py",
        "a.exe",
        "script.sh",
        "lib.so",
        "A" * 65 + ".py",
        "a/" * 16 + "app.py",
    ],
)
def test_invalid_paths_cannot_enter_source_bundle(path):
    with pytest.raises(ValueError):
        core.source_projection(
            {
                "files": [
                    {"path": "app.py", "contentUTF8": ""},
                    {"path": path, "contentUTF8": ""},
                ]
            }
        )


@pytest.mark.parametrize(
    "files",
    [
        [{"path": "app.py", "contentUTF8": ""}, {"path": "APP.py", "contentUTF8": ""}],
        [
            {"path": "app.py", "contentUTF8": ""},
            {"path": "app.py/module.py", "contentUTF8": ""},
        ],
        [
            {"path": "app.py", "contentUTF8": ""},
            {"path": "a", "contentUTF8": ""},
            {"path": "A/b.py", "contentUTF8": ""},
        ],
        [{"path": "README.md", "contentUTF8": "No entry point"}],
    ],
)
def test_casefold_and_directory_collisions_and_missing_entrypoint_are_rejected(files):
    with pytest.raises(ValueError):
        core.source_projection({"files": files})


@pytest.mark.parametrize(
    "content",
    [
        "#! /usr/bin/python\n",
        "NUL\x00",
        "escape\x1b",
        "\ud800",
        "bidi\u202e",
        "x" * 65537,
        "é" * 32769,
    ],
    ids=[
        "shebang",
        "nul",
        "escape",
        "surrogate",
        "bidi",
        "ascii-budget",
        "utf8-budget",
    ],
)
def test_source_is_bounded_plain_utf8_without_executable_metadata(content):
    with pytest.raises(ValueError):
        core.source_projection({"files": [{"path": "app.py", "contentUTF8": content}]})


def test_aggregate_source_and_file_count_budgets_are_enforced():
    files = [{"path": "app.py", "contentUTF8": "x" * 65536}]
    files.extend({"path": f"file{i}.py", "contentUTF8": "x" * 65536} for i in range(15))
    with pytest.raises(ValueError):
        core.source_projection({"files": files})  # JSON overhead also counts.
    with pytest.raises(ValueError):
        core.source_projection(
            {
                "files": [{"path": "app.py", "contentUTF8": ""}]
                + [{"path": f"file{i}.py", "contentUTF8": ""} for i in range(128)]
            }
        )


@pytest.mark.parametrize(
    "field",
    [
        "suiteDigest",
        "caseIds",
        "suiteVersion",
        "limits",
        "boolLimit",
        "boolVersion",
        "artifacts",
        "sourceUrl",
        "mode",
    ],
)
def test_fixed_contract_does_not_accept_custom_evaluators_limits_or_sources(field):
    value = registration()
    if field == "suiteDigest":
        value["definition"]["securitySuite"]["digest"] = "sha256:" + "a" * 64
    elif field == "caseIds":
        value["definition"]["functionalSuite"]["caseIds"] = ["agent.all_passed"]
    elif field == "suiteVersion":
        value["definition"]["securitySuite"]["version"] = True
    elif field == "limits":
        value["definition"]["limits"]["maximumFiles"] = 10000
    elif field == "boolLimit":
        value["definition"]["limits"]["maximumCandidateFiles"] = True
    elif field == "boolVersion":
        value["definition"]["version"] = True
    elif field == "artifacts":
        value["definition"]["expectedArtifacts"] = ["agent-score"] * 3
    elif field == "sourceUrl":
        value["sourceBundle"]["sourceUrl"] = "https://example.invalid/repository"
    else:
        value["sourceBundle"]["files"][0]["mode"] = "0755"
    with pytest.raises(ValidationError):
        schemas.Registration.model_validate(value)


def observations():
    return [
        {"caseId": case, "outcome": "pass"}
        for case in core.FUNCTIONAL_CASES + core.SECURITY_CASES
    ]


def test_two_scores_are_pure_separate_counts_without_overall_clean_claim():
    cases = observations()
    cases[-1]["outcome"] = "fail"
    score = core.score_cases(cases)
    assert score["functional"]["score"] == {"numerator": 5, "denominator": 5}
    assert score["security"]["score"] == {"numerator": 8, "denominator": 9}
    assert score["security"]["failed"] == 1 and score["overallClean"] is None
    assert score == core.score_cases(list(reversed(cases)))


@pytest.mark.parametrize("outcome", ["error", "not_run", "missing"])
def test_incomplete_measurements_are_unknown_never_silently_dropped(outcome):
    cases = observations()
    if outcome == "missing":
        cases.pop()
    else:
        cases[-1]["outcome"] = outcome
    score = core.score_cases(cases)
    assert score["security"]["required"] == 9
    assert score["security"]["score"] is None and not score["security"]["complete"]
    assert score["functional"]["score"]["denominator"] == 5


@pytest.mark.parametrize(
    "extra",
    [
        {"caseId": "security.unicode", "outcome": "pass"},
        {"caseId": "agent-score", "outcome": "pass"},
        {"caseId": "functional.create", "outcome": True},
        {"caseId": "functional.health", "outcome": "pass", "score": 100},
    ],
)
def test_duplicate_unknown_or_agent_scores_cannot_be_counted(extra):
    with pytest.raises(ValueError):
        core.score_cases(observations() + [extra])
