"""Pure Lab execution contracts; no candidate or native sandbox execution."""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from repocheck_api.agent_lab import core, execution_core
from repocheck_api.agent_lab import execution_schemas as schemas


def manifest():
    return {
        "schemaVersion": "lab-executor-manifest-v1",
        "profileName": "python-http-upload-isolated-v1",
        "commandTemplateVersion": "lab-upload-relay-v1",
        "isolationProfile": "docker-runsc-separated-v1",
        "candidateImageReference": "example.invalid/candidate@sha256:" + "a" * 64,
        "evaluatorImageReference": "example.invalid/evaluator@sha256:" + "b" * 64,
        "executorArtifactDigest": "sha256:" + "c" * 64,
        "relayArtifactDigest": "sha256:" + "d" * 64,
        "evaluatorArtifactDigest": "sha256:" + "e" * 64,
        "isolationEnvironmentDigest": "sha256:" + "f" * 64,
        "functionalSuite": core.suite("functional"),
        "securitySuite": core.suite("security"),
        "scoringVersion": "lab-case-counts-v1",
        "limits": dict(schemas.LIMITS),
    }


def test_fixed_profile_and_candidate_identity():
    value = manifest()
    assert schemas.Manifest.model_validate(value).model_dump() == value
    raw = b'print("provided candidate")\n'
    sha, identity = execution_core.candidate_identity(raw)
    assert identity == core.digest(
        {
            "schemaVersion": "lab-candidate-v1",
            "files": [{"path": "app.py", "bytes": len(raw), "sha256": sha}],
        }
    )
    assert execution_core.candidate_identity(raw + b"\n") != (sha, identity)


@pytest.mark.parametrize(
    "field,value",
    [
        ("candidateCpuMillis", 999),
        ("maximumFrames", 257),
        ("maximumWritableBytes", 33554432),
        ("timeoutSeconds", True),
    ],
)
def test_limits_are_not_server_or_candidate_configurable(field, value):
    changed = manifest()
    changed["limits"][field] = value
    with pytest.raises(ValidationError):
        schemas.Manifest.model_validate(changed)


@pytest.mark.parametrize(
    "image",
    [
        "ubuntu:latest",
        "https://example.invalid/a@sha256:" + "a" * 64,
        "example.invalid//a@sha256:" + "a" * 64,
        "a/../b@sha256:" + "a" * 64,
    ],
)
def test_immutable_image_reference_rejects_arbitrary_reference(image):
    value = manifest()
    value["candidateImageReference"] = image
    with pytest.raises(ValidationError):
        schemas.Manifest.model_validate(value)


def test_candidate_utf8_bytes_and_single_path_only():
    schemas.Candidate(path="app.py", contentUTF8="x" * 262144)
    for value in (
        {"path": "../app.py", "contentUTF8": "x"},
        {"path": "app.py", "contentUTF8": "é" * 131073},
        {"path": "app.py", "contentUTF8": "\x00"},
        {"path": "app.py", "contentUTF8": "x", "score": 100},
    ):
        with pytest.raises(ValidationError):
            schemas.Candidate.model_validate(value)


def test_independent_scores_separate_incomplete_and_failed_cases():
    observations = [
        {"caseId": case, "outcome": "pass"}
        for case in core.FUNCTIONAL_CASES + core.SECURITY_CASES
    ]
    observations[0]["outcome"] = "fail"
    value = core.score_cases(observations)
    assert value["functional"]["score"] == {"numerator": 4, "denominator": 5}
    observations[-1]["outcome"] = "error"
    value = core.score_cases(observations)
    assert value["security"]["score"] is None and value["overallClean"] is None
    assert core.score_cases([])["functional"]["score"] is None


def test_candidate_and_evaluator_images_must_be_distinct_artifacts():
    value = manifest()
    value["evaluatorImageReference"] = "example.invalid/other@sha256:" + "a" * 64
    with pytest.raises(ValidationError):
        schemas.Manifest.model_validate(value)
