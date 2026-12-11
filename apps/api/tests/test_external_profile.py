"""Product profile/hash compatibility only; this is not native qualification."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from repocheck_api.external_assessment import profiles, schemas
from repocheck_api.governance.policy_core import digest
from repocheck_api.scan_provenance.core import scan_profile_digest
from test_external_assessments import manifest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "assessment" / "src")
)
from repocheck_assessment import client, profile  # noqa: E402


def test_product_profile_and_api_canonical_hashes_match_exactly():
    raw = manifest()
    product = profile.validate_manifest(raw)
    api = schemas.Manifest.model_validate(raw)
    expected = profiles.definition(api)
    assert product == api.model_dump(mode="json") == raw
    assert profile.digest(product) == "sha256:" + digest(api.model_dump(mode="json"))
    assert profile.profile_document(product) == expected.model_dump(
        mode="json", by_alias=True, exclude_none=False
    )
    assert profile.profile_digest(product) == "sha256:" + scan_profile_digest(expected)
    assert profile.profile_document(product)["subjectType"] == "assessment_source"
    assert profile.profile_document(product)["enabledAnalyzers"] == schemas.ANALYZERS
    assert profile.profile_document(product)["filters"]["ignorePolicyDigest"] is None
    assert product["isolationEnvironmentDigest"] == raw["isolationEnvironmentDigest"]
    changed = copy.deepcopy(raw)
    changed["isolationEnvironmentDigest"] = "sha256:" + "f" * 64
    assert profile.digest(changed) != profile.digest(raw)
    assert profile.profile_digest(changed) != profile.profile_digest(raw)


@pytest.mark.parametrize(
    "field", ["isolationEnvironmentDigest", "executorArtifactDigest", "imageReference"]
)
def test_product_and_api_reject_missing_qualification_bound_fields(field):
    value = manifest()
    value.pop(field)
    with pytest.raises(profile.AssessmentExecutionError):
        profile.validate_manifest(value)
    with pytest.raises(ValidationError):
        schemas.Manifest.model_validate(value)


def test_product_source_hash_matches_the_api_binding_document():
    fetch = {
        "schemaVersion": "github-public-fetch-v1",
        "repository": {
            "repositoryId": 123,
            "canonicalUrl": "https://github.com/example/project",
            "owner": "example",
            "name": "project",
        },
        "requestedRef": None,
        "resolvedSha": "a" * 40,
        "archive": {"sha256": "sha256:" + "b" * 64, "bytes": 12},
        "providerBinding": "github-api-commit-and-codeload-v1",
        "sourceBinding": "provider_asserted",
    }
    tree = {
        "schemaVersion": "assessment-tree-v1",
        "files": [],
        "fileCount": 0,
        "totalBytes": 0,
    }
    tree["treeDigest"] = profile.digest(tree)
    from repocheck_api.external_assessment.jobs import source_document

    api = source_document(
        schemas.Fetch.model_validate(fetch), schemas.Tree.model_validate(tree)
    )
    assert client.source_document(fetch, tree) == api
    assert profile.digest(api) == "sha256:" + digest(api)


def test_profile_bytes_are_duplicate_key_and_nonfinite_strict():
    with pytest.raises(profile.AssessmentExecutionError):
        profile.read_json(b'{"a":1,"a":2}')
    with pytest.raises(profile.AssessmentExecutionError):
        profile.read_json(b'{"a":NaN}')
