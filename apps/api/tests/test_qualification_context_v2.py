from __future__ import annotations

import copy
import hashlib
import importlib
import json
from pathlib import Path

import pytest


@pytest.fixture
def native(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    guard = importlib.import_module("qualification_context")
    wire = importlib.import_module("qualification_v2_wire")
    vectors = json.loads(
        (Path(__file__).parent / "fixtures/native-v2-wire-vectors.json").read_text()
    )
    positive = copy.deepcopy(vectors["positive"])
    monkeypatch.setattr(guard.os, "environ", positive["processEnvironment"])
    monkeypatch.setattr(guard.sys, "platform", "linux")
    monkeypatch.setattr(guard, "_readonly_mount", lambda: None)
    monkeypatch.setattr(guard, "_checkout", lambda context: None)
    monkeypatch.setattr(
        guard, "_read_context", lambda: wire.canonical_json(positive["context"])
    )
    original = guard.os.lstat

    def lstat(path, *args, **kwargs):
        if str(path) in ("/var/run/docker.sock", "/run/docker.sock"):
            raise FileNotFoundError()
        return original(path, *args, **kwargs)

    monkeypatch.setattr(guard.os, "lstat", lstat)
    return guard, wire, positive, vectors


def test_upstream_wire_vector_and_full_context_round_trip(native):
    guard, wire, positive, vectors = native
    assert wire.COMMAND_SET_SHA256 == vectors["commandSetSha256"]
    assert (
        hashlib.sha256(wire.canonical_json(positive["context"])).hexdigest()
        == positive["canonicalContextSha256"]
    )
    context = guard.require_native_context(environ=positive["processEnvironment"])
    assert guard.context_to_wire(context) == positive["context"]
    assert context.repository_id == 81


@pytest.mark.parametrize(
    "tamper",
    [
        None,
        "empty_provider",
        "unknown_provider",
        "v1_provider",
        "resource",
        "phase",
        "source",
        "malformed",
        "missing",
        "mixed_ci",
    ],
)
def test_public_ingest_boundary_uses_real_native_context_validation(
    native, monkeypatch, tamper
):
    guard, _, positive, _ = native
    ingest = importlib.import_module("dogfood_ingest")
    environment = positive["processEnvironment"]
    assert "GITEA_ACTIONS" not in environment
    if tamper == "empty_provider":
        environment["REPOCHECK_QUALIFICATION_PROVIDER"] = ""
    elif tamper == "unknown_provider":
        environment["REPOCHECK_QUALIFICATION_PROVIDER"] = "unknown"
    elif tamper == "v1_provider":
        environment["REPOCHECK_QUALIFICATION_PROVIDER"] = (
            "itworx.native-source-qualification/v1"
        )
    elif tamper == "resource":
        environment["REPOCHECK_TEST_S3_BUCKET"] = "different-test-bucket"
    elif tamper == "phase":
        positive["context"]["phase"] = "partial"
    elif tamper == "source":
        # Exercise the existing source-verification failure through the real guard.
        def changed_source(_context):
            raise guard.QualificationContextError()

        monkeypatch.setattr(guard, "_checkout", changed_source)
    elif tamper == "malformed":
        monkeypatch.setattr(guard, "_read_context", lambda: b'{"schemaVersion":')
    elif tamper == "missing":

        def missing_context():
            raise FileNotFoundError

        monkeypatch.setattr(guard, "_read_context", missing_context)
    elif tamper == "mixed_ci":
        environment["GITEA_ACTIONS"] = "true"
    assert ingest._managed_context_allowed() is (tamper is None)
    if tamper is None:
        ingest._require_managed_context()
    else:
        with pytest.raises(ingest.DogfoodIngestError) as error:
            ingest._require_managed_context()
        assert error.value.code == "BOUNDARY_REQUIRED"


def test_all_upstream_negative_wire_vectors(native):
    _, wire, positive, vectors = native
    for mutation in vectors["negativeMutations"]:
        candidate = copy.deepcopy(positive)
        candidate[mutation["target"]][mutation["key"]] = mutation["value"]
        with pytest.raises(wire.ContractError):
            wire.validate_environment(
                candidate["processEnvironment"],
                candidate["usedResourceEnvironment"],
                candidate["context"],
            )


def test_changed_used_mapping_cannot_follow_verified_process_environment(native):
    guard, _, positive, _ = native
    used = dict(positive["processEnvironment"])
    used["REPOCHECK_TEST_S3_BUCKET"] = "another-test-bucket"
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context(environ=used)


@pytest.mark.parametrize(
    "key,value",
    [
        ("GITEA_ACTIONS", "false"),
        ("DOCKER_HOST", "unix:///bad"),
        ("HTTP_PROXY", "http://bad"),
        ("REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v1"),
    ],
)
def test_used_mapping_mixed_or_unsafe_identity_is_rejected(native, key, value):
    guard, _, positive, _ = native
    used = dict(positive["processEnvironment"])
    used[key] = value
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context(environ=used)


def test_scoped_demo_runtime_used_map_keeps_resource_binding(native):
    guard, _, positive, _ = native
    used = dict(positive["processEnvironment"])
    used.update(REPOCHECK_ENV="development", REPOCHECK_DEMO_ENABLED="1")
    assert guard.require_native_context(environ=used).schema_version.endswith("/v2")


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schemaVersion":"itworx.native-source-qualification/v2","schemaVersion":"x"}',
        b'{"value":NaN}',
        b'{"value":1.0}',
        b'{"value":1e999}',
        b'{"value":0}extra',
    ],
)
def test_v2_strict_json_never_accepts_invalid_or_floating_values(native, raw):
    guard, _, _, _ = native
    with pytest.raises((guard.QualificationContextError, ValueError)):
        guard._payload(raw)


def test_source_drift_and_changed_context_are_rejected(native, monkeypatch):
    guard, _, positive, _ = native

    def drift(context):
        raise guard.QualificationContextError()

    monkeypatch.setattr(guard, "_checkout", drift)
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()
    positive["context"]["probeContainerId"] = positive["context"]["networkId"]
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


@pytest.fixture
def scan_runtime(native):
    _, _, positive, _ = native
    env = positive["processEnvironment"]
    for suffix in (
        "DATABASE_URL",
        "S3_ENDPOINT",
        "S3_ACCESS_KEY",
        "S3_SECRET_KEY",
        "S3_REGION",
        "REDIS_URL",
    ):
        env["REPOCHECK_" + suffix] = env["REPOCHECK_TEST_" + suffix]
    env["REPOCHECK_S3_BUCKET"] = (
        env["REPOCHECK_TEST_S3_BUCKET"][:22] + "-it-" + "a" * 32
    )
    env["REPOCHECK_EVIDENCE_MAX_BYTES"] = "104857600"
    return native


def test_scan_fixture_setup_and_yield_runtime_are_both_bound(scan_runtime):
    guard, _, positive, _ = scan_runtime
    env = positive["processEnvironment"]
    assert guard.require_native_context().schema_version.endswith("/v2")
    env["REPOCHECK_DATABASE_URL"] += "&options=-csearch_path%3Dvw_scan_it_" + "b" * 32
    assert guard.require_native_context(environ=dict(env)).schema_version.endswith(
        "/v2"
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("REPOCHECK_S3_ENDPOINT", "http://other:9000"),
        ("REPOCHECK_S3_ACCESS_KEY", "5" * 48),
        ("REPOCHECK_S3_SECRET_KEY", "5" * 48),
        ("REPOCHECK_S3_REGION", "eu-west-1"),
        ("REPOCHECK_REDIS_URL", "redis://:wrong@redis:6379/0"),
        ("REPOCHECK_S3_BUCKET", "foreign-it-" + "a" * 32),
        ("REPOCHECK_EVIDENCE_MAX_BYTES", "104857601"),
    ],
)
def test_scan_runtime_alias_tamper_is_rejected(scan_runtime, key, value):
    guard, _, positive, _ = scan_runtime
    positive["processEnvironment"][key] = value
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


@pytest.mark.parametrize(
    "suffix",
    [
        "&options=-csearch_path%3Dpublic",
        "&options=-csearch_path%3Dvw_scan_it_" + "a" * 32 + ",public",
        "&options=-csearch_path%3Dvw_scan_it_" + "a" * 32 + "&options=x",
        "&sslmode=disable",
    ],
)
def test_scan_runtime_database_options_cannot_escape_schema(scan_runtime, suffix):
    guard, _, positive, _ = scan_runtime
    positive["processEnvironment"]["REPOCHECK_DATABASE_URL"] += suffix
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


@pytest.mark.parametrize(
    "replacement", ["other:5432", "postgres:5433", "not-postgres:5432"]
)
def test_scan_runtime_database_host_cannot_change(scan_runtime, replacement):
    guard, _, positive, _ = scan_runtime
    env = positive["processEnvironment"]
    env["REPOCHECK_DATABASE_URL"] = env["REPOCHECK_DATABASE_URL"].replace(
        "postgres:5432", replacement
    )
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


def test_scan_runtime_database_password_cannot_change(scan_runtime):
    guard, _, positive, _ = scan_runtime
    env = positive["processEnvironment"]
    env["REPOCHECK_DATABASE_URL"] = env["REPOCHECK_DATABASE_URL"].replace(
        "1" * 48, "5" * 48
    )
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


def test_incomplete_scan_alias_group_fails_closed(scan_runtime):
    guard, _, positive, _ = scan_runtime
    del positive["processEnvironment"]["REPOCHECK_S3_REGION"]
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context()


def test_used_scan_alias_mapping_is_checked_separately(scan_runtime):
    guard, _, positive, _ = scan_runtime
    used = dict(positive["processEnvironment"])
    used["REPOCHECK_S3_SECRET_KEY"] = "9" * 48
    with pytest.raises(guard.QualificationContextError):
        guard.require_native_context(environ=used)
