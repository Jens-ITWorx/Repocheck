from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import stat
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def receipts(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    module = importlib.import_module("qualification_step_receipts")
    context = importlib.import_module("qualification_context")
    vectors = json.loads(
        (Path(__file__).parent / "fixtures/native-v2-wire-vectors.json").read_text()
    )
    verified = context._payload(
        module.wire.canonical_json(vectors["positive"]["context"])
    )
    monkeypatch.setattr(module, "require_native_context", lambda: verified)
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(module, "OUTPUT", output)
    monkeypatch.setattr(module, "_directory", lambda: None)
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    return module, output, verified


def read(output, name):
    return json.loads((output / name).read_bytes())


def test_exact_report_sidecar_and_actual_file_hashes(receipts):
    module, output, context = receipts
    with module.StepRecorder("browser") as recorder:
        (output / "z.json").write_bytes(b"actual child bytes")
        (output / "a.json").write_bytes(b"other observation")
        recorder.add_file("z.json")
        module.add_file("a.json")
        recorder.record_check("real-assertion")
        module.record_counts(4, 0, 0)
    report = read(output, "browser.json")
    sidecar = read(output, "browser.artifacts.json")
    assert set(report) == {
        "step",
        "sourceRevision",
        "sourceTree",
        "contextSha256",
        "startedAt",
        "finishedAt",
        "passed",
        "failed",
        "skipped",
        "artifactsSha256",
    }
    assert set(sidecar) == {
        "step",
        "sourceRevision",
        "sourceTree",
        "contextSha256",
        "files",
    }
    assert [file["path"] for file in sidecar["files"]] == [
        "a.json",
        "browser.checks.json",
        "z.json",
    ]
    assert sidecar["files"][2] == {
        "path": "z.json",
        "sha256": hashlib.sha256(b"actual child bytes").hexdigest(),
        "sizeBytes": 18,
    }
    assert (
        report["artifactsSha256"]
        == hashlib.sha256(
            module.DOMAIN + module.wire.canonical_json(sidecar)
        ).hexdigest()
    )
    assert (
        report["contextSha256"]
        == hashlib.sha256(
            module.wire.canonical_json(module.context_to_wire(context))
        ).hexdigest()
    )
    assert report["sourceRevision"] == context.source_revision
    assert (report["passed"], report["failed"], report["skipped"]) == (5, 0, 0)
    for key in ("startedAt", "finishedAt"):
        assert re.fullmatch(r"[0-9-]{10}T[0-9:]{8}\.[0-9]{3}Z", report[key])
    assert report["startedAt"] <= report["finishedAt"]
    assert (
        stat.S_IMODE((output / "browser.json").stat().st_mode) & 0o077 == 0
        or os.name != "posix"
    )


@pytest.mark.parametrize("failed,skipped", [(1, 0), (0, 1), (2, 3)])
def test_required_failure_or_skip_persists_truthful_report_and_refuses_success(
    receipts, failed, skipped
):
    module, output, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("worker") as recorder:
            recorder.record_counts(7, failed, skipped)
    report = read(output, "worker.json")
    assert (report["passed"], report["failed"], report["skipped"]) == (
        7,
        failed,
        skipped,
    )


def test_zero_actual_passes_cannot_default_to_success(receipts):
    module, output, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("demo"):
            pass
    assert read(output, "demo.json")["passed"] == 0


def test_unhandled_failure_is_not_swallowed_or_reported_as_pass(receipts):
    module, output, _ = receipts
    with pytest.raises(AssertionError, match="actual assertion"):
        with module.StepRecorder("oidc"):
            module.record_check("prior pass")
            raise AssertionError("actual assertion")
    report = read(output, "oidc.json")
    assert report["passed"] == 1 and report["failed"] == 1
    assert module._CURRENT.get() is None


@pytest.mark.parametrize(
    "name", ["browser.json", "browser.artifacts.json", "browser.checks.json"]
)
def test_stale_or_replayed_step_refused_before_effects(receipts, name):
    module, output, _ = receipts
    (output / name).write_bytes(b"previous session")
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser"):
            pytest.fail("must refuse before effects")
    assert (output / name).read_bytes() == b"previous session"


def test_stale_evidence_file_cannot_be_claimed_by_new_step(receipts):
    module, output, _ = receipts
    (output / "old.json").write_bytes(b"old observation")
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.add_file("old.json")


@pytest.mark.parametrize(
    "path",
    [
        "../outside",
        "/absolute",
        "a/../outside",
        "a\\outside",
        "browser.json",
        "browser.artifacts.json",
    ],
)
def test_no_traversal_or_self_referential_evidence(receipts, path):
    module, _, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.add_file(path)


def test_evidence_change_after_registration_refuses_report(receipts):
    module, output, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            target = output / "checks.json"
            target.write_bytes(b"before")
            recorder.add_file("checks.json")
            target.write_bytes(b"after!")
            recorder.record_check("actual assertion")
    assert not (output / "browser.json").exists()


def test_source_context_change_after_effects_refuses_report(receipts, monkeypatch):
    module, output, context = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.record_check("assertion")
            monkeypatch.setattr(
                module,
                "require_native_context",
                lambda: replace(context, source_tree="f" * 40),
            )
    assert not (output / "browser.json").exists()


def test_changed_bundle_context_is_not_reused(receipts, monkeypatch):
    module, output, context = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.record_check("assertion")
            monkeypatch.setattr(
                module,
                "require_native_context",
                lambda: replace(context, artifact_bundle_sha256="0" * 64),
            )
    assert not (output / "browser.json").exists()


def test_symlink_leaf_is_refused_before_open(receipts, monkeypatch):
    module, output, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            target = output / "link.json"
            original = Path.lstat

            def lstat(path):
                if path == target:
                    return SimpleNamespace(st_mode=stat.S_IFLNK)
                return original(path)

            monkeypatch.setattr(Path, "lstat", lstat)
            recorder.add_file("link.json")


def test_real_hardlinked_file_is_refused(receipts, tmp_path):
    module, output, _ = receipts
    origin = tmp_path / "outside"
    origin.write_bytes(b"outside bytes")
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            os.link(origin, output / "hardlink.json")
            recorder.add_file("hardlink.json")


@pytest.mark.parametrize(
    "values",
    [(True, 0, 0), (-1, 0, 0), (0, -1, 0), (0, 0, 10**9 + 1), ("secret", 0, 0)],
)
def test_noninteger_negative_and_overflow_counts_refused(receipts, values):
    module, _, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.record_counts(*values)


def test_duplicate_named_check_cannot_inflate_counts(receipts):
    module, output, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.record_check("same")
            recorder.record_check("same")
    report = read(output, "browser.json")
    assert report["passed"] == report["failed"] == 1


def test_nested_recorder_cannot_steal_active_step(receipts):
    module, _, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser"):
            with module.StepRecorder("demo"):
                pytest.fail("nested context must be refused")
    assert module._CURRENT.get() is None


@pytest.mark.parametrize("provider", [None, "itworx.native-source-qualification/v1"])
def test_historical_calls_outside_recorder_are_noop(receipts, monkeypatch, provider):
    module, output, _ = receipts
    if provider is None:
        monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER")
    else:
        monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", provider)
    module.record_check("legacy")
    module.record_counts(9, 0, 0)
    module.add_file("not-existing")
    assert not list(output.iterdir())


@pytest.mark.parametrize(
    "provider", ["", "unknown", "itworx.native-source-qualification/v2"]
)
def test_native_calls_without_active_recorder_fail_closed(
    receipts, monkeypatch, provider
):
    module, _, _ = receipts
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", provider)
    with pytest.raises(module.StepReceiptError):
        module.record_check("must fail")


def test_backward_timestamp_refuses_report(receipts, monkeypatch):
    module, output, _ = receipts
    ticks = iter(["2026-10-31T10:00:01.000Z", "2026-10-31T10:00:00.000Z"])
    monkeypatch.setattr(module, "_utc", lambda: next(ticks))
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            recorder.record_check("passed")
    assert not (output / "browser.json").exists()


def test_generated_checks_keep_call_order_and_actual_batches(receipts):
    module, output, context = receipts
    with module.StepRecorder("worker") as recorder:
        module.record_check("queue-effect")
        recorder.record_counts(5, 0, 0)
        recorder.record_check("health-effect")
        module.record_counts(2, 0, 0)
    checks = read(output, "worker.checks.json")
    assert set(checks) == {
        "schemaVersion",
        "step",
        "sourceRevision",
        "sourceTree",
        "contextSha256",
        "artifactBundleSha256",
        "passed",
        "failed",
        "skipped",
        "checks",
        "countedBatches",
    }
    assert checks["schemaVersion"] == "vulnweave.native-checks/v2"
    assert checks["artifactBundleSha256"] == context.artifact_bundle_sha256
    assert checks["checks"] == [
        {"name": "queue-effect", "outcome": "passed"},
        {"name": "health-effect", "outcome": "passed"},
    ]
    assert checks["countedBatches"] == [
        {"passed": 5, "failed": 0, "skipped": 0},
        {"passed": 2, "failed": 0, "skipped": 0},
    ]
    assert checks["passed"] == 9 and checks["failed"] == checks["skipped"] == 0
    sidecar = read(output, "worker.artifacts.json")
    assert sidecar["files"] == [
        {
            "path": "worker.checks.json",
            "sha256": hashlib.sha256(
                (output / "worker.checks.json").read_bytes()
            ).hexdigest(),
            "sizeBytes": (output / "worker.checks.json").stat().st_size,
        }
    ]


def test_failed_event_and_batches_do_not_disappear_from_check_evidence(receipts):
    module, output, _ = receipts
    with pytest.raises(ValueError):
        with module.StepRecorder("worker"):
            module.record_check("first")
            module.record_counts(2, 0, 1)
            raise ValueError("true failure")
    checks = read(output, "worker.checks.json")
    assert (checks["passed"], checks["failed"], checks["skipped"]) == (3, 1, 1)
    assert checks["countedBatches"] == [
        {"passed": 2, "failed": 0, "skipped": 1},
        {"passed": 0, "failed": 1, "skipped": 0},
    ]


def test_private_observation_writer_binds_real_json_bytes(receipts):
    module, output, _ = receipts
    with module.StepRecorder("browser") as recorder:
        module.write_evidence("browser.details.json", {"actual": [1, 2]})
        recorder.record_check("details-checked")
    assert read(output, "browser.details.json") == {"actual": [1, 2]}
    sidecar = read(output, "browser.artifacts.json")
    detail = next(
        record
        for record in sidecar["files"]
        if record["path"] == "browser.details.json"
    )
    assert (
        detail["sha256"]
        == hashlib.sha256((output / "browser.details.json").read_bytes()).hexdigest()
    )


@pytest.mark.parametrize(
    "name", ["worker.json", "worker.artifacts.json", "worker.checks.json"]
)
def test_caller_cannot_write_reserved_or_future_autocheck_file(receipts, name):
    module, _, _ = receipts
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("worker") as recorder:
            recorder.write_evidence(name, {"forged": True})


def test_generated_check_tamper_before_sidecar_is_refused(receipts, monkeypatch):
    module, output, _ = receipts
    original = module._write

    def write(name, payload):
        original(name, payload)
        if name == "worker.checks.json":
            (output / name).write_bytes(b"tampered")

    monkeypatch.setattr(module, "_write", write)
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("worker") as recorder:
            recorder.record_check("actual")
    assert not (output / "worker.json").exists()


def test_expected_descriptor_binds_same_bytes_as_observed_counter_reader(receipts):
    module, output, _ = receipts
    payload = b'{"passed":2}'
    descriptor = {
        "path": "browser.raw-counts.json",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "sizeBytes": len(payload),
    }
    with module.StepRecorder("browser") as recorder:
        (output / descriptor["path"]).write_bytes(payload)
        module.add_file(descriptor["path"], expected_descriptor=descriptor)
        recorder.record_counts(2, 0, 0)
    assert read(output, "browser.json")["passed"] == 2


def test_expected_descriptor_rejects_file_swap_before_registration(receipts):
    module, output, _ = receipts
    observed = b'{"passed":2}'
    descriptor = {
        "path": "browser.raw-counts.json",
        "sha256": hashlib.sha256(observed).hexdigest(),
        "sizeBytes": len(observed),
    }
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            (output / descriptor["path"]).write_bytes(b'{"passed":999}')
            recorder.add_file(descriptor["path"], expected_descriptor=descriptor)
            recorder.record_counts(2, 0, 0)
    report = read(output, "browser.json")
    assert report["passed"] == 0 and report["failed"] == 1
    assert not any(
        file["path"] == descriptor["path"]
        for file in read(output, "browser.artifacts.json")["files"]
    )


@pytest.mark.parametrize(
    "mutation",
    [
        {"path": "other.json"},
        {"sha256": "A" * 64},
        {"sizeBytes": True},
        {"sizeBytes": -1},
        {"extra": "value"},
    ],
)
def test_expected_descriptor_shape_and_identity_are_strict(receipts, mutation):
    module, output, _ = receipts
    descriptor = {
        "path": "one.json",
        "sha256": hashlib.sha256(b"x").hexdigest(),
        "sizeBytes": 1,
        **mutation,
    }
    with pytest.raises(module.StepReceiptError):
        with module.StepRecorder("browser") as recorder:
            (output / "one.json").write_bytes(b"x")
            recorder.add_file("one.json", expected_descriptor=descriptor)
