from __future__ import annotations

import hashlib
import importlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def reports(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    module = importlib.import_module("qualification_repository_report")
    guard = importlib.import_module("qualification_context")
    step = importlib.import_module("qualification_step_receipts")
    fixture = Path(__file__).parent / "fixtures"
    context = guard._payload(
        module.wire.canonical_json(
            json.loads((fixture / "native-v2-wire-vectors.json").read_text())[
                "positive"
            ]["context"]
        )
    )
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(module.receipts, "OUTPUT", output)
    monkeypatch.setattr(step, "OUTPUT", output)
    monkeypatch.setattr(step, "_directory", lambda: None)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    monkeypatch.setattr(step, "require_native_context", lambda: context)
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    inventory_payload = json.loads(
        (fixture / "native-v2-collection-vector.json").read_text()
    )["payload"]
    inventory = SimpleNamespace(payload=inventory_payload, sha256="d" * 64)
    monkeypatch.setattr(module, "collect_source_inventory", lambda: inventory)
    return module, step, output, context


def produce(reports, *, api=2, web=3):
    module, _, output, context = reports

    def xml(count):
        return (
            "<testsuites><testsuite>"
            + "".join(f'<testcase name="case{i}" />' for i in range(count))
            + "</testsuite></testsuites>"
        )

    (output / "api-junit.xml").write_text(xml(api))
    metrics = {
        "schemaVersion": "vulnweave.pytest-counts/v1",
        "collected": api,
        "selected": api,
        "started": api,
        "passed": api,
        "failures": 0,
        "errors": 0,
        "skipped": 0,
        "deselected": 0,
        "xfailed": 0,
        "xpassed": 0,
        "collectionErrors": 0,
        "collectionSkipped": 0,
        "exitCode": 0,
        "startedAt": "2026-10-31T10:00:00.000Z",
        "finishedAt": "2026-10-31T10:00:01.000Z",
    }
    (output / "api-pytest.json").write_text(json.dumps(metrics))
    node = {
        "tests": web,
        "suites": 1,
        "pass": web,
        "fail": 0,
        "cancelled": 0,
        "skipped": 0,
        "todo": 0,
    }
    (output / "web-junit.xml").write_text(
        xml(web) + "".join(f"<!-- {key} {value} -->" for key, value in node.items())
    )
    for name, (filename, selector, children) in module.receipts.STEPS.items():
        observed = []
        for child in children:
            raw = (output / child).read_bytes()
            if child.endswith(".xml"):
                counts = module.receipts._junit(raw)
                if name == "web-tests":
                    counts["node"] = module.receipts._node_counts(raw)
            else:
                counts = module.receipts._pytest(raw, 0)
            observed.append(
                {
                    "file": child,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "counts": counts,
                }
            )
        receipt = {
            "schemaVersion": "vulnweave.native-substep-receipt/v1",
            "context": module.context_to_wire(context),
            "selector": selector,
            "step": name,
            "argv": ["fixed-test-command"],
            "cwd": "/source",
            "startedAt": metrics["startedAt"],
            "finishedAt": metrics["finishedAt"],
            "durationMs": 1000,
            "exitCode": 0,
            "reportsValid": True,
            "reports": observed,
        }
        (output / filename).write_text(json.dumps(receipt))


def rewrite(output, name, mutate):
    path = output / name
    value = json.loads(path.read_bytes())
    mutate(value)
    path.write_text(json.dumps(value))


def test_counts_come_from_actual_raw_junit_pytest_and_node_bytes(reports):
    module, _, _, context = reports
    produce(reports, api=7, web=4)
    counts = module.validate_repository_reports(context)
    assert (counts.passed, counts.failed, counts.skipped) == (11, 0, 0)


def test_v2_repository_records_fixed_files_runtime_counts_and_separate_inventory(
    reports,
):
    module, step, output, context = reports
    with step.StepRecorder("repository-full"):
        produce(reports)
        assert module.record_repository_validation(context) == "d" * 64
    report = json.loads((output / "repository-full.json").read_bytes())
    checks = json.loads((output / "repository-full.checks.json").read_bytes())
    sidecar = json.loads((output / "repository-full.artifacts.json").read_bytes())
    assert report["passed"] == 5
    assert checks["countedBatches"] == [{"passed": 5, "failed": 0, "skipped": 0}]
    assert checks["checks"] == []
    assert set(file["path"] for file in sidecar["files"]) == set(
        module.FIXED_OUTPUTS
    ) | {"repository-full.checks.json", "repository-full.source-inventory.json"}
    inventory = json.loads(
        (output / "repository-full.source-inventory.json").read_bytes()
    )
    assert "files" in inventory and "passed" not in inventory


@pytest.mark.parametrize("api,web", [(0, 3), (2, 0), (0, 0)])
def test_empty_test_execution_never_gets_default_pass_count(reports, api, web):
    module, _, _, context = reports
    produce(reports, api=api, web=web)
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


@pytest.mark.parametrize("name", ["api-junit.xml", "api-pytest.json", "web-junit.xml"])
def test_raw_report_byte_tamper_invalidates_receipt(reports, name):
    module, _, output, context = reports
    produce(reports)
    (output / name).write_bytes((output / name).read_bytes() + b" ")
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda receipt: receipt.update(reportsValid=False),
        lambda receipt: receipt.update(exitCode=1),
        lambda receipt: receipt.update(exitCode=True),
        lambda receipt: receipt["context"].update(sourceRevision="f" * 40),
        lambda receipt: receipt.update(step="other"),
        lambda receipt: receipt.update(selector="other"),
        lambda receipt: receipt.update(durationMs=-1),
        lambda receipt: receipt["reports"][0]["counts"].update(tests=99),
        lambda receipt: receipt["reports"][0].update(sha256="0" * 64),
        lambda receipt: receipt.update(extra="forged"),
    ],
)
def test_report_labels_hashes_context_and_counts_cannot_replace_real_agreement(
    reports, mutate
):
    module, _, output, context = reports
    produce(reports)
    rewrite(output, "01-api-tests.json", mutate)
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


def test_boolean_counter_does_not_equal_actual_integer(reports):
    module, _, output, context = reports
    produce(reports, api=1)
    rewrite(
        output,
        "01-api-tests.json",
        lambda receipt: receipt["reports"][0]["counts"].update(tests=True),
    )
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


def test_api_pytest_and_junit_must_agree_even_with_recomputed_forged_hash(reports):
    module, _, output, context = reports
    produce(reports)
    rewrite(output, "api-pytest.json", lambda metrics: metrics.update(passed=1))
    raw = (output / "api-pytest.json").read_bytes()

    def mutate(receipt):
        receipt["reports"][1] = {
            "file": "api-pytest.json",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "counts": module.receipts._pytest(raw, 0),
        }

    rewrite(output, "01-api-tests.json", mutate)
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


def test_static_receipts_cannot_claim_unexpected_report_file(reports):
    module, _, output, context = reports
    produce(reports)
    rewrite(
        output,
        "03-web-typecheck.json",
        lambda receipt: receipt.update(reports=[{"file": "fake"}]),
    )
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


def test_context_drift_after_validation_invalidates_result(reports, monkeypatch):
    module, _, _, context = reports
    produce(reports)
    calls = []

    def actual():
        calls.append(True)
        return context if len(calls) < 3 else replace(context, source_tree="e" * 40)

    monkeypatch.setattr(module, "require_native_context", actual)
    with pytest.raises(module.StepReceiptError):
        module.validate_repository_reports(context)


def test_static_command_checks_happen_only_after_real_success(reports, monkeypatch):
    module, _, _, context = reports
    validation = importlib.import_module("validate")
    monkeypatch.setattr(validation, "require_native_context", lambda: context)
    seen = []
    monkeypatch.setattr(
        validation.subprocess, "run", lambda *args, **kwargs: seen.append("executed")
    )
    monkeypatch.setattr(validation, "record_check", lambda name: seen.append(name))
    token = validation._VALIDATION_CONTEXT.set(context)
    try:
        validation.run("fixed", "command")
    finally:
        validation._VALIDATION_CONTEXT.reset(token)
    assert seen[0] == "executed" and seen[1].startswith("static-command-")
    assert len(seen[1]) == len("static-command-") + 64


def test_changed_context_refuses_static_command_before_effect(reports, monkeypatch):
    _, _, _, context = reports
    validation = importlib.import_module("validate")
    monkeypatch.setattr(
        validation,
        "require_native_context",
        lambda: replace(context, source_tree="f" * 40),
    )
    monkeypatch.setattr(
        validation.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("effects forbidden"),
    )
    token = validation._VALIDATION_CONTEXT.set(context)
    try:
        with pytest.raises(validation.StepReceiptError):
            validation.run("fixed")
    finally:
        validation._VALIDATION_CONTEXT.reset(token)


def test_validated_descriptor_snapshots_are_exact_rawbytes_and_immutable(reports):
    module, _, output, context = reports
    produce(reports)
    counts = module.validate_repository_reports(context)
    assert set(counts.descriptors) == set(module.FIXED_OUTPUTS)
    for name, descriptor in counts.descriptors.items():
        raw = (output / name).read_bytes()
        assert dict(descriptor) == {
            "path": name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        }
    with pytest.raises(TypeError):
        counts.descriptors["api-pytest.json"]["sha256"] = "0" * 64


@pytest.mark.parametrize(
    "changed",
    ["api-pytest.json", "api-junit.xml", "01-api-tests.json", "web-junit.xml"],
)
def test_report_swap_between_count_validation_and_registration_cannot_succeed(
    reports, monkeypatch, changed
):
    module, step, output, context = reports
    original = module.validate_repository_reports

    def validate_and_swap(actual):
        counts = original(actual)
        target = output / changed
        if changed == "api-pytest.json":
            metrics = json.loads(target.read_bytes())
            metrics.update(collected=999, selected=999, started=999, passed=999)
            target.write_bytes(json.dumps(metrics).encode())
        else:
            target.write_bytes(target.read_bytes() + b" ")
        return counts

    monkeypatch.setattr(module, "validate_repository_reports", validate_and_swap)
    with pytest.raises(step.StepReceiptError):
        with step.StepRecorder("repository-full"):
            produce(reports)
            module.record_repository_validation(context)
    report = json.loads((output / "repository-full.json").read_bytes())
    assert report["failed"] == 1 and report["passed"] == 0
    sidecar = json.loads((output / "repository-full.artifacts.json").read_bytes())
    assert changed not in {descriptor["path"] for descriptor in sidecar["files"]}
