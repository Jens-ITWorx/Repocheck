"""Failure diagnostics are bounded observations, never passing check counts."""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def canvas_reports(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    module = importlib.import_module("qualification_browser_checks")
    context = json.loads(
        (Path(__file__).parent / "fixtures/native-v2-wire-vectors.json").read_text()
    )["positive"]["context"]
    values = {
        "expectedBox": [305, -101, 710, 448],
        "plannedPoint": [660, 123],
        "currentCanvasBox": [305, -101, 710, 448],
        "currentPickPoint": [355, 224],
        "cameraPosition": [1, 2, 3],
        "cameraTarget": [4, 5, 6],
        "previouslyObservedCameraPosition": [1, 2, 3],
        "previouslyObservedCameraTarget": [4, 5, 6],
        "viewport": [1440, 1000],
        "hitCanvas": False,
        "pickIdMatchesExpected": True,
        "selectedMatchesExpected": False,
        "focusMatchesExpected": False,
        "selectedCount": 0,
    }
    report = {
        "schemaVersion": "vulnweave.native-canvas-failure/v1",
        "step": "browser",
        **{k: context[k] for k in ("qualificationId", "sourceRevision", "sourceTree")},
        "contextSha256": hashlib.sha256(
            module.wire.canonical_json(context)
        ).hexdigest(),
        "phase": "selection-wait",
        "snapshotUnavailable": False,
        "values": values,
    }
    return module, context, report


def test_failure_report_accepts_actual_bounded_geometry_without_counting(
    canvas_reports,
):
    module, context, report = canvas_reports
    assert module.validate_canvas_failure(report, context=context) is None
    report["snapshotUnavailable"] = True
    report["values"] = None
    module.validate_canvas_failure(report, context=context)


@pytest.mark.parametrize(
    "change",
    [
        "extra",
        "secret",
        "phase",
        "source",
        "context",
        "step",
        "nan",
        "infinity",
        "large",
        "bool-number",
        "long-vector",
        "extra-value",
        "string-number",
        "wrong-bool",
        "count",
        "unavailable",
        "schema",
    ],
)
def test_failure_reports_refuse_untrusted_payloads(canvas_reports, change):
    module, context, report = canvas_reports
    value = copy.deepcopy(report)
    if change == "extra":
        value["errorText"] = "private-canary"
    elif change == "secret":
        value["values"]["selectedId"] = "private-canary"
    elif change == "phase":
        value["phase"] = "private-canary"
    elif change == "source":
        value["sourceRevision"] = "f" * 40
    elif change == "context":
        value["contextSha256"] = "a" * 64
    elif change == "step":
        value["step"] = "demo"
    elif change in {"nan", "infinity", "large", "bool-number", "string-number"}:
        value["values"]["plannedPoint"][0] = {
            "nan": float("nan"),
            "infinity": float("inf"),
            "large": 1e10,
            "bool-number": True,
            "string-number": "private-canary",
        }[change]
    elif change == "long-vector":
        value["values"]["cameraTarget"].append(4)
    elif change == "extra-value":
        value["values"]["contextLost"] = False
    elif change == "wrong-bool":
        value["values"]["hitCanvas"] = 1
    elif change == "count":
        value["values"]["selectedCount"] = True
    elif change == "unavailable":
        value["snapshotUnavailable"] = True
    elif change == "schema":
        value["schemaVersion"] = "other"
    with pytest.raises(module.receipts.StepReceiptError):
        module.validate_canvas_failure(value, context=context)


def test_node_failure_snapshot_is_readonly_bounded_and_redacted():
    node = shutil.which("node")
    assert node
    script = r"""
import { observeCanvasFailure, validateCanvasFailure } from './scripts/qualification_canvas_failure.mjs';
const canvas = { getBoundingClientRect: () => ({x: 1, y: 2, width: 3, height: 4}) };
const container = { dataset: { nexusPickId: 'private-canary', nexusPickX: 'NaN', nexusPickY: '2',
 nexusCameraPosition: '[1,2,3]', nexusCameraTarget: 'private-canary' }, querySelector: () => canvas };
globalThis.document = {querySelector: () => container, querySelectorAll: () => [], elementFromPoint: () => canvas};
globalThis.location = {href: 'https://fixture.invalid/nexus'};
globalThis.innerWidth = 1440; globalThis.innerHeight = 1000;
const page = {evaluate: async (fn, arg) => fn(arg)};
const result = await observeCanvasFailure(page, 'selection-wait', {id:'private-canary',x:2,y:3},
 {x:1,y:2,width:3,height:4}, {position:[1,2,3],target:[4,5,6]});
validateCanvasFailure(result);
if(JSON.stringify(result).includes('private-canary')) throw new Error('Canary leaked');
console.log(JSON.stringify(result));
"""
    result = subprocess.run(  # noqa: S603 - fixed Node interpreter and local synthetic script
        [node, "--input-type=module", "-e", script],
        cwd=ROOT,
        capture_output=True,
        timeout=20,
        check=False,
    )  # noqa: S603
    assert result.returncode == 0
    value = json.loads(result.stdout)
    assert value["values"]["currentPickPoint"] == [None, 2]
    assert value["values"]["cameraTarget"] is None
    assert value["values"]["hitCanvas"] is True
    assert "private-canary" not in result.stdout.decode()


@pytest.mark.parametrize(
    "change", [None, "owner", "mode", "links", "empty", "budget", "kind"]
)
def test_failure_file_requires_owned_private_single_regular_file(
    canvas_reports, change
):
    module, _, _ = canvas_reports
    info = SimpleNamespace(st_mode=0o100600, st_uid=10001, st_nlink=1, st_size=100)
    if change == "owner":
        info.st_uid = 0
    elif change == "mode":
        info.st_mode = 0o100644
    elif change == "links":
        info.st_nlink = 2
    elif change == "empty":
        info.st_size = 0
    elif change == "budget":
        info.st_size = 8193
    elif change == "kind":
        info.st_mode = 0o010600
    if change is None:
        module._validate_canvas_failure_file(info)
    else:
        with pytest.raises(module.receipts.StepReceiptError):
            module._validate_canvas_failure_file(info)


@pytest.mark.parametrize("provider", [None, "itworx.native-source-qualification/v1"])
def test_non_native_failure_reader_has_no_io(canvas_reports, monkeypatch, provider):
    module, _, _ = canvas_reports
    if provider is None:
        monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    else:
        monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", provider)

    def forbidden():
        raise AssertionError("native context was read")

    monkeypatch.setattr(module, "require_native_context", forbidden)
    module.read_native_canvas_failure()


@pytest.mark.parametrize("swap", [False, True])
def test_failure_is_registered_same_bytes_without_adding_passes(
    canvas_reports, monkeypatch, tmp_path, swap
):
    module, wire_context, report = canvas_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(wire_context))
    receipts = module.receipts
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    monkeypatch.setattr(receipts, "require_native_context", lambda: context)
    monkeypatch.setattr(receipts, "OUTPUT", tmp_path)
    monkeypatch.setattr(receipts, "_directory", lambda: None)
    # The production POSIX UID/mode predicate is tested separately above.
    # This portable file/recorder test isolates actual byte-binding/registration.
    monkeypatch.setattr(module, "_validate_canvas_failure_file", lambda _info: None)
    name = "browser.canvas-failure.json"
    path = tmp_path / name
    raw = json.dumps(report, separators=(",", ":"), allow_nan=False).encode()
    original_add = receipts.add_file

    def register(relative, *, expected_descriptor):
        assert expected_descriptor == {
            "path": name,
            "sizeBytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        if swap:
            path.write_bytes(raw + b" ")
        original_add(relative, expected_descriptor=expected_descriptor)

    monkeypatch.setattr(receipts, "add_file", register)
    expected_error = (
        receipts.StepReceiptError if swap else subprocess.CalledProcessError
    )
    with pytest.raises(expected_error):
        with receipts.StepRecorder("browser"):
            path.write_bytes(raw)
            module.read_native_canvas_failure()
            raise subprocess.CalledProcessError(1, ["node", "fixed-browser-test"])
    final = json.loads((tmp_path / "browser.json").read_bytes())
    assert (final["passed"], final["failed"], final["skipped"]) == (0, 1, 0)
    sidecar = json.loads((tmp_path / "browser.artifacts.json").read_bytes())
    files = {item["path"]: item for item in sidecar["files"]}
    assert (name in files) is not swap
    if not swap:
        assert files[name]["sha256"] == hashlib.sha256(raw).hexdigest()


def test_failure_reader_refuses_duplicate_keys_and_oversize(
    canvas_reports, monkeypatch, tmp_path
):
    module, wire_context, report = canvas_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(wire_context))
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    monkeypatch.setattr(module.receipts, "OUTPUT", tmp_path)
    monkeypatch.setattr(module.receipts, "_directory", lambda: None)
    monkeypatch.setattr(module, "_validate_canvas_failure_file", lambda _info: None)
    path = tmp_path / "browser.canvas-failure.json"
    duplicate = json.dumps(report)[:-1] + ', "phase": "click"}'
    for raw in [duplicate.encode(), b" " * 8193]:
        path.write_bytes(raw)
        with pytest.raises(module.receipts.StepReceiptError):
            module.read_native_canvas_failure()


def test_node_failure_contract_negatives_and_ordinary_no_effects():
    node = shutil.which("node")
    assert node
    script = r"""
import assert from 'node:assert/strict';
import { observeCanvasFailure, validateCanvasFailure, retainNativeCanvasFailure } from './scripts/qualification_canvas_failure.mjs';
const unavailable = await observeCanvasFailure({evaluate: async () => { throw new Error('private-canary'); }}, 'click', {}, {}, {});
assert.deepEqual(unavailable, {phase:'click',snapshotUnavailable:true,values:null});
validateCanvasFailure(unavailable);
for (const bad of [ {...unavailable,errorText:'private-canary'}, {...unavailable,phase:'private-canary'},
 {...unavailable,snapshotUnavailable:1}, {...unavailable,values:{}}, {phase:'click',snapshotUnavailable:false,values:{}} ]) {
 assert.throws(() => validateCanvasFailure(bad), /Invalid native failure evidence/);
}
for (const provider of [undefined, 'itworx.native-source-qualification/v1']) {
 if (provider === undefined) delete process.env.REPOCHECK_QUALIFICATION_PROVIDER;
 else process.env.REPOCHECK_QUALIFICATION_PROVIDER = provider;
 await retainNativeCanvasFailure({evaluate: () => { throw new Error('unexpected snapshot'); }}, 'click', {}, {}, {});
}
process.env.REPOCHECK_QUALIFICATION_PROVIDER = 'untrusted-provider';
await assert.rejects(retainNativeCanvasFailure({}, 'click', {}, {}, {}), /Invalid native browser context/);
console.log('Contract negatives and ordinary failure no-IO passed');
"""
    result = subprocess.run(  # noqa: S603 - fixed Node interpreter and local synthetic script
        [node, "--input-type=module", "-e", script],
        cwd=ROOT,
        capture_output=True,
        timeout=20,
        check=False,
    )  # noqa: S603 - fixed local script
    assert result.returncode == 0
    assert "private-canary" not in result.stdout.decode()


@pytest.mark.parametrize("exit_failure", [False, True])
def test_browser_python_path_reads_failure_only_on_child_failure(
    monkeypatch, exit_failure
):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    module = importlib.import_module("browser_acceptance")
    monkeypatch.setattr(module.shutil, "which", lambda _name: "/fixed/node")
    monkeypatch.setattr(module, "native_browser_environment", lambda env: env)
    observations = []
    monkeypatch.setattr(
        module, "read_native_canvas_failure", lambda: observations.append("failure")
    )
    monkeypatch.setattr(
        module,
        "read_native_browser_checks",
        lambda _step: observations.append("checks"),
    )
    original = subprocess.CalledProcessError(1, ["fixed-node-test"])

    def run(*_args, **_kwargs):
        if exit_failure:
            raise original

    monkeypatch.setattr(module.subprocess, "run", run)
    primary = {
        key: "synthetic-fixture"
        for key in [
            "token",
            "organisation_name",
            "project_name",
            "project_id",
            "scan_id",
            "finding_id",
            "evidence_id",
        ]
    }
    if exit_failure:
        with pytest.raises(subprocess.CalledProcessError) as caught:
            module._run_browser("http://127.0.0.1:1234", primary, primary)
        assert caught.value is original
        assert observations == ["failure"]
    else:
        module._run_browser("http://127.0.0.1:1234", primary, primary)
        assert observations == ["checks"]
