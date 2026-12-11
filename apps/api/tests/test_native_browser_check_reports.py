from __future__ import annotations

import copy
import hashlib
import importlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def browser_reports(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    module = importlib.import_module("qualification_browser_checks")
    wire = importlib.import_module("qualification_v2_wire")
    context = json.loads(
        (Path(__file__).parent / "fixtures/native-v2-wire-vectors.json").read_text()
    )["positive"]["context"]
    report = {
        "schemaVersion": "vulnweave.native-browser-checks/v2",
        "step": "browser",
        **{
            key: context[key]
            for key in ("qualificationId", "sourceRevision", "sourceTree")
        },
        "contextSha256": hashlib.sha256(wire.canonical_json(context)).hexdigest(),
        "passed": 1,
        "failed": 1,
        "skipped": 0,
        "checks": [
            {"name": "assert.equal:1", "outcome": "passed"},
            {"name": "assert.ok:2", "outcome": "failed"},
        ],
    }
    return module, context, report


def test_browser_counts_are_recomputed_from_actual_events(browser_reports):
    module, context, report = browser_reports
    assert module.validate_browser_checks(report, step="browser", context=context) == (
        1,
        1,
        0,
    )


@pytest.mark.parametrize(
    "cache", [None, "/opt/vulnweave-browsers", "/untrusted/browser-cache"]
)
def test_native_browser_uses_only_the_image_bound_cache(
    browser_reports, monkeypatch: pytest.MonkeyPatch, cache: str | None
):
    module, context_wire, _ = browser_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(context_wire))
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    environment = {"PATH": "/usr/bin", "HOME": "/private-home"}
    if cache is not None:
        environment["PLAYWRIGHT_BROWSERS_PATH"] = cache
    original = dict(environment)
    if cache == "/untrusted/browser-cache":
        with pytest.raises(module.receipts.StepReceiptError):
            module.native_browser_environment(environment)
    else:
        actual = module.native_browser_environment(environment)
        assert actual["PLAYWRIGHT_BROWSERS_PATH"] == "/opt/vulnweave-browsers"
        assert actual["REPOCHECK_QUALIFICATION_PROVIDER"] == module.wire.PROVIDER
    assert environment == original


def test_native_browser_never_accepts_fake_actions(
    browser_reports, monkeypatch: pytest.MonkeyPatch
):
    module, context_wire, _ = browser_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(context_wire))
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    with pytest.raises(module.receipts.StepReceiptError):
        module.native_browser_environment({"GITEA_ACTIONS": "true"})


@pytest.mark.parametrize(
    "change",
    [
        "passed",
        "bool",
        "source",
        "session",
        "digest",
        "step",
        "duplicate",
        "argument",
        "pending",
        "skip",
        "extra",
        "empty",
    ],
)
def test_browser_observations_refuse_invented_or_replayed_counts(
    browser_reports, change
):
    module, context, report = browser_reports
    value = copy.deepcopy(report)
    if change == "passed":
        value["passed"] = 20
    elif change == "bool":
        value["failed"] = True
    elif change == "source":
        value["sourceRevision"] = "f" * 40
    elif change == "session":
        value["qualificationId"] = "different"
    elif change == "digest":
        value["contextSha256"] = "a" * 64
    elif change == "step":
        value["step"] = "demo"
    elif change == "duplicate":
        value["checks"][1]["name"] = value["checks"][0]["name"]
    elif change == "argument":
        value["checks"][0]["name"] = "private-token-value"
    elif change == "pending":
        value["checks"][0]["outcome"] = "pending"
    elif change == "skip":
        value["skipped"] = 1
    elif change == "extra":
        value["extra"] = True
    elif change == "empty":
        value["checks"] = []
    with pytest.raises(module.receipts.StepReceiptError):
        module.validate_browser_checks(value, step="browser", context=context)


def test_node_counter_records_real_sync_async_and_failed_assertions():
    node = shutil.which("node")
    assert node is not None
    script = """
import { createAssertionCounter } from './scripts/qualification_assertions.mjs';
const counter = createAssertionCounter();
const assert = counter.assert;
assert.equal(2 + 2, 4);
assert(true);
try { assert.equal('private-sentinel', 'other-private-value'); } catch {}
await assert.rejects(async () => { throw new Error('private error'); });
await assert.doesNotReject(async () => 1);
console.log(JSON.stringify(counter.snapshot()));
"""
    result = subprocess.run(  # noqa: S603 — fixed local assertion probe, no shell
        [node, "--input-type=module", "-e", script],
        cwd=ROOT,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0
    value = json.loads(result.stdout)
    assert (value["passed"], value["failed"], value["skipped"]) == (4, 1, 0)
    assert len(value["checks"]) == 5
    assert "private" not in result.stdout.decode()


@pytest.mark.parametrize("swap", [False, True])
def test_reader_binds_registration_to_the_same_observed_bytes(
    browser_reports, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, swap: bool
):
    module, context_wire, report = browser_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(context_wire))
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    monkeypatch.setattr(module.receipts, "OUTPUT", tmp_path)
    path = tmp_path / "browser.browser-checks.json"
    raw = module.wire.canonical_json(report)
    path.write_bytes(raw)
    observed: list[tuple[int, int, int]] = []
    monkeypatch.setattr(
        module.receipts, "record_counts", lambda *values: observed.append(values)
    )

    def register(relative, *, expected_descriptor):
        assert relative == path.name
        assert expected_descriptor == {
            "path": path.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        }
        if swap:
            changed = {**report, "passed": 999}
            path.write_bytes(module.wire.canonical_json(changed))
        if module.receipts._descriptor(relative) != expected_descriptor:
            raise module.receipts.StepReceiptError()

    monkeypatch.setattr(module.receipts, "add_file", register)
    if swap:
        with pytest.raises(module.receipts.StepReceiptError):
            module.read_native_browser_checks("browser")
        assert observed == []
    else:
        module.read_native_browser_checks("browser")
        assert observed == [(1, 1, 0)]


@pytest.mark.parametrize("valid_png", [False, True])
def test_native_screenshot_retention_checks_and_binds_copied_bytes(
    browser_reports, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, valid_png: bool
):
    module, context_wire, _ = browser_reports
    guard = importlib.import_module("qualification_context")
    context = guard._payload(module.wire.canonical_json(context_wire))
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", module.wire.PROVIDER)
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(module.receipts, "OUTPUT", output)
    source = tmp_path / "screenshot.png"
    magic = b"\x89PNG\r\n\x1a\n"
    payload = (magic if valid_png else b"not-png!") + b"synthetic fixture bytes"
    source.write_bytes(payload)
    registered: list[str] = []

    def register(relative, *, expected_descriptor):
        assert module.receipts._descriptor(relative) == expected_descriptor
        registered.append(relative)

    monkeypatch.setattr(module.receipts, "add_file", register)
    if valid_png:
        module.retain_native_binary_evidence(
            source, "demo.overview.png", maximum=1000, required_magic=magic
        )
        assert (output / "demo.overview.png").read_bytes() == payload
        assert registered == ["demo.overview.png"]
    else:
        with pytest.raises(module.receipts.StepReceiptError):
            module.retain_native_binary_evidence(
                source, "demo.overview.png", maximum=1000, required_magic=magic
            )
        assert registered == []
