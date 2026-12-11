from __future__ import annotations

import hashlib
import importlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest


@pytest.fixture
def receipts(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    module = importlib.import_module("qualification_receipts")
    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(module, "OUTPUT", output)
    monkeypatch.setattr(module, "_private_directory", lambda: None)
    return module


@pytest.fixture
def context(receipts):
    return receipts.NativeQualificationContext(
        schema_version="itworx.native-source-qualification/v1",
        repository_ref="jens/vulnweave",
        pull_request_number=20,
        source_revision="a" * 40,
        source_tree="b" * 40,
        source_pack_sha256="c" * 64,
        qualification_id="12345678-1234-4234-8234-123456789abc",
        phase="full",
        controller_artifact_sha256="d" * 64,
        probe_image_id="sha256:" + "e" * 64,
        fixture_image_ids={
            key: "sha256:" + "f" * 64 for key in ("postgres", "minio", "redis")
        },
        network_id="1" * 64,
        compose_project="vwqualification-12345678123442348234123456789abc",
        fixture_container_ids={
            key: str(index) * 64
            for index, key in enumerate(("postgres", "minio", "redis"), 1)
        },
    )


def metrics(**overrides):
    return {
        "schemaVersion": "vulnweave.pytest-counts/v1",
        "collected": 1,
        "selected": 1,
        "started": 1,
        "passed": 1,
        "failures": 0,
        "errors": 0,
        "skipped": 0,
        "deselected": 0,
        "xfailed": 0,
        "xpassed": 0,
        "collectionErrors": 0,
        "collectionSkipped": 0,
        "exitCode": 0,
        "startedAt": "2026-10-16T00:00:00+00:00",
        "finishedAt": "2026-10-16T00:00:01+00:00",
        **overrides,
    }


def producer(receipts, tmp_path, *, status=0, counts=None, xml=None):
    script = tmp_path / "producer.py"
    script.write_text(
        "from pathlib import Path\nimport sys\n"
        f"out = Path({str(receipts.OUTPUT)!r})\n"
        f"(out / 'api-junit.xml').write_text({xml or '<testsuites><testsuite><testcase name="one"/></testsuite></testsuites>'!r})\n"
        f"(out / 'api-pytest.json').write_text({json.dumps(counts or metrics())!r})\n"
        f"sys.exit({status})\n",
        encoding="utf-8",
    )
    return [sys.executable, str(script)]


def test_real_child_receipt_binds_exit_timing_context_and_report_hashes(
    receipts, context, tmp_path
):
    command = producer(receipts, tmp_path)
    receipts.Recorder(context).run("api-tests", command, cwd=tmp_path)
    result = json.loads((receipts.OUTPUT / "01-api-tests.json").read_text())
    assert result["exitCode"] == 0 and result["reportsValid"] is True
    assert result["argv"] == command and result["cwd"] == str(tmp_path)
    assert datetime.fromisoformat(result["finishedAt"]) >= datetime.fromisoformat(
        result["startedAt"]
    )
    assert result["durationMs"] >= 0
    assert len(result["context"]) == 14
    assert result["context"]["sourceRevision"] == context.source_revision
    for report in result["reports"]:
        assert (
            report["sha256"]
            == hashlib.sha256(
                (receipts.OUTPUT / report["file"]).read_bytes()
            ).hexdigest()
        )
    assert result["reports"][1]["counts"]["passed"] == 1


def test_failed_real_child_keeps_actual_exit_and_emits_receipt(
    receipts, context, tmp_path
):
    command = producer(receipts, tmp_path, status=7, counts=metrics(exitCode=7))
    with pytest.raises(subprocess.CalledProcessError) as error:
        receipts.Recorder(context).run("api-tests", command, cwd=tmp_path)
    assert error.value.returncode == 7
    result = json.loads((receipts.OUTPUT / "01-api-tests.json").read_text())
    assert result["exitCode"] == 7


@pytest.mark.parametrize(
    "overrides",
    [
        {"skipped": 1, "passed": 0},
        {"deselected": 1, "collected": 2},
        {"collectionErrors": 1},
        {"collectionSkipped": 1},
        {"xfailed": 1},
        {"started": 0},
        {"selected": 2, "collected": 2},
        {"exitCode": 3},
        {"passed": True},
        {"extra": "unexpected"},
    ],
)
def test_zero_exit_cannot_hide_incomplete_or_inconsistent_results(
    receipts, context, tmp_path, overrides
):
    command = producer(receipts, tmp_path, counts=metrics(**overrides))
    with pytest.raises(receipts.ReceiptError):
        receipts.Recorder(context).run("api-tests", command, cwd=tmp_path)
    result = json.loads((receipts.OUTPUT / "01-api-tests.json").read_text())
    assert result["exitCode"] == 0 and result["reportsValid"] is False


@pytest.mark.parametrize(
    "xml",
    [
        "<broken",
        "<other/>",
        "<testsuites/>",
        '<testsuite><testcase name="one"><skipped/></testcase></testsuite>',
        '<!DOCTYPE foo [<!ENTITY x "secret">]><testsuite/>',
    ],
)
def test_unusable_or_incomplete_junit_cannot_pass(receipts, context, tmp_path, xml):
    with pytest.raises(receipts.ReceiptError):
        receipts.Recorder(context).run(
            "api-tests", producer(receipts, tmp_path, xml=xml), cwd=tmp_path
        )


def test_missing_reports_fail_after_recording_actual_successful_exit(
    receipts, context, tmp_path
):
    with pytest.raises(receipts.ReceiptError):
        receipts.Recorder(context).run(
            "api-tests", [sys.executable, "-c", "pass"], cwd=tmp_path
        )
    result = json.loads((receipts.OUTPUT / "01-api-tests.json").read_text())
    assert result["exitCode"] == 0 and result["reportsValid"] is False


def test_stale_files_refuse_before_launch_and_do_not_overwrite(
    receipts, context, monkeypatch
):
    marker = receipts.OUTPUT / "01-api-tests.json"
    marker.write_text("old receipt")
    monkeypatch.setattr(
        receipts.subprocess, "run", lambda *a, **k: pytest.fail("must not start")
    )
    with pytest.raises(receipts.ReceiptError):
        receipts.Recorder(context)
    assert marker.read_text() == "old receipt"


def test_artifact_created_after_initialization_refuses_before_launch(
    receipts, context, tmp_path, monkeypatch
):
    recorder = receipts.Recorder(context)
    marker = receipts.OUTPUT / "api-junit.xml"
    marker.write_text("stale")
    monkeypatch.setattr(
        receipts.subprocess, "run", lambda *a, **k: pytest.fail("must not start")
    )
    with pytest.raises(receipts.ReceiptError):
        recorder.run("api-tests", [sys.executable, "-c", "pass"], cwd=tmp_path)
    assert marker.read_text() == "stale"


def test_report_size_is_bounded(receipts, monkeypatch):
    monkeypatch.setattr(receipts, "MAX_REPORT", 4)
    (receipts.OUTPUT / "large").write_bytes(b"12345")
    with pytest.raises(receipts.ReceiptError):
        receipts._read("large")


def test_node_totals_preserve_skipped_cancelled_and_todo(receipts):
    data = b'<testsuites><testcase name="ok"/><!-- tests 4 --><!-- suites 0 --><!-- pass 1 --><!-- fail 0 --><!-- cancelled 1 --><!-- skipped 1 --><!-- todo 1 --></testsuites>'
    assert receipts._node_counts(data) == {
        "tests": 4,
        "suites": 0,
        "pass": 1,
        "fail": 0,
        "cancelled": 1,
        "skipped": 1,
        "todo": 1,
    }
    with pytest.raises(receipts.ReceiptError):
        receipts._node_counts(data + b"<!-- tests 4 -->")


def test_build_receipt_has_no_invented_test_counts(receipts, context, tmp_path):
    receipts.Recorder(context).run(
        "web-build", [sys.executable, "-c", "pass"], cwd=tmp_path
    )
    result = json.loads((receipts.OUTPUT / "04-web-build.json").read_text())
    assert result["reports"] == [] and result["exitCode"] == 0
