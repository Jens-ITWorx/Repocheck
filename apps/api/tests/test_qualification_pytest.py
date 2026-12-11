from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def plugin(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "pytest_receipt_under_test", ROOT / "scripts" / "qualification_pytest.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def child(tmp_path, source, *arguments, output=None):
    tests = tmp_path / "test_probe.py"
    tests.write_text(source, encoding="utf-8")
    destination = output if output is not None else tmp_path / "api-pytest.json"
    # A shared OS temp ancestor may belong to another project. Pin discovery and
    # import configuration to this owned synthetic probe directory.
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    invocation = [
        "-c",
        str(config),
        "--rootdir",
        str(tmp_path),
        "--confcutdir",
        str(tmp_path),
        "-p",
        "scripts.qualification_pytest",
        "-q",
        str(tests),
        *arguments,
    ]
    # Only this test bootstrap patches the private constant. Production has no
    # command line/environment output route and loads the fixed namespace plugin.
    bootstrap = (
        "import sys; from pathlib import Path; "
        f"sys.path.insert(0,{str(ROOT)!r}); "
        "import scripts.qualification_pytest as plugin; "
        f"plugin._OUTPUT_PATH=Path({str(destination)!r}); "
        "import pytest; "
        f"raise SystemExit(pytest.main({invocation!r}))"
    )
    env = {"PATH": os.defpath, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    try:
        result = subprocess.run(  # noqa: S603 - fixed finite local test bootstrap, no shell
            [sys.executable, "-I", "-c", bootstrap],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        # Only synthetic child bodies run here. Keep actual diagnostic bytes on
        # failure without extending the deadline or changing its outcome.
        print((error.stdout or b"").decode("utf-8", errors="replace"))
        print((error.stderr or b"").decode("utf-8", errors="replace"))
        raise
    if result.returncode == 2:
        # Synthetic test bodies only; retain collection diagnostics instead of
        # losing the cause inside CompletedProcess's abbreviated pytest repr.
        print(result.stdout.decode("utf-8", errors="replace"))
        print(result.stderr.decode("utf-8", errors="replace"))
    return result, json.loads(
        destination.read_text()
    ) if destination.is_file() else None


def test_real_hook_counts_pass_skip_deselect_expected_and_unexpected_pass(tmp_path):
    result, counts = child(
        tmp_path,
        """
import pytest
def test_pass(): pass
@pytest.mark.skip(reason='bounded probe')
def test_skip(): pass
@pytest.mark.xfail(reason='bounded probe')
def test_xfail(): assert False
@pytest.mark.xfail(reason='bounded probe')
def test_xpass(): pass
def test_deselected(): pass
""",
        "-k",
        "not deselected",
    )
    assert result.returncode == 0, result.stdout.decode("utf-8", errors="replace")
    assert counts is not None
    expected = {
        "schemaVersion": "vulnweave.pytest-counts/v1",
        "collected": 5,
        "selected": 4,
        "started": 4,
        "passed": 1,
        "failures": 0,
        "errors": 0,
        "skipped": 1,
        "deselected": 1,
        "xfailed": 1,
        "xpassed": 1,
        "collectionErrors": 0,
        "collectionSkipped": 0,
        "exitCode": 0,
    }
    assert {
        key: value
        for key, value in counts.items()
        if key not in {"startedAt", "finishedAt"}
    } == expected
    assert datetime.fromisoformat(counts["startedAt"]) <= datetime.fromisoformat(
        counts["finishedAt"]
    )
    assert counts["startedAt"].endswith("Z") and counts["finishedAt"].endswith("Z")


def test_failures_setup_teardown_errors_are_distinct_without_phase_doublecount(
    tmp_path,
):
    result, counts = child(
        tmp_path,
        """
import pytest
@pytest.fixture
def setup_error(): raise RuntimeError('expected')
@pytest.fixture
def teardown_error():
 yield
 raise RuntimeError('expected')
def test_failure(): assert False
def test_setup_error(setup_error): pass
def test_teardown_error(teardown_error): pass
def test_failure_and_teardown_error(teardown_error): assert False
def test_pass(): pass
""",
    )
    assert result.returncode == 1 and counts is not None, result.stdout.decode(
        "utf-8", errors="replace"
    )
    assert counts["collected"] == counts["selected"] == counts["started"] == 5
    assert (counts["passed"], counts["failures"], counts["errors"]) == (1, 1, 3)
    assert counts["exitCode"] == 1
    assert b"Native pytest run failed." in result.stdout


@pytest.mark.parametrize(
    "source,exit_code,errors,skips",
    [
        ("raise RuntimeError('collection probe')", 2, 1, 0),
        (
            "import pytest; pytest.skip('collection probe', allow_module_level=True)",
            5,
            0,
            1,
        ),
    ],
)
def test_collection_errors_and_skips_are_not_invented_tests(
    tmp_path, source, exit_code, errors, skips
):
    result, counts = child(tmp_path, source)
    assert result.returncode == exit_code and counts is not None
    assert counts["collected"] == counts["selected"] == counts["started"] == 0
    assert counts["collectionErrors"] == counts["errors"] == errors
    assert counts["collectionSkipped"] == counts["skipped"] == skips
    assert counts["exitCode"] == exit_code


def test_setup_skip_and_strict_xpass_follow_pytest_policy(tmp_path):
    result, counts = child(
        tmp_path,
        """
import pytest
@pytest.fixture
def setup_skip(): pytest.skip('probe')
def test_setup_skip(setup_skip): pass
@pytest.mark.xfail(strict=True)
def test_strict_xpass(): pass
""",
    )
    assert result.returncode == 1 and counts is not None
    assert counts["started"] == 2 and counts["skipped"] == 1
    assert counts["failures"] == 1 and counts["xpassed"] == 0


def test_collect_only_and_no_tests_do_not_claim_execution(tmp_path):
    result, counts = child(tmp_path, "def test_probe(): pass", "--collect-only")
    assert result.returncode == 0 and counts is not None
    assert (
        counts["collected"] == counts["selected"] == 1
        and counts["started"] == counts["passed"] == 0
    )
    destination = tmp_path / "empty.json"
    result, counts = child(tmp_path, "", output=destination)
    assert result.returncode == 5 and counts is not None
    assert counts["collected"] == counts["started"] == 0 and counts["exitCode"] == 5


def test_existing_receipt_is_never_overwritten_and_failure_is_safe(tmp_path):
    destination = tmp_path / "api-pytest.json"
    sentinel = {"secret": "must remain unchanged"}
    destination.write_text(json.dumps(sentinel))
    result, counts = child(tmp_path, "def test_probe(): pass", output=destination)
    assert result.returncode == 3 and counts == sentinel
    assert b"Native pytest receipt could not be written." in result.stdout
    assert b"must remain unchanged" not in result.stdout + result.stderr


def test_missing_output_directory_does_not_create_route_or_leak_path(tmp_path):
    destination = tmp_path / "secret-directory-sentinel" / "api-pytest.json"
    result, counts = child(tmp_path, "def test_probe(): pass", output=destination)
    assert result.returncode == 3 and counts is None
    assert not destination.parent.exists()
    assert b"Native pytest receipt could not be written." in result.stdout
    assert b"secret-directory-sentinel" not in result.stdout + result.stderr


def test_fixed_output_and_exclusive_nofollow_flags(plugin, monkeypatch):
    assert (
        str(plugin._OUTPUT_PATH).replace("\\", "/")
        == "/run/itworx/qualification/output/api-pytest.json"
    )
    flags_seen = []
    monkeypatch.setattr(plugin.os, "O_NOFOLLOW", 0x100000, raising=False)

    def symlink_exists(path, flags, mode):
        flags_seen.append(flags)
        raise FileExistsError("symlink-secret-target")

    monkeypatch.setattr(plugin.os, "open", symlink_exists)
    with pytest.raises(FileExistsError):
        plugin._write_receipt({"schemaVersion": "probe"})
    assert flags_seen[0] & os.O_EXCL and flags_seen[0] & 0x100000


def test_receipt_size_is_bounded_before_open(plugin, monkeypatch):
    monkeypatch.setattr(
        plugin.os, "open", lambda *args: pytest.fail("oversized receipt opened")
    )
    with pytest.raises(ValueError, match="Native pytest receipt could not be written"):
        plugin._write_receipt({"large": "x" * 4096})


def test_symlink_receipt_never_writes_target(plugin, tmp_path, monkeypatch):
    target = tmp_path / "target.json"
    target.write_text('{"sentinel":"unchanged"}')
    destination = tmp_path / "api-pytest.json"
    monkeypatch.setattr(plugin, "_OUTPUT_PATH", destination)
    try:
        destination.symlink_to(target)
    except OSError:
        # Windows without symlink privilege: model the documented exclusive-open
        # syscall result; native Linux executes the real symlink branch above.
        original = os.open

        def exclusive_symlink(path, flags, mode):
            if path == destination and flags & os.O_EXCL:
                raise FileExistsError()
            return original(path, flags, mode)

        monkeypatch.setattr(plugin.os, "open", exclusive_symlink)
    with pytest.raises(FileExistsError):
        plugin._write_receipt({"schemaVersion": "probe"})
    assert target.read_text() == '{"sentinel":"unchanged"}'


def test_receipt_io_failure_sets_nonzero_and_only_fixed_safe_error(plugin, monkeypatch):
    messages = []
    reporter = SimpleNamespace(
        write_line=lambda message, **kwargs: messages.append(message)
    )
    session = SimpleNamespace(
        exitstatus=0,
        config=SimpleNamespace(
            pluginmanager=SimpleNamespace(get_plugin=lambda name: reporter)
        ),
    )

    def io_failure(payload):
        raise OSError("sensitive-input-or-secret-path")

    monkeypatch.setattr(plugin, "_write_receipt", io_failure)
    plugin._Counts().pytest_sessionfinish(session, 0)
    assert session.exitstatus == 3
    assert messages == ["Native pytest receipt could not be written."]


def test_nested_probe_ignores_foreign_ancestor_config_and_conftest(tmp_path):
    injected = tmp_path / "foreign-pythonpath"
    injected.mkdir()
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\naddopts = --foreign-project-option-must-not-load\npythonpath = foreign-pythonpath\n",
        encoding="utf-8",
    )
    (tmp_path / "conftest.py").write_text(
        "raise RuntimeError('foreign conftest must not load')\n", encoding="utf-8"
    )
    probe = tmp_path / "owned-probe"
    probe.mkdir()
    source = (
        f"import sys\ndef test_probe():\n assert {str(injected)!r} not in sys.path\n"
    )
    result, counts = child(probe, source)
    assert result.returncode == 0, result.stdout.decode("utf-8", errors="replace")
    assert (
        counts is not None
        and counts["passed"]
        == counts["started"]
        == counts["selected"]
        == counts["collected"]
        == 1
    )
    assert counts["errors"] == counts["collectionErrors"] == counts["skipped"] == 0
