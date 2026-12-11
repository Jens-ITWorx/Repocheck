from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def validate(monkeypatch):
    scripts = Path(__file__).resolve().parents[3] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    spec = importlib.util.spec_from_file_location(
        "npm_command_validation", scripts / "validate.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_windows_npm_uses_node_without_shell_and_preserves_arguments(
    tmp_path, monkeypatch, validate
):
    install = tmp_path / "Program Files" / "nodejs"
    cli = install / "node_modules" / "npm" / "bin" / "npm-cli.js"
    cli.parent.mkdir(parents=True)
    cli.write_text("// fixture", encoding="utf-8")
    executables = {"npm": str(install / "npm.cmd"), "node": str(install / "node.exe")}
    monkeypatch.setattr(validate, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(validate.shutil, "which", executables.get)
    assert validate.npm_command("run", "web:typecheck", "literal & argument") == [
        executables["node"],
        str(cli),
        "run",
        "web:typecheck",
        "literal & argument",
    ]


def test_windows_npm_missing_entry_point_fails_before_execution(
    tmp_path, monkeypatch, validate
):
    monkeypatch.setattr(validate, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(
        validate.shutil, "which", lambda name: str(tmp_path / (name + ".cmd"))
    )
    with pytest.raises(SystemExit, match="npm-cli.js"):
        validate.npm_command("run", "web:typecheck")


def test_native_npm_keeps_the_executable(monkeypatch, validate):
    monkeypatch.setattr(validate, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(validate.shutil, "which", lambda name: "/usr/bin/npm")
    assert validate.npm_command("run", "web:test") == [
        "/usr/bin/npm",
        "run",
        "web:test",
    ]
