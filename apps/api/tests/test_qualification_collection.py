from __future__ import annotations

import copy
import hashlib
import importlib
import json
from dataclasses import replace
from pathlib import Path

import pytest


@pytest.fixture
def inventory(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    module = importlib.import_module("qualification_collection")
    guard = importlib.import_module("qualification_context")
    wire = importlib.import_module("qualification_v2_wire")
    fixture = Path(__file__).parent / "fixtures"
    vector = json.loads((fixture / "native-v2-collection-vector.json").read_text())
    context = guard._payload(
        wire.canonical_json(
            json.loads((fixture / "native-v2-wire-vectors.json").read_text())[
                "positive"
            ]["context"]
        )
    )
    monkeypatch.setattr(module, "require_native_context", lambda: context)
    return module, context, vector


def test_exact_owner_collection_vector(inventory):
    module, _, vector = inventory
    payload = vector["payload"]
    assert (
        module.collection_payload(
            payload["sourceRevision"], payload["sourceTree"], payload["files"]
        )
        == payload
    )
    assert (
        module.collection_sha256(
            payload["sourceRevision"], payload["sourceTree"], payload["files"]
        )
        == vector["sha256"]
        == "c1bb8272f95b08ef10ba64d85cfb464411d47f59825cff40aa09d936d2e61e45"
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "unsorted",
        "missing-prefix",
        "symlink-path",
        "parent",
        "absolute",
        "backslash",
        "unicode",
        "digest",
        "unknown",
    ],
)
def test_invalid_inventory_cannot_become_partial_success(inventory, mutation):
    module, _, vector = inventory
    files = copy.deepcopy(vector["payload"]["files"])
    if mutation == "duplicate":
        files.append(files[0])
    elif mutation == "unsorted":
        files.reverse()
    elif mutation == "missing-prefix":
        files.pop()
    elif mutation == "symlink-path":
        files[0]["path"] = "apps/api/tests/./test_a.py"
    elif mutation == "parent":
        files[0]["path"] = "apps/api/tests/../test_a.py"
    elif mutation == "absolute":
        files[0]["path"] = "/apps/api/tests/test_a.py"
    elif mutation == "backslash":
        files[0]["path"] = "apps/api/tests/\\test_a.py"
    elif mutation == "unicode":
        files[0]["path"] = "apps/api/tests/Ã©.py"
    elif mutation == "digest":
        files[0]["sha256"] = "F" * 64
    elif mutation == "unknown":
        files[0]["extra"] = "value"
    with pytest.raises(ValueError, match="^native_v2_collection_invalid$"):
        module.collection_sha256("a" * 40, "b" * 40, files)


@pytest.fixture
def git_inventory(inventory, monkeypatch):
    module, context, _ = inventory
    blobs = {"1" * 40: b"api\n", "2" * 40: b"web\r\n", "3" * 40: b"script\n"}
    records = [
        (b"100644", "1" * 40, "apps/api/tests/a.py"),
        (b"100755", "2" * 40, "apps/web/b.ts"),
        (b"100644", "3" * 40, "scripts/c.py"),
    ]
    calls = []

    def git(*arguments):
        calls.append(arguments)
        if arguments[0] == "ls-tree":
            assert arguments == (
                "ls-tree",
                "-rz",
                "--full-tree",
                context.source_revision,
                "--",
                *module.PREFIXES,
            )
            return b"".join(
                mode + b" blob " + oid.encode() + b"\t" + path.encode() + b"\0"
                for mode, oid, path in records
            )
        assert arguments[:2] == ("cat-file", "blob") and arguments[2] in blobs
        return blobs[arguments[2]]

    monkeypatch.setattr(module, "_git", git)
    return module, context, records, blobs, calls


def test_inventory_hashes_raw_git_bytes_and_rechecks_context(
    git_inventory, monkeypatch
):
    module, context, _, blobs, calls = git_inventory
    checks = []

    def checked():
        checks.append(True)
        return context

    monkeypatch.setattr(module, "require_native_context", checked)
    result = module.collect_source_inventory()
    assert len(checks) == 2 and result.file_count == 3
    assert [item["sha256"] for item in result.payload["files"]] == [
        hashlib.sha256(raw).hexdigest() for raw in blobs.values()
    ]
    assert result.sha256 == module.collection_sha256(
        context.source_revision, context.source_tree, result.payload["files"]
    )
    assert calls[0][0] == "ls-tree" and len(calls) == 4


@pytest.mark.parametrize("mode", [b"120000", b"160000", b"040000"])
def test_symlink_submodule_and_nonregular_git_modes_are_rejected(git_inventory, mode):
    module, _, records, _, calls = git_inventory
    records[0] = (mode, records[0][1], records[0][2])
    with pytest.raises(ValueError, match="^native_v2_collection_invalid$"):
        module.collect_source_inventory()
    assert len(calls) == 1


def test_duplicate_git_path_is_rejected_before_blob_read(git_inventory):
    module, _, records, _, calls = git_inventory
    records.append(records[0])
    with pytest.raises(ValueError):
        module.collect_source_inventory()
    assert len(calls) == 1


def test_source_context_drift_refuses_result(git_inventory, monkeypatch):
    module, context, _, _, _ = git_inventory
    responses = iter([context, replace(context, source_tree="f" * 40)])
    monkeypatch.setattr(module, "require_native_context", lambda: next(responses))
    with pytest.raises(ValueError):
        module.collect_source_inventory()


def test_blob_budget_fails_without_partial_inventory(git_inventory, monkeypatch):
    module, _, _, _, _ = git_inventory
    monkeypatch.setattr(module, "MAX_TOTAL_BLOB_BYTES", 1)
    with pytest.raises(ValueError):
        module.collect_source_inventory()


def test_actual_git_inventory_reads_exact_blob_bytes(inventory, monkeypatch, tmp_path):
    module, context, _ = inventory
    guard = importlib.import_module("qualification_context")
    monkeypatch.setattr(guard, "ROOT", tmp_path)
    module._git("init", "--quiet")
    module._git("config", "core.autocrlf", "false")
    expected = {
        "apps/api/tests/probe.py": b"raw = 'api'\r\n",
        "apps/web/probe.ts": b"export const raw = 'web';\n",
        "scripts/probe.py": b"raw = '\xc3\xa9'\n",
    }
    for relative, raw in expected.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    module._git("add", "--", *sorted(expected))
    module._git(
        "-c",
        "user.name=Repocheck test",
        "-c",
        "user.email=test@invalid.local",
        "commit",
        "--quiet",
        "-m",
        "Bounded raw blob fixture",
    )
    revision = module._git("rev-parse", "HEAD").decode("ascii").strip()
    tree = module._git("rev-parse", "HEAD^{tree}").decode("ascii").strip()
    bound = replace(context, source_revision=revision, source_tree=tree)
    monkeypatch.setattr(module, "require_native_context", lambda: bound)
    result = module.collect_source_inventory()
    actual_paths = module._git(
        "ls-tree", "-rz", "--name-only", revision, "--", *module.PREFIXES
    )
    assert [item["path"] for item in result.payload["files"]] == sorted(
        actual_paths.decode("ascii").rstrip("\0").split("\0")
    )
    for item in result.payload["files"]:
        raw = module._git("show", revision + ":" + item["path"])
        assert raw == expected[item["path"]]
        assert hashlib.sha256(raw).hexdigest() == item["sha256"]
