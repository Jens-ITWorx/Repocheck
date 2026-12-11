"""Protocol parser regression source; no executor or provider is started."""

import importlib
from pathlib import Path

import pytest


@pytest.fixture
def protocol(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[3] / "apps/lab_executor/src")
    )
    return importlib.import_module("repocheck_lab_executor.profile")


@pytest.mark.parametrize(
    "raw",
    [
        b'{"sequence":1,"sequence":2}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b'{"value":1e999}',
        '{"sequence":1}'.encode("utf-16"),
        b'{"text":"\xff"}',
        b'\xef\xbb\xbf{"sequence":1}',
    ],
)
def test_transport_is_unambiguous_finite_utf8(protocol, raw):
    with pytest.raises(protocol.LabExecutionError, match="LAB_EXECUTION_INVALID"):
        protocol.read_json(raw)


def test_candidate_digest_binds_exact_utf8_bytes_and_fixed_path(protocol):
    content = "# café\n".encode()
    sha, identity = protocol.candidate_identity(content)
    assert identity == protocol.digest(
        {
            "schemaVersion": "lab-candidate-v1",
            "files": [{"path": "app.py", "bytes": len(content), "sha256": sha}],
        }
    )
    assert protocol.candidate_identity(content + b"\n") != (sha, identity)
    for rejected in (b"", b"x\0y", b"\xff", b"x" * 262145):
        with pytest.raises(protocol.LabExecutionError, match="LAB_EXECUTION_INVALID"):
            protocol.candidate_identity(rejected)
