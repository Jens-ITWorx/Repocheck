from __future__ import annotations

import csv
import importlib
import io
import os
import subprocess
import sys
import time
from pathlib import Path


def _alive(pid: int) -> bool:
    if os.name == "nt":
        result = subprocess.run(  # noqa: S603 - fixed system tool and owned child PID
            [
                str(
                    Path(os.environ.get("SystemRoot", r"C:\Windows"))
                    / "System32"
                    / "tasklist.exe"
                ),
                "/FI",
                f"PID eq {pid}",
                "/FO",
                "CSV",
                "/NH",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        return any(
            len(row) > 1 and row[1] == str(pid)
            for row in csv.reader(io.StringIO(result.stdout))
        )
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    status = Path(f"/proc/{pid}/stat")
    if status.is_file():
        # A terminated orphan may await reaping by the container's PID 1.
        return status.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    return True


def test_browser_process_context_stops_wrapper_and_descendant(monkeypatch) -> None:
    root = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(root / "scripts"))
    acceptance = importlib.import_module("browser_acceptance")
    command = [
        sys.executable,
        "-c",
        (
            "import subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(40)']); "
            "print(child.pid,flush=True); time.sleep(40)"
        ),
    ]
    with acceptance._process(command, env=os.environ.copy(), name="cleanup-test") as (
        process,
        log,
    ):
        deadline = time.monotonic() + 10
        while not log.read_text().strip() and time.monotonic() < deadline:
            time.sleep(0.05)
        child = int(log.read_text().strip())
        assert _alive(child), "the descendant must actually run before cleanup"
    assert process.poll() is not None
    deadline = time.monotonic() + 5
    while _alive(child) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(child), (
        "browser acceptance must not leave its child server running"
    )
