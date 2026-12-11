"""Validate ownership before recovery or recursive cleanup of hostile source."""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

from .executor import UUID, cleanup_resources, cleanup_source
from .process import child_environment
from .profile import AssessmentExecutionError
from .state import atomic_json, private_directory, read_private_json


def workspace_path(local, job_id: str, attempt_id: str) -> Path:
    if UUID.fullmatch(job_id) is None or UUID.fullmatch(attempt_id) is None:
        raise AssessmentExecutionError("ASSESSMENT_SCOPE_INVALID")
    root = Path(local["workRoot"])
    private_directory(root)
    return root / f"assessment-{job_id}-{attempt_id}"


def verify(local, subject, work: Path) -> dict:
    expected = workspace_path(local, subject["jobId"], subject["attemptId"])
    if work != expected or work.resolve().parent != Path(local["workRoot"]).resolve():
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    private_directory(work, create=False)
    marker = read_private_json(work / "workspace.json")
    if (
        not isinstance(marker, dict)
        or set(marker) != {"schemaVersion", "jobId", "attemptId", "owner"}
        or marker["schemaVersion"] != "assessment-workspace-v1"
        or marker["jobId"] != subject["jobId"]
        or marker["attemptId"] != subject["attemptId"]
        or not isinstance(marker["owner"], str)
        or re.fullmatch(r"[0-9a-f]{32}", marker["owner"]) is None
    ):
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    return marker


def create(local, subject) -> Path:
    work = workspace_path(local, subject["jobId"], subject["attemptId"])
    work.mkdir(mode=0o700, exist_ok=False)
    atomic_json(
        work / "workspace.json",
        {
            "schemaVersion": "assessment-workspace-v1",
            "jobId": subject["jobId"],
            "attemptId": subject["attemptId"],
            "owner": uuid4().hex,
        },
    )
    return work


def start_guardian(local, subject, work: Path) -> subprocess.Popen[bytes]:
    marker = verify(local, subject, work)
    atomic_json(
        work / "guardian-config.json",
        {
            "local": local,
            "subject": {"jobId": subject["jobId"], "attemptId": subject["attemptId"]},
        },
    )
    child = subprocess.Popen(  # noqa: S603 - fixed installed guardian, validated owned work path
        [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "repocheck_assessment.guardian",
            "--work",
            str(work),
            "--parent",
            str(os.getpid()),
            "--owner",
            marker["owner"],
        ],
        cwd=work,
        env=child_environment(work),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        ready = work / "guardian-ready.json"
        if ready.exists():
            value = read_private_json(ready)
            if value == {"owner": marker["owner"], "pid": child.pid}:
                return child
            break
        time.sleep(0.02)
    child.terminate()
    child.wait(timeout=5)
    raise AssessmentExecutionError("ASSESSMENT_GUARDIAN_UNAVAILABLE")


def stop_guardian(
    local, subject, work: Path, child: subprocess.Popen[bytes] | None = None
) -> None:
    marker = verify(local, subject, work)
    atomic_json(work / "guardian-stop.json", {"owner": marker["owner"]})
    if child is not None:
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            raise AssessmentExecutionError("ASSESSMENT_GUARDIAN_UNAVAILABLE") from None


def wait_guardian(local, subject, work: Path, cancel: threading.Event) -> None:
    verify(local, subject, work)
    fcntl = importlib.import_module("fcntl")
    lock = work / "guardian.lock"
    if not lock.exists():
        # The creator might have died before guardian readiness and source fetch.
        return
    descriptor = os.open(lock, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        deadline = time.monotonic() + 130
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if cancel.is_set() or time.monotonic() >= deadline:
                    raise AssessmentExecutionError(
                        "ASSESSMENT_GUARDIAN_UNAVAILABLE"
                    ) from None
                time.sleep(0.1)
    finally:
        os.close(descriptor)


def cleanup(local, subject, work: Path) -> None:
    verify(local, subject, work)
    try:
        if (work / "resources.json").exists():
            cleanup_resources(local, subject, work)
    finally:
        cleanup_source(work)
    # All names, directory identity, owner and marker were checked above. This
    # removes only this executor's exact immediate job/attempt directory.
    verify(local, subject, work)
    shutil.rmtree(work)
