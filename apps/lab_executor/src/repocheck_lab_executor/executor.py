"""Disposable provided-candidate execution, with independent crash cleanup.

This source does not qualify the execution environment. The control plane must
authorize the exact manifest and every attempt before this module is reached.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .engine import Engine
from .ipc import Interactive
from .process import child_environment, run
from .profile import (
    DIGEST,
    FUNCTIONAL_CASES,
    SECURITY_CASES,
    UUID,
    LabExecutionError,
    candidate_identity,
    canonical,
    instant,
    read_json,
    timestamp,
    validate_local,
)
from .state import (
    atomic_json,
    private_directory,
    read_private_json,
    safe_path,
    state_lock,
)

CASES = sorted(FUNCTIONAL_CASES + SECURITY_CASES)
EXECUTION_ORDER = [case for case in CASES if case != "security.stored_quota"] + [
    "security.stored_quota"
]


def _write(path: Path, raw: bytes, *, mode: int = 0o600) -> None:
    private_directory(path.parent, create=False)
    safe_path(path)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode
    )
    with os.fdopen(descriptor, "wb") as destination:
        destination.write(raw)
        destination.flush()
        os.fsync(destination.fileno())


def _labels(local: dict, journal: dict, role: str) -> dict[str, str]:
    return {
        "io.vulnweave.lab.owner": local["ownerId"],
        "io.vulnweave.lab.attempt": journal["attemptId"],
        "io.vulnweave.lab.role": role,
        "io.vulnweave.lab.manifest": local["manifestDigest"],
    }


def _name(local: dict, journal: dict, index: int | None = None) -> str:
    suffix = "e" if index is None else f"c{index:02d}"
    return f"vwl-{local['ownerId']}-{journal['attemptId']}-{suffix}"


def _journal(local: dict, work: Path) -> dict:
    private_directory(work, create=False)
    value = read_private_json(work / "resources.json")
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schemaVersion",
            "ownerId",
            "runId",
            "attemptId",
            "manifestDigest",
            "createdAt",
        }
        or value["schemaVersion"] != "lab-owned-resources-v1"
        or value["ownerId"] != local["ownerId"]
        or value["manifestDigest"] != local["manifestDigest"]
        or any(
            not isinstance(value[key], str) or UUID.fullmatch(value[key]) is None
            for key in ("runId", "attemptId")
        )
        or work.name != f"{value['runId']}-{value['attemptId']}"
    ):
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    timestamp(value["createdAt"])
    if work.parent != Path(local["workRoot"]) or work.resolve() != work:
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    return value


def cleanup_resources(local: dict, work: Path, *, seconds: float = 60) -> None:
    """Remove only exact names, images and owner labels from the durable journal."""
    journal = _journal(local, work)
    deadline = time.monotonic() + seconds
    engine = Engine(
        local, home=work / ".engine", deadline=deadline, cancel=threading.Event()
    )
    with state_lock(work / "resource-cleanup", create_parent=False):
        # Two sweeps also catch a create accepted by the daemon just as its
        # parent-owned CLI was interrupted. No candidate is ever restarted here.
        for sweep in range(2):
            for index in [None, *range(len(CASES))]:
                role = "evaluator" if index is None else "candidate"
                name = _name(local, journal, index)
                cid = engine.find(name)
                if cid is not None:
                    engine.remove(
                        cid,
                        role,
                        name,
                        _labels(local, journal, role),
                        None if index is None else work / "app.py",
                    )
            if sweep == 0:
                if time.monotonic() + 0.2 >= deadline:
                    raise LabExecutionError("LAB_CLEANUP_PENDING")
                time.sleep(0.2)
        atomic_json(
            work / "cleaned.json",
            {"schemaVersion": "lab-cleaned-v1", "attemptId": journal["attemptId"]},
        )


def _erase_source(work: Path) -> None:
    """Unlink fixed regular files; never recursively remove an operator path."""
    for name in ("app.py", "relay-input.json"):
        path = work / name
        safe_path(path)
        if not path.exists():
            continue
        facts = path.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(facts.st_mode)
            or facts.st_uid != os.geteuid()
            or facts.st_nlink != 1
        ):
            raise LabExecutionError("LAB_CLEANUP_REFUSED")
        path.unlink()


def recover(local: dict[str, Any]) -> None:
    local = validate_local(local)
    root = Path(local["workRoot"])
    private_directory(root)
    with state_lock(root / "execution", create_parent=False):
        paths = list(root.iterdir())
        if len(paths) > 64:
            raise LabExecutionError("LAB_CLEANUP_REFUSED")
        for work in sorted(paths):
            if work.name == "execution.lock":
                continue
            if work.is_symlink() or not work.is_dir():
                raise LabExecutionError("LAB_CLEANUP_REFUSED")
            journal = _journal(local, work)
            atomic_json(
                work / "guardian-stop.json", {"attemptId": journal["attemptId"]}
            )
            _await_guardian(work, journal)
            cleanup_resources(local, work)
            _erase_source(work)
            # Retain small ownership/cleanup metadata for recovery. Remove only
            # our exact allowlisted journal tree once every resource is gone.
            _prune(local, work)


def _await_guardian(work: Path, journal: dict) -> None:
    ready = work / "guardian-ready.json"
    if not ready.exists():
        return
    value = read_private_json(ready)
    if (
        not isinstance(value, dict)
        or set(value) != {"attemptId", "pid"}
        or value["attemptId"] != journal["attemptId"]
        or type(value["pid"]) is not int
        or value["pid"] <= 1
    ):
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        # These are last-write acknowledgements: the guardian cannot create or
        # modify a workspace after either record is durable.
        if (work / "guardian-stopped.json").exists() or (
            work / "guardian-finished.json"
        ).exists():
            return
        try:
            os.kill(value["pid"], 0)
        except ProcessLookupError:
            return
        except OSError:
            raise LabExecutionError("LAB_CLEANUP_PENDING") from None
        time.sleep(0.05)
    raise LabExecutionError("LAB_CLEANUP_PENDING")


def _prune(local: dict, work: Path) -> None:
    _journal(local, work)
    if not (work / "cleaned.json").exists():
        raise LabExecutionError("LAB_CLEANUP_PENDING")
    allowed = {
        "resources.json",
        "guardian-config.json",
        "guardian-ready.json",
        "guardian-stop.json",
        "guardian-stopped.json",
        "guardian-finished.json",
        "cleaned.json",
        "resource-cleanup.lock",
    }
    paths = list(work.iterdir())
    # Validate the complete tree before deleting anything; keep the ownership
    # journal last so partial deletion remains recoverable.
    for path in paths:
        if path.name == ".engine":
            private_directory(path, create=False)
            # Docker --config is empty, owned and private; refuse unknown files.
            for child in path.iterdir():
                if child.name != ".docker" or child.is_symlink():
                    raise LabExecutionError("LAB_CLEANUP_REFUSED")
                private_directory(child, create=False)
        elif path.name in allowed:
            read_private_json(path) if path.suffix == ".json" else None
            facts = path.stat(follow_symlinks=False)
            if (
                path.is_symlink()
                or not stat.S_ISREG(facts.st_mode)
                or facts.st_uid != os.geteuid()
                or facts.st_nlink != 1
            ):
                raise LabExecutionError("LAB_CLEANUP_REFUSED")
        else:
            raise LabExecutionError("LAB_CLEANUP_REFUSED")
    for path in sorted(paths, key=lambda item: item.name == "resources.json"):
        if path.name == ".engine":
            for child in path.iterdir():
                child.rmdir()
            path.rmdir()
        else:
            path.unlink()
    work.rmdir()


def _guardian(local: dict, work: Path, journal: dict) -> subprocess.Popen:
    atomic_json(work / "guardian-config.json", {"local": local})
    process = subprocess.Popen(  # noqa: S603 - fixed installed module; no candidate/control-plane credentials
        [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "repocheck_lab_executor.guardian",
            "--work",
            str(work),
            "--parent",
            str(os.getpid()),
            "--attempt",
            journal["attemptId"],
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
    while time.monotonic() < deadline:
        ready = work / "guardian-ready.json"
        if ready.exists():
            if read_private_json(ready) != {
                "attemptId": journal["attemptId"],
                "pid": process.pid,
            }:
                break
            return process
        if process.poll() is not None:
            break
        time.sleep(0.02)
    # No Docker resources have been created yet. Stop only our direct process.
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)
    raise LabExecutionError("LAB_EXECUTOR_UNAVAILABLE")


def _decode(value: object, maximum: int) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) > ((maximum + 2) // 3) * 4
        or re.fullmatch(r"[A-Za-z0-9_-]*", value) is None
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    try:
        raw = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except ValueError, binascii.Error:
        raise LabExecutionError("LAB_EXECUTION_INVALID") from None
    if (
        len(raw) > maximum
        or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    return raw


def _response(value: object, sequence: int) -> dict:
    if (
        not isinstance(value, dict)
        or set(value)
        != {"schemaVersion", "sequence", "status", "headers", "bodyBase64", "errorCode"}
        or value["schemaVersion"] != "lab-http-response-v1"
        or type(value["sequence"]) is not int
        or value["sequence"] != sequence
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    _decode(value["bodyBase64"], 32768)
    headers = value["headers"]
    if (
        not isinstance(headers, list)
        or len(headers) > 100
        or len(canonical(headers)) > 32768
        or any(
            not isinstance(pair, list)
            or len(pair) != 2
            or any(
                not isinstance(part, str)
                or any(ord(char) < 32 or ord(char) == 127 for char in part)
                for part in pair
            )
            for pair in headers
        )
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    error = value["errorCode"]
    if error is None:
        if type(value["status"]) is not int or not 100 <= value["status"] <= 599:
            raise LabExecutionError("LAB_EXECUTION_INVALID")
    elif (
        not isinstance(error, str)
        or error not in {"LAB_HTTP_UNAVAILABLE", "LAB_HTTP_INVALID", "LAB_HTTP_BUDGET"}
        or value["status"] is not None
        or headers
        or value["bodyBase64"]
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    return value


def _observations(value: object) -> list[dict]:
    if not isinstance(value, list) or len(value) != len(CASES):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    for index, item in enumerate(value):
        if (
            not isinstance(item, dict)
            or set(item) != {"caseId", "outcome"}
            or item["caseId"] != CASES[index]
            or not isinstance(item["outcome"], str)
            or item["outcome"] not in {"pass", "fail", "error", "not_run"}
        ):
            raise LabExecutionError("LAB_EXECUTION_INVALID")
    return value


def _evaluate(
    engine: Engine,
    local: dict,
    work: Path,
    journal: dict,
    *,
    deadline: float,
    cancel: threading.Event,
) -> list[dict]:
    name = _name(local, journal)
    evaluator = engine.create(
        "evaluator", name, _labels(local, journal, "evaluator"), None
    )
    engine.start(evaluator)
    engine.verify(
        evaluator, "evaluator", name, _labels(local, journal, "evaluator"), None
    )
    engine.verify_artifacts(evaluator, "evaluator")
    current: tuple[str, str] | None = None
    seen: list[str] = []
    sequence = 0
    with Interactive(
        engine.exec_args(evaluator, "evaluator.py", interactive=True),
        cwd=work,
        deadline=deadline,
        cancel=cancel,
        home=work,
    ) as ipc:
        while True:
            frame = ipc.read()
            kind = frame.get("schemaVersion")
            if kind == "lab-case-start-v1":
                if (
                    set(frame) != {"schemaVersion", "caseId"}
                    or len(seen) >= len(CASES)
                    or frame["caseId"] != EXECUTION_ORDER[len(seen)]
                ):
                    raise LabExecutionError("LAB_EXECUTION_INVALID")
                if current is not None:
                    engine.remove(
                        current[0],
                        "candidate",
                        current[1],
                        _labels(local, journal, "candidate"),
                        work / "app.py",
                    )
                candidate_name = _name(local, journal, len(seen))
                cid = engine.create(
                    "candidate",
                    candidate_name,
                    _labels(local, journal, "candidate"),
                    work / "app.py",
                )
                current = cid, candidate_name
                engine.start(cid)
                engine.verify(
                    cid,
                    "candidate",
                    candidate_name,
                    _labels(local, journal, "candidate"),
                    work / "app.py",
                )
                engine.verify_artifacts(cid, "candidate")
                engine.install_candidate(cid, work / "app.py")
                run(
                    engine.exec_args(cid, "launch.py", detached=True),
                    cwd=work,
                    home=work,
                    deadline=min(deadline, time.monotonic() + 5),
                    cancel=cancel,
                )
                # Fixed bounded startup allowance; no direct host network probe.
                if cancel.wait(0.15):
                    raise LabExecutionError("LAB_EXECUTION_CANCELLED")
                seen.append(frame["caseId"])
                ipc.send(
                    {
                        "schemaVersion": "lab-case-ready-v1",
                        "caseId": frame["caseId"],
                        "ready": True,
                    }
                )
            elif kind == "lab-http-request-v1":
                if (
                    current is None
                    or set(frame) != {"schemaVersion", "sequence", "requestBase64"}
                    or type(frame["sequence"]) is not int
                    or frame["sequence"] != sequence + 1
                    or sequence >= 255
                ):
                    raise LabExecutionError("LAB_EXECUTION_INVALID")
                _decode(frame["requestBase64"], 49152)
                sequence += 1
                path = work / "relay-input.json"
                if path.exists():
                    _erase_relay(path)
                _write(path, canonical(frame) + b"\n")
                output = run(
                    engine.exec_args(current[0], "relay.py", interactive=True),
                    cwd=work,
                    home=work,
                    deadline=min(deadline, time.monotonic() + 5),
                    cancel=cancel,
                    input_path=path,
                )
                ipc.send(_response(read_json(output), sequence))
                _erase_relay(path)
            elif kind == "lab-observations-v1":
                if (
                    set(frame) != {"schemaVersion", "observations"}
                    or seen != EXECUTION_ORDER
                ):
                    raise LabExecutionError("LAB_EXECUTION_INVALID")
                return _observations(frame["observations"])
            else:
                raise LabExecutionError("LAB_EXECUTION_INVALID")
    # Every path above returns or raises; fail closed if that changes.
    raise LabExecutionError("LAB_EXECUTION_INVALID")


def _erase_relay(path: Path) -> None:
    safe_path(path)
    facts = path.stat(follow_symlinks=False)
    if (
        not stat.S_ISREG(facts.st_mode)
        or facts.st_uid != os.geteuid()
        or facts.st_nlink != 1
    ):
        raise LabExecutionError("LAB_CLEANUP_REFUSED")
    path.unlink()


def execute(
    local: dict[str, Any],
    lease: dict,
    *,
    cancel: threading.Event,
    qualification_id: str,
) -> dict:
    local = validate_local(local)
    if (
        not isinstance(qualification_id, str)
        or UUID.fullmatch(qualification_id) is None
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    subject = lease["run"]
    if any(
        not isinstance(value, str) or UUID.fullmatch(value) is None
        for value in (
            subject["runId"],
            lease["attemptId"],
            lease["attemptNonce"],
            subject["challengeVersionId"],
        )
    ) or any(
        not isinstance(value, str) or DIGEST.fullmatch(value) is None
        for value in (
            subject["challengeManifestDigest"],
            subject["candidate"]["candidateDigest"],
        )
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    raw = lease["candidate"]["contentUTF8"].encode("utf-8")
    sha, identity = candidate_identity(raw)
    if (
        lease["candidate"]["path"] != "app.py"
        or sha != subject["candidate"]["sha256"]
        or identity != subject["candidate"]["candidateDigest"]
        or len(raw) != subject["candidate"]["bytes"]
        or subject["manifestDigest"] != local["manifestDigest"]
        or subject["profileDigest"] != local["manifestDigest"]
    ):
        raise LabExecutionError("LAB_EXECUTION_INVALID")
    started = instant()
    deadline = min(
        # Reserve the guardian stop handshake within the signed 600s execution
        # budget; cleanup has its separate bounded ten-second allowance.
        time.monotonic() + 598,
        time.monotonic()
        + (timestamp(lease["runExpiresAt"]) - timestamp(started)).total_seconds()
        - 12,
    )
    if deadline <= time.monotonic():
        raise LabExecutionError("LAB_EXECUTION_TIMEOUT")
    root = Path(local["workRoot"])
    private_directory(root)
    with state_lock(root / "execution", create_parent=False):
        work = root / f"{subject['runId']}-{lease['attemptId']}"
        if work.exists():
            raise LabExecutionError("LAB_CLEANUP_PENDING")
        private_directory(work)
        journal = {
            "schemaVersion": "lab-owned-resources-v1",
            "ownerId": local["ownerId"],
            "runId": subject["runId"],
            "attemptId": lease["attemptId"],
            "manifestDigest": local["manifestDigest"],
            "createdAt": started,
        }
        atomic_json(work / "resources.json", journal)
        private_directory(work / ".engine")
        guardian = None
        try:
            _write(work / "app.py", raw, mode=0o444)
            guardian = _guardian(local, work, journal)
            engine = Engine(
                local, home=work / ".engine", deadline=deadline, cancel=cancel
            )
            engine.preflight()
            observations = _evaluate(
                engine, local, work, journal, deadline=deadline, cancel=cancel
            )
        finally:
            atomic_json(
                work / "guardian-stop.json", {"attemptId": journal["attemptId"]}
            )
            if guardian is not None:
                try:
                    guardian.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    raise LabExecutionError("LAB_CLEANUP_PENDING") from None
            try:
                cleanup_resources(local, work, seconds=10)
                _erase_source(work)
                _prune(local, work)
            except LabExecutionError, OSError:
                raise LabExecutionError("LAB_CLEANUP_PENDING") from None
        completed = instant()
        if (timestamp(completed) - timestamp(started)).total_seconds() > 610:
            raise LabExecutionError("LAB_EXECUTION_TIMEOUT")
        return {
            "schemaVersion": "lab-execution-receipt-v1",
            "runId": subject["runId"],
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "challengeVersionId": subject["challengeVersionId"],
            "challengeManifestDigest": subject["challengeManifestDigest"],
            "candidateDigest": identity,
            "profileDigest": local["manifestDigest"],
            "manifestDigest": local["manifestDigest"],
            "qualificationId": qualification_id,
            "startedAt": started,
            "completedAt": completed,
            "outcome": "completed"
            if all(item["outcome"] in {"pass", "fail"} for item in observations)
            else "incomplete",
            "observations": observations,
        }
