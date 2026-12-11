"""Own disposable Docker resources; copy data through volumes, never host mounts.

This is execution code, not native qualification evidence. A server-issued,
source-bound lease and separately qualified exact manifest are still required.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import stat
import tarfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from .process import run
from .profile import (
    DIGEST,
    LIMITS,
    AssessmentExecutionError,
    bundle_digest,
    canonical,
    digest,
    effective_uid,
    file_digest,
    profile_digest,
    read_json,
    validate_manifest,
)
from .state import atomic_json, private_directory, read_private_json, safe_path

UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
CONTAINER = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class ScanExecution:
    report_path: Path
    manifest: dict[str, Any]


def local_profile(path: Path) -> dict[str, Any]:
    raw = read_private_json(path, 16384)
    if not isinstance(raw, dict) or set(raw) != {
        "manifest",
        "dockerBinary",
        "dockerSocket",
        "workRoot",
    }:
        raise AssessmentExecutionError()
    for key in ("dockerBinary", "dockerSocket", "workRoot"):
        if not isinstance(raw[key], str) or not Path(raw[key]).is_absolute():
            raise AssessmentExecutionError()
        safe_path(Path(raw[key]))
    raw["manifest"] = validate_manifest(raw["manifest"])
    return raw


def _docker(
    local: dict[str, Any],
    args: list[str],
    work: Path,
    *,
    cancel: threading.Event | None = None,
    seconds: int = 15,
    input_path: Path | None = None,
) -> bytes:
    binary, socket = Path(local["dockerBinary"]), Path(local["dockerSocket"])
    safe_path(binary)
    safe_path(socket)
    facts = socket.stat()
    if (
        not stat.S_ISSOCK(facts.st_mode)
        or facts.st_uid != effective_uid()
        or not os.access(binary, os.X_OK)
    ):
        raise AssessmentExecutionError("ASSESSMENT_ISOLATION_UNAVAILABLE")
    private_directory(work)
    config = work / ".docker"
    private_directory(config)
    return run(
        [
            str(binary),
            "--host",
            "unix://" + str(socket),
            "--config",
            str(config),
            *args,
        ],
        cwd=work,
        deadline=time.monotonic() + seconds,
        cancel=cancel or threading.Event(),
        input_path=input_path,
    )


def environment(
    local: dict[str, Any], work: Path, cancel: threading.Event | None = None
) -> dict[str, Any]:
    binary_sha = file_digest(Path(local["dockerBinary"]), 1073741824)
    info = read_json(
        _docker(local, ["info", "--format", "{{json .}}"], work, cancel=cancel)
    )
    version = read_json(
        _docker(local, ["version", "--format", "{{json .}}"], work, cancel=cancel)
    )
    if (
        not isinstance(info, dict)
        or not isinstance(version, dict)
        or not isinstance(version.get("Client"), dict)
        or not isinstance(version.get("Server"), dict)
    ):
        raise AssessmentExecutionError("ASSESSMENT_ISOLATION_UNAVAILABLE")
    options = info.get("SecurityOptions")
    if (
        info.get("OSType") != "linux"
        or not isinstance(info.get("Architecture"), str)
        or info["Architecture"] not in {"x86_64", "amd64"}
        or info.get("CgroupVersion") != "2"
        or any(
            info.get(key) is not True
            for key in ("MemoryLimit", "CpuCfsQuota", "PidsLimit")
        )
        or not isinstance(options, list)
        or len(options) > 32
        or any(not isinstance(value, str) or len(value) > 256 for value in options)
        or "name=rootless" not in options
        or not any(value.startswith("name=seccomp") for value in options)
    ):
        raise AssessmentExecutionError("ASSESSMENT_ISOLATION_UNAVAILABLE")
    values = {
        "clientVersion": version["Client"].get("Version"),
        "serverVersion": version["Server"].get("Version"),
        "apiVersion": version["Server"].get("ApiVersion"),
        "kernelVersion": info.get("KernelVersion"),
        "architecture": info.get("Architecture"),
        "cgroupVersion": info.get("CgroupVersion"),
        "storageDriver": info.get("Driver"),
        "daemonId": info.get("ID"),
    }
    if any(
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or any(ord(char) < 32 or ord(char) > 126 for char in value)
        for value in values.values()
    ):
        raise AssessmentExecutionError("ASSESSMENT_ISOLATION_UNAVAILABLE")
    if file_digest(Path(local["dockerBinary"]), 1073741824) != binary_sha:
        raise AssessmentExecutionError("ASSESSMENT_EXECUTOR_CHANGED")
    return {
        "schemaVersion": "assessment-isolation-environment-v1",
        "dockerClientSha256": binary_sha,
        **values,
        "securityOptions": sorted(set(options)),
    }


def validate_subject(local: dict[str, Any], subject: dict[str, Any]) -> None:
    if set(subject) != {
        "jobId",
        "attemptId",
        "runId",
        "subjectDigest",
        "profileDigest",
        "manifestDigest",
        "sourceBindingDigest",
    }:
        raise AssessmentExecutionError("ASSESSMENT_SCOPE_INVALID")
    if any(
        not isinstance(subject[key], str) or UUID.fullmatch(subject[key]) is None
        for key in ("jobId", "attemptId", "runId")
    ) or any(
        not isinstance(subject[key], str) or DIGEST.fullmatch(subject[key]) is None
        for key in (
            "subjectDigest",
            "profileDigest",
            "manifestDigest",
            "sourceBindingDigest",
        )
    ):
        raise AssessmentExecutionError("ASSESSMENT_SCOPE_INVALID")
    manifest = validate_manifest(local["manifest"])
    if (
        subject["manifestDigest"] != digest(manifest)
        or subject["profileDigest"] != profile_digest(manifest)
        or manifest["executorArtifactDigest"] != bundle_digest()
    ):
        raise AssessmentExecutionError("ASSESSMENT_EXECUTOR_CHANGED")


def _labels(journal) -> dict[str, str]:
    return {
        "io.vulnweave.assessment.owner": journal["owner"],
        "io.vulnweave.assessment.job": journal["jobId"],
        "io.vulnweave.assessment.attempt": journal["attemptId"],
        "io.vulnweave.assessment.manifest": journal["manifestDigest"],
    }


def _label_args(journal) -> list[str]:
    return [
        piece
        for key, value in _labels(journal).items()
        for piece in ("--label", f"{key}={value}")
    ]


def _names(journal) -> dict[str, str]:
    return {
        key: f"vwa-{prefix}-{journal['owner']}"
        for key, prefix in (
            ("source", "src"),
            ("output", "out"),
            ("staging", "stage"),
            ("scanner", "scan"),
        )
    }


def _journal(path: Path, subject: dict[str, Any], local) -> dict[str, Any]:
    value = read_private_json(path)
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schemaVersion",
            "owner",
            "jobId",
            "attemptId",
            "manifestDigest",
            "isolationEnvironmentDigest",
        }
        or value["schemaVersion"] != "assessment-owned-resources-v1"
        or not isinstance(value["owner"], str)
        or re.fullmatch(r"[0-9a-f]{32}", value["owner"]) is None
        or value["jobId"] != subject["jobId"]
        or value["attemptId"] != subject["attemptId"]
        or value["manifestDigest"] != digest(local["manifest"])
        or value["isolationEnvironmentDigest"]
        != local["manifest"]["isolationEnvironmentDigest"]
    ):
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    return value


def _lookup(
    local,
    kind: str,
    name: str,
    work: Path,
    journal,
    cancel: threading.Event | None = None,
) -> str | None:
    if kind == "container":
        raw = _docker(
            local,
            [
                "container",
                "ls",
                "--all",
                "--no-trunc",
                "--filter",
                "name=^/" + name + "$",
                "--format",
                "{{.ID}}",
            ],
            work,
            cancel=cancel,
        )
        ids = raw.decode("ascii").splitlines()
        if not ids:
            return None
        if len(ids) != 1 or CONTAINER.fullmatch(ids[0]) is None:
            raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
        target = ids[0]
    else:
        raw = _docker(
            local,
            [
                "volume",
                "ls",
                "--filter",
                "name=^" + name + "$",
                "--format",
                "{{.Name}}",
            ],
            work,
            cancel=cancel,
        )
        if not raw.strip():
            return None
        if raw.decode("ascii").splitlines() != [name]:
            raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
        target = name
    inspected = read_json(
        _docker(local, [kind, "inspect", target], work, cancel=cancel)
    )
    if (
        not isinstance(inspected, list)
        or len(inspected) != 1
        or not isinstance(inspected[0], dict)
    ):
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    value = inspected[0]
    labels = (
        value.get("Labels")
        if kind == "volume"
        else value.get("Config", {}).get("Labels")
    )
    if not isinstance(labels, dict) or any(
        labels.get(key) != expected for key, expected in _labels(journal).items()
    ):
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    if kind == "container" and (
        value.get("Id") != target or value.get("Name") != "/" + name
    ):
        raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
    return target


def cleanup_resources(local, subject, work: Path) -> None:
    journal = _journal(work / "resources.json", subject, local)
    cancelled = threading.Event()
    watchdog = threading.Timer(90, cancelled.set)
    watchdog.daemon = True
    watchdog.start()
    try:
        if (
            digest(environment(local, work, cancelled))
            != journal["isolationEnvironmentDigest"]
        ):
            raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
        names = _names(journal)
        for key in ("scanner", "staging", "output", "source"):
            kind = "container" if key in {"scanner", "staging"} else "volume"
            target = _lookup(local, kind, names[key], work, journal, cancelled)
            if target is not None:
                _docker(
                    local,
                    [kind, "rm", *(["--force"] if kind == "container" else []), target],
                    work,
                    cancel=cancelled,
                )
    finally:
        watchdog.cancel()


def _source_tar(work: Path, tree: dict) -> Path:
    files = tree.get("files")
    if not isinstance(files, list) or len(files) > LIMITS["maximumFiles"]:
        raise AssessmentExecutionError("ASSESSMENT_SOURCE_INVALID")
    target = work / "source-transfer.tar"
    total = 0
    with (
        target.open("xb") as destination,
        tarfile.open(
            fileobj=destination, mode="w", format=tarfile.PAX_FORMAT
        ) as archive,
    ):
        os.chmod(target, 0o600)
        root = tarfile.TarInfo(".")
        root.type, root.mode, root.uid, root.gid = tarfile.DIRTYPE, 0o555, 10001, 10001
        archive.addfile(root)
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise AssessmentExecutionError("ASSESSMENT_SOURCE_INVALID")
            path = work / "source" / item["path"]
            if (
                path.resolve().is_relative_to((work / "source").resolve()) is not True
                or path.is_symlink()
            ):
                raise AssessmentExecutionError("ASSESSMENT_SOURCE_INVALID")
            safe_path(path)
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as source:
                facts = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(facts.st_mode)
                    or facts.st_nlink != 1
                    or facts.st_size != item.get("bytes")
                    or facts.st_size > LIMITS["maximumFileBytes"]
                ):
                    raise AssessmentExecutionError("ASSESSMENT_SOURCE_INVALID")
                raw = source.read(LIMITS["maximumFileBytes"] + 1)
            total += len(raw)
            if (
                total > LIMITS["maximumSourceBytes"]
                or len(raw) != facts.st_size
                or "sha256:" + hashlib.sha256(raw).hexdigest() != item.get("sha256")
            ):
                raise AssessmentExecutionError("ASSESSMENT_SOURCE_INVALID")
            member = tarfile.TarInfo(item["path"])
            member.uid, member.gid, member.mode, member.size = (
                10001,
                10001,
                0o444,
                len(raw),
            )
            archive.addfile(member, io.BytesIO(raw))
        destination.flush()
        os.fsync(destination.fileno())
    return target


def _profile_tar(work: Path, local, subject) -> Path:
    target = work / "profile-transfer.tar"
    raw = canonical({"manifest": local["manifest"], "leasedSubject": subject})
    with (
        target.open("xb") as destination,
        tarfile.open(fileobj=destination, mode="w") as archive,
    ):
        os.chmod(target, 0o600)
        root = tarfile.TarInfo(".")
        root.type, root.mode, root.uid, root.gid = tarfile.DIRTYPE, 0o700, 10001, 10001
        archive.addfile(root)
        member = tarfile.TarInfo("profile.json")
        member.uid, member.gid, member.mode, member.size = 10001, 10001, 0o600, len(raw)
        archive.addfile(member, io.BytesIO(raw))
        destination.flush()
        os.fsync(destination.fileno())
    return target


def _container_args(local, journal, name: str, *, staging: bool) -> list[str]:
    names = _names(journal)
    return [
        "container",
        "create",
        "--name",
        name,
        *_label_args(journal),
        "--pull",
        "never",
        "--read-only",
        "--user",
        "10001:10001",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges=true",
        "--pids-limit",
        "64",
        "--memory",
        "2g",
        "--memory-swap",
        "2g",
        "--cpus",
        "1",
        "--ipc",
        "none",
        "--init",
        "--restart",
        "no",
        "--stop-timeout",
        "3",
        "--tmpfs",
        "/scratch:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=10001,gid=10001",
        "--mount",
        f"type=volume,source={names['source']},target=/source"
        + ("" if staging else ",readonly"),
        "--mount",
        f"type=volume,source={names['output']},target=/work",
        "--entrypoint",
        "/usr/local/bin/python",
        local["manifest"]["imageReference"],
        *(
            ["-I", "-S", "-B", "-c", "import time; time.sleep(600)"]
            if staging
            else [
                "-I",
                "-B",
                "-m",
                "repocheck_assessment.container_scan",
                "--profile",
                "/work/profile.json",
            ]
        ),
    ]


def execute(
    local: dict[str, Any], subject: dict[str, Any], cancel: threading.Event, work: Path
) -> ScanExecution:
    validate_subject(local, subject)
    private_directory(work, create=False)
    if (
        digest(environment(local, work, cancel))
        != local["manifest"]["isolationEnvironmentDigest"]
    ):
        raise AssessmentExecutionError("ASSESSMENT_ISOLATION_CHANGED")
    journal_path = work / "resources.json"
    if journal_path.exists():
        raise AssessmentExecutionError("ASSESSMENT_PENDING_RECOVERY_REQUIRED")
    tree = read_private_json(work / "tree.json", 16777216)
    journal = {
        "schemaVersion": "assessment-owned-resources-v1",
        "owner": uuid4().hex,
        "jobId": subject["jobId"],
        "attemptId": subject["attemptId"],
        "manifestDigest": subject["manifestDigest"],
        "isolationEnvironmentDigest": local["manifest"]["isolationEnvironmentDigest"],
    }
    atomic_json(journal_path, journal)  # Names/ownership are durable before creation.
    names = _names(journal)
    try:
        for key in ("source", "output"):
            size = "352m" if key == "source" else "32m"
            _docker(
                local,
                [
                    "volume",
                    "create",
                    *_label_args(journal),
                    "--driver",
                    "local",
                    "--opt",
                    "type=tmpfs",
                    "--opt",
                    "device=tmpfs",
                    "--opt",
                    f"o=size={size},uid=10001,gid=10001,mode=0700,nodev,nosuid,noexec",
                    names[key],
                ],
                work,
                cancel=cancel,
            )
        staging = (
            _docker(
                local,
                _container_args(local, journal, names["staging"], staging=True),
                work,
                cancel=cancel,
            )
            .decode("ascii")
            .strip()
        )
        if (
            CONTAINER.fullmatch(staging) is None
            or _lookup(local, "container", names["staging"], work, journal) != staging
        ):
            raise AssessmentExecutionError("ASSESSMENT_ISOLATION_INVALID")
        # Keep tmpfs volumes mounted through the final copy. This fixed trusted
        # holder never interprets source and exits independently after 600s.
        _docker(local, ["container", "start", staging], work, cancel=cancel)
        source_tar, profile_tar = (
            _source_tar(work, tree),
            _profile_tar(work, local, subject),
        )
        _docker(
            local,
            ["container", "cp", "--archive", "-", f"{staging}:/source"],
            work,
            cancel=cancel,
            seconds=60,
            input_path=source_tar,
        )
        _docker(
            local,
            ["container", "cp", "--archive", "-", f"{staging}:/work"],
            work,
            cancel=cancel,
            input_path=profile_tar,
        )
        scanner = (
            _docker(
                local,
                _container_args(local, journal, names["scanner"], staging=False),
                work,
                cancel=cancel,
            )
            .decode("ascii")
            .strip()
        )
        if (
            CONTAINER.fullmatch(scanner) is None
            or _lookup(local, "container", names["scanner"], work, journal) != scanner
        ):
            raise AssessmentExecutionError("ASSESSMENT_ISOLATION_INVALID")
        # The inner process has its own 300s watchdog, including host death.
        _docker(
            local,
            ["container", "start", "--attach", scanner],
            work,
            cancel=cancel,
            seconds=315,
        )
        inspected = read_json(
            _docker(local, ["container", "inspect", scanner], work, cancel=cancel)
        )
        if (
            not isinstance(inspected, list)
            or len(inspected) != 1
            or not isinstance(inspected[0], dict)
            or inspected[0].get("State", {}).get("ExitCode") != 0
            or inspected[0].get("State", {}).get("Running") is not False
            or inspected[0].get("State", {}).get("OOMKilled") is not False
        ):
            raise AssessmentExecutionError("ASSESSMENT_SCAN_FAILED")
        for name in ("report.json", "execution.json"):
            target = work / name
            if target.exists() or target.is_symlink():
                raise AssessmentExecutionError("ASSESSMENT_REPORT_INVALID")
            _docker(
                local,
                ["container", "cp", f"{scanner}:/work/{name}", str(target)],
                work,
                cancel=cancel,
            )
            if target.is_symlink() or not stat.S_ISREG(target.lstat().st_mode):
                raise AssessmentExecutionError("ASSESSMENT_REPORT_INVALID")
            os.chmod(target, 0o600)
        execution = read_private_json(work / "execution.json", 16384)
        report_sha = file_digest(work / "report.json", LIMITS["maximumReportBytes"])
        if (
            not isinstance(execution, dict)
            or execution.get("reportSha256") != report_sha.removeprefix("sha256:")
            or execution.get("reportSizeBytes") != (work / "report.json").stat().st_size
            or any(
                execution.get(key) != subject[key]
                for key in (
                    "subjectDigest",
                    "sourceBindingDigest",
                    "profileDigest",
                    "manifestDigest",
                )
            )
            or execution.get("outcome") != "succeeded"
        ):
            raise AssessmentExecutionError("ASSESSMENT_REPORT_INVALID")
        if (
            digest(environment(local, work, cancel))
            != local["manifest"]["isolationEnvironmentDigest"]
            or bundle_digest() != local["manifest"]["executorArtifactDigest"]
        ):
            raise AssessmentExecutionError("ASSESSMENT_ISOLATION_CHANGED")
        for name in ("report.json", "execution.json"):
            with (work / name).open("rb") as durable:
                os.fsync(durable.fileno())
        descriptor = os.open(work, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return ScanExecution(work / "report.json", execution)
    finally:
        cleanup_resources(local, subject, work)


def cleanup_source(work: Path) -> None:
    """Called only after the outer client verifies its job/attempt work marker."""
    private_directory(work, create=False)
    source = work / "source"
    if source.exists():
        if (
            source.is_symlink()
            or source.resolve().parent != work.resolve()
            or source.stat().st_uid != effective_uid()
        ):
            raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
        shutil.rmtree(source)
    for name in ("archive.tar.gz", "source-transfer.tar", "profile-transfer.tar"):
        target = work / name
        if target.exists():
            safe_path(target)
            if not stat.S_ISREG(target.lstat().st_mode) or target.stat().st_nlink != 1:
                raise AssessmentExecutionError("ASSESSMENT_CLEANUP_REFUSED")
            target.unlink()
