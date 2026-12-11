"""Fixed rootless Docker/runsc boundary; no default-runtime or network fallback.

Flags follow Docker's container create/run reference and gVisor's rootless
runtime contract. Native enforcement still requires purpose-signed qualification.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import process, profile, state
from .profile import LabExecutionError

CID = re.compile(r"[0-9a-f]{64}\Z")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
NAME = re.compile(r"vwl-(" + _UUID + r")-(" + _UUID + r")-(c(?:0[0-9]|1[0-3])|e)\Z")
PYTHON = "/usr/local/bin/python"
TMPFS = "rw,noexec,nosuid,nodev,size=12582912,mode=1777"
ENV = {
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONUNBUFFERED": "1",
}
ARTIFACTS = {
    "candidate": ("hold.py", "launch.py", "relay.py"),
    "evaluator": ("hold.py", "evaluator.py"),
}


def _refused(code="LAB_ENGINE_UNSUPPORTED"):
    return LabExecutionError(code)


def _cid(value):
    if not isinstance(value, str) or CID.fullmatch(value) is None:
        raise _refused()
    return value


def _text(value, maximum=512):
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= maximum
        or any(ord(c) < 32 or ord(c) > 126 for c in value)
    ):
        raise _refused()
    return value


def _facts(path: Path, *, socket=False):
    try:
        uid = os.geteuid()
        item = path.lstat()
        if (
            not path.is_absolute()
            or any(p.is_symlink() for p in (path, *path.parents))
            or stat.S_ISLNK(item.st_mode)
        ):
            raise ValueError
        if socket:
            if not stat.S_ISSOCK(item.st_mode) or item.st_uid != uid:
                raise ValueError
        elif (
            not stat.S_ISREG(item.st_mode)
            or item.st_uid not in {0, uid}
            or item.st_mode & 0o6022
            or not item.st_mode & 0o111
            or item.st_nlink != 1
        ):
            raise ValueError
        return (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_uid,
            item.st_mode,
        )
    except OSError, ValueError, AttributeError:
        raise _refused() from None


class Engine:
    def __init__(
        self, local: dict, *, home: Path, deadline: float, cancel: threading.Event
    ):
        self.local = local
        self.home = home
        self.deadline = deadline
        self.cancel = cancel
        self.manifest: dict[str, Any] = (
            profile.read_manifest(local["manifest"]) if "manifest" in local else {}
        )
        self.binary = Path(local["dockerBinary"])
        self.socket = Path(local["dockerSocket"])
        self._native()
        state.private_directory(home, create=False)
        self._binary_facts = _facts(self.binary)
        self._socket_facts = _facts(self.socket, socket=True)
        self._owned: dict[str, tuple[str, str, dict[str, str], Path | None]] = {}
        self._artifacts: set[str] = set()
        self._installed: set[str] = set()

    def _native(self):
        uid = getattr(os, "geteuid", None)
        if sys.platform != "linux" or not callable(uid) or uid() == 0:
            raise _refused("LAB_PLATFORM_UNSUPPORTED")

    def _base(self):
        if (
            _facts(self.binary) != self._binary_facts
            or _facts(self.socket, socket=True) != self._socket_facts
        ):
            raise _refused()
        return [
            str(self.binary),
            "--host=unix://" + str(self.socket),
            "--config=" + str(self.home),
        ]

    def _process(self, argv: list[str], *, maximum=65536, seconds=5.0, input_path=None):
        try:
            return process.run(
                argv,
                cwd=self.home,
                home=self.home,
                deadline=min(self.deadline, time.monotonic() + seconds),
                cancel=self.cancel,
                maximum_output=maximum,
                input_path=input_path,
            )
        except LabExecutionError as exc:
            raise _refused(
                {
                    "LAB_CANCELLED": "LAB_EXECUTION_CANCELLED",
                    "LAB_TIMEOUT": "LAB_EXECUTION_TIMEOUT",
                }.get(exc.code, "LAB_ENGINE_UNSUPPORTED")
            ) from None

    def _call(self, args: list[str], *, maximum=65536, seconds=5.0):
        return self._process(self._base() + args, maximum=maximum, seconds=seconds)

    def _json(self, args, *, maximum=65536):
        try:
            return profile.read_json(self._call(args, maximum=maximum))
        except ValueError, TypeError, KeyError:
            raise _refused() from None

    def describe_environment(self) -> dict:
        before = profile.file_digest(self.binary, maximum=134217728)
        version = self._json(["version", "--format", "{{json .}}"])
        info = self._json(["info", "--format", "{{json .}}"])
        try:
            client = version["Client"]
            server = version["Server"]
            runtimes = info["Runtimes"]
            runtime = runtimes["runsc"]
            if (
                client["Os"] != "linux"
                or client["Arch"] not in {"amd64", "x86_64"}
                or server["Os"] != "linux"
                or server["Arch"] not in {"amd64", "x86_64"}
                or info["OSType"] != "linux"
                or info["Architecture"] not in {"amd64", "x86_64"}
                or str(info["CgroupVersion"]) != "2"
                or info.get("CgroupDriver") != "systemd"
            ):
                raise ValueError
            if any(
                info.get(k) is not True
                for k in ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")
            ):
                raise ValueError
            security = info["SecurityOptions"]
            if (
                not isinstance(security, list)
                or not 1 <= len(security) <= 16
                or any(not isinstance(v, str) for v in security)
                or "name=rootless" not in security
                or not any(
                    v == "name=seccomp"
                    or v.startswith("name=seccomp,profile=")
                    and "unconfined" not in v
                    for v in security
                )
            ):
                raise ValueError
            runtime_path = Path(runtime["path"])
            _facts(runtime_path)
            args = runtime.get("runtimeArgs", [])
            allowed = {
                "--rootless",
                "--rootless=true",
                "--platform=systrap",
                "--platform=ptrace",
                "--network=none",
            }
            if (
                not isinstance(args, list)
                or len(args) > 8
                or any(not isinstance(v, str) or v not in allowed for v in args)
                or len(set(args)) != len(args)
            ):
                raise ValueError
            runtime_sha = profile.file_digest(runtime_path, maximum=134217728)
            runtime_version = (
                self._process([str(runtime_path), "--version"], maximum=4096)
                .decode("ascii")
                .strip()
            )
            if (
                not runtime_version.startswith("runsc version ")
                or len(runtime_version) > 1024
                or any(ord(c) < 32 and c != "\n" for c in runtime_version)
            ):
                raise ValueError
            result = {
                "schemaVersion": "lab-isolation-environment-v1",
                "dockerClientSha256": before,
                "clientVersion": _text(client["Version"]),
                "clientApiVersion": _text(client["ApiVersion"]),
                "serverVersion": _text(server["Version"]),
                "serverApiVersion": _text(server["ApiVersion"]),
                "minimumApiVersion": _text(server["MinAPIVersion"]),
                "kernelVersion": _text(server["KernelVersion"]),
                "architecture": "amd64",
                "cgroupVersion": "2",
                "cgroupDriver": "systemd",
                "storageDriver": _text(info["Driver"]),
                "securityOptions": sorted(set(_text(v) for v in security)),
                "daemonId": _text(info["ID"]),
                "runtime": {
                    "name": "runsc",
                    "path": str(runtime_path),
                    "binarySha256": runtime_sha,
                    "args": args,
                    "version": runtime_version,
                },
            }
            if before != profile.file_digest(
                self.binary, maximum=134217728
            ) or runtime_sha != profile.file_digest(runtime_path, maximum=134217728):
                raise ValueError
            return result
        except ValueError, TypeError, KeyError, UnicodeError, AttributeError:
            raise _refused() from None

    def preflight(self) -> None:
        if not self.manifest:
            raise _refused()
        if (
            profile.digest(self.describe_environment())
            != self.manifest["isolationEnvironmentDigest"]
        ):
            raise _refused("LAB_ENVIRONMENT_MISMATCH")

    def _identity(self, role, name, labels, candidate_path):
        match = NAME.fullmatch(name) if isinstance(name, str) else None
        if (
            not isinstance(role, str)
            or role not in ARTIFACTS
            or match is None
            or match[1] != self.local.get("ownerId")
            or (role == "evaluator") != (match[3] == "e")
        ):
            raise _refused("LAB_CLEANUP_REFUSED")
        expected = {
            "io.vulnweave.lab.owner": self.local["ownerId"],
            "io.vulnweave.lab.attempt": match[2],
            "io.vulnweave.lab.role": role,
            "io.vulnweave.lab.manifest": self.local["manifestDigest"],
        }
        if not isinstance(labels, dict) or labels != expected:
            raise _refused("LAB_CLEANUP_REFUSED")
        if role == "candidate":
            if (
                not isinstance(candidate_path, Path)
                or not candidate_path.is_absolute()
                or ".." in candidate_path.parts
                or candidate_path.name != "app.py"
                or any(
                    p.is_symlink() for p in (candidate_path, *candidate_path.parents)
                )
                or any(c in str(candidate_path) for c in ("\x00", "\n", "\r", ","))
            ):
                raise _refused("LAB_CLEANUP_REFUSED")
            try:
                candidate_path.relative_to(Path(self.local["workRoot"]))
            except ValueError:
                raise _refused("LAB_CLEANUP_REFUSED") from None
        elif candidate_path is not None:
            raise _refused("LAB_CLEANUP_REFUSED")
        return expected

    def _image(self, role):
        profile.read_manifest(self.manifest)
        return self.manifest[
            "candidateImageReference"
            if role == "candidate"
            else "evaluatorImageReference"
        ]

    def _inspect(self, cid):
        value = self._json(["container", "inspect", _cid(cid)], maximum=262144)
        if (
            not isinstance(value, list)
            or len(value) != 1
            or not isinstance(value[0], dict)
            or value[0].get("Id") != cid
        ):
            raise _refused("LAB_CLEANUP_REFUSED")
        return value[0]

    def _inspect_image(self, role):
        image = self._image(role)
        value = self._json(["image", "inspect", image], maximum=262144)
        if (
            not isinstance(value, list)
            or len(value) != 1
            or not isinstance(value[0], dict)
        ):
            raise _refused()
        item = value[0]
        if (
            not isinstance(item.get("Id"), str)
            or profile.DIGEST.fullmatch(item["Id"]) is None
            or image not in (item.get("RepoDigests") or [])
            or item.get("Os") != "linux"
            or item.get("Architecture") != "amd64"
        ):
            raise _refused()
        config = item.get("Config")
        labels = config.get("Labels") if isinstance(config, dict) else None
        if (
            not isinstance(labels, dict)
            or len(labels) > 32
            or any(
                not isinstance(k, str)
                or not isinstance(v, str)
                or not 0 < len(k) <= 128
                or len(v) > 512
                or any(ord(c) < 32 or ord(c) > 126 for c in k + v)
                for k, v in labels.items()
            )
            or labels.get("io.vulnweave.lab.role") != role
            or labels.get("io.vulnweave.lab.contract") != "lab-upload-relay-v1"
        ):
            raise _refused("LAB_ARTIFACT_MISMATCH")
        return item

    def create(
        self, role: str, name: str, labels: dict[str, str], candidate_path: Path | None
    ) -> str:
        self._identity(role, name, labels, candidate_path)
        self._inspect_image(role)
        if self.find(name) is not None:
            raise _refused("LAB_CLEANUP_REFUSED")
        args = [
            "container",
            "create",
            "--name=" + name,
            "--pull=never",
            "--runtime=runsc",
            "--network=none",
            "--read-only",
            "--user=10001:10001",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges=true",
            "--cpus=1",
            "--memory=268435456",
            "--memory-swap=268435456",
            "--pids-limit=64",
            "--tmpfs=/tmp:" + TMPFS,
            "--shm-size=4194304",
            "--ipc=private",
            "--cgroupns=private",
            "--log-driver=none",
            "--restart=no",
            "--stop-signal=SIGKILL",
            "--stop-timeout=1",
            "--workdir=/work",
            "--entrypoint=" + PYTHON,
        ]
        for key, value in sorted(labels.items()):
            args += ["--label=" + key + "=" + value]
        for key, value in sorted(ENV.items()):
            args += ["--env=" + key + "=" + value]
        if candidate_path is not None:
            facts = candidate_path.lstat()
            if (
                not stat.S_ISREG(facts.st_mode)
                or facts.st_nlink != 1
                or facts.st_uid != os.geteuid()
                or not 0 < facts.st_size <= 262144
            ):
                raise _refused("LAB_CLEANUP_REFUSED")
        args += [self._image(role), "-I", "-B", "-S", "/opt/lab/hold.py"]
        try:
            cid = _cid(self._call(args).decode("ascii").strip())
        except UnicodeError:
            raise _refused() from None
        self._owned[cid] = (role, name, dict(labels), candidate_path)
        self.verify(cid, role, name, labels, candidate_path)
        return cid

    def start(self, cid):
        identity = self._owned.get(_cid(cid))
        if identity is None:
            raise _refused("LAB_CLEANUP_REFUSED")
        self.verify(cid, *identity)
        self._call(["container", "start", cid])

    def verify(self, cid, role, name, labels, candidate_path) -> None:
        self._identity(role, name, labels, candidate_path)
        item = self._inspect(cid)
        image = self._inspect_image(role)
        try:
            config = item["Config"]
            host = item["HostConfig"]
            network = item["NetworkSettings"]
            status = item["State"]
            expected_labels = {**image["Config"]["Labels"], **labels}
            if (
                item["Name"] != "/" + name
                or item["Image"] != image["Id"]
                or config["Image"] != self._image(role)
                or config["Labels"] != expected_labels
                or config["User"] != "10001:10001"
                or config["WorkingDir"] != "/work"
                or config["Entrypoint"] != [PYTHON]
                or config["Cmd"] != ["-I", "-B", "-S", "/opt/lab/hold.py"]
                or config.get("StopSignal") != "SIGKILL"
                or config.get("Volumes") not in (None, {})
                or config.get("ExposedPorts") not in (None, {})
            ):
                raise ValueError
            environment = {}
            for value in image["Config"].get("Env") or []:
                if not isinstance(value, str) or "=" not in value:
                    raise ValueError
                key, val = value.split("=", 1)
                environment[key] = val
            environment.update(ENV)
            actual = config.get("Env")
            if (
                not isinstance(actual, list)
                or len(actual) != len(environment)
                or set(actual)
                != {key + "=" + value for key, value in environment.items()}
            ):
                raise ValueError
            if (
                host["Runtime"] != "runsc"
                or host["NetworkMode"] != "none"
                or host["ReadonlyRootfs"] is not True
                or host["Privileged"] is not False
                or host.get("CapAdd") not in (None, [])
                or host.get("CapDrop") not in (["ALL"], ["all"])
                or host.get("SecurityOpt")
                not in (["no-new-privileges"], ["no-new-privileges=true"])
            ):
                raise ValueError
            for key, expected in {
                "Memory": 268435456,
                "MemorySwap": 268435456,
                "NanoCpus": 1000000000,
                "CpuPeriod": 0,
                "CpuQuota": 0,
                "PidsLimit": 64,
                "ShmSize": 4194304,
            }.items():
                if type(host.get(key)) is not int or host[key] != expected:
                    raise ValueError
            if (
                host.get("Tmpfs") != {"/tmp": TMPFS}
                or host.get("IpcMode") != "private"
                or host.get("CgroupnsMode") != "private"
                or host.get("PidMode", "") != ""
                or host.get("UTSMode", "") != ""
                or host.get("UsernsMode", "") != ""
                or host.get("PublishAllPorts") is not False
                or host.get("PortBindings") not in (None, {})
                or host.get("Binds") not in (None, [])
                or host.get("VolumesFrom") not in (None, [])
                or host.get("Devices") not in (None, [])
                or host.get("DeviceRequests") not in (None, [])
                or host.get("GroupAdd") not in (None, [])
                or host["LogConfig"] != {"Type": "none", "Config": {}}
                or host["RestartPolicy"] != {"Name": "no", "MaximumRetryCount": 0}
            ):
                raise ValueError
            if item["Mounts"] != [] or host.get("Mounts") not in (None, []):
                raise ValueError
            networks = network.get("Networks")
            if (
                network.get("Ports") not in (None, {})
                or networks is not None
                and (not isinstance(networks, dict) or not set(networks) <= {"none"})
            ):
                raise ValueError
            for key in ("IPAddress", "Gateway", "GlobalIPv6Address", "IPv6Gateway"):
                if network.get(key, "") != "":
                    raise ValueError
            attached = (networks or {}).get("none")
            if attached is not None:
                if not isinstance(attached, dict) or any(
                    attached.get(k, "") != ""
                    for k in (
                        "IPAddress",
                        "Gateway",
                        "GlobalIPv6Address",
                        "IPv6Gateway",
                    )
                ):
                    raise ValueError
            if (
                status.get("Status") not in {"created", "running", "exited"}
                or type(status.get("Running")) is not bool
            ):
                raise ValueError
        except ValueError, TypeError, KeyError, AttributeError:
            raise _refused("LAB_CLEANUP_REFUSED") from None
        self._owned[cid] = (role, name, dict(labels), candidate_path)

    def exec_args(
        self, cid, artifact: str, *, interactive=False, detached=False
    ) -> list[str]:
        identity = self._owned.get(_cid(cid))
        if (
            identity is None
            or type(interactive) is not bool
            or type(detached) is not bool
            or interactive
            and detached
            or artifact not in ARTIFACTS[identity[0]]
        ):
            raise _refused("LAB_CLEANUP_REFUSED")
        if artifact != "hold.py" and cid not in self._artifacts:
            raise _refused("LAB_CLEANUP_REFUSED")
        if artifact in {"launch.py", "relay.py"} and cid not in self._installed:
            raise _refused("LAB_CLEANUP_REFUSED")
        self.verify(cid, *identity)
        return (
            self._base()
            + ["container", "exec"]
            + (["--interactive"] if interactive else [])
            + (["--detach"] if detached else [])
            + [
                "--user=10001:10001",
                cid,
                PYTHON,
                "-I",
                "-B",
                "-S",
                "/opt/lab/" + artifact,
            ]
        )

    def verify_artifacts(self, cid, role) -> None:
        identity = self._owned.get(_cid(cid))
        if identity is None or identity[0] != role:
            raise _refused("LAB_CLEANUP_REFUSED")
        self.verify(cid, *identity)
        root = Path(__file__).resolve().parent / "artifacts"
        expected = {
            name: profile.file_digest(root / name)[7:] for name in ARTIFACTS[role]
        }
        for name, key in (
            ("relay.py", "relayArtifactDigest"),
            ("evaluator.py", "evaluatorArtifactDigest"),
        ):
            if name in expected and "sha256:" + expected[name] != self.manifest[key]:
                raise _refused("LAB_ARTIFACT_MISMATCH")
        script = (
            "import hashlib,pathlib; expected="
            + repr(expected)
            + '; assert all(hashlib.sha256((pathlib.Path("/opt/lab")/name).read_bytes()).hexdigest()==value for name,value in expected.items()); print("verified")'
        )
        raw = self._call(
            [
                "container",
                "exec",
                "--user=10001:10001",
                cid,
                PYTHON,
                "-I",
                "-B",
                "-S",
                "-c",
                script,
            ],
            maximum=1024,
        )
        if raw != b"verified\n":
            raise _refused("LAB_ARTIFACT_MISMATCH")
        self._artifacts.add(cid)

    def install_candidate(self, cid, path: Path) -> None:
        identity = self._owned.get(_cid(cid))
        if (
            identity is None
            or identity[0] != "candidate"
            or identity[3] != path
            or cid not in self._artifacts
            or cid in self._installed
        ):
            raise _refused("LAB_CLEANUP_REFUSED")
        self.verify(cid, *identity)
        state.private_directory(path.parent, create=False)
        facts = path.lstat()
        if (
            not stat.S_ISREG(facts.st_mode)
            or facts.st_nlink != 1
            or facts.st_uid != os.geteuid()
            or not 0 < facts.st_size <= 262144
        ):
            raise _refused("LAB_CLEANUP_REFUSED")
        # Bytes cross only stdin to this trusted bounded writer. They never
        # become argv, a host mount, a shell command or an evaluator input.
        script = "import hashlib,os,sys; data=sys.stdin.buffer.read(262145); assert 0<len(data)<=262144 and b'\\x00' not in data; data.decode('utf-8',errors='strict'); fd=os.open('/tmp/app.py',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444); target=os.fdopen(fd,'wb'); target.write(data); target.flush(); os.fsync(target.fileno()); target.close(); print('installed:'+hashlib.sha256(data).hexdigest())"
        expected = profile.file_digest(path, maximum=262144)
        raw = self._process(
            self._base()
            + [
                "container",
                "exec",
                "--interactive",
                "--user=10001:10001",
                cid,
                PYTHON,
                "-I",
                "-B",
                "-S",
                "-c",
                script,
            ],
            maximum=1024,
            input_path=path,
        )
        if raw != ("installed:" + expected[7:] + "\n").encode(
            "ascii"
        ) or expected != profile.file_digest(path, maximum=262144):
            raise _refused("LAB_EXECUTION_INVALID")
        self._installed.add(cid)

    def find(self, name) -> str | None:
        matched = NAME.fullmatch(name) if isinstance(name, str) else None
        if matched is None or matched[1] != self.local.get("ownerId"):
            raise _refused("LAB_CLEANUP_REFUSED")
        raw = self._call(
            [
                "container",
                "ls",
                "--all",
                "--no-trunc",
                "--filter",
                "name=^/" + name + "$",
                "--format",
                "{{json .ID}}",
            ]
        )
        lines = raw.splitlines()
        if not lines:
            return None
        if len(lines) != 1:
            raise _refused("LAB_CLEANUP_REFUSED")
        cid = _cid(profile.read_json(lines[0]))
        if self._inspect(cid).get("Name") != "/" + name:
            raise _refused("LAB_CLEANUP_REFUSED")
        return cid

    def remove(self, cid, role, name, labels, candidate_path) -> None:
        self._identity(role, name, labels, candidate_path)
        _cid(cid)
        found = self.find(name)
        if found is None:
            # A renamed container is not absence. Confirm the immutable ID via
            # a successful list operation, without interpreting CLI failures.
            rows = self._call(
                [
                    "container",
                    "ls",
                    "--all",
                    "--no-trunc",
                    "--filter",
                    "id=" + cid,
                    "--format",
                    "{{json .ID}}",
                ]
            )
            if rows.splitlines():
                raise _refused("LAB_CLEANUP_REFUSED")
            return
        if found != cid:
            raise _refused("LAB_CLEANUP_REFUSED")
        self.verify(cid, role, name, labels, candidate_path)
        if self._inspect(cid)["State"]["Running"]:
            self._call(["container", "stop", "--time=1", cid])
        self._call(["container", "rm", cid])
        if self.find(name) is not None:
            raise _refused("LAB_CLEANUP_PENDING")
        self._owned.pop(cid, None)
        self._artifacts.discard(cid)
        self._installed.discard(cid)
