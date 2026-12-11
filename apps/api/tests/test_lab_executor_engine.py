"""Controlled Docker CLI/inspect fixtures; never native/runsc qualification."""

from __future__ import annotations

import hashlib
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest
from test_lab_execution_core import manifest

SOURCE = Path(__file__).resolve().parents[3] / "apps/lab_executor/src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))
from repocheck_lab_executor import engine, profile  # noqa: E402
from repocheck_lab_executor.profile import LabExecutionError  # noqa: E402


class Docker:
    def __init__(self, tmp_path, monkeypatch):
        self.calls = []
        self.containers = {}
        self.owner = str(uuid4())
        self.attempt = str(uuid4())
        self.work = tmp_path / "work"
        self.work.mkdir()
        self.home = tmp_path / ".engine"
        self.home.mkdir()
        self.app = self.work / "app.py"
        self.app.write_text("UNTRUSTED_SOURCE_NEVER_COMMAND")
        self.local = {
            "ownerId": self.owner,
            "manifestDigest": "sha256:" + "1" * 64,
            "manifest": manifest(),
            "dockerBinary": str(tmp_path / "docker"),
            "dockerSocket": str(tmp_path / "docker.sock"),
            "workRoot": str(self.work),
        }
        self.info = {
            "OSType": "linux",
            "Architecture": "x86_64",
            "CgroupVersion": "2",
            "CgroupDriver": "systemd",
            "MemoryLimit": True,
            "SwapLimit": True,
            "CpuCfsQuota": True,
            "PidsLimit": True,
            "SecurityOptions": ["name=rootless", "name=seccomp,profile=builtin"],
            "Driver": "overlay2",
            "ID": "fixture-daemon",
            "Runtimes": {
                "runsc": {
                    "path": "/usr/local/bin/runsc",
                    "runtimeArgs": ["--rootless=true", "--platform=systrap"],
                }
            },
        }
        self.version = {
            "Client": {
                "Os": "linux",
                "Arch": "amd64",
                "Version": "28.0.0",
                "ApiVersion": "1.48",
            },
            "Server": {
                "Os": "linux",
                "Arch": "amd64",
                "Version": "28.0.0",
                "ApiVersion": "1.48",
                "MinAPIVersion": "1.24",
                "KernelVersion": "fixture-kernel",
            },
        }
        # Explicit portability stubs: these do not prove ownership/native paths.
        monkeypatch.setattr(engine.Engine, "_native", lambda self: None)
        monkeypatch.setattr(engine, "_facts", lambda path, **kwargs: (1, 2, 3, 4, 5, 6))
        monkeypatch.setattr(
            engine.state, "private_directory", lambda *args, **kwargs: None
        )
        monkeypatch.setattr(
            engine.os, "geteuid", lambda: self.app.lstat().st_uid, raising=False
        )
        monkeypatch.setattr(profile, "file_digest", self.file_digest)
        monkeypatch.setattr(engine.process, "run", self.run)
        self.value = engine.Engine(
            self.local,
            home=self.home,
            deadline=time.monotonic() + 60,
            cancel=threading.Event(),
        )

    def file_digest(self, path, **kwargs):
        if path == self.app:
            return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        return (
            "sha256:"
            + (
                "d"
                if path.name == "relay.py"
                else "e"
                if path.name == "evaluator.py"
                else "a"
            )
            * 64
        )

    def identity(self, role="candidate", index=0):
        name = f"vwl-{self.owner}-{self.attempt}-" + (
            f"c{index:02d}" if role == "candidate" else "e"
        )
        labels = {
            "io.vulnweave.lab.owner": self.owner,
            "io.vulnweave.lab.attempt": self.attempt,
            "io.vulnweave.lab.role": role,
            "io.vulnweave.lab.manifest": self.local["manifestDigest"],
        }
        return name, labels, self.app if role == "candidate" else None

    def image(self, role):
        reference = self.local["manifest"][
            "candidateImageReference"
            if role == "candidate"
            else "evaluatorImageReference"
        ]
        return {
            "Id": "sha256:" + ("c" if role == "candidate" else "e") * 64,
            "RepoDigests": [reference],
            "Os": "linux",
            "Architecture": "amd64",
            "Config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
                "Labels": {
                    "org.opencontainers.image.title": "Repocheck Lab artifact",
                    "io.vulnweave.lab.role": role,
                    "io.vulnweave.lab.contract": "lab-upload-relay-v1",
                },
            },
        }

    def inspect(self, cid, role, name, labels, path):
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", **engine.ENV}
        mounts = []  # type: ignore[var-annotated]
        specified = []  # type: ignore[var-annotated]
        return {
            "Id": cid,
            "Name": "/" + name,
            "Image": self.image(role)["Id"],
            "Config": {
                "Image": self.local["manifest"][
                    "candidateImageReference"
                    if role == "candidate"
                    else "evaluatorImageReference"
                ],
                "Labels": {**self.image(role)["Config"]["Labels"], **labels},
                "User": "10001:10001",
                "WorkingDir": "/work",
                "Entrypoint": [engine.PYTHON],
                "Cmd": ["-I", "-B", "-S", "/opt/lab/hold.py"],
                "StopSignal": "SIGKILL",
                "Volumes": None,
                "ExposedPorts": None,
                "Env": [k + "=" + v for k, v in env.items()],
            },
            "HostConfig": {
                "Runtime": "runsc",
                "NetworkMode": "none",
                "ReadonlyRootfs": True,
                "Privileged": False,
                "CapAdd": None,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges=true"],
                "Memory": 268435456,
                "MemorySwap": 268435456,
                "NanoCpus": 1000000000,
                "CpuPeriod": 0,
                "CpuQuota": 0,
                "PidsLimit": 64,
                "ShmSize": 4194304,
                "Tmpfs": {"/tmp": engine.TMPFS},
                "IpcMode": "private",
                "CgroupnsMode": "private",
                "PidMode": "",
                "UTSMode": "",
                "UsernsMode": "",
                "PublishAllPorts": False,
                "PortBindings": {},
                "Binds": None,
                "VolumesFrom": None,
                "Devices": [],
                "DeviceRequests": None,
                "GroupAdd": None,
                "LogConfig": {"Type": "none", "Config": {}},
                "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
                "Mounts": specified,
            },
            "Mounts": mounts,
            "NetworkSettings": {
                "Ports": {},
                "Networks": {},
                "IPAddress": "",
                "Gateway": "",
                "GlobalIPv6Address": "",
                "IPv6Gateway": "",
            },
            "State": {"Status": "created", "Running": False},
        }

    def run(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        # Path separators differ when this fixture runs on a Windows host.
        if [str(argv[0]).replace("\\", "/"), *argv[1:]] == [
            "/usr/local/bin/runsc",
            "--version",
        ]:
            return b"runsc version fixture\nspec: 1.1.0\n"
        assert argv[:3] == [
            self.local["dockerBinary"],
            "--host=unix://" + self.local["dockerSocket"],
            "--config=" + str(self.home),
        ]
        args = argv[3:]
        if args[0] == "version":
            return profile.canonical(self.version)
        if args[0] == "info":
            return profile.canonical(self.info)
        if args[:2] == ["image", "inspect"]:
            role = (
                "candidate"
                if args[2] == self.local["manifest"]["candidateImageReference"]
                else "evaluator"
            )
            return profile.canonical([self.image(role)])
        if args[:2] == ["container", "ls"]:
            selector = args[args.index("--filter") + 1]
            if selector.startswith("id="):
                return b"\n".join(
                    profile.canonical(cid)
                    for cid in self.containers
                    if cid == selector[3:]
                )
            name = selector[len("name=^/") : -1]
            return b"\n".join(
                profile.canonical(cid)
                for cid, item in self.containers.items()
                if item["Name"] == "/" + name
            )
        if args[:2] == ["container", "inspect"]:
            return profile.canonical([self.containers[args[2]]])
        if args[:2] == ["container", "create"]:
            name = next(v.split("=", 1)[1] for v in args if v.startswith("--name="))
            labels = dict(
                v[len("--label=") :].split("=", 1)
                for v in args
                if v.startswith("--label=")
            )
            role = labels["io.vulnweave.lab.role"]
            path = self.app if role == "candidate" else None
            cid = f"{len(self.containers) + 1:064x}"
            self.containers[cid] = self.inspect(cid, role, name, labels, path)
            return cid.encode() + b"\n"
        if args[:2] == ["container", "start"]:
            self.containers[args[2]]["State"] = {"Status": "running", "Running": True}
            return args[2].encode() + b"\n"
        if args[:2] == ["container", "stop"]:
            self.containers[args[-1]]["State"] = {"Status": "exited", "Running": False}
            return args[-1].encode() + b"\n"
        if args[:2] == ["container", "rm"]:
            self.containers.pop(args[2])
            return args[2].encode() + b"\n"
        if args[:2] == ["container", "exec"]:
            return (
                (
                    "installed:" + self.file_digest(kwargs["input_path"])[7:] + "\n"
                ).encode()
                if kwargs.get("input_path") is not None
                else b"verified\n"
            )
        raise AssertionError("unexpected fixed fixture command")

    def create(self, role="candidate"):
        name, labels, path = self.identity(role)
        cid = self.value.create(role, name, labels, path)
        return cid, name, labels, path


@pytest.fixture
def docker(tmp_path, monkeypatch):
    return Docker(tmp_path, monkeypatch)


def test_environment_exact_preflight_binding_and_no_credentials(docker):
    environment = docker.value.describe_environment()
    assert (
        environment["runtime"]["name"] == "runsc"
        and environment["runtime"]["binarySha256"] == "sha256:" + "a" * 64
    )
    assert environment["securityOptions"] == sorted(docker.info["SecurityOptions"])
    assert (
        environment["cgroupVersion"] == "2"
        and "credential" not in str(environment).lower()
    )
    docker.value.manifest["isolationEnvironmentDigest"] = profile.digest(environment)
    docker.value.preflight()
    docker.version["Server"]["KernelVersion"] = "changed-kernel"
    with pytest.raises(LabExecutionError, match="LAB_ENVIRONMENT_MISMATCH"):
        docker.value.preflight()


@pytest.mark.parametrize(
    "field,value",
    [
        ("CgroupVersion", "1"),
        ("MemoryLimit", False),
        ("CpuCfsQuota", False),
        ("PidsLimit", False),
        ("SecurityOptions", ["name=seccomp,profile=unconfined", "name=rootless"]),
        ("SecurityOptions", ["name=seccomp,profile=builtin"]),
    ],
)
def test_unqualified_daemon_or_missing_resource_delegation_rejected(
    docker, field, value
):
    docker.info[field] = value
    with pytest.raises(LabExecutionError):
        docker.value.describe_environment()


def test_unknown_runtime_args_and_missing_runsc_never_fall_back(docker):
    docker.info["Runtimes"]["runsc"]["runtimeArgs"] = ["--ignore-cgroups"]
    with pytest.raises(LabExecutionError):
        docker.value.describe_environment()
    docker.info["Runtimes"] = {"runc": {"path": "/usr/bin/runc"}}
    with pytest.raises(LabExecutionError):
        docker.value.describe_environment()


def test_fixed_candidate_and_evaluator_argv_isolation_and_bind_file_only(docker):
    cid, name, labels, path = docker.create()
    command = next(
        argv[3:] for argv, _ in docker.calls if argv[3:5] == ["container", "create"]
    )
    required = {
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
        "--shm-size=4194304",
        "--ipc=private",
        "--cgroupns=private",
        "--log-driver=none",
    }
    assert required <= set(command)
    assert not any(v.startswith("--mount=") for v in command)
    assert "UNTRUSTED_SOURCE_NEVER_COMMAND" not in str(command)
    docker.value.start(cid)
    docker.value.verify_artifacts(cid, "candidate")
    docker.value.install_candidate(cid, path)
    args = docker.value.exec_args(cid, "relay.py", interactive=True)
    assert (
        args[-5:] == [engine.PYTHON, "-I", "-B", "-S", "/opt/lab/relay.py"]
        and "--interactive" in args
    )
    with pytest.raises(LabExecutionError):
        docker.value.exec_args(cid, "evaluator.py")
    other = docker.create("evaluator")
    evaluator = next(
        argv
        for argv, _ in reversed(docker.calls)
        if argv[3:5] == ["container", "create"]
    )
    assert not any(v.startswith("--mount=") for v in evaluator)
    assert docker.value.find(name) == cid
    assert other[0] != cid


@pytest.mark.parametrize(
    "group,key,value",
    [
        ("HostConfig", "Runtime", "runc"),
        ("HostConfig", "NetworkMode", "host"),
        ("HostConfig", "PidMode", "host"),
        ("HostConfig", "IpcMode", "host"),
        ("HostConfig", "CgroupnsMode", "host"),
        ("HostConfig", "ReadonlyRootfs", False),
        ("HostConfig", "Privileged", True),
        ("HostConfig", "CapAdd", ["SYS_ADMIN"]),
        ("HostConfig", "SecurityOpt", ["seccomp=unconfined"]),
        ("HostConfig", "NanoCpus", 0),
        ("HostConfig", "MemorySwap", -1),
        ("HostConfig", "PidsLimit", True),
        ("HostConfig", "Binds", ["/tmp:/host"]),
        ("HostConfig", "Devices", [{"PathOnHost": "/dev/kvm"}]),
        ("HostConfig", "LogConfig", {"Type": "json-file", "Config": {}}),
        ("NetworkSettings", "Ports", {"8080/tcp": [{"HostPort": "8080"}]}),
        ("Config", "User", "0"),
        ("Config", "Entrypoint", ["/bin/sh"]),
        ("Config", "Labels", {"foreign": "owner"}),
    ],
)
def test_effective_configuration_drift_refuses_exec_and_delete(
    docker, group, key, value
):
    cid, name, labels, path = docker.create()
    docker.containers[cid][group][key] = value
    with pytest.raises(LabExecutionError, match="LAB_CLEANUP_REFUSED"):
        docker.value.verify(cid, "candidate", name, labels, path)
    before = len(docker.calls)
    with pytest.raises(LabExecutionError):
        docker.value.remove(cid, "candidate", name, labels, path)
    assert not any(
        argv[3:5] in (["container", "stop"], ["container", "rm"])
        for argv, _ in docker.calls[before:]
    )


def test_cross_owner_name_mount_and_role_rejected(docker):
    name, labels, path = docker.identity()
    labels["io.vulnweave.lab.owner"] = str(uuid4())
    with pytest.raises(LabExecutionError):
        docker.value.create("candidate", name, labels, path)
    name, labels, path = docker.identity()
    with pytest.raises(LabExecutionError):
        docker.value.create("evaluator", name, labels, None)
    with pytest.raises(LabExecutionError):
        docker.value.create(
            "candidate", name, labels, docker.work / ".." / "outside" / "app.py"
        )


def test_effective_mount_drift_refuses_ownership_cleanup(docker):
    cid, name, labels, path = docker.create()
    docker.containers[cid]["Mounts"] = [
        {
            "Type": "bind",
            "Source": "/etc/app.py",
            "Destination": "/tmp/app.py",
            "RW": False,
        }
    ]
    with pytest.raises(LabExecutionError):
        docker.value.remove(cid, "candidate", name, labels, path)
    assert cid in docker.containers


def test_removal_stops_exact_owned_id_and_confirms_absence(docker):
    cid, name, labels, path = docker.create()
    docker.value.start(cid)
    docker.value.remove(cid, "candidate", name, labels, path)
    assert docker.value.find(name) is None
    docker.value.remove(cid, "candidate", name, labels, path)
    commands = [argv[3:] for argv, _ in docker.calls]
    assert ["container", "stop", "--time=1", cid] in commands and [
        "container",
        "rm",
        cid,
    ] in commands


def test_failed_lookup_is_not_absence_and_never_unchecked_remove(docker, monkeypatch):
    cid, name, labels, path = docker.create()

    def fail(*args, **kwargs):
        raise LabExecutionError("LAB_PROCESS_FAILED")

    monkeypatch.setattr(engine.process, "run", fail)
    with pytest.raises(LabExecutionError):
        docker.value.find(name)
    with pytest.raises(LabExecutionError):
        docker.value.remove(cid, "candidate", name, labels, path)


@pytest.mark.parametrize(
    "code,expected",
    [
        ("LAB_CANCELLED", "LAB_EXECUTION_CANCELLED"),
        ("LAB_TIMEOUT", "LAB_EXECUTION_TIMEOUT"),
        ("LAB_OUTPUT_LIMIT", "LAB_ENGINE_UNSUPPORTED"),
    ],
)
def test_process_failures_are_fixed_metadata_not_stderr(
    docker, monkeypatch, code, expected
):
    def fail(*args, **kwargs):
        raise LabExecutionError(code)

    monkeypatch.setattr(engine.process, "run", fail)
    with pytest.raises(LabExecutionError, match=expected):
        docker.value.find(docker.identity()[0])


def test_describe_accepts_minimal_operator_config_without_profile(docker):
    minimal = {
        key: docker.local[key] for key in ("dockerBinary", "dockerSocket", "workRoot")
    }
    value = engine.Engine(
        minimal,
        home=docker.home,
        deadline=time.monotonic() + 30,
        cancel=threading.Event(),
    )
    assert value.describe_environment()["runtime"]["name"] == "runsc"
    with pytest.raises(LabExecutionError):
        value.preflight()
    assert not any(
        argv[3:5] in (["container", "create"], ["container", "start"])
        for argv, _ in docker.calls
    )


def test_candidate_install_is_bounded_stdin_after_artifact_verification(docker):
    cid, name, labels, path = docker.create()
    docker.value.start(cid)
    with pytest.raises(LabExecutionError):
        docker.value.install_candidate(cid, path)
    docker.value.verify_artifacts(cid, "candidate")
    docker.value.install_candidate(cid, path)
    argv, options = next(
        (argv, options)
        for argv, options in reversed(docker.calls)
        if options.get("input_path") is not None
    )
    assert options["input_path"] == path and options["maximum_output"] == 1024
    assert "UNTRUSTED_SOURCE_NEVER_COMMAND" not in str(argv)
    assert (
        "--interactive" in argv
        and "/tmp/app.py" in argv[-1]
        and "262145" in argv[-1]
        and "O_EXCL" in argv[-1]
    )
    with pytest.raises(LabExecutionError):
        docker.value.install_candidate(cid, path)


def test_renamed_known_container_is_not_confirmed_absent(docker):
    cid, name, labels, path = docker.create()
    docker.containers[cid]["Name"] = "/foreign-renamed"
    with pytest.raises(LabExecutionError, match="LAB_CLEANUP_REFUSED"):
        docker.value.remove(cid, "candidate", name, labels, path)
    assert cid in docker.containers


def test_image_baked_metadata_labels_merge_with_exact_ownership_labels(docker):
    cid, name, labels, path = docker.create()
    effective = docker.containers[cid]["Config"]["Labels"]
    assert effective["org.opencontainers.image.title"] == "Repocheck Lab artifact"
    assert effective["io.vulnweave.lab.contract"] == "lab-upload-relay-v1"
    assert all(effective[k] == v for k, v in labels.items())
    docker.value.verify(cid, "candidate", name, labels, path)


def test_exec_requires_artifacts_and_candidate_install_before_launch(docker):
    cid, name, labels, path = docker.create()
    docker.value.start(cid)
    for artifact in ("launch.py", "relay.py"):
        with pytest.raises(LabExecutionError):
            docker.value.exec_args(cid, artifact)
    docker.value.verify_artifacts(cid, "candidate")
    for artifact in ("launch.py", "relay.py"):
        with pytest.raises(LabExecutionError):
            docker.value.exec_args(cid, artifact)
    docker.value.install_candidate(cid, path)
    assert (
        docker.value.exec_args(cid, "launch.py", detached=True)[-1]
        == "/opt/lab/launch.py"
    )
    evaluator, _, _, _ = docker.create("evaluator")
    docker.value.start(evaluator)
    with pytest.raises(LabExecutionError):
        docker.value.exec_args(evaluator, "evaluator.py", interactive=True)
    docker.value.verify_artifacts(evaluator, "evaluator")
    assert (
        docker.value.exec_args(evaluator, "evaluator.py", interactive=True)[-1]
        == "/opt/lab/evaluator.py"
    )
