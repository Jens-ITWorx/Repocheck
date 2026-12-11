from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    path = Path(__file__).resolve().parents[3] / "scripts" / "qualification_context.py"
    spec = importlib.util.spec_from_file_location(
        "qualification_context_under_test", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def payload():
    return {
        "schemaVersion": "itworx.native-source-qualification/v1",
        "repositoryRef": "jens/vulnweave",
        "pullRequestNumber": 67,
        "sourceRevision": "a" * 40,
        "sourceTree": "b" * 40,
        "sourcePackSha256": hashlib.sha256(b"snapshot pack").hexdigest(),
        "qualificationId": "12345678-1234-4234-8234-123456789abc",
        "phase": "full",
        "controllerArtifactSha256": "c" * 64,
        "probeImageId": "sha256:" + "d" * 64,
        "fixtureImageIds": {
            name: "sha256:" + "e" * 64 for name in ("postgres", "minio", "redis")
        },
        "networkId": "f" * 64,
        "composeProject": "vwqualification-12345678123442348234123456789abc",
        "fixtureContainerIds": {
            name: str(index) * 64
            for index, name in enumerate(("postgres", "minio", "redis"), 1)
        },
    }


@pytest.fixture
def configured(guard, payload, monkeypatch):
    env = {
        "REPOCHECK_QUALIFICATION_PROVIDER": guard.PROVIDER,
        "REPOCHECK_TEST_SERVICES": "1",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_COMPOSE_PROJECT": payload["composeProject"],
        "REPOCHECK_TEST_DATABASE_URL": "postgresql+psycopg://qualification:0123456789abcdefghijklmn@postgres:5432/qualification_test?connect_timeout=3",
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_S3_BUCKET": "qualification-test",
        "REPOCHECK_TEST_S3_ACCESS_KEY": "0123456789abcdef",
        "REPOCHECK_TEST_S3_SECRET_KEY": "0123456789abcdefghijklmnopqrstuv",
        "REPOCHECK_TEST_S3_REGION": "us-east-1",
        "REPOCHECK_TEST_REDIS_URL": "redis://default:0123456789abcdefghijklmn@redis:6379/0",
    }
    monkeypatch.setattr(guard.os, "environ", env)
    monkeypatch.setattr(guard.sys, "platform", "linux")
    monkeypatch.setattr(guard, "_read_context", lambda: json.dumps(payload).encode())
    monkeypatch.setattr(guard, "_readonly_mount", lambda: None)
    monkeypatch.setattr(guard, "_checkout", lambda context: None)
    original = guard.os.lstat

    def lstat(path, *args, **kwargs):
        if str(path) in ("/var/run/docker.sock", "/run/docker.sock"):
            raise FileNotFoundError()
        return original(path, *args, **kwargs)

    monkeypatch.setattr(guard.os, "lstat", lstat)
    return guard, env


def rejected(guard, **kwargs):
    with pytest.raises(guard.QualificationContextError) as error:
        guard.require_native_context(**kwargs)
    assert str(error.value) == "Native qualification context is invalid."
    assert error.value.__cause__ is None


def test_verified_context_is_immutable_and_contains_no_credentials(configured):
    guard, env = configured
    context = guard.require_native_context()
    assert context.source_pack_sha256 and context.pull_request_number == 67
    with pytest.raises(FrozenInstanceError):
        context.phase = "api"
    with pytest.raises(TypeError):
        context.fixture_container_ids["postgres"] = "0" * 64
    assert env["REPOCHECK_TEST_S3_SECRET_KEY"] not in repr(context)


@pytest.mark.parametrize("provider", [None, "", "unknown-provider"])
def test_provider_presence_never_falls_back(configured, monkeypatch, provider):
    guard, env = configured
    if provider is None:
        env.pop("REPOCHECK_QUALIFICATION_PROVIDER")
    else:
        env["REPOCHECK_QUALIFICATION_PROVIDER"] = provider
    assert guard.native_requested() is (provider is not None)
    monkeypatch.setattr(
        guard, "_read_context", lambda: pytest.fail("must reject before reading")
    )
    rejected(guard)


@pytest.mark.parametrize(
    "field,value",
    [
        ("schemaVersion", "foreign"),
        ("repositoryRef", "other/vulnweave"),
        ("pullRequestNumber", True),
        ("pullRequestNumber", 0),
        ("pullRequestNumber", "67"),
        ("sourceRevision", "A" * 40),
        ("sourceTree", "b" * 39),
        ("sourcePackSha256", "c" * 63),
        ("controllerArtifactSha256", "C" * 64),
        ("qualificationId", "12345678123442348234123456789abc"),
        ("composeProject", "vwtest-foreign"),
        ("phase", "api"),
        ("networkId", "sha256:" + "f" * 64),
        ("probeImageId", "d" * 64),
        ("fixtureImageIds", {"postgres": "sha256:" + "e" * 64}),
        (
            "fixtureContainerIds",
            {name: "1" * 64 for name in ("postgres", "minio", "redis")},
        ),
    ],
)
def test_exact_context_shape_and_types(configured, payload, field, value):
    guard, _ = configured
    payload[field] = value
    rejected(guard)


@pytest.mark.parametrize(
    "raw", [b"{", b"[]", b"\xff", b'{"secret":"do-not-echo","secret":2}', b'{"x":NaN}']
)
def test_malformed_and_duplicate_json_are_safe(configured, monkeypatch, raw):
    guard, _ = configured
    monkeypatch.setattr(guard, "_read_context", lambda: raw)
    rejected(guard)


@pytest.mark.parametrize(
    "change", ["extra", "missing", "duplicate_root", "duplicate_nested"]
)
def test_rejects_extra_missing_and_nested_duplicate_keys(
    configured, payload, monkeypatch, change
):
    guard, _ = configured
    if change == "extra":
        payload["sourceFlag"] = True
    elif change == "missing":
        payload.pop("sourcePackSha256")
    raw = json.dumps(payload).encode()
    if change == "duplicate_root":
        raw = raw.replace(b'"phase": "full"', b'"phase":"full","phase":"full"')
    if change == "duplicate_nested":
        raw = raw.replace(
            b'"postgres":', b'"postgres":"sha256:' + b"e" * 64 + b'","postgres":', 1
        )
    monkeypatch.setattr(guard, "_read_context", lambda: raw)
    rejected(guard)


@pytest.mark.parametrize(
    "key,value",
    [
        ("REPOCHECK_ENV", "production"),
        ("REPOCHECK_DATABASE_URL", "secret"),
        ("AWS_PROFILE", "secret"),
        ("AWS_WEB_IDENTITY_TOKEN_FILE", "secret"),
        ("PGSERVICE", "secret"),
        ("PGHOST", "foreign"),
        ("HTTP_PROXY", "secret"),
        ("no_proxy", "localhost"),
        ("DOCKER_HOST", ""),
        ("DOCKER_CONTEXT", "foreign"),
        ("GIT_CONFIG_COUNT", "1"),
        ("BOTO_CONFIG", "secret"),
        ("PYTEST_ADDOPTS", "-k nonexistent"),
        ("PYTEST_PLUGINS", "foreign"),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
        ("NODE_OPTIONS", "--test-name-pattern=nonexistent"),
        ("NODE_PATH", "/foreign"),
        ("GITEA_ACTIONS", "true"),
        ("REQUESTED_PROFILE", "api"),
        ("REPOCHECK_TEST_SERVICES", "true"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "foreign"),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://u:0123456789abcdefghijklmn@foreign:5432/a_test",
        ),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://u:short@postgres:5432/a_test",
        ),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://u:0123456789abcdefghijklmn@postgres:5432/prod",
        ),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://u:0123456789abcdefghijklmn@postgres:5432/a_test?options=secret",
        ),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://u:0123456789abcdefghijklmn@postgres:5432/a_test?connect_timeout=1",
        ),
        ("REPOCHECK_TEST_S3_ENDPOINT", "https://foreign"),
        ("REPOCHECK_TEST_S3_BUCKET", "prod"),
        ("REPOCHECK_TEST_S3_BUCKET", "bad..test"),
        ("REPOCHECK_TEST_S3_SECRET_KEY", "short"),
        ("REPOCHECK_TEST_S3_REGION", "eu-west-1"),
        (
            "REPOCHECK_TEST_REDIS_URL",
            "redis://default:0123456789abcdefghijklmn@foreign:6379/0",
        ),
        (
            "REPOCHECK_TEST_REDIS_URL",
            "redis://other:0123456789abcdefghijklmn@redis:6379/0",
        ),
        ("REPOCHECK_TEST_REDIS_URL", "redis://:0123456789abcdefghijklmn@redis:6379/1"),
        (
            "REPOCHECK_TEST_REDIS_URL",
            "redis://:0123456789abcdefghijklmn@redis:6379/0?socket_timeout=1",
        ),
    ],
)
def test_foreign_fixtures_and_ambient_configuration_fail_closed(configured, key, value):
    guard, env = configured
    env[key] = value
    rejected(guard)


def test_linux_phase_socket_and_safe_exception_boundary(configured, monkeypatch):
    guard, _ = configured
    rejected(guard, expected_phase="api")
    monkeypatch.setattr(guard.sys, "platform", "win32")
    rejected(guard)
    monkeypatch.setattr(guard.sys, "platform", "linux")
    monkeypatch.setattr(guard.os, "lstat", lambda path: SimpleNamespace())
    rejected(guard)
    monkeypatch.setattr(
        guard,
        "_read_context",
        lambda: (_ for _ in ()).throw(OSError("secret-path-token")),
    )
    rejected(guard)


@pytest.mark.parametrize(
    "mounts,accepted",
    [
        ([("/", "rw"), ("/run/itworx/qualification", "ro")], True),
        ([("/", "ro"), ("/run/itworx/qualification", "rw")], False),
        ([("/", "rw"), ("/run/itworx/qualification/context.json", "ro")], True),
        ([("/", "rw"), ("/run/itworx/qualificatio", "ro")], False),
        ([("/", "ro"), ("/run/itworx/qualification", "ro,rw")], False),
        ([], False),
    ],
)
def test_deepest_actual_mount_controls_readonly(
    guard, tmp_path, monkeypatch, mounts, accepted
):
    path = tmp_path / "mountinfo"
    path.write_text(
        "\n".join(
            f"{i} 0 0:1 / {point} {options} - tmpfs tmpfs rw"
            for i, (point, options) in enumerate(mounts, 1)
        )
    )
    monkeypatch.setattr(guard, "_MOUNTINFO_PATH", path)
    # POSIX path spelling must stay fixed even while these pure tests run on Windows.
    monkeypatch.setattr(
        guard, "_CONTEXT_PATH", "/run/itworx/qualification/context.json"
    )
    if accepted:
        guard._readonly_mount()
    else:
        with pytest.raises(guard.QualificationContextError):
            guard._readonly_mount()


@pytest.mark.parametrize(
    "mode,uid,size",
    [
        (stat.S_IFREG | 0o644, 0, 10),
        (stat.S_IFREG | 0o444, 1, 10),
        (stat.S_IFIFO | 0o444, 0, 10),
        (stat.S_IFDIR | 0o444, 0, 10),
        (stat.S_IFREG | 0o444, 0, 0),
        (stat.S_IFREG | 0o444, 0, 16385),
    ],
)
def test_context_descriptor_checks_and_closure(guard, monkeypatch, mode, uid, size):
    closed: list[int] = []
    monkeypatch.setattr(guard.os, "open", lambda *args: 47)
    monkeypatch.setattr(
        guard.os,
        "fstat",
        lambda fd: SimpleNamespace(st_mode=mode, st_uid=uid, st_size=size),
    )
    monkeypatch.setattr(guard.os, "close", closed.append)
    with pytest.raises(guard.QualificationContextError):
        guard._open_regular(Path("context"), 16384, context=True)
    assert closed == [47]


def test_descriptor_flags_prevent_symlink_and_fifo_blocking(guard, monkeypatch):
    observed = []
    monkeypatch.setattr(guard.os, "O_NOFOLLOW", 0x100000, raising=False)
    monkeypatch.setattr(guard.os, "O_NONBLOCK", 0x200000, raising=False)

    def refuse(path, flags):
        observed.append(flags)
        raise OSError("symlink secret target")

    monkeypatch.setattr(guard.os, "open", refuse)
    with pytest.raises(OSError):
        guard._open_regular(Path("context"), 16384, context=True)
    assert observed[0] & 0x300000 == 0x300000


def test_stable_stat_ignores_only_access_time(guard):
    values = dict(
        st_dev=1,
        st_ino=2,
        st_size=3,
        st_mode=stat.S_IFREG | 0o444,
        st_uid=0,
        st_gid=0,
        st_mtime_ns=4,
        st_ctime_ns=5,
        st_atime_ns=6,
    )
    before = SimpleNamespace(**values)
    values["st_atime_ns"] = 7
    assert guard._stable_stat(before) == guard._stable_stat(SimpleNamespace(**values))
    values["st_mtime_ns"] = 8
    assert guard._stable_stat(before) != guard._stable_stat(SimpleNamespace(**values))


@pytest.mark.parametrize(
    "change,accepted",
    [
        ("atime", True),
        ("inode", False),
        ("size", False),
        ("mtime", False),
        ("oversize", False),
    ],
)
def test_context_read_is_bounded_and_detects_content_identity_changes(
    guard, monkeypatch, change, accepted
):
    values = dict(
        st_dev=1,
        st_ino=2,
        st_size=2,
        st_mode=stat.S_IFREG | 0o444,
        st_uid=0,
        st_gid=0,
        st_mtime_ns=4,
        st_ctime_ns=5,
        st_atime_ns=6,
    )
    before = SimpleNamespace(**values)
    values[
        {
            "atime": "st_atime_ns",
            "inode": "st_ino",
            "size": "st_size",
            "mtime": "st_mtime_ns",
            "oversize": "st_atime_ns",
        }[change]
    ] += 1
    parent = SimpleNamespace(
        lstat=lambda: SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
    )
    monkeypatch.setattr(guard, "_CONTEXT_PATH", SimpleNamespace(parents=[parent]))
    monkeypatch.setattr(guard, "_open_regular", lambda *args, **kwargs: (47, before))
    chunks = iter([b"x" * 16385 if change == "oversize" else b"{}", b""])
    monkeypatch.setattr(guard.os, "read", lambda *args: next(chunks))
    monkeypatch.setattr(guard.os, "fstat", lambda fd: SimpleNamespace(**values))
    closed: list[int] = []
    monkeypatch.setattr(guard.os, "close", closed.append)
    if accepted:
        assert guard._read_context() == b"{}"
    else:
        with pytest.raises(guard.QualificationContextError):
            guard._read_context()
    assert closed == [47]


def test_context_symlinked_parent_fails_before_open(guard, monkeypatch):
    parent = SimpleNamespace(
        lstat=lambda: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
    )
    monkeypatch.setattr(guard, "_CONTEXT_PATH", SimpleNamespace(parents=[parent]))
    monkeypatch.setattr(
        guard,
        "_open_regular",
        lambda *args, **kwargs: pytest.fail("symlink parent opened"),
    )
    with pytest.raises(guard.QualificationContextError):
        guard._read_context()


def snapshot(guard, tmp_path, monkeypatch, payload):
    directory = tmp_path / ".git" / "objects" / "pack"
    directory.mkdir(parents=True)
    pack = directory / "snapshot.pack"
    pack.write_bytes(b"snapshot pack")
    pack.chmod(0o444)
    (tmp_path / ".git" / "shallow").write_bytes(
        (payload["sourceRevision"] + "\n").encode()
    )
    monkeypatch.setattr(guard, "ROOT", tmp_path)
    return pack


def test_pack_hash_is_actual_bounded_readonly_and_unique(
    guard, payload, tmp_path, monkeypatch
):
    pack = snapshot(guard, tmp_path, monkeypatch, payload)
    try:
        guard._pack_hash(payload["sourcePackSha256"])
        with pytest.raises(guard.QualificationContextError):
            guard._pack_hash("0" * 64)
        pack.chmod(0o644)
        with pytest.raises(guard.QualificationContextError):
            guard._pack_hash(payload["sourcePackSha256"])
        pack.chmod(0o444)
        (pack.parent / "extra.pack").write_bytes(b"extra")
        with pytest.raises(guard.QualificationContextError):
            guard._pack_hash(payload["sourcePackSha256"])
    finally:
        pack.chmod(0o644)


def test_pack_bound_rejects_before_reading(guard, payload, tmp_path, monkeypatch):
    pack = snapshot(guard, tmp_path, monkeypatch, payload)
    monkeypatch.setattr(guard, "_MAX_PACK", 4)
    monkeypatch.setattr(
        guard.os, "read", lambda *args: pytest.fail("oversized pack read")
    )
    try:
        with pytest.raises(guard.QualificationContextError):
            guard._pack_hash(payload["sourcePackSha256"])
    finally:
        pack.chmod(0o644)


@pytest.mark.parametrize(
    "failure",
    [
        None,
        "head",
        "tree",
        "dirty",
        "untracked",
        "shallow",
        "remote",
        "hooks",
        "alternates",
    ],
)
def test_checkout_requires_real_matching_clean_snapshot(
    guard, payload, tmp_path, monkeypatch, failure
):
    pack = snapshot(guard, tmp_path, monkeypatch, payload)
    context = guard._payload(json.dumps(payload).encode())
    git = tmp_path / ".git"
    if failure == "shallow":
        (git / "shallow").write_bytes(b"0" * 40 + b"\n")
    if failure == "remote":
        (git / "config").write_text("[remote]\n")
    if failure == "hooks":
        (git / "hooks").mkdir()
        (git / "hooks" / "post-checkout").write_text("secret")
    if failure == "alternates":
        (git / "objects" / "info").mkdir()
        (git / "objects" / "info" / "alternates").write_text("foreign")

    def output(*args):
        if args[0] == "config":
            return b"remote.origin.url\0"
        if args[-1] == "HEAD":
            return (
                ("0" * 40 if failure == "head" else context.source_revision) + "\n"
            ).encode()
        if args[-1] == "HEAD^{tree}":
            return (
                ("0" * 40 if failure == "tree" else context.source_tree) + "\n"
            ).encode()
        return (
            b" M source.py\n"
            if failure == "dirty"
            else b"?? source.py\n"
            if failure == "untracked"
            else b""
        )

    monkeypatch.setattr(guard, "_git", output)
    try:
        if failure:
            with pytest.raises(guard.QualificationContextError):
                guard._checkout(context)
        else:
            guard._checkout(context)
    finally:
        pack.chmod(0o644)


def test_git_uses_fixed_bounded_hermetic_argv(guard, monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return b"result"

    monkeypatch.setattr(guard, "_bounded_process", run)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "secret")
    assert guard._git("rev-parse", "--verify", "HEAD") == b"result"
    command, options = calls[0]
    assert command[:3] == ["git", "--no-pager", "--no-optional-locks"]
    assert "core.fsmonitor=false" in command and "core.hooksPath=/dev/null" in command
    assert (
        f"safe.directory={guard.ROOT}" in command and "safe.directory=*" not in command
    )
    assert options["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"
    assert "GIT_CONFIG_COUNT" not in options["env"]
    assert options.get("shell", False) is False


@pytest.mark.parametrize("failure", ["timeout", "error"])
def test_git_failures_are_safe_at_public_boundary(configured, monkeypatch, failure):
    guard, _ = configured

    def run(*args, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(
                ["secret-command"], 10, output=b"secret-token"
            )
        raise OSError("secret-password")

    monkeypatch.setattr(guard, "_bounded_process", run)
    monkeypatch.setattr(
        guard, "_checkout", lambda context: guard._git("rev-parse", "--verify", "HEAD")
    )
    rejected(guard)


@pytest.mark.parametrize(
    "key",
    [
        "GITHUB_TOKEN",
        "GITEA_TOKEN",
        "GH_TOKEN",
        "CI_JOB_TOKEN",
        "NPM_TOKEN",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "OTHER_PASSWORD",
        "some_secret",
        "database_credentials",
        "API_KEY",
        "service.api-key",
        "mixed_ToKeN_file",
        "NPM_CONFIG__AUTH",
        "PRIVATE_KEY",
        "AUTHORIZATION",
        "ACCESS_KEY_ID",
    ],
)
def test_ambient_credentials_rejected_before_subprocess_and_redacted(
    configured, monkeypatch, key
):
    guard, env = configured
    env[key] = "sentinel-secret-do-not-echo"
    monkeypatch.setattr(
        guard.subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("ambient credential reached child launch"),
    )
    monkeypatch.setattr(
        guard, "_checkout", lambda context: guard._git("rev-parse", "--verify", "HEAD")
    )
    rejected(guard)


def test_benign_toolchain_and_explicit_fixture_credentials_allowed(configured):
    guard, env = configured
    env.update(
        {
            "PATH": "/usr/bin",
            "LANG": "C.UTF-8",
            "NODE_ENV": "test",
            "CI": "1",
            "PYTHONUNBUFFERED": "1",
        }
    )
    assert guard.require_native_context().phase == "full"
    assert env["REPOCHECK_TEST_S3_SECRET_KEY"]


@pytest.mark.parametrize(
    "scenario",
    ["both", "parallel_ok", "exact", "stdout", "stderr", "combined", "timeout", "exit"],
)
def test_real_bounded_child_streams_and_cleanup(guard, monkeypatch, scenario):
    # Fixed, finite local Python probes only: no application, fixtures or network.
    scripts = {
        "both": "import os; os.write(1,b'out'); os.write(2,b'secret-stderr')",
        "parallel_ok": "import os,threading\ndef write(fd):\n for _ in range(32): os.write(fd,b'x'*8192)\na=threading.Thread(target=write,args=(1,)); b=threading.Thread(target=write,args=(2,)); a.start(); b.start(); a.join(); b.join()",
        "exact": "import os; os.write(1,b'x'*(1024*1024))",
        "stdout": "import os; os.write(1,b'x'*(1024*1024+1))",
        "stderr": "import os; os.write(2,b'secret'+b'x'*(1024*1024))",
        "combined": "import os,threading\ndef write(fd):\n for _ in range(96): os.write(fd,b'x'*8192)\na=threading.Thread(target=write,args=(1,)); b=threading.Thread(target=write,args=(2,)); a.start(); b.start(); a.join(); b.join()",
        "timeout": "import os,time; os.write(2,b'secret'); time.sleep(10)",
        "exit": "import sys; sys.stderr.write('secret'); sys.exit(3)",
    }
    children = []
    original = subprocess.Popen

    def launch(command, **kwargs):
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["bufsize"] == 0 and kwargs.get("shell", False) is False
        child = original(command, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(guard.subprocess, "Popen", launch)
    environment = {"PATH": os.defpath}
    if "SystemRoot" in os.environ:
        environment["SystemRoot"] = os.environ["SystemRoot"]
    start = time.monotonic()
    if scenario in {"both", "parallel_ok", "exact"}:
        assert guard._bounded_process(
            [sys.executable, "-I", "-c", scripts[scenario]],
            env=environment,
            timeout=2,
        ) == (
            b"out"
            if scenario == "both"
            else b"x" * (32 * 8192 if scenario == "parallel_ok" else 1024 * 1024)
        )
    else:
        with pytest.raises(guard.QualificationContextError) as error:
            guard._bounded_process(
                [sys.executable, "-I", "-c", scripts[scenario]],
                env=environment,
                timeout=0.15 if scenario == "timeout" else 2,
            )
        assert str(error.value) == "Native qualification context is invalid."
    assert time.monotonic() - start < 4
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdout is not None and children[0].stderr is not None
    assert children[0].stdout.closed and children[0].stderr.closed


def test_actual_pytest_version_marker_is_informational_and_matches_lock(configured):
    guard, environment = configured
    assert pytest.__version__ == "8.4.2"
    environment["PYTEST_VERSION"] = pytest.__version__
    environment["PYTEST_CURRENT_TEST"] = "synthetic-current-test (call)"
    guard.require_native_context()
    guard._native_environment_hygiene(environment)


@pytest.mark.parametrize(
    "version", ["", "8.4.1", "8.4.3", "9.0.0", "8.4.2 --unsafe", "8.4.2\n"]
)
def test_other_pytest_version_markers_remain_forbidden(configured, version):
    guard, environment = configured
    environment["PYTEST_VERSION"] = version
    rejected(guard)
    with pytest.raises(guard.QualificationContextError):
        guard._native_environment_hygiene(environment)


@pytest.mark.parametrize(
    "control",
    [
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "PYTEST_UNKNOWN_CONTROL",
    ],
)
def test_pytest_controls_are_not_authorized_by_genuine_version_marker(
    configured, control
):
    guard, environment = configured
    environment["PYTEST_VERSION"] = "8.4.2"
    environment[control] = "unsafe-control-value"
    rejected(guard)
    with pytest.raises(guard.QualificationContextError):
        guard._native_environment_hygiene(environment)


@pytest.mark.parametrize(
    "pin", ["pytest==8.4.1\n", "pytest==8.4.3\n", "", "pytest==8.4.2\npytest==8.4.3\n"]
)
def test_pytest_metadata_exception_fails_closed_if_source_lock_changes(
    configured, monkeypatch, tmp_path, pin
):
    guard, environment = configured
    environment["PYTEST_VERSION"] = "8.4.2"
    directory = tmp_path / "apps/api"
    directory.mkdir(parents=True)
    (directory / "requirements-dev.lock").write_text(pin, encoding="utf-8")
    monkeypatch.setattr(guard, "ROOT", tmp_path)
    rejected(guard)
    with pytest.raises(guard.QualificationContextError):
        guard._native_environment_hygiene(environment)
