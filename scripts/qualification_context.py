"""Accidental-use guards for native full qualification, never authentication.

The external controller must verify source/pack before and after execution,
verify real fixture IDs and isolation, and sign the result. This module assumes
a clean snapshot-only Git checkout with its original commit/tree and one pack,
no remotes/hooks/credential configuration, and an immutable root-owned context
on a readonly mount. It grants no runtime or infrastructure permissions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID

import qualification_v2_wire as v2

PROVIDER = "itworx.native-source-qualification/v1"
ROOT = Path(__file__).resolve().parents[1]
_LOCKED_PYTEST_VERSION = "8.4.2"
_CONTEXT_PATH = Path("/run/itworx/qualification/context.json")
_MOUNTINFO_PATH = Path("/proc/self/mountinfo")
_MAX_CONTEXT = 16 * 1024
_MAX_PACK = 64 * 1024 * 1024
_MAX_GIT_OUTPUT = 1024 * 1024
_FIXTURES = frozenset({"postgres", "minio", "redis"})
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_KEYS = frozenset(
    {
        "schemaVersion",
        "repositoryRef",
        "pullRequestNumber",
        "sourceRevision",
        "sourceTree",
        "sourcePackSha256",
        "qualificationId",
        "phase",
        "controllerArtifactSha256",
        "probeImageId",
        "fixtureImageIds",
        "networkId",
        "composeProject",
        "fixtureContainerIds",
    }
)
_TEST_ENV = frozenset(
    {
        "REPOCHECK_TEST_SERVICES",
        "REPOCHECK_TEST_COMPOSE_PROJECT",
        "REPOCHECK_TEST_DATABASE_URL",
        "REPOCHECK_TEST_S3_ENDPOINT",
        "REPOCHECK_TEST_S3_BUCKET",
        "REPOCHECK_TEST_S3_ACCESS_KEY",
        "REPOCHECK_TEST_S3_SECRET_KEY",
        "REPOCHECK_TEST_S3_REGION",
        "REPOCHECK_TEST_REDIS_URL",
    }
)
_ALLOWED_VW_ENV = _TEST_ENV | {"REPOCHECK_QUALIFICATION_PROVIDER"}
_PROXY_ENV = frozenset(
    {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"}
)
_DOCKER_ENV = frozenset(
    {
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    }
)
_CREDENTIAL_ENV = re.compile(
    r"(?:^|[_.-])(?:tokens?|password|passwd|secrets?|credentials?|apikey|privatekey|auth|authtoken|authorization)(?:$|[_.-])"
    r"|(?:^|[_.-])(?:api|access|secret|private|signing|encryption)[_.-]?key(?:$|[_.-])",
    re.IGNORECASE,
)


class QualificationContextError(ValueError):
    def __init__(self) -> None:
        super().__init__("Native qualification context is invalid.")


@dataclass(frozen=True, slots=True)
class NativeQualificationContext:
    schema_version: str
    repository_ref: str
    pull_request_number: int
    source_revision: str
    source_tree: str
    source_pack_sha256: str
    qualification_id: str
    phase: str
    controller_artifact_sha256: str
    probe_image_id: str
    fixture_image_ids: Mapping[str, str]
    network_id: str
    compose_project: str
    fixture_container_ids: Mapping[str, str]
    repository_id: int | None = None
    executor_source_revision: str | None = None
    executor_sha256: str | None = None
    contract_sha256: str | None = None
    command_set_sha256: str | None = None
    probe_container_id: str | None = None
    resource_policy_sha256: str | None = None
    resource_environment_sha256: str | None = None
    artifact_bundle_sha256: str | None = None


def native_requested() -> bool:
    """Presence, including empty/unknown values, forbids legacy fallback."""
    return "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ


def _duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise QualificationContextError()
        result[key] = value
    return result


def _text(value: object, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise QualificationContextError()
    return value


def _fixture_map(value: object, pattern: re.Pattern[str]) -> Mapping[str, str]:
    if type(value) is not dict or set(value) != _FIXTURES:
        raise QualificationContextError()
    return MappingProxyType(
        {key: _text(value[key], pattern) for key in sorted(_FIXTURES)}
    )


def _payload(raw: bytes) -> NativeQualificationContext:
    def invalid_constant(_value: str) -> None:
        raise QualificationContextError()

    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_duplicates,
        parse_constant=invalid_constant,
    )
    if type(value) is dict and value.get("schemaVersion") == v2.PROVIDER:
        checked = v2.parse_context(raw)
        return NativeQualificationContext(
            schema_version=v2.PROVIDER,
            repository_ref=checked["repositoryRef"],
            pull_request_number=checked["pullRequestNumber"],
            source_revision=checked["sourceRevision"],
            source_tree=checked["sourceTree"],
            source_pack_sha256=checked["sourcePackSha256"],
            qualification_id=checked["qualificationId"],
            phase=checked["phase"],
            controller_artifact_sha256=checked["controllerArtifactSha256"],
            probe_image_id=checked["probeImageId"],
            fixture_image_ids=_fixture_map(checked["fixtureImageIds"], _IMAGE),
            network_id=checked["networkId"],
            compose_project=checked["composeProject"],
            fixture_container_ids=_fixture_map(checked["fixtureContainerIds"], _HEX64),
            repository_id=checked["repositoryId"],
            executor_source_revision=checked["executorSourceRevision"],
            executor_sha256=checked["executorSha256"],
            contract_sha256=checked["contractSha256"],
            command_set_sha256=checked["commandSetSha256"],
            probe_container_id=checked["probeContainerId"],
            resource_policy_sha256=checked["resourcePolicySha256"],
            resource_environment_sha256=checked["resourceEnvironmentSha256"],
            artifact_bundle_sha256=checked["artifactBundleSha256"],
        )
    if type(value) is not dict or set(value) != _KEYS:
        raise QualificationContextError()
    if (
        value["schemaVersion"] != PROVIDER
        or value["repositoryRef"] != "jens/vulnweave"
        or type(value["pullRequestNumber"]) is not int
        or value["pullRequestNumber"] < 1
        or value["phase"] != "full"
    ):
        raise QualificationContextError()
    identity = value["qualificationId"]
    if type(identity) is not str or str(UUID(identity)) != identity:
        raise QualificationContextError()
    project = "vwqualification-" + UUID(identity).hex
    if value["composeProject"] != project:
        raise QualificationContextError()
    containers = _fixture_map(value["fixtureContainerIds"], _HEX64)
    if len(set(containers.values())) != 3:
        raise QualificationContextError()
    return NativeQualificationContext(
        schema_version=PROVIDER,
        repository_ref="jens/vulnweave",
        pull_request_number=value["pullRequestNumber"],
        source_revision=_text(value["sourceRevision"], _HEX40),
        source_tree=_text(value["sourceTree"], _HEX40),
        source_pack_sha256=_text(value["sourcePackSha256"], _HEX64),
        qualification_id=identity,
        phase="full",
        controller_artifact_sha256=_text(value["controllerArtifactSha256"], _HEX64),
        probe_image_id=_text(value["probeImageId"], _IMAGE),
        fixture_image_ids=_fixture_map(value["fixtureImageIds"], _IMAGE),
        network_id=_text(value["networkId"], _HEX64),
        compose_project=project,
        fixture_container_ids=containers,
    )


def _open_regular(
    path: Path, maximum: int, *, context: bool = False
) -> tuple[int, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= maximum
            or (context and (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o444))
        ):
            raise QualificationContextError()
        return descriptor, info
    except BaseException:
        os.close(descriptor)
        raise


def _read_context() -> bytes:
    # NOFOLLOW rejects the final symlink; reject symlinked parent components too
    # so the lexical mount lookup cannot describe a different resolved path.
    for parent in reversed(_CONTEXT_PATH.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise QualificationContextError()
    descriptor, before = _open_regular(_CONTEXT_PATH, _MAX_CONTEXT, context=True)
    try:
        raw = bytearray()
        while chunk := os.read(descriptor, min(4096, _MAX_CONTEXT + 1 - len(raw))):
            raw.extend(chunk)
            if len(raw) > _MAX_CONTEXT:
                raise QualificationContextError()
        after = os.fstat(descriptor)
        if len(raw) != before.st_size or _stable_stat(before) != _stable_stat(after):
            raise QualificationContextError()
        return bytes(raw)
    finally:
        os.close(descriptor)


def _stable_stat(info: os.stat_result) -> tuple[int, ...]:
    # Reading can legitimately update atime; all identity/content metadata stays fixed.
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _mount_path(value: str) -> str:
    # mountinfo escapes whitespace and backslashes with these octal sequences.
    if re.search(r"\\(?!040|011|012|134)", value):
        raise QualificationContextError()
    return re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), value)


def _readonly_mount() -> None:
    with _MOUNTINFO_PATH.open("rb") as stream:
        encoded = stream.read(1024 * 1024 + 1)
    if len(encoded) > 1024 * 1024:
        raise QualificationContextError()
    matches: list[tuple[int, bool]] = []
    target = str(_CONTEXT_PATH)
    for line in encoded.decode("utf-8").splitlines():
        left, right = line.split(" - ", 1)
        fields = left.split()
        if len(fields) < 6 or len(right.split()) < 3:
            raise QualificationContextError()
        point = _mount_path(fields[4])
        if not point.startswith("/"):
            raise QualificationContextError()
        if target == point or target.startswith(point.rstrip("/") + "/"):
            options = fields[5].split(",")
            matches.append((len(point), "ro" in options and "rw" not in options))
    if not matches:
        raise QualificationContextError()
    deepest = max(length for length, _ in matches)
    if not all(readonly for length, readonly in matches if length == deepest):
        raise QualificationContextError()


def _credential(value: str | None, minimum: int) -> bool:
    return (
        type(value) is str
        and minimum <= len(value) <= 256
        and value.isascii()
        and all(33 <= ord(character) <= 126 for character in value)
    )


def _user_info(value: str | None) -> str | None:
    return None if value is None else unquote(value, encoding="utf-8", errors="strict")


def resource_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """Select the exact v2 resource map; missing keys fail closed."""
    try:
        return {key: environ[key] for key in v2.RESOURCE_ENV_KEYS}
    except KeyError:
        raise QualificationContextError() from None


def _unsafe_pytest_environment_key(key: str, environ: Mapping[str, str]) -> bool:
    if not key.startswith("PYTEST_") or key == "PYTEST_CURRENT_TEST":
        return False
    if key != "PYTEST_VERSION" or environ[key] != _LOCKED_PYTEST_VERSION:
        return True
    # pytest.main sets this informational marker itself. Admit only the exact
    # version pinned by this verified checkout, never its control variables.
    descriptor, before = _open_regular(
        ROOT / "apps" / "api" / "requirements-dev.lock", _MAX_GIT_OUTPUT
    )
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read(_MAX_GIT_OUTPUT + 1)
        if len(raw) != before.st_size or _stable_stat(before) != _stable_stat(
            os.fstat(stream.fileno())
        ):
            raise QualificationContextError()
    pins = re.findall(rb"^pytest==([^\s;\\]+)", raw, flags=re.MULTILINE)
    return pins != [_LOCKED_PYTEST_VERSION.encode("ascii")]


def _environment(context: NativeQualificationContext) -> None:
    if (
        os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER") != PROVIDER
        or os.environ.get("REPOCHECK_TEST_SERVICES") != "1"
        or os.environ.get("REQUESTED_PROFILE") != "full"
        or os.environ.get("REPOCHECK_TEST_COMPOSE_PROJECT") != context.compose_project
        or os.environ.get("GITEA_ACTIONS") == "true"
    ):
        raise QualificationContextError()
    for key in os.environ:
        # The explicit disposable fixture credentials are the only exception.
        if key in _TEST_ENV:
            continue
        if (
            (key.startswith("REPOCHECK_") and key not in _ALLOWED_VW_ENV)
            or key.lower() in _PROXY_ENV
            or key.startswith(("PG", "AWS_", "GIT_"))
            or key in _DOCKER_ENV
            or key == "BOTO_CONFIG"
            or _unsafe_pytest_environment_key(key, os.environ)
            or key in {"NODE_OPTIONS", "NODE_PATH"}
            or _CREDENTIAL_ENV.search(key)
            or key.upper() in {"SSH_AUTH_SOCK", "SSH_AGENT_PID"}
        ):
            raise QualificationContextError()
    if any(
        key not in os.environ or not 0 < len(os.environ[key]) <= 4096
        for key in _TEST_ENV
    ):
        raise QualificationContextError()
    for socket_path in ("/var/run/docker.sock", "/run/docker.sock"):
        try:
            os.lstat(socket_path)
        except FileNotFoundError:
            continue
        raise QualificationContextError()
    database = urlsplit(os.environ["REPOCHECK_TEST_DATABASE_URL"])
    user, password = _user_info(database.username), _user_info(database.password)
    name = unquote(database.path.removeprefix("/"), encoding="utf-8", errors="strict")
    query = parse_qsl(database.query, keep_blank_values=True, strict_parsing=True)
    if (
        database.scheme != "postgresql+psycopg"
        or database.hostname != "postgres"
        or database.port != 5432
        or not user
        or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", user) is None
        or not _credential(password, 24)
        or not re.fullmatch(r"[a-z0-9_]{1,63}", name)
        or not name.endswith("_test")
        or database.fragment
        or (
            query
            and (
                len(query) != 1
                or query[0][0] != "connect_timeout"
                or query[0][1] not in {"2", "3", "4", "5"}
            )
        )
    ):
        raise QualificationContextError()
    bucket = os.environ["REPOCHECK_TEST_S3_BUCKET"]
    if (
        os.environ["REPOCHECK_TEST_S3_ENDPOINT"] != "http://minio:9000"
        or re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) is None
        or any(part in bucket for part in ("..", ".-", "-."))
        or "test" not in bucket
        or not _credential(os.environ["REPOCHECK_TEST_S3_ACCESS_KEY"], 16)
        or not _credential(os.environ["REPOCHECK_TEST_S3_SECRET_KEY"], 32)
        or os.environ["REPOCHECK_TEST_S3_REGION"] != "us-east-1"
    ):
        raise QualificationContextError()
    redis = urlsplit(os.environ["REPOCHECK_TEST_REDIS_URL"])
    if (
        redis.scheme != "redis"
        or redis.hostname != "redis"
        or redis.port != 6379
        or redis.path != "/0"
        or _user_info(redis.username) not in (None, "", "default")
        or not _credential(_user_info(redis.password), 24)
        or redis.query
        or redis.fragment
    ):
        raise QualificationContextError()


def _pack_hash(expected: str) -> None:
    directory = ROOT / ".git" / "objects" / "pack"
    for path in (ROOT / ".git", ROOT / ".git" / "objects", directory):
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise QualificationContextError()
    candidates: list[Path] = []
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            if count > 128:
                raise QualificationContextError()
            if entry.name.endswith(".pack"):
                candidates.append(directory / entry.name)
    if len(candidates) != 1:
        raise QualificationContextError()
    descriptor, before = _open_regular(candidates[0], _MAX_PACK)
    try:
        if stat.S_IMODE(before.st_mode) & 0o222:
            raise QualificationContextError()
        digest = hashlib.sha256()
        size = 0
        while chunk := os.read(descriptor, 64 * 1024):
            size += len(chunk)
            if size > _MAX_PACK:
                raise QualificationContextError()
            digest.update(chunk)
        if (
            size != before.st_size
            or _stable_stat(before) != _stable_stat(os.fstat(descriptor))
            or digest.hexdigest() != expected
        ):
            raise QualificationContextError()
    finally:
        os.close(descriptor)


def _bounded_process(
    command: list[str],
    *,
    env: dict[str, str],
    timeout: float = 10,
    expected_returncode: int = 0,
) -> bytes:
    """Read both pipes without blocking or allocating beyond a shared output cap."""
    # Private fixed argv only, no shell. Nonblocking pipe reads work on Linux and
    # on supported Python's Windows pipes, allowing real child-process unit probes.
    try:
        process = subprocess.Popen(  # noqa: S603
            command,
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
    except Exception:
        raise QualificationContextError() from None
    try:
        if process.stdout is None or process.stderr is None:
            raise QualificationContextError()
        streams = [process.stdout, process.stderr]
        for stream in streams:
            os.set_blocking(stream.fileno(), False)
        deadline = time.monotonic() + timeout
        output = bytearray()
        total = 0
        while streams:
            if time.monotonic() >= deadline:
                raise QualificationContextError()
            progress = False
            for stream in streams[:]:
                try:
                    chunk = os.read(
                        stream.fileno(), min(65536, _MAX_GIT_OUTPUT - total + 1)
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    streams.remove(stream)
                    continue
                progress = True
                total += len(chunk)
                if total > _MAX_GIT_OUTPUT:
                    raise QualificationContextError()
                if stream is process.stdout:
                    output.extend(chunk)
            if not progress and streams:
                time.sleep(min(0.005, max(0, deadline - time.monotonic())))
        remaining = deadline - time.monotonic()
        if remaining <= 0 or process.wait(timeout=remaining) != expected_returncode:
            raise QualificationContextError()
        return bytes(output)
    except Exception:
        raise QualificationContextError() from None
    finally:
        # Only this Popen-owned child is signalled. No PID discovery/process-group
        # actions; the external controller owns any wider runtime containment.
        if process.poll() is None:
            with suppress(OSError):
                process.kill()
        with suppress(OSError, subprocess.TimeoutExpired):
            process.wait(timeout=1)
        for closing_stream in (process.stdout, process.stderr):
            if closing_stream is not None:
                with suppress(OSError):
                    closing_stream.close()


def _git(*arguments: str, expected_returncode: int = 0) -> bytes:
    # Only this exact read has an expected nonzero result: detached HEAD.
    if type(expected_returncode) is not int or (
        expected_returncode != 0
        and (expected_returncode != 1 or arguments != ("symbolic-ref", "-q", "HEAD"))
    ):
        raise QualificationContextError()
    env = {
        "PATH": os.defpath,
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_PAGER": "cat",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    command = [
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.excludesFile=/dev/null",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "diff.external=",
        "-c",
        "credential.helper=",
        "-c",
        f"safe.directory={ROOT}",
        *arguments,
    ]
    if expected_returncode:
        return _bounded_process(
            command, env=env, expected_returncode=expected_returncode
        )
    return _bounded_process(command, env=env)


def _checkout(context: NativeQualificationContext) -> None:
    _pack_hash(context.source_pack_sha256)
    descriptor, info = _open_regular(ROOT / ".git" / "shallow", 41)
    try:
        if (
            info.st_size != 41
            or os.read(descriptor, 42)
            != context.source_revision.encode("ascii") + b"\n"
            or _stable_stat(info) != _stable_stat(os.fstat(descriptor))
        ):
            raise QualificationContextError()
    finally:
        os.close(descriptor)
    hooks = ROOT / ".git" / "hooks"
    if os.path.lexists(hooks):
        if not stat.S_ISDIR(hooks.lstat().st_mode) or any(hooks.iterdir()):
            raise QualificationContextError()
    for relative in (
        "commondir",
        "config.worktree",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ):
        if os.path.lexists(ROOT / ".git" / relative):
            raise QualificationContextError()
    config = ROOT / ".git" / "config"
    if os.path.lexists(config):
        descriptor, _ = _open_regular(config, _MAX_CONTEXT)
        os.close(descriptor)
        allowed = {
            b"core.repositoryformatversion",
            b"core.filemode",
            b"core.bare",
            b"core.logallrefupdates",
            b"core.ignorecase",
            b"core.precomposeunicode",
        }
        names = _git(
            "config", "--local", "--no-includes", "--null", "--name-only", "--list"
        ).split(b"\0")
        if any(name.lower() not in allowed for name in names if name):
            raise QualificationContextError()
    if (
        _git("rev-parse", "--verify", "HEAD")
        != context.source_revision.encode("ascii") + b"\n"
        or _git("rev-parse", "--verify", "HEAD^{tree}")
        != context.source_tree.encode("ascii") + b"\n"
        or _git(
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=none",
        )
    ):
        raise QualificationContextError()


def require_native_context(
    expected_phase: str = "full", *, environ: Mapping[str, str] | None = None
) -> NativeQualificationContext:
    """Verify the fixed native full context before fixture/runtime operations."""
    try:
        if (
            sys.platform != "linux"
            or expected_phase != "full"
            or os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
            not in {PROVIDER, v2.PROVIDER}
        ):
            raise QualificationContextError()
        raw = _read_context()
        _readonly_mount()
        context = _payload(raw)
        if context.schema_version == v2.PROVIDER:
            used = os.environ if environ is None else environ
            wire = context_to_wire(context)
            process_boundary = _validated_fixture_aliases(os.environ)
            used_fixture_boundary = _validated_fixture_aliases(used)
            v2.validate_environment(process_boundary, resource_environment(used), wire)
            used_boundary = {
                key: value
                for key, value in used_fixture_boundary.items()
                if key in v2.RESOURCE_ENV_KEYS
                or key in {"REPOCHECK_QUALIFICATION_PROVIDER", "REQUESTED_PROFILE"}
                or key.upper() == "GITEA_ACTIONS"
                or key.upper().startswith("DOCKER_")
                or key.upper().endswith("_PROXY")
                or (
                    key.startswith("REPOCHECK_")
                    and key != "REPOCHECK_ENV"
                    and not key.startswith("REPOCHECK_DEMO_")
                )
            }
            v2.validate_environment(used_boundary, resource_environment(used), wire)
            _native_environment_hygiene(process_boundary)
            _native_environment_hygiene(used_fixture_boundary, allow_demo_runtime=True)
        else:
            _environment(context)
            if environ is not None and dict(environ) != dict(os.environ):
                raise QualificationContextError()
        _checkout(context)
        return context
    except Exception:
        raise QualificationContextError() from None


_SCAN_RUNTIME_ALIASES = {
    "REPOCHECK_DATABASE_URL",
    "REPOCHECK_S3_ENDPOINT",
    "REPOCHECK_S3_ACCESS_KEY",
    "REPOCHECK_S3_SECRET_KEY",
    "REPOCHECK_S3_BUCKET",
    "REPOCHECK_S3_REGION",
    "REPOCHECK_EVIDENCE_MAX_BYTES",
    "REPOCHECK_REDIS_URL",
}


def _validated_fixture_aliases(environ: Mapping[str, str]) -> dict[str, str]:
    """Recognize only the actual isolated_scan_services runtime projection.

    The digest-bound resource map remains untouched. Derived aliases are
    removed from strict wire input only after validating the complete group.
    """
    present = _SCAN_RUNTIME_ALIASES.intersection(environ)
    if not present:
        return dict(environ)
    if present != _SCAN_RUNTIME_ALIASES:
        raise QualificationContextError()
    resource = resource_environment(environ)
    for alias, bound in (
        ("REPOCHECK_S3_ENDPOINT", "REPOCHECK_TEST_S3_ENDPOINT"),
        ("REPOCHECK_S3_ACCESS_KEY", "REPOCHECK_TEST_S3_ACCESS_KEY"),
        ("REPOCHECK_S3_SECRET_KEY", "REPOCHECK_TEST_S3_SECRET_KEY"),
        ("REPOCHECK_S3_REGION", "REPOCHECK_TEST_S3_REGION"),
        ("REPOCHECK_REDIS_URL", "REPOCHECK_TEST_REDIS_URL"),
    ):
        if environ[alias] != resource[bound]:
            raise QualificationContextError()
    if (
        environ["REPOCHECK_EVIDENCE_MAX_BYTES"] != "104857600"
        or re.fullmatch(
            re.escape(resource["REPOCHECK_TEST_S3_BUCKET"][:22]) + r"-it-[0-9a-f]{32}",
            environ["REPOCHECK_S3_BUCKET"],
        )
        is None
    ):
        raise QualificationContextError()
    actual = environ["REPOCHECK_DATABASE_URL"]
    expected = resource["REPOCHECK_TEST_DATABASE_URL"]
    if actual != expected:
        database, original = urlsplit(actual), urlsplit(expected)
        if database._replace(query="") != original._replace(query=""):
            raise QualificationContextError()
        pairs = parse_qsl(database.query, keep_blank_values=True, strict_parsing=True)
        base = parse_qsl(original.query, keep_blank_values=True, strict_parsing=True)
        options = [value for key, value in pairs if key == "options"]
        if (
            len(options) != 1
            or re.fullmatch(r"-csearch_path=vw_scan_it_[0-9a-f]{32}", options[0])
            is None
            or sorted((key, value) for key, value in pairs if key != "options")
            != sorted(base)
        ):
            raise QualificationContextError()
    return {
        key: value for key, value in environ.items() if key not in _SCAN_RUNTIME_ALIASES
    }


def _native_environment_hygiene(
    environ: Mapping[str, str], *, allow_demo_runtime: bool = False
) -> None:
    for key in environ:
        if key in v2.RESOURCE_ENV_KEYS or (
            allow_demo_runtime and key.startswith("REPOCHECK_DEMO_")
        ):
            continue
        if (
            key.lower() in _PROXY_ENV
            or key.startswith(("PG", "AWS_", "GIT_"))
            or key in _DOCKER_ENV
            or key == "BOTO_CONFIG"
            or _unsafe_pytest_environment_key(key, environ)
            or key in {"NODE_OPTIONS", "NODE_PATH"}
            or _CREDENTIAL_ENV.search(key)
            or key.upper() in {"SSH_AUTH_SOCK", "SSH_AGENT_PID"}
        ):
            raise QualificationContextError()
    for socket_path in ("/var/run/docker.sock", "/run/docker.sock"):
        try:
            os.lstat(socket_path)
        except FileNotFoundError:
            continue
        raise QualificationContextError()


def context_to_wire(context: NativeQualificationContext) -> dict[str, object]:
    """Public nonsecret identity, including every bound v2 field."""
    from dataclasses import fields

    names = {
        "schema_version": "schemaVersion",
        "repository_ref": "repositoryRef",
        "pull_request_number": "pullRequestNumber",
        "source_revision": "sourceRevision",
        "source_tree": "sourceTree",
        "source_pack_sha256": "sourcePackSha256",
        "qualification_id": "qualificationId",
        "controller_artifact_sha256": "controllerArtifactSha256",
        "probe_image_id": "probeImageId",
        "fixture_image_ids": "fixtureImageIds",
        "network_id": "networkId",
        "compose_project": "composeProject",
        "fixture_container_ids": "fixtureContainerIds",
        "repository_id": "repositoryId",
        "executor_source_revision": "executorSourceRevision",
        "executor_sha256": "executorSha256",
        "contract_sha256": "contractSha256",
        "command_set_sha256": "commandSetSha256",
        "probe_container_id": "probeContainerId",
        "resource_policy_sha256": "resourcePolicySha256",
        "resource_environment_sha256": "resourceEnvironmentSha256",
        "artifact_bundle_sha256": "artifactBundleSha256",
    }
    result: dict[str, object] = {}
    for field in fields(context):
        value = getattr(context, field.name)
        if value is not None:
            result[names.get(field.name, field.name)] = (
                dict(value) if isinstance(value, Mapping) else value
            )
    return result
