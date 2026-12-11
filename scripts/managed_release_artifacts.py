"""Create private, managed-only image, Trivy and CycloneDX release evidence.

The caller is responsible for invoking this only after the repository scan and
the quiescent backup/restore smoke have succeeded. PreparedDogfoodScan exposes
only a scan-started flag, so this module does not treat that flag as a success
signal; it checks the retained source report and relies on the guarded caller's
successful run_dogfood_scan control flow.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import platform
import re
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Literal, cast

import dogfood_scanner

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "deploy" / "release" / "artifact-scan.json"
BASE_IMAGE_LOCK_PATH = ROOT / "deploy" / "release" / "base-images.json"

_SCHEMA = "vulnweave-release-artifacts-v1"
_CONFIG_MAX_BYTES = 32 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
_REVISION = re.compile(r"[0-9a-f]{40}\Z")
_PROJECT = re.compile(r"vwevidence-[1-9][0-9]*-[1-9][0-9]*\Z")
_CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}\Z")
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
# Brackets are literal Next.js dynamic route segments such as app/[findingId].
_SAFE_TAR_PATH = re.compile(r"[A-Za-z0-9._/+@=\[\]-]{1,4096}\Z")
_IMAGE_SCANNERS = ("vuln", "misconfig", "secret", "license")
_IMAGE_CONFIG_SCANNERS = ("misconfig", "secret")
_SBOM_SCANNERS = ("vuln",)
_CYCLONEDX_SPEC_VERSION = "1.7"
_OCI_MAX_INDEX_DEPTH = 8
_OCI_MAX_DESCRIPTOR_COUNT = 256
_OCI_MAX_METADATA_BYTES = 64 * 1024 * 1024
_OCI_INDEX_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
_OCI_MANIFEST_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
_OCI_CONFIG_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
)
_CYCLONEDX_COMPONENT_TYPES = frozenset(
    {
        "application",
        "container",
        "cryptographic-asset",
        "data",
        "device",
        "device-driver",
        "file",
        "firmware",
        "framework",
        "library",
        "machine-learning-model",
        "operating-system",
        "platform",
    }
)
_MISCONFIGURATION_SCANNERS = (
    "ansible",
    "azure-arm",
    "cloudformation",
    "dockerfile",
    "helm",
    "kubernetes",
    "terraform",
    "terraformplan-json",
    "terraformplan-snapshot",
)
# Inspect templates see strict maps; single-variant platforms omit Variant.
_IMAGE_FORMAT = (
    "{{.Id}}|{{.Os}}|{{.Architecture}}|"
    '{{with index . "Variant"}}{{.}}{{end}}|'
    "{{json .RepoTags}}|{{json .RepoDigests}}|{{json .Config.Labels}}"
)
_CONTAINER_FORMAT = (
    '{{.Id}}|{{.Image}}|{{index .Config.Labels "com.docker.compose.project"}}|'
    '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|'
    # Docker's inspect templates see a strict map without a Health key when
    # no healthcheck exists, so read it with index instead of a field.
    '{{with index .State "Health"}}{{.Status}}{{else}}none{{end}}|'
    "{{.Config.Image}}|"
    "{{range $name, $network := .NetworkSettings.Networks}}"
    "{{$network.NetworkID}},{{end}}"
)
_NETWORK_FORMAT = (
    '{{.Id}}|{{index .Labels "com.docker.compose.project"}}|'
    '{{index .Labels "com.docker.compose.network"}}|'
    "{{range $id, $container := .Containers}}{{$id}},{{end}}"
)
_JOB_CONTAINER_FORMAT = (
    "{{.Id}}|{{.Config.Hostname}}|{{.State.Status}}|"
    "{{range $name, $network := .NetworkSettings.Networks}}"
    "{{$network.NetworkID}},{{end}}"
)


class ReleaseArtifactError(RuntimeError):
    """A fixed-message error at the private release-artifact boundary."""

    _MESSAGES = {
        "MANAGED_CONTEXT_REQUIRED": (
            "Release artifacts require the isolated managed FULL CI context."
        ),
        "INVALID_CONFIGURATION": "Release-artifact configuration is invalid.",
        "INVALID_PREPARATION": "Prepared scanner evidence is invalid.",
        "SOURCE_INVALID": "The prepared source archive is invalid.",
        "DOCKER_FAILED": "A bounded managed image operation failed.",
        "SERVICE_OWNERSHIP_FAILED": "Managed image service ownership failed.",
        "IMAGE_INVALID": "A candidate image or saved archive is invalid.",
        "SCANNER_FAILED": "A bounded local image scan failed.",
        "REPORT_INVALID": "A bounded image report or SBOM is invalid.",
        "DATABASE_CHANGED": "The prepared Trivy databases changed during image scans.",
        "CLEANUP_FAILED": "Private release-artifact cleanup failed.",
        "ARTIFACT_CHECK_FAILED": "Managed release-artifact checks failed safely.",
    }

    def __init__(self, code: str) -> None:
        self.code = code if code in self._MESSAGES else "ARTIFACT_CHECK_FAILED"
        super().__init__(self._MESSAGES[self.code])


@dataclass(frozen=True, slots=True)
class _ImageSpec:
    name: str
    kind: Literal["source-built", "managed-service"]
    compose_service: str
    context: str | None = None
    dockerfile: str | None = None
    base_image_lock_name: str | None = None
    preserved_upstream_revision: str | None = None
    preserved_upstream_archive_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class _Limits:
    docker_timeout_seconds: int
    maximum_docker_output_bytes: int
    maximum_image_archive_bytes: int
    maximum_total_image_archive_bytes: int
    maximum_tar_members: int
    maximum_config_bytes: int
    maximum_report_bytes: int
    maximum_report_items: int


@dataclass(frozen=True, slots=True)
class _Config:
    supported_platforms: tuple[str, ...]
    image_scanners: tuple[str, ...]
    image_config_scanners: tuple[str, ...]
    sbom_scanners: tuple[str, ...]
    misconfiguration_scanners: tuple[str, ...]
    limits: _Limits
    images: tuple[_ImageSpec, ...]


@dataclass(frozen=True, slots=True)
class ReleaseArtifactResult:
    public_manifest: dict[str, object]


@dataclass(frozen=True, slots=True)
class _ManagedRun:
    compose_project: str
    network_id: str
    job_container_id: str


@dataclass(frozen=True, slots=True)
class _ImageIdentity:
    image_id: str
    os: str
    architecture: str
    variant: str
    repo_tags: tuple[str, ...]
    repo_digests: tuple[str, ...]
    labels: Mapping[str, object]

    @property
    def platform(self) -> str:
        suffix = f"/{self.variant}" if self.variant else ""
        return f"{self.os}/{self.architecture}{suffix}"


@dataclass(slots=True)
class _OwnedTag:
    image_tag: str
    image_id: str | None = None


_ARCHIVE_VALIDATION_SEAL = object()


@dataclass(frozen=True, slots=True)
class _ArchiveEvidence:
    sha256: str
    size_bytes: int
    config_sha256: str
    component_count: int
    image_id: str
    repo_tags: tuple[str, ...]
    manifest_sha256: str
    archive_path: Path
    # Internal cache-integrity marker only; never external admission authority.
    _validation_seal: object = field(repr=False, compare=False)


def _strict_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(_value: str) -> object:
    raise ValueError


def _strict_json(payload: bytes) -> object:
    try:
        return json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError:
        raise ReleaseArtifactError("REPORT_INVALID") from None


def _object(value: object) -> dict[str, object]:
    if type(value) is not dict:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return value


def _exact_keys(value: object, expected: set[str]) -> dict[str, object]:
    result = _object(value)
    if set(result) != expected:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return result


def _text(value: object) -> str:
    if type(value) is not str or not value or len(value) > 4096:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    if not value.isascii() or any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in value
    ):
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return value


def _fixed_text(value: object, expected: str) -> str:
    if type(value) is not str or value != expected:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return expected


def _strict_int(value: object, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return value


def _string_tuple(value: object, expected: tuple[str, ...]) -> tuple[str, ...]:
    if type(value) is not list or any(type(item) is not str for item in value):
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    result = tuple(value)
    if result != expected:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return result


def _load_json_file(path: Path, *, maximum_bytes: int, error_code: str) -> object:
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0
            or info.st_size > maximum_bytes
        ):
            raise ReleaseArtifactError(error_code)
        payload = path.read_bytes()
    except ReleaseArtifactError:
        raise
    except OSError:
        raise ReleaseArtifactError(error_code) from None
    try:
        return json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError:
        raise ReleaseArtifactError(error_code) from None


def _expected_specs() -> tuple[_ImageSpec, ...]:
    return (
        _ImageSpec("api", "source-built", "api", "apps/api", "Dockerfile"),
        _ImageSpec(
            "worker", "source-built", "worker", ".", "services/worker/Dockerfile"
        ),
        _ImageSpec("web", "source-built", "web", ".", "apps/web/Dockerfile"),
        _ImageSpec(
            "minio",
            "source-built",
            "minio",
            "deploy/minio",
            "Dockerfile",
            preserved_upstream_revision="9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a",
            preserved_upstream_archive_sha256=(
                "45521908307306e925c98d629e1c17d78c8b72b6ee242b1bfb1409f7d8ee5841"
            ),
        ),
        _ImageSpec(
            "postgres", "source-built", "postgres", "deploy/postgres", "Dockerfile"
        ),
        _ImageSpec("redis", "source-built", "redis", "deploy/redis", "Dockerfile"),
    )


def _parse_image_spec(value: object, expected: _ImageSpec) -> _ImageSpec:
    keys = {"name", "kind", "composeService"}
    if expected.kind == "source-built":
        keys |= {"context", "dockerfile"}
    else:
        keys.add("baseImageLockName")
    if expected.preserved_upstream_revision is not None:
        keys |= {"preservedUpstreamRevision", "preservedUpstreamArchiveSha256"}
    item = _exact_keys(value, keys)
    _fixed_text(item["name"], expected.name)
    _fixed_text(item["kind"], expected.kind)
    _fixed_text(item["composeService"], expected.compose_service)
    if expected.kind == "source-built":
        _fixed_text(item["context"], expected.context or "")
        _fixed_text(item["dockerfile"], expected.dockerfile or "")
    else:
        _fixed_text(item["baseImageLockName"], expected.base_image_lock_name or "")
    if expected.preserved_upstream_revision is not None:
        _fixed_text(
            item["preservedUpstreamRevision"], expected.preserved_upstream_revision
        )
        _fixed_text(
            item["preservedUpstreamArchiveSha256"],
            expected.preserved_upstream_archive_sha256 or "",
        )
    return expected


def load_config(path: Path = CONFIG_PATH) -> _Config:
    raw = _load_json_file(
        path, maximum_bytes=_CONFIG_MAX_BYTES, error_code="INVALID_CONFIGURATION"
    )
    top = _exact_keys(
        raw,
        {
            "schemaVersion",
            "supportedPlatforms",
            "imageScanners",
            "imageConfigScanners",
            "sbomScanners",
            "misconfigurationScanners",
            "limits",
            "images",
        },
    )
    _fixed_text(top["schemaVersion"], _SCHEMA)
    supported_platforms = _string_tuple(
        top["supportedPlatforms"], ("linux/amd64", "linux/arm64")
    )
    image_scanners = _string_tuple(top["imageScanners"], _IMAGE_SCANNERS)
    image_config_scanners = _string_tuple(
        top["imageConfigScanners"], _IMAGE_CONFIG_SCANNERS
    )
    sbom_scanners = _string_tuple(top["sbomScanners"], _SBOM_SCANNERS)
    misconfiguration_scanners = _string_tuple(
        top["misconfigurationScanners"], _MISCONFIGURATION_SCANNERS
    )
    limits_raw = _exact_keys(
        top["limits"],
        {
            "dockerTimeoutSeconds",
            "maximumDockerOutputBytes",
            "maximumImageArchiveBytes",
            "maximumTotalImageArchiveBytes",
            "maximumTarMembers",
            "maximumConfigBytes",
            "maximumReportBytes",
            "maximumReportItems",
        },
    )
    limits = _Limits(
        docker_timeout_seconds=_strict_int(
            limits_raw["dockerTimeoutSeconds"], minimum=60, maximum=3600
        ),
        maximum_docker_output_bytes=_strict_int(
            limits_raw["maximumDockerOutputBytes"], minimum=1024, maximum=1024 * 1024
        ),
        maximum_image_archive_bytes=_strict_int(
            limits_raw["maximumImageArchiveBytes"],
            minimum=1024 * 1024,
            maximum=4 * 1024**3,
        ),
        maximum_total_image_archive_bytes=_strict_int(
            limits_raw["maximumTotalImageArchiveBytes"],
            minimum=1024 * 1024,
            maximum=12 * 1024**3,
        ),
        maximum_tar_members=_strict_int(
            limits_raw["maximumTarMembers"], minimum=10, maximum=200_000
        ),
        maximum_config_bytes=_strict_int(
            limits_raw["maximumConfigBytes"], minimum=1024, maximum=64 * 1024**2
        ),
        maximum_report_bytes=_strict_int(
            limits_raw["maximumReportBytes"],
            minimum=1024,
            maximum=512 * 1024**2,
        ),
        maximum_report_items=_strict_int(
            limits_raw["maximumReportItems"], minimum=1, maximum=2_000_000
        ),
    )
    images_raw = top["images"]
    expected_specs = _expected_specs()
    if type(images_raw) is not list or len(images_raw) != len(expected_specs):
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    images = tuple(
        _parse_image_spec(raw_spec, expected)
        for raw_spec, expected in zip(images_raw, expected_specs, strict=True)
    )
    return _Config(
        supported_platforms=supported_platforms,
        image_scanners=image_scanners,
        image_config_scanners=image_config_scanners,
        sbom_scanners=sbom_scanners,
        misconfiguration_scanners=misconfiguration_scanners,
        limits=limits,
        images=images,
    )


def _managed_run(environ: Mapping[str, str] | None = None) -> _ManagedRun:
    values = os.environ if environ is None else environ
    try:
        dogfood_scanner.require_managed_context(env=values)
    except dogfood_scanner.ScannerError:
        raise ReleaseArtifactError("MANAGED_CONTEXT_REQUIRED") from None
    project = values.get("REPOCHECK_TEST_COMPOSE_PROJECT", "")
    network_id = values.get("REPOCHECK_TEST_NETWORK_ID", "")
    job_id = values.get("REPOCHECK_TEST_JOB_CONTAINER_ID", "")
    if (
        not _PROJECT.fullmatch(project)
        or not _CONTAINER_ID.fullmatch(network_id)
        or not _CONTAINER_ID.fullmatch(job_id)
        or network_id == job_id
    ):
        raise ReleaseArtifactError("MANAGED_CONTEXT_REQUIRED")
    return _ManagedRun(project, network_id, job_id)


def _host_platform() -> str:
    if sys.platform != "linux":
        raise ReleaseArtifactError("MANAGED_CONTEXT_REQUIRED")
    machine = platform.machine().lower()
    architecture = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }.get(machine)
    if architecture is None:
        raise ReleaseArtifactError("MANAGED_CONTEXT_REQUIRED")
    return f"linux/{architecture}"


def _docker_environment(work_directory: Path) -> dict[str, str]:
    home = work_directory / "home"
    docker_config = work_directory / "docker-config"
    temporary = work_directory / "tmp"
    for directory in (home, docker_config, temporary):
        directory.mkdir(mode=0o700)
        if os.name != "nt":
            directory.chmod(0o700)
    result = {
        "PATH": os.defpath,
        "HOME": str(home),
        "DOCKER_CONFIG": str(docker_config),
        "TMPDIR": str(temporary),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "NO_COLOR": "1",
    }
    for name in (
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "XDG_RUNTIME_DIR",
    ):
        value = os.environ.get(name)
        if value and len(value) <= 4096 and not any(ord(char) < 0x20 for char in value):
            result[name] = value
    return result


def _docker_binary() -> Path:
    path = shutil.which("docker", path=os.defpath)
    if path is None or not Path(path).is_absolute():
        raise ReleaseArtifactError("DOCKER_FAILED")
    return Path(path)


def _docker_output(
    binary: Path,
    arguments: Sequence[str | Path],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
    timeout_seconds: int | None = None,
) -> bytes:
    try:
        result = dogfood_scanner._capture_process(
            [binary, *arguments],
            cwd=cwd,
            env=environment,
            timeout_seconds=timeout_seconds or limits.docker_timeout_seconds,
            maximum_output_bytes=limits.maximum_docker_output_bytes,
        )
    except dogfood_scanner.ScannerError:
        raise ReleaseArtifactError("DOCKER_FAILED") from None
    if result.returncode != 0 or result.output_overflow:
        raise ReleaseArtifactError("DOCKER_FAILED")
    return result.stdout


def _docker_text(
    binary: Path,
    arguments: Sequence[str | Path],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> str:
    payload = _docker_output(
        binary, arguments, cwd=cwd, environment=environment, limits=limits
    )
    try:
        return payload.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError:
        raise ReleaseArtifactError("DOCKER_FAILED") from None


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short archive write")
        view = view[written:]


def _save_image_archive(
    binary: Path,
    *,
    image_tag: str,
    path: Path,
    cwd: Path,
    environment: Mapping[str, str],
    maximum_bytes: int,
    timeout_seconds: int,
) -> int:
    """Stream `docker image save` into a mode-0600 file under hard byte/time caps."""
    if sys.platform != "linux" or maximum_bytes <= 0 or timeout_seconds <= 0:
        raise ReleaseArtifactError("DOCKER_FAILED")
    archive_fd: int | None = None
    archive_created = False
    process: subprocess.Popen[bytes] | None = None
    selector: selectors.BaseSelector | None = None
    process_reaped = False
    completed = False
    written = 0
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        archive_fd = os.open(path, flags, 0o600)
        archive_created = True
        os.fchmod(archive_fd, 0o600)
        process = subprocess.Popen(  # noqa: S603
            [binary, "image", "save", image_tag],
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
        if process.stdout is None:
            raise ReleaseArtifactError("DOCKER_FAILED")
        pipe_fd = process.stdout.fileno()
        os.set_blocking(pipe_fd, False)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout_seconds
        process_exited = False
        pipe_eof = False
        while not process_exited or not pipe_eof:
            if not process_exited:
                process_exited = dogfood_scanner._process_has_exited(
                    process, isolated_process_group=True
                )
                if process_exited:
                    if not dogfood_scanner._stop_owned_process(
                        process, isolated_process_group=True
                    ):
                        raise ReleaseArtifactError("DOCKER_FAILED")
                    process_reaped = True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ReleaseArtifactError("DOCKER_FAILED")
            if pipe_eof:
                time.sleep(min(remaining, 0.02))
                continue
            if not selector.select(min(remaining, 0.05)):
                continue
            chunk = os.read(pipe_fd, min(64 * 1024, maximum_bytes - written + 1))
            if not chunk:
                pipe_eof = True
                continue
            if written + len(chunk) > maximum_bytes:
                raise ReleaseArtifactError("IMAGE_INVALID")
            _write_all(archive_fd, chunk)
            written += len(chunk)
        if process.returncode != 0 or written == 0:
            raise ReleaseArtifactError("DOCKER_FAILED")
        os.fsync(archive_fd)
        file_info = os.fstat(archive_fd)
        if (
            not stat.S_ISREG(file_info.st_mode)
            or file_info.st_size != written
            or file_info.st_size > maximum_bytes
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        completed = True
        return written
    except ReleaseArtifactError:
        raise
    except dogfood_scanner.ScannerError:
        raise ReleaseArtifactError("DOCKER_FAILED") from None
    except OSError, ValueError, subprocess.SubprocessError:
        raise ReleaseArtifactError("DOCKER_FAILED") from None
    finally:
        cleanup_error: BaseException | None = None
        if process is not None:
            try:
                if not process_reaped and not dogfood_scanner._stop_owned_process(
                    process, isolated_process_group=True
                ):
                    cleanup_error = ReleaseArtifactError("DOCKER_FAILED")
                else:
                    process_reaped = True
            except BaseException as error:
                cleanup_error = error
            if process.stdout is not None:
                try:
                    process.stdout.close()
                except BaseException as error:
                    cleanup_error = cleanup_error or error
        if selector is not None:
            try:
                selector.close()
            except BaseException as error:
                cleanup_error = cleanup_error or error
        if archive_fd is not None:
            try:
                os.close(archive_fd)
            except BaseException as error:
                cleanup_error = cleanup_error or error
        if archive_created and not completed:
            try:
                path.unlink(missing_ok=True)
            except OSError as error:
                cleanup_error = cleanup_error or error
        if cleanup_error is not None:
            raise cleanup_error


def _regular_sha256(path: Path, *, maximum_bytes: int, code: str) -> tuple[str, int]:
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0
            or info.st_size > maximum_bytes
        ):
            raise ReleaseArtifactError(code)
        digest = dogfood_scanner._hash_regular_file(
            path,
            maximum_bytes=maximum_bytes,
            error_type=dogfood_scanner.ScannerInputError,
        )
        after = path.lstat()
        if (
            not stat.S_ISREG(after.st_mode)
            or after.st_size != info.st_size
            or after.st_ino != info.st_ino
        ):
            raise ReleaseArtifactError(code)
        return digest, info.st_size
    except ReleaseArtifactError:
        raise
    except OSError, dogfood_scanner.ScannerError:
        raise ReleaseArtifactError(code) from None


def _source_tree_files(
    root: Path, *, maximum_files: int, maximum_total_bytes: int
) -> dict[str, tuple[int, bool, str]]:
    try:
        root_info = root.lstat()
        if not stat.S_ISDIR(root_info.st_mode):
            raise ReleaseArtifactError("SOURCE_INVALID")
        result: dict[str, tuple[int, bool, str]] = {}
        total = 0
        for directory, directory_names, file_names in os.walk(root, followlinks=False):
            base = Path(directory)
            for name in tuple(directory_names):
                info = (base / name).lstat()
                if not stat.S_ISDIR(info.st_mode):
                    raise ReleaseArtifactError("SOURCE_INVALID")
            for name in file_names:
                path = base / name
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ReleaseArtifactError("SOURCE_INVALID")
                relative = path.relative_to(root).as_posix()
                if (
                    not _SAFE_TAR_PATH.fullmatch(relative)
                    or relative.startswith("/")
                    or ".." in PurePosixPath(relative).parts
                    or len(result) >= maximum_files
                ):
                    raise ReleaseArtifactError("SOURCE_INVALID")
                total += info.st_size
                if total > maximum_total_bytes:
                    raise ReleaseArtifactError("SOURCE_INVALID")
                if info.st_size == 0:
                    # Tracked placeholders such as .gitkeep are legitimately empty;
                    # reports and archives still require content.
                    digest, size = _EMPTY_SHA256, 0
                else:
                    digest, size = _regular_sha256(
                        path,
                        maximum_bytes=maximum_total_bytes,
                        code="SOURCE_INVALID",
                    )
                result[relative] = (size, bool(info.st_mode & 0o111), digest)
        if not result:
            raise ReleaseArtifactError("SOURCE_INVALID")
        return result
    except ReleaseArtifactError:
        raise
    except OSError:
        raise ReleaseArtifactError("SOURCE_INVALID") from None


def _validate_prepared_source(
    preparation: dogfood_scanner.PreparedDogfoodScan,
    *,
    workspace: Path,
    config: _Config,
) -> tuple[Path, dict[str, object]]:
    if (
        type(preparation) is not dogfood_scanner.PreparedDogfoodScan
        or preparation._closed
        or type(preparation._scan_started) is not bool
        or not preparation._scan_started
        or not _REVISION.fullmatch(preparation.source_revision)
        or not _REVISION.fullmatch(preparation.source_tree)
        or not _SHA256.fullmatch(preparation.source_archive_sha256)
        or not _IMAGE_ID.fullmatch(preparation.scanner_artifact_digest)
        or not _IMAGE_ID.fullmatch(preparation.external_config_digest)
        or preparation.scanner_version != dogfood_scanner.TRIVY_VERSION
        or preparation.external_config_mode != "default_full"
    ):
        raise ReleaseArtifactError("INVALID_PREPARATION")
    if (
        tuple(preparation._config.enabled_scanners) != config.image_scanners
        or tuple(preparation._config.misconfiguration_scanners)
        != config.misconfiguration_scanners
        or tuple(preparation.enabled_analyzers) != dogfood_scanner.ENABLED_ANALYZERS
    ):
        raise ReleaseArtifactError("INVALID_PREPARATION")
    try:
        source_archive = Path(preparation._workspace.name) / "source.tar"
        if not source_archive.resolve(strict=True).is_relative_to(
            workspace.resolve(strict=True)
        ):
            raise ReleaseArtifactError("INVALID_PREPARATION")
        archive_sha, _archive_size = _regular_sha256(
            source_archive,
            maximum_bytes=preparation._config.maximum_source_archive_bytes,
            code="SOURCE_INVALID",
        )
        if archive_sha != preparation.source_archive_sha256:
            raise ReleaseArtifactError("SOURCE_INVALID")
        scanner_binary = preparation._scanner_binary
        scanner_digest, _ = _regular_sha256(
            scanner_binary,
            maximum_bytes=preparation._config.maximum_expanded_archive_bytes,
            code="INVALID_PREPARATION",
        )
        if (
            f"sha256:{scanner_digest}" != preparation.scanner_artifact_digest
            or not scanner_binary.resolve(strict=True).is_relative_to(
                workspace.resolve()
            )
        ):
            raise ReleaseArtifactError("INVALID_PREPARATION")
        current_config_digest, _ = _regular_sha256(
            dogfood_scanner.CONFIG_PATH,
            maximum_bytes=32 * 1024,
            code="INVALID_PREPARATION",
        )
        if f"sha256:{current_config_digest}" != preparation.external_config_digest:
            raise ReleaseArtifactError("INVALID_PREPARATION")
        if not dogfood_scanner._database_pair_unchanged(preparation):
            raise ReleaseArtifactError("DATABASE_CHANGED")
        source_report = Path(preparation._workspace.name) / "trivy-report.json"
        report_digest, report_size = _regular_sha256(
            source_report,
            maximum_bytes=preparation._config.maximum_report_bytes,
            code="INVALID_PREPARATION",
        )
        report_raw = _read_regular_bytes(
            source_report,
            maximum=preparation._config.maximum_report_bytes,
            code="INVALID_PREPARATION",
        )
        source_report_value = _object(_strict_json(report_raw))
        if (
            type(source_report_value.get("SchemaVersion")) is not int
            or source_report_value["SchemaVersion"] != 2
            or type(source_report_value.get("Results")) not in (list, type(None))
        ):
            raise ReleaseArtifactError("INVALID_PREPARATION")
        expected_paths = _source_tree_files(
            preparation._source_directory,
            maximum_files=config.limits.maximum_tar_members,
            maximum_total_bytes=preparation._config.maximum_expanded_archive_bytes,
        )
        expected_bytes = {name.encode("utf-8") for name in expected_paths}
        clean_source = workspace / "prepared-source"
        clean_source.mkdir(mode=0o700)
        if os.name != "nt":
            clean_source.chmod(0o700)
        dogfood_scanner._extract_source_archive(
            source_archive,
            clean_source,
            expected_paths=expected_bytes,
            config=preparation._config,
        )
        archive_tree = _source_tree_files(
            clean_source,
            maximum_files=config.limits.maximum_tar_members,
            maximum_total_bytes=preparation._config.maximum_expanded_archive_bytes,
        )
        if archive_tree != expected_paths:
            raise ReleaseArtifactError("SOURCE_INVALID")
        if not dogfood_scanner._database_pair_unchanged(preparation):
            raise ReleaseArtifactError("DATABASE_CHANGED")
        # Only the digest and size are retained; report contents stay private.
        return clean_source, {"sha256": report_digest, "sizeBytes": report_size}
    except ReleaseArtifactError:
        raise
    except OSError, dogfood_scanner.ScannerError, ValueError:
        raise ReleaseArtifactError("SOURCE_INVALID") from None


def _load_base_image_lock(
    path: Path = BASE_IMAGE_LOCK_PATH,
) -> dict[str, tuple[str, str]]:
    raw = _load_json_file(
        path, maximum_bytes=_CONFIG_MAX_BYTES, error_code="INVALID_CONFIGURATION"
    )
    top = _exact_keys(
        raw,
        {"schemaVersion", "verifiedDateUtc", "verification", "registry", "images"},
    )
    _fixed_text(top["schemaVersion"], "vulnweave-base-image-lock-v1")
    _fixed_text(top["verification"], "registry-content-digest")
    _fixed_text(top["registry"], "registry-1.docker.io")
    _text(top["verifiedDateUtc"])
    rows = top["images"]
    if type(rows) is not list or len(rows) != 7:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    result: dict[str, tuple[str, str]] = {}
    for raw_row in rows:
        item = _exact_keys(
            raw_row,
            {
                "name",
                "reference",
                "digest",
                "linuxAmd64Digest",
                "linuxArm64Digest",
            },
        )
        name = _text(item["name"])
        reference = _text(item["reference"])
        digest = _text(item["digest"])
        for key in ("digest", "linuxAmd64Digest", "linuxArm64Digest"):
            candidate = item[key]
            if type(candidate) is not str or not re.fullmatch(
                r"sha256:[0-9a-f]{64}", candidate
            ):
                raise ReleaseArtifactError("INVALID_CONFIGURATION")
        repository_name = "docker/dockerfile" if name == "dockerfileFrontend" else name
        if name in result or not reference.startswith(f"{repository_name}:"):
            raise ReleaseArtifactError("INVALID_CONFIGURATION")
        result[name] = (reference, digest)
    if set(result) != {
        "python",
        "node",
        "postgres",
        "redis",
        "golang",
        "dockerfileFrontend",
        "alpine",
    }:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    return result


def _validate_redis_source_inputs(
    source: Path, base_images: Mapping[str, tuple[str, str]]
) -> None:
    expected = {
        "redis": (
            "redis:8-alpine",
            "sha256:3811787313eba226a2ef38658c6ccb91cd5e110edc89c37767de373120a0e5a0",
        ),
        "alpine": (
            "alpine:3.23",
            "sha256:ff7f0c727dd796aa36787bfcd9a64bf35a6ce72a73451b3359fde849b6703d63",
        ),
    }
    if any(base_images.get(name) != pair for name, pair in expected.items()):
        raise ReleaseArtifactError("SOURCE_INVALID")
    raw = _read_regular_bytes(
        source / "deploy/redis/Dockerfile", maximum=64 * 1024, code="SOURCE_INVALID"
    )
    lines = raw.decode("utf-8", errors="strict").splitlines()
    froms = [
        line.strip()
        for line in lines
        if re.match(r"\s*FROM\s", line, flags=re.IGNORECASE)
    ]
    if froms != [
        "FROM " + "@".join(expected["redis"]) + " AS redis-binaries",
        "FROM " + "@".join(expected["alpine"]),
    ]:
        raise ReleaseArtifactError("SOURCE_INVALID")


def _validate_network(
    binary: Path,
    *,
    managed: _ManagedRun,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> None:
    value = _docker_text(
        binary,
        [
            "network",
            "inspect",
            "--format",
            _NETWORK_FORMAT,
            managed.network_id,
        ],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    parts = value.split("|", 3)
    if len(parts) != 4:
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    network_id, project, network_name, container_value = parts
    containers = {entry for entry in container_value.split(",") if entry}
    if (
        network_id != managed.network_id
        or project != managed.compose_project
        or network_name != "default"
        or managed.job_container_id not in containers
        or any(not _CONTAINER_ID.fullmatch(item) for item in containers)
    ):
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")


def _validate_job_container(
    binary: Path,
    *,
    managed: _ManagedRun,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> None:
    value = _docker_text(
        binary,
        [
            "inspect",
            "--type=container",
            "--format",
            _JOB_CONTAINER_FORMAT,
            managed.job_container_id,
        ],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    parts = value.split("|", 3)
    if len(parts) != 4:
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    container_id, hostname, state, network_value = parts
    network_ids = tuple(item for item in network_value.split(",") if item)
    if (
        not re.fullmatch(r"[0-9a-f]{64}", container_id)
        or container_id != managed.job_container_id
        or hostname != socket.gethostname()
        or state != "running"
        or managed.network_id not in network_ids
        or any(not re.fullmatch(r"[0-9a-f]{64}", item) for item in network_ids)
    ):
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")


def _resolve_service_image(
    spec: _ImageSpec,
    *,
    locked_reference: str,
    locked_digest: str,
    binary: Path,
    managed: _ManagedRun,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> str:
    candidates_text = _docker_text(
        binary,
        [
            "ps",
            "--no-trunc",
            "--quiet",
            "--filter",
            f"label=com.docker.compose.project={managed.compose_project}",
            "--filter",
            f"label=com.docker.compose.service={spec.compose_service}",
            "--filter",
            "status=running",
        ],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    candidates = [line for line in candidates_text.splitlines() if line]
    if len(candidates) != 1 or not _CONTAINER_ID.fullmatch(candidates[0]):
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    container_id = candidates[0]
    if container_id == managed.job_container_id:
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    inspect = _docker_text(
        binary,
        ["inspect", "--type=container", "--format", _CONTAINER_FORMAT, container_id],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    fields = inspect.split("|", 7)
    if len(fields) != 8:
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    actual_id, image_id, project, service, state, health, config_image, networks_raw = (
        fields
    )
    networks = {entry for entry in networks_raw.split(",") if entry}
    if (
        actual_id != container_id
        or not _IMAGE_ID.fullmatch(image_id)
        or project != managed.compose_project
        or service != spec.compose_service
        or state != "running"
        or health != "healthy"
        or config_image != f"{locked_reference}@{locked_digest}"
        or managed.network_id not in networks
    ):
        raise ReleaseArtifactError("SERVICE_OWNERSHIP_FAILED")
    return image_id


def _matches_locked_repo_digest(
    repo_digests: Sequence[str], *, locked_reference: str, locked_digest: str
) -> bool:
    locked_repository = locked_reference.split("@", maxsplit=1)[0]
    last_slash = locked_repository.rfind("/")
    last_colon = locked_repository.rfind(":")
    if last_colon > last_slash:
        locked_repository = locked_repository[:last_colon]
    locked_name = locked_repository.rsplit("/", maxsplit=1)[-1]
    for repo_digest in repo_digests:
        repository, separator, digest = repo_digest.partition("@")
        if not separator or digest != locked_digest:
            continue
        repository = repository.removeprefix("docker.io/")
        repository = repository.removeprefix("registry-1.docker.io/")
        repository = repository.removeprefix("index.docker.io/")
        repository = repository.removeprefix("library/")
        if repository == locked_name:
            return True
    return False


def _parse_image_identity(payload: str) -> _ImageIdentity:
    fields = payload.split("|", 6)
    if len(fields) != 7:
        raise ReleaseArtifactError("IMAGE_INVALID")
    image_id, os_name, architecture, variant, tags_raw, digests_raw, labels_raw = fields
    tags_value = _strict_json(tags_raw.encode("ascii")) if tags_raw else None
    digests_value = _strict_json(digests_raw.encode("ascii")) if digests_raw else None
    labels_value = _strict_json(labels_raw.encode("ascii")) if labels_raw else None
    if not _IMAGE_ID.fullmatch(image_id) or os_name != "linux":
        raise ReleaseArtifactError("IMAGE_INVALID")
    if architecture not in {"amd64", "arm64"} or variant not in {"", "v8"}:
        raise ReleaseArtifactError("IMAGE_INVALID")
    if tags_value is None:
        tags: tuple[str, ...] = ()
    elif type(tags_value) is list:
        raw_tags = cast(list[object], tags_value)
        if any(
            type(item) is not str or not _bounded_ascii(item, 512) for item in raw_tags
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        tags = tuple(cast(str, item) for item in raw_tags)
    else:
        raise ReleaseArtifactError("IMAGE_INVALID")
    if digests_value is None:
        digests: tuple[str, ...] = ()
    elif type(digests_value) is list:
        raw_digests = cast(list[object], digests_value)
        if any(
            type(item) is not str or not _bounded_ascii(item, 512)
            for item in raw_digests
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        digests = tuple(cast(str, item) for item in raw_digests)
    else:
        raise ReleaseArtifactError("IMAGE_INVALID")
    if labels_value is None:
        labels: Mapping[str, object] = {}
    elif type(labels_value) is dict:
        raw_labels = cast(dict[object, object], labels_value)
        if any(
            type(key) is not str
            or not _bounded_ascii(key, 4096)
            or type(value) is not str
            or not _bounded_ascii(value, 4096)
            for key, value in raw_labels.items()
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        labels = cast(Mapping[str, object], raw_labels)
    else:
        raise ReleaseArtifactError("IMAGE_INVALID")
    if len(tags) > 1000 or len(digests) > 1000 or len(labels) > 1000:
        raise ReleaseArtifactError("IMAGE_INVALID")
    return _ImageIdentity(
        image_id=image_id,
        os=os_name,
        architecture=architecture,
        variant=variant,
        repo_tags=tags,
        repo_digests=digests,
        labels=labels,
    )


def _bounded_ascii(value: object, maximum: int) -> bool:
    return (
        type(value) is str
        and 0 < len(value) <= maximum
        and value.isascii()
        and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    )


def _inspect_image(
    image_reference: str,
    *,
    binary: Path,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> _ImageIdentity:
    output = _docker_text(
        binary,
        ["image", "inspect", "--format", _IMAGE_FORMAT, image_reference],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    return _parse_image_identity(output)


def _safe_tag(name: str, run_token: str) -> str:
    return f"vulnweave-release:{name}-{run_token}"


def _list_image_tag_ids(
    image_tag: str,
    *,
    binary: Path,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> tuple[str, ...]:
    output = _docker_text(
        binary,
        [
            "image",
            "ls",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"reference={image_tag}",
        ],
        cwd=cwd,
        environment=environment,
        limits=limits,
    )
    rows = tuple(line for line in output.splitlines() if line)
    if len(rows) > 1 or any(not _IMAGE_ID.fullmatch(row) for row in rows):
        raise ReleaseArtifactError("DOCKER_FAILED")
    return rows


def _register_owned_tag(
    image_tag: str,
    *,
    image_id: str | None = None,
    binary: Path,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
    owned_tags: list[_OwnedTag],
) -> _OwnedTag:
    if _list_image_tag_ids(
        image_tag,
        binary=binary,
        cwd=cwd,
        environment=environment,
        limits=limits,
    ):
        raise ReleaseArtifactError("DOCKER_FAILED")
    owned = _OwnedTag(image_tag=image_tag, image_id=image_id)
    # Record before build/tag can have a side effect, even if its command times out.
    owned_tags.append(owned)
    return owned


def _read_build_image_id(iidfile: Path) -> str | None:
    try:
        iid_info = iidfile.lstat()
        if not stat.S_ISREG(iid_info.st_mode) or iid_info.st_size > 128:
            return None
        iid = iidfile.read_text(encoding="ascii").strip()
    except OSError, UnicodeDecodeError:
        return None
    return iid if _IMAGE_ID.fullmatch(iid) else None


def _build_source_image(
    spec: _ImageSpec,
    *,
    source_root: Path,
    image_tag: str,
    run_token: str,
    platform_name: str,
    preparation: dogfood_scanner.PreparedDogfoodScan,
    binary: Path,
    work_directory: Path,
    environment: Mapping[str, str],
    limits: _Limits,
    owned_tags: list[_OwnedTag],
) -> str:
    if spec.context is None or spec.dockerfile is None:
        raise ReleaseArtifactError("INVALID_CONFIGURATION")
    context = source_root / spec.context
    dockerfile = spec.dockerfile
    try:
        resolved_context = context.resolve(strict=True)
        if not resolved_context.is_relative_to(source_root.resolve(strict=True)):
            raise ReleaseArtifactError("SOURCE_INVALID")
        if not resolved_context.is_dir():
            raise ReleaseArtifactError("SOURCE_INVALID")
        dockerfile_path = resolved_context / dockerfile
        if not dockerfile_path.is_file() or dockerfile_path.is_symlink():
            raise ReleaseArtifactError("SOURCE_INVALID")
    except OSError, RuntimeError:
        raise ReleaseArtifactError("SOURCE_INVALID") from None
    iidfile = work_directory / f"{spec.name}-{run_token}.iid"
    owned = _register_owned_tag(
        image_tag,
        binary=binary,
        cwd=resolved_context,
        environment=environment,
        limits=limits,
        owned_tags=owned_tags,
    )
    try:
        _docker_output(
            binary,
            [
                "build",
                "--pull=false",
                "--platform",
                platform_name,
                "--file",
                dockerfile,
                "--iidfile",
                iidfile,
                "--label",
                f"io.vulnweave.source-revision={preparation.source_revision}",
                "--label",
                f"io.vulnweave.source-tree={preparation.source_tree}",
                "--label",
                f"io.vulnweave.source-archive-sha256={preparation.source_archive_sha256}",
                "--tag",
                image_tag,
                ".",
            ],
            cwd=resolved_context,
            environment=environment,
            limits=limits,
        )
    except ReleaseArtifactError:
        owned.image_id = _read_build_image_id(iidfile)
        raise
    iid = _read_build_image_id(iidfile)
    if iid is None:
        raise ReleaseArtifactError("IMAGE_INVALID")
    owned.image_id = iid
    return iid


def _read_member(
    tar: tarfile.TarFile, member: tarfile.TarInfo, *, maximum: int
) -> bytes:
    if not member.isfile() or member.size < 0 or member.size > maximum:
        raise ReleaseArtifactError("IMAGE_INVALID")
    stream = tar.extractfile(member)
    if stream is None:
        raise ReleaseArtifactError("IMAGE_INVALID")
    try:
        payload = stream.read(maximum + 1)
    except OSError:
        raise ReleaseArtifactError("IMAGE_INVALID") from None
    if len(payload) != member.size or len(payload) > maximum:
        raise ReleaseArtifactError("IMAGE_INVALID")
    return payload


def _safe_tar_name(name: str) -> bool:
    if (
        not _SAFE_TAR_PATH.fullmatch(name)
        or name.startswith("/")
        or "\\" in name
        or any(part in {"", ".", ".."} for part in PurePosixPath(name).parts)
    ):
        return False
    return True


def _validate_layer_source_descriptor(value: object, limits: _Limits) -> None:
    if type(value) is not dict:
        raise ReleaseArtifactError("IMAGE_INVALID")
    descriptor = cast(dict[str, object], value)
    required = {"mediaType", "digest", "size"}
    allowed = required | {"urls", "annotations", "platform"}
    if not required <= descriptor.keys() or not descriptor.keys() <= allowed:
        raise ReleaseArtifactError("IMAGE_INVALID")
    media_type = descriptor["mediaType"]
    digest = descriptor["digest"]
    size = descriptor["size"]
    if (
        not _bounded_ascii(media_type, 256)
        or "/" not in cast(str, media_type)
        or any(char.isspace() for char in cast(str, media_type))
        or type(digest) is not str
        or not _IMAGE_ID.fullmatch(digest)
        or type(size) is not int
        or not 0 < size <= limits.maximum_image_archive_bytes
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")

    if "urls" in descriptor:
        urls = descriptor["urls"]
        if (
            type(urls) is not list
            or len(urls) > 16
            or any(not _bounded_ascii(url, 4096) for url in cast(list[object], urls))
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
    if "annotations" in descriptor:
        annotations = descriptor["annotations"]
        if type(annotations) is not dict or len(annotations) > 1000:
            raise ReleaseArtifactError("IMAGE_INVALID")
        annotation_map = cast(dict[object, object], annotations)
        if any(
            not _bounded_ascii(key, 4096) or not _bounded_ascii(item, 4096)
            for key, item in annotation_map.items()
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
    if "platform" in descriptor:
        platform_value = descriptor["platform"]
        if type(platform_value) is not dict:
            raise ReleaseArtifactError("IMAGE_INVALID")
        platform_fields = cast(dict[object, object], platform_value)
        allowed_platform_fields = {
            "architecture",
            "os",
            "os.version",
            "os.features",
            "variant",
            "features",
        }
        if (
            not {"architecture", "os"} <= platform_fields.keys()
            or not platform_fields.keys() <= allowed_platform_fields
            or not _bounded_ascii(platform_fields["architecture"], 256)
            or not _bounded_ascii(platform_fields["os"], 256)
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        for field in ("os.version", "variant"):
            if field in platform_fields and not _bounded_ascii(
                platform_fields[field], 256
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
        for field in ("os.features", "features"):
            if field not in platform_fields:
                continue
            features = platform_fields[field]
            if (
                type(features) is not list
                or len(features) > 1000
                or any(
                    not _bounded_ascii(feature, 256)
                    for feature in cast(list[object], features)
                )
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")


def _validate_optional_manifest_fields(
    manifest: dict[str, object], *, diff_ids: Sequence[str], limits: _Limits
) -> None:
    if "Parent" in manifest:
        parent = manifest["Parent"]
        if type(parent) is not str or not _IMAGE_ID.fullmatch(parent):
            raise ReleaseArtifactError("IMAGE_INVALID")
    if "LayerSources" not in manifest:
        return
    raw_sources = manifest["LayerSources"]
    if type(raw_sources) is not dict or len(raw_sources) > limits.maximum_tar_members:
        raise ReleaseArtifactError("IMAGE_INVALID")
    sources = cast(dict[object, object], raw_sources)
    expected_diff_ids = set(diff_ids)
    if not sources:
        raise ReleaseArtifactError("IMAGE_INVALID")
    for diff_id, descriptor in sources.items():
        if (
            type(diff_id) is not str
            or not _IMAGE_ID.fullmatch(diff_id)
            or diff_id not in expected_diff_ids
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        _validate_layer_source_descriptor(descriptor, limits)


def _descriptor_blob_name(
    value: object, limits: _Limits
) -> tuple[str, dict[str, object]]:
    _validate_layer_source_descriptor(value, limits)
    descriptor = cast(dict[str, object], value)
    digest = cast(str, descriptor["digest"])
    return f"blobs/sha256/{digest.removeprefix('sha256:')}", descriptor


def _read_descriptor_blob(
    archive: tarfile.TarFile,
    by_name: Mapping[str, tarfile.TarInfo],
    value: object,
    *,
    maximum: int,
    limits: _Limits,
) -> tuple[str, dict[str, object], bytes]:
    name, descriptor = _descriptor_blob_name(value, limits)
    member = by_name.get(name)
    descriptor_size = descriptor["size"]
    if (
        member is None
        or not member.isfile()
        or type(descriptor_size) is not int
        or member.size != descriptor_size
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")
    payload = _read_member(archive, member, maximum=maximum)
    if hashlib.sha256(payload).hexdigest() != cast(str, descriptor["digest"])[7:]:
        raise ReleaseArtifactError("IMAGE_INVALID")
    return name, descriptor, payload


def _oci_platform_hint(
    descriptor: Mapping[str, object],
) -> tuple[str, str, str] | None:
    raw_platform = descriptor.get("platform")
    if raw_platform is None:
        return None
    platform_value = cast(dict[str, object], raw_platform)
    return (
        cast(str, platform_value["os"]),
        cast(str, platform_value["architecture"]),
        cast(str, platform_value.get("variant", "")),
    )


def _oci_platforms_compatible(
    left: tuple[str, str, str], right: tuple[str, str, str]
) -> bool:
    return left[:2] == right[:2] and (
        not left[2] or not right[2] or left[2] == right[2]
    )


def _merge_oci_platform_hints(
    inherited: tuple[str, str, str] | None,
    own: tuple[str, str, str] | None,
) -> tuple[str, str, str] | None:
    if inherited is None:
        return own
    if own is None:
        return inherited
    if not _oci_platforms_compatible(inherited, own):
        raise ReleaseArtifactError("IMAGE_INVALID")
    return (own[0], own[1], own[2] or inherited[2])


def _oci_config_platform(config_bytes: bytes) -> tuple[str, str, str]:
    config = _object(_strict_json(config_bytes))
    os_name = config.get("os")
    architecture = config.get("architecture")
    variant = config.get("variant", "")
    if (
        not _bounded_ascii(os_name, 256)
        or not _bounded_ascii(architecture, 256)
        or type(variant) is not str
        or (variant and not _bounded_ascii(variant, 256))
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")
    return (cast(str, os_name), cast(str, architecture), variant)


def _verify_descriptor_blob_stream(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    descriptor: Mapping[str, object],
    *,
    maximum: int,
) -> None:
    expected_size = descriptor.get("size")
    expected_digest = descriptor.get("digest")
    if (
        type(expected_size) is not int
        or member.size != expected_size
        or type(expected_digest) is not str
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")
    stream = archive.extractfile(member)
    if stream is None:
        raise ReleaseArtifactError("IMAGE_INVALID")
    layer_hash = hashlib.sha256()
    size = 0
    with stream:
        while chunk := stream.read(64 * 1024):
            size += len(chunk)
            if size > maximum or size > expected_size:
                raise ReleaseArtifactError("IMAGE_INVALID")
            layer_hash.update(chunk)
    if size != expected_size or f"sha256:{layer_hash.hexdigest()}" != expected_digest:
        raise ReleaseArtifactError("IMAGE_INVALID")


def _validate_oci_archive_layers(
    archive: tarfile.TarFile,
    *,
    by_name: Mapping[str, tarfile.TarInfo],
    config_name: str,
    layers: Sequence[str],
    config_bytes: bytes,
    target_platform: tuple[str, str, str],
    limits: _Limits,
) -> tuple[dict[str, object], ...] | None:
    index_member = by_name.get("index.json")
    layout_member = by_name.get("oci-layout")
    if index_member is None and layout_member is None:
        return None
    if index_member is None or layout_member is None:
        raise ReleaseArtifactError("IMAGE_INVALID")
    layout = _object(_strict_json(_read_member(archive, layout_member, maximum=1024)))
    if layout != {"imageLayoutVersion": "1.0.0"}:
        raise ReleaseArtifactError("IMAGE_INVALID")
    root_index_bytes = _read_member(
        archive, index_member, maximum=limits.maximum_config_bytes
    )
    index = _object(_strict_json(root_index_bytes))
    root_descriptors = index.get("manifests")
    if (
        index.get("schemaVersion") != 2
        or index.get("mediaType") != "application/vnd.oci.image.index.v1+json"
        or type(root_descriptors) is not list
        or not root_descriptors
        or len(root_descriptors) > _OCI_MAX_DESCRIPTOR_COUNT
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")

    maximum_metadata_bytes = min(limits.maximum_config_bytes, _OCI_MAX_METADATA_BYTES)
    metadata_bytes = len(root_index_bytes)
    if metadata_bytes > maximum_metadata_bytes:
        raise ReleaseArtifactError("IMAGE_INVALID")
    descriptor_count = len(root_descriptors)
    matching_manifests: dict[str, tuple[dict[str, object], ...]] = {}
    pending: list[tuple[object, int, frozenset[str], tuple[str, str, str] | None]] = [
        (item, 0, frozenset(), None) for item in root_descriptors
    ]

    def read_control_blob(
        value: object,
    ) -> tuple[str, dict[str, object], bytes]:
        nonlocal metadata_bytes
        remaining = maximum_metadata_bytes - metadata_bytes
        if remaining <= 0:
            raise ReleaseArtifactError("IMAGE_INVALID")
        name, descriptor, payload = _read_descriptor_blob(
            archive,
            by_name,
            value,
            maximum=remaining,
            limits=limits,
        )
        metadata_bytes += len(payload)
        if metadata_bytes > maximum_metadata_bytes:
            raise ReleaseArtifactError("IMAGE_INVALID")
        return name, descriptor, payload

    while pending:
        raw_descriptor, index_depth, ancestors, inherited_platform = pending.pop()
        _validate_layer_source_descriptor(raw_descriptor, limits)
        descriptor = cast(dict[str, object], raw_descriptor)
        media_type = cast(str, descriptor["mediaType"])
        digest = cast(str, descriptor["digest"])
        own_platform = _oci_platform_hint(descriptor)
        platform_hint = _merge_oci_platform_hints(inherited_platform, own_platform)

        if media_type in _OCI_INDEX_MEDIA_TYPES:
            next_depth = index_depth + 1
            if next_depth > _OCI_MAX_INDEX_DEPTH or digest in ancestors:
                raise ReleaseArtifactError("IMAGE_INVALID")
            blob_name = f"blobs/sha256/{digest.removeprefix('sha256:')}"
            index_blob = by_name.get(blob_name)
            if index_blob is None:
                if platform_hint is not None and not _oci_platforms_compatible(
                    platform_hint, target_platform
                ):
                    continue
                raise ReleaseArtifactError("IMAGE_INVALID")
            _, index_descriptor, index_bytes = read_control_blob(descriptor)
            if index_descriptor["mediaType"] != media_type:
                raise ReleaseArtifactError("IMAGE_INVALID")
            nested_index = _object(_strict_json(index_bytes))
            children = nested_index.get("manifests")
            if (
                nested_index.get("schemaVersion") != 2
                or nested_index.get("mediaType") != media_type
                or type(children) is not list
                or len(children) > _OCI_MAX_DESCRIPTOR_COUNT
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            if descriptor_count + len(children) > _OCI_MAX_DESCRIPTOR_COUNT:
                raise ReleaseArtifactError("IMAGE_INVALID")
            descriptor_count += len(children)
            next_ancestors = ancestors | {digest}
            pending.extend(
                (child, next_depth, next_ancestors, platform_hint) for child in children
            )
            continue

        if media_type not in _OCI_MANIFEST_MEDIA_TYPES:
            raise ReleaseArtifactError("IMAGE_INVALID")
        blob_name = f"blobs/sha256/{digest.removeprefix('sha256:')}"
        manifest_blob = by_name.get(blob_name)
        if manifest_blob is None:
            if platform_hint is not None and not _oci_platforms_compatible(
                platform_hint, target_platform
            ):
                continue
            raise ReleaseArtifactError("IMAGE_INVALID")
        manifest_name, manifest_descriptor, manifest_bytes = read_control_blob(
            descriptor
        )
        if manifest_descriptor["mediaType"] != media_type:
            raise ReleaseArtifactError("IMAGE_INVALID")
        manifest = _object(_strict_json(manifest_bytes))
        raw_config = manifest.get("config")
        raw_layers = manifest.get("layers")
        if (
            manifest.get("schemaVersion") != 2
            or manifest.get("mediaType") != media_type
            or type(raw_layers) is not list
            or len(raw_layers) > limits.maximum_tar_members
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        config_blob_name, config_descriptor = _descriptor_blob_name(raw_config, limits)
        if config_descriptor.get("mediaType") not in _OCI_CONFIG_MEDIA_TYPES:
            raise ReleaseArtifactError("IMAGE_INVALID")
        config_blob = by_name.get(config_blob_name)
        if config_blob is None:
            if platform_hint is not None and not _oci_platforms_compatible(
                platform_hint, target_platform
            ):
                continue
            raise ReleaseArtifactError("IMAGE_INVALID")
        _, _, archive_config = read_control_blob(raw_config)
        actual_platform = _oci_config_platform(archive_config)
        if platform_hint is not None and not _oci_platforms_compatible(
            platform_hint, actual_platform
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        layer_descriptors: list[dict[str, object]] = []
        layer_names: list[str] = []
        for raw_layer in raw_layers:
            layer_name, layer_descriptor = _descriptor_blob_name(raw_layer, limits)
            layer_names.append(layer_name)
            layer_descriptors.append(layer_descriptor)

        config_matches = (
            config_blob_name == config_name and archive_config == config_bytes
        )
        if config_matches:
            if tuple(layer_names) != tuple(layers):
                raise ReleaseArtifactError("IMAGE_INVALID")
            if not _oci_platforms_compatible(actual_platform, target_platform):
                raise ReleaseArtifactError("IMAGE_INVALID")
            matching_manifests.setdefault(manifest_name, tuple(layer_descriptors))
        elif _oci_platforms_compatible(actual_platform, target_platform):
            # A same-platform descriptor cannot silently substitute a different
            # config for the target Docker manifest.
            raise ReleaseArtifactError("IMAGE_INVALID")

    if len(matching_manifests) != 1:
        raise ReleaseArtifactError("IMAGE_INVALID")
    return next(iter(matching_manifests.values()))


def _hash_layer_diff_id(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    expected_diff_id: str,
    media_type: str | None,
    aggregate_expanded: int,
    limits: _Limits,
) -> int:
    stream = archive.extractfile(member)
    if stream is None:
        raise ReleaseArtifactError("IMAGE_INVALID")
    layer_hash = hashlib.sha256()
    layer_size = 0
    decompressor: gzip.GzipFile | None = None
    try:
        if media_type in {
            "application/vnd.oci.image.layer.v1.tar+gzip",
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
        }:
            decompressor = gzip.GzipFile(fileobj=stream, mode="rb")
            content_stream: object = decompressor
        elif media_type in {
            None,
            "application/vnd.oci.image.layer.v1.tar",
            "application/vnd.docker.image.rootfs.diff.tar",
        }:
            content_stream = stream
        else:
            raise ReleaseArtifactError("IMAGE_INVALID")
        with stream:
            try:
                while chunk := cast(Any, content_stream).read(64 * 1024):
                    layer_size += len(chunk)
                    if (
                        layer_size > limits.maximum_image_archive_bytes
                        or aggregate_expanded + layer_size
                        > limits.maximum_image_archive_bytes
                    ):
                        raise ReleaseArtifactError("IMAGE_INVALID")
                    layer_hash.update(chunk)
            finally:
                if decompressor is not None:
                    decompressor.close()
    except ReleaseArtifactError:
        raise
    except EOFError, OSError, zlib.error:
        raise ReleaseArtifactError("IMAGE_INVALID") from None
    if f"sha256:{layer_hash.hexdigest()}" != expected_diff_id:
        raise ReleaseArtifactError("IMAGE_INVALID")
    return layer_size


def _validate_image_archive(
    path: Path,
    *,
    identity: _ImageIdentity,
    image_tag: str,
    expected_platform: str,
    spec: _ImageSpec,
    preparation: dogfood_scanner.PreparedDogfoodScan,
    limits: _Limits,
) -> _ArchiveEvidence:
    digest, size = _regular_sha256(
        path,
        maximum_bytes=limits.maximum_image_archive_bytes,
        code="IMAGE_INVALID",
    )
    try:
        with tarfile.open(path, mode="r:") as archive:
            members = archive.getmembers()
            if not members or len(members) > limits.maximum_tar_members:
                raise ReleaseArtifactError("IMAGE_INVALID")
            by_name: dict[str, tarfile.TarInfo] = {}
            total_expanded = 0
            for member in members:
                name = member.name.rstrip("/") if member.isdir() else member.name
                if not _safe_tar_name(name) or name in by_name:
                    raise ReleaseArtifactError("IMAGE_INVALID")
                if not (member.isdir() or member.isfile()):
                    raise ReleaseArtifactError("IMAGE_INVALID")
                total_expanded += member.size
                if total_expanded > limits.maximum_image_archive_bytes:
                    raise ReleaseArtifactError("IMAGE_INVALID")
                by_name[name] = member
            manifest_member = by_name.get("manifest.json")
            if manifest_member is None:
                raise ReleaseArtifactError("IMAGE_INVALID")
            manifest_raw = _read_member(
                archive,
                manifest_member,
                maximum=min(limits.maximum_config_bytes, 8 * 1024**2),
            )
            manifest_value = _strict_json(manifest_raw)
            if type(manifest_value) is not list or len(manifest_value) != 1:
                raise ReleaseArtifactError("IMAGE_INVALID")
            manifest_raw_item = manifest_value[0]
            if type(manifest_raw_item) is not dict:
                raise ReleaseArtifactError("IMAGE_INVALID")
            manifest = cast(dict[str, object], manifest_raw_item)
            required_manifest_fields = {"Config", "RepoTags", "Layers"}
            allowed_manifest_fields = required_manifest_fields | {
                "Parent",
                "LayerSources",
            }
            if (
                not required_manifest_fields <= manifest.keys()
                or not manifest.keys() <= allowed_manifest_fields
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            config_name = _text(manifest["Config"])
            tags = manifest["RepoTags"]
            layers = manifest["Layers"]
            if (
                not _safe_tar_name(config_name)
                or type(tags) is not list
                or not tags
                or len(tags) > 1000
                or any(not _bounded_ascii(tag, 512) for tag in tags)
                or len(set(tags)) != len(tags)
                or image_tag not in tags
                or type(layers) is not list
                or len(layers) > limits.maximum_tar_members
                or any(
                    type(layer) is not str or not _safe_tar_name(layer)
                    for layer in layers
                )
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            if any(
                layer not in by_name or not by_name[layer].isfile() for layer in layers
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            config_member = by_name.get(config_name)
            if config_member is None:
                raise ReleaseArtifactError("IMAGE_INVALID")
            config_raw = _read_member(
                archive, config_member, maximum=limits.maximum_config_bytes
            )
            config_value = _object(_strict_json(config_raw))
            config_sha = hashlib.sha256(config_raw).hexdigest()
            if f"sha256:{config_sha}" != identity.image_id:
                raise ReleaseArtifactError("IMAGE_INVALID")
            architecture = _text(config_value.get("architecture"))
            os_name = _text(config_value.get("os"))
            variant_value = config_value.get("variant", "")
            if type(variant_value) is not str:
                raise ReleaseArtifactError("IMAGE_INVALID")
            actual_platform = f"{os_name}/{architecture}"
            if variant_value:
                actual_platform += f"/{variant_value}"
            if (
                actual_platform != identity.platform
                or f"{os_name}/{architecture}" != expected_platform
                or os_name != "linux"
                or architecture != identity.architecture
                or variant_value != identity.variant
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            rootfs_value = config_value.get("rootfs")
            if type(rootfs_value) is not dict:
                raise ReleaseArtifactError("IMAGE_INVALID")
            rootfs = cast(dict[str, object], rootfs_value)
            raw_diff_ids = rootfs.get("diff_ids")
            if (
                rootfs.get("type") != "layers"
                or type(raw_diff_ids) is not list
                or len(raw_diff_ids) != len(layers)
                or len(raw_diff_ids) > limits.maximum_tar_members
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            diff_ids = cast(list[object], raw_diff_ids)
            layer_descriptors = _validate_oci_archive_layers(
                archive,
                by_name=by_name,
                config_name=config_name,
                layers=cast(list[str], layers),
                config_bytes=config_raw,
                target_platform=(os_name, architecture, variant_value),
                limits=limits,
            )
            aggregate_expanded = 0
            paired_layers = zip(layers, diff_ids, strict=True)
            if layer_descriptors is None:
                layer_inputs: Sequence[
                    tuple[object, object, Mapping[str, object] | None]
                ] = tuple(
                    (layer_name, diff_id, None) for layer_name, diff_id in paired_layers
                )
            else:
                layer_inputs = tuple(
                    (layer_name, diff_id, descriptor)
                    for (layer_name, diff_id), descriptor in zip(
                        paired_layers, layer_descriptors, strict=True
                    )
                )
            for layer_name, diff_id, descriptor in layer_inputs:
                if type(diff_id) is not str or not _IMAGE_ID.fullmatch(diff_id):
                    raise ReleaseArtifactError("IMAGE_INVALID")
                layer_member = by_name.get(cast(str, layer_name))
                if layer_member is None or not layer_member.isfile():
                    raise ReleaseArtifactError("IMAGE_INVALID")
                media_type: str | None = None
                if descriptor is not None:
                    _verify_descriptor_blob_stream(
                        archive,
                        layer_member,
                        descriptor,
                        maximum=limits.maximum_image_archive_bytes,
                    )
                    media_type_value = descriptor.get("mediaType")
                    if type(media_type_value) is not str:
                        raise ReleaseArtifactError("IMAGE_INVALID")
                    media_type = media_type_value
                aggregate_expanded += _hash_layer_diff_id(
                    archive,
                    layer_member,
                    expected_diff_id=cast(str, diff_id),
                    media_type=media_type,
                    aggregate_expanded=aggregate_expanded,
                    limits=limits,
                )
            normalized_diff_ids = tuple(cast(str, item) for item in diff_ids)
            _validate_optional_manifest_fields(
                manifest, diff_ids=normalized_diff_ids, limits=limits
            )
            if spec.kind == "source-built":
                config_object = _object(config_value.get("config"))
                labels_raw = config_object.get("Labels")
                labels = {} if labels_raw is None else _object(labels_raw)
                expected_labels = {
                    "io.vulnweave.source-revision": preparation.source_revision,
                    "io.vulnweave.source-tree": preparation.source_tree,
                    "io.vulnweave.source-archive-sha256": (
                        preparation.source_archive_sha256
                    ),
                }
                for label, expected in expected_labels.items():
                    if (
                        labels.get(label) != expected
                        or identity.labels.get(label) != expected
                    ):
                        raise ReleaseArtifactError("IMAGE_INVALID")
                if spec.name == "minio" and (
                    labels.get("org.opencontainers.image.revision")
                    != spec.preserved_upstream_revision
                    or labels.get("io.vulnweave.minio.source-archive-sha256")
                    != spec.preserved_upstream_archive_sha256
                    or identity.labels.get("org.opencontainers.image.revision")
                    != spec.preserved_upstream_revision
                ):
                    raise ReleaseArtifactError("IMAGE_INVALID")
            else:
                config_object = _object(config_value.get("config"))
                config_labels_raw = config_object.get("Labels")
                config_labels = (
                    {} if config_labels_raw is None else _object(config_labels_raw)
                )
                if any(
                    identity.labels.get(key) != value
                    for key, value in config_labels.items()
                ):
                    raise ReleaseArtifactError("IMAGE_INVALID")
            return _ArchiveEvidence(
                sha256=digest,
                size_bytes=size,
                config_sha256=config_sha,
                component_count=0,
                image_id=identity.image_id,
                repo_tags=tuple(cast(list[str], tags)),
                manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
                archive_path=path,
                _validation_seal=_ARCHIVE_VALIDATION_SEAL,
            )
    except ReleaseArtifactError:
        raise
    except OSError, tarfile.TarError, ValueError, RecursionError:
        raise ReleaseArtifactError("IMAGE_INVALID") from None


def _read_regular_bytes(path: Path, *, maximum: int, code: str) -> bytes:
    if maximum <= 0:
        raise ReleaseArtifactError(code)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_size <= 0
                or before.st_size > maximum
            ):
                raise ReleaseArtifactError(code)
            payload = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        if (
            len(payload) != before.st_size
            or len(payload) > maximum
            or before.st_size != after.st_size
            or before.st_ino != after.st_ino
        ):
            raise ReleaseArtifactError(code)
    except ReleaseArtifactError:
        raise
    except OSError:
        raise ReleaseArtifactError(code) from None
    if not payload or len(payload) > maximum:
        raise ReleaseArtifactError(code)
    if os.name != "nt":
        try:
            path.chmod(0o600)
        except OSError:
            raise ReleaseArtifactError(code) from None
    return payload


def _report_count(value: object, *, maximum: int) -> int:
    if value is None:
        return 0
    if type(value) is not list or len(value) > maximum:
        raise ReleaseArtifactError("REPORT_INVALID")
    if any(type(item) is not dict for item in value):
        raise ReleaseArtifactError("REPORT_INVALID")
    return len(value)


class _ArchiveReadView:
    """Read/seek-only view bounded to the exact opened archive and control cap."""

    def __init__(self, stream: BinaryIO, size: int, maximum_read: int) -> None:
        self.stream, self.size, self.maximum_read = stream, size, maximum_read

    def tell(self) -> int:
        return self.stream.tell()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        origin = (
            0
            if whence == os.SEEK_SET
            else self.tell()
            if whence == os.SEEK_CUR
            else self.size
        )
        target = origin + offset
        if (
            whence not in {os.SEEK_SET, os.SEEK_CUR, os.SEEK_END}
            or not 0 <= target <= self.size
        ):
            raise ReleaseArtifactError("IMAGE_INVALID")
        return self.stream.seek(target)

    def read(self, size: int = -1) -> bytes:
        if not 0 <= size <= self.maximum_read:
            raise ReleaseArtifactError("IMAGE_INVALID")
        return self.stream.read(min(size, self.size - self.tell()))


def _validate_archive_report_binding(
    evidence: _ArchiveEvidence, *, image_id: str, image_tag: str, limits: _Limits
) -> None:
    """Recheck a validator-issued cache result, never external provenance."""

    def identity(info: os.stat_result) -> tuple[int, ...]:
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mode,
            info.st_nlink,
            info.st_mtime_ns,
            info.st_ctime_ns if os.name == "posix" else 0,
        )

    def hash_stream(stream: BinaryIO, size: int) -> str:
        stream.seek(0)
        digest = hashlib.sha256()
        total = 0
        while chunk := stream.read(min(65536, size - total + 1)):
            total += len(chunk)
            if total > size:
                raise ReleaseArtifactError("IMAGE_INVALID")
            digest.update(chunk)
        if total != size:
            raise ReleaseArtifactError("IMAGE_INVALID")
        return digest.hexdigest()

    try:
        if (
            type(evidence) is not _ArchiveEvidence
            or evidence._validation_seal is not _ARCHIVE_VALIDATION_SEAL
            or evidence.image_id != image_id
            or "sha256:" + evidence.config_sha256 != image_id
            or type(evidence.repo_tags) is not tuple
            or not evidence.repo_tags
            or any(not _bounded_ascii(tag, 512) for tag in evidence.repo_tags)
            or len(set(evidence.repo_tags)) != len(evidence.repo_tags)
            or image_tag not in evidence.repo_tags
            or not _SHA256.fullmatch(evidence.manifest_sha256)
        ):
            raise ReleaseArtifactError("REPORT_INVALID")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(evidence.archive_path, flags)
        with os.fdopen(fd, "rb") as source:
            before = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or not 0 < before.st_size <= limits.maximum_image_archive_bytes
                or before.st_size != evidence.size_bytes
                or identity(before) != identity(evidence.archive_path.lstat())
                or hash_stream(source, before.st_size) != evidence.sha256
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            source.seek(0)
            view = _ArchiveReadView(source, before.st_size, limits.maximum_config_bytes)
            with tarfile.open(fileobj=cast(BinaryIO, view), mode="r:") as archive:
                members: dict[str, tarfile.TarInfo] = {}
                expanded = 0
                for member in archive:
                    name = member.name.rstrip("/") if member.isdir() else member.name
                    expanded += member.size
                    if (
                        len(members) >= limits.maximum_tar_members
                        or name in members
                        or not _safe_tar_name(name)
                        or not (member.isdir() or member.isfile())
                        or member.size < 0
                        or expanded > limits.maximum_image_archive_bytes
                    ):
                        raise ReleaseArtifactError("IMAGE_INVALID")
                    members[name] = member
                raw = _read_member(
                    archive,
                    members["manifest.json"],
                    maximum=min(limits.maximum_config_bytes, 8 * 1024**2),
                )
                parsed = _strict_json(raw)
                if (
                    hashlib.sha256(raw).hexdigest() != evidence.manifest_sha256
                    or type(parsed) is not list
                    or len(parsed) != 1
                    or type(parsed[0]) is not dict
                ):
                    raise ReleaseArtifactError("REPORT_INVALID")
                manifest = parsed[0]
                if (
                    type(manifest.get("RepoTags")) is not list
                    or tuple(manifest["RepoTags"]) != evidence.repo_tags
                ):
                    raise ReleaseArtifactError("REPORT_INVALID")
                config_name = manifest.get("Config")
                if type(config_name) is not str or not _safe_tar_name(config_name):
                    raise ReleaseArtifactError("REPORT_INVALID")
                config = _read_member(
                    archive, members[config_name], maximum=limits.maximum_config_bytes
                )
                if hashlib.sha256(config).hexdigest() != evidence.config_sha256:
                    raise ReleaseArtifactError("REPORT_INVALID")
            if (
                hash_stream(source, before.st_size) != evidence.sha256
                or identity(before) != identity(os.fstat(source.fileno()))
                or identity(before) != identity(evidence.archive_path.lstat())
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
    except ReleaseArtifactError:
        raise
    except OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError:
        raise ReleaseArtifactError("REPORT_INVALID") from None


def _validate_report_tags(
    metadata: Mapping[str, object],
    *,
    image_id: str,
    image_tag: str,
    limits: _Limits,
    archive_evidence: _ArchiveEvidence | None = None,
) -> None:
    if archive_evidence is not None:
        _validate_archive_report_binding(
            archive_evidence, image_id=image_id, image_tag=image_tag, limits=limits
        )
    if "RepoTags" not in metadata:
        if archive_evidence is None:
            raise ReleaseArtifactError("REPORT_INVALID")
        return
    tags = metadata["RepoTags"]
    if (
        type(tags) is not list
        or not tags
        or len(tags) > 1000
        or any(not _bounded_ascii(tag, 512) for tag in tags)
        or len(set(tags)) != len(tags)
        or image_tag not in tags
        or (
            archive_evidence is not None
            and not set(tags) <= set(archive_evidence.repo_tags)
        )
    ):
        raise ReleaseArtifactError("REPORT_INVALID")


def _parse_image_report(
    path: Path,
    *,
    image_id: str,
    image_tag: str,
    limits: _Limits,
    archive_evidence: _ArchiveEvidence | None = None,
) -> tuple[str, int, dict[str, int]]:
    payload = _read_regular_bytes(
        path, maximum=limits.maximum_report_bytes, code="REPORT_INVALID"
    )
    return _parse_image_report_bytes(
        payload,
        image_id=image_id,
        image_tag=image_tag,
        limits=limits,
        archive_evidence=archive_evidence,
    )


def _parse_image_report_bytes(
    payload: bytes,
    *,
    image_id: str,
    image_tag: str,
    limits: _Limits,
    archive_evidence: _ArchiveEvidence | None = None,
) -> tuple[str, int, dict[str, int]]:
    if (
        type(payload) is not bytes
        or not 0 < len(payload) <= limits.maximum_report_bytes
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    value = _object(_strict_json(payload))
    metadata = _object(value.get("Metadata"))
    results = value.get("Results")
    if (
        type(value.get("SchemaVersion")) is not int
        or value["SchemaVersion"] != 2
        or value.get("ArtifactType") != "container_image"
        or metadata.get("ImageID") != image_id
        or type(results) is not list
        or len(results) > limits.maximum_report_items
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    _validate_report_tags(
        metadata,
        image_id=image_id,
        image_tag=image_tag,
        limits=limits,
        archive_evidence=archive_evidence,
    )
    counts = {
        "vulnerability": 0,
        "misconfiguration": 0,
        "secret": 0,
        "license": 0,
    }
    mapping = {
        "Vulnerabilities": "vulnerability",
        "Misconfigurations": "misconfiguration",
        "Secrets": "secret",
        "Licenses": "license",
    }
    for raw_result in results:
        report_result = _object(raw_result)
        for source_key, target_key in mapping.items():
            count = _report_count(
                report_result.get(source_key), maximum=limits.maximum_report_items
            )
            counts[target_key] += count
            if counts[target_key] > limits.maximum_report_items:
                raise ReleaseArtifactError("REPORT_INVALID")
    return hashlib.sha256(payload).hexdigest(), len(payload), counts


def _parse_cyclonedx(
    path: Path,
    *,
    image_id: str,
    image_tag: str,
    limits: _Limits,
    archive_evidence: _ArchiveEvidence | None = None,
) -> tuple[str, int, int]:
    payload = _read_regular_bytes(
        path, maximum=limits.maximum_report_bytes, code="REPORT_INVALID"
    )
    return _parse_cyclonedx_bytes(
        payload,
        image_id=image_id,
        image_tag=image_tag,
        limits=limits,
        archive_evidence=archive_evidence,
    )


def _parse_cyclonedx_bytes(
    payload: bytes,
    *,
    image_id: str,
    image_tag: str,
    limits: _Limits,
    archive_evidence: _ArchiveEvidence | None = None,
) -> tuple[str, int, int]:
    if (
        type(payload) is not bytes
        or not 0 < len(payload) <= limits.maximum_report_bytes
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    value = _object(_strict_json(payload))
    metadata = _object(value.get("metadata"))
    component = _object(metadata.get("component"))
    properties = component.get("properties")
    components = value.get("components")
    serial_number = value.get("serialNumber")
    version_value = value.get("version")
    if (
        value.get("bomFormat") != "CycloneDX"
        or value.get("specVersion") != _CYCLONEDX_SPEC_VERSION
        or not _bounded_ascii(serial_number, 64)
        or not re.fullmatch(
            r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            cast(str, serial_number),
        )
        or type(version_value) is not int
        or version_value < 1
        or component.get("type") != "container"
        or not _bounded_ascii(component.get("name"), 4096)
        or (
            "bom-ref" in component
            and not _bounded_ascii(component.get("bom-ref"), 4096)
        )
        or type(properties) is not list
        or len(properties) > limits.maximum_report_items
        or type(components) is not list
        or len(components) > limits.maximum_report_items
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    image_ids: list[str] = []
    repo_tags: list[str] = []
    for raw_property in properties:
        if type(raw_property) is not dict:
            raise ReleaseArtifactError("REPORT_INVALID")
        item = cast(dict[str, object], raw_property)
        name = item.get("name")
        property_value = item.get("value")
        if not _bounded_ascii(name, 256) or not _bounded_ascii(property_value, 4096):
            raise ReleaseArtifactError("REPORT_INVALID")
        if name == "aquasecurity:trivy:ImageID":
            image_ids.append(cast(str, property_value))
        elif name == "aquasecurity:trivy:RepoTag":
            repo_tags.append(cast(str, property_value))
            if len(repo_tags) > 1000:
                raise ReleaseArtifactError("REPORT_INVALID")
    if (
        image_ids != [image_id]
        or (repo_tags and image_tag not in repo_tags)
        or len(set(repo_tags)) != len(repo_tags)
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    if archive_evidence is not None:
        _validate_archive_report_binding(
            archive_evidence, image_id=image_id, image_tag=image_tag, limits=limits
        )
    if not repo_tags and archive_evidence is None:
        raise ReleaseArtifactError("REPORT_INVALID")
    if archive_evidence is not None and not set(repo_tags) <= set(
        archive_evidence.repo_tags
    ):
        raise ReleaseArtifactError("REPORT_INVALID")
    for raw_component in components:
        child = _object(raw_component)
        if (
            child.get("type") not in _CYCLONEDX_COMPONENT_TYPES
            or not _bounded_ascii(child.get("name"), 4096)
            or ("bom-ref" in child and not _bounded_ascii(child.get("bom-ref"), 4096))
        ):
            raise ReleaseArtifactError("REPORT_INVALID")
    return hashlib.sha256(payload).hexdigest(), len(payload), len(components)


def _build_scan_command(
    preparation: dogfood_scanner.PreparedDogfoodScan,
    *,
    archive: Path,
    report: Path,
    format_name: Literal["json", "cyclonedx"],
    config: _Config,
) -> list[str | Path]:
    scanners = config.image_scanners if format_name == "json" else config.sbom_scanners
    scanner_config = preparation._config
    command: list[str | Path] = [
        preparation._scanner_binary,
        "image",
        "--cache-dir",
        preparation._cache_directory,
        "--input",
        archive,
        "--db-repository",
        scanner_config.vulnerability_repository,
        "--java-db-repository",
        scanner_config.java_repository,
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--config=",
        "--ignorefile=",
        "--secret-config=",
        "--scanners",
        ",".join(scanners),
        "--license-full",
        "--format",
        format_name,
        "--output",
        report,
        "--timeout",
        f"{scanner_config.process_timeout_seconds}s",
        "--exit-code",
        "0",
        "--quiet",
    ]
    if format_name == "json":
        command.extend(
            [
                "--image-config-scanners",
                ",".join(config.image_config_scanners),
                "--misconfig-scanners",
                ",".join(config.misconfiguration_scanners),
            ]
        )
    return command


def _scan_image(
    preparation: dogfood_scanner.PreparedDogfoodScan,
    *,
    spec: _ImageSpec,
    identity: _ImageIdentity,
    image_tag: str,
    archive: Path,
    archive_evidence: _ArchiveEvidence,
    work_directory: Path,
    config: _Config,
) -> dict[str, object]:
    report_path = work_directory / f"{spec.name}.report.json"
    sbom_path = work_directory / f"{spec.name}.sbom.cdx.json"
    command_results: list[dogfood_scanner._ProcessResult] = []
    scan_formats: tuple[tuple[Literal["json", "cyclonedx"], Path], ...] = (
        ("json", report_path),
        ("cyclonedx", sbom_path),
    )
    for format_name, output_path in scan_formats:
        if output_path.exists() or output_path.is_symlink():
            raise ReleaseArtifactError("REPORT_INVALID")
        try:
            result = dogfood_scanner._capture_process(
                _build_scan_command(
                    preparation,
                    archive=archive,
                    report=output_path,
                    format_name=format_name,
                    config=config,
                ),
                cwd=Path(preparation._workspace.name),
                env=preparation._environment,
                timeout_seconds=preparation._config.process_timeout_seconds,
                maximum_output_bytes=preparation._config.maximum_process_output_bytes,
            )
        except dogfood_scanner.ScannerError:
            raise ReleaseArtifactError("SCANNER_FAILED") from None
        if result.returncode != 0 or result.output_overflow:
            raise ReleaseArtifactError("SCANNER_FAILED")
        command_results.append(result)
        if not dogfood_scanner._database_pair_unchanged(preparation):
            raise ReleaseArtifactError("DATABASE_CHANGED")
    final_archive_digest, final_archive_size = _regular_sha256(
        archive,
        maximum_bytes=config.limits.maximum_image_archive_bytes,
        code="IMAGE_INVALID",
    )
    if (
        final_archive_digest != archive_evidence.sha256
        or final_archive_size != archive_evidence.size_bytes
    ):
        raise ReleaseArtifactError("IMAGE_INVALID")
    report_sha, report_size, counts = _parse_image_report(
        report_path,
        image_id=identity.image_id,
        image_tag=image_tag,
        limits=config.limits,
        archive_evidence=archive_evidence,
    )
    sbom_sha, sbom_size, component_count = _parse_cyclonedx(
        sbom_path,
        image_id=identity.image_id,
        image_tag=image_tag,
        limits=config.limits,
        archive_evidence=archive_evidence,
    )
    return {
        "name": spec.name,
        "imageId": identity.image_id,
        "configDigest": archive_evidence.config_sha256,
        "platform": identity.platform,
        "archiveSha256": archive_evidence.sha256,
        "archiveSizeBytes": archive_evidence.size_bytes,
        "reportSha256": report_sha,
        "reportSizeBytes": report_size,
        "sbomSha256": sbom_sha,
        "sbomSizeBytes": sbom_size,
        "scannerCoverage": {
            "report": list(config.image_scanners),
            "imageConfig": list(config.image_config_scanners),
            "cycloneDx": list(config.sbom_scanners),
        },
        "reportStartedAt": command_results[0].started_at,
        "reportCompletedAt": command_results[0].completed_at,
        "sbomStartedAt": command_results[1].started_at,
        "sbomCompletedAt": command_results[1].completed_at,
        "findingCounts": counts,
        "sbomComponentCount": component_count,
    }


def _cleanup_tags(
    binary: Path,
    tags: Sequence[_OwnedTag],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    limits: _Limits,
) -> bool:
    succeeded = True
    for owned in reversed(tags):
        image_tag = owned.image_tag
        try:
            image_ids = _list_image_tag_ids(
                image_tag,
                binary=binary,
                cwd=cwd,
                environment=environment,
                limits=limits,
            )
            if not image_ids:
                continue
            identity = _inspect_image(
                image_tag,
                binary=binary,
                cwd=cwd,
                environment=environment,
                limits=limits,
            )
            if (
                identity.image_id != image_ids[0]
                or (owned.image_id is not None and identity.image_id != owned.image_id)
                or image_tag not in identity.repo_tags
            ):
                succeeded = False
                continue
            try:
                _docker_output(
                    binary,
                    ["image", "rm", "--no-prune", image_tag],
                    cwd=cwd,
                    environment=environment,
                    limits=limits,
                    timeout_seconds=min(limits.docker_timeout_seconds, 60),
                )
            except ReleaseArtifactError:
                if not _list_image_tag_ids(
                    image_tag,
                    binary=binary,
                    cwd=cwd,
                    environment=environment,
                    limits=limits,
                ):
                    continue
                succeeded = False
                continue
            if _list_image_tag_ids(
                image_tag,
                binary=binary,
                cwd=cwd,
                environment=environment,
                limits=limits,
            ):
                succeeded = False
        except ReleaseArtifactError, dogfood_scanner.ScannerError, OSError, ValueError:
            succeeded = False
    return succeeded


def run_release_artifact_checks(
    preparation: dogfood_scanner.PreparedDogfoodScan,
) -> ReleaseArtifactResult:
    """Scan six actual runtime image archives with the prepared Trivy identity."""
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from native_release_artifacts import run_native_release_artifact_checks

        return run_native_release_artifact_checks(preparation)
    managed = _managed_run()
    config = load_config()
    platform_name = _host_platform()
    if platform_name not in config.supported_platforms:
        raise ReleaseArtifactError("MANAGED_CONTEXT_REQUIRED")
    if type(preparation) is not dogfood_scanner.PreparedDogfoodScan:
        raise ReleaseArtifactError("INVALID_PREPARATION")
    source_workspace = Path(preparation._workspace.name)
    try:
        workspace_info = source_workspace.lstat()
        if not stat.S_ISDIR(workspace_info.st_mode) or source_workspace.is_symlink():
            raise ReleaseArtifactError("INVALID_PREPARATION")
        if os.name != "nt" and stat.S_IMODE(workspace_info.st_mode) & 0o077:
            raise ReleaseArtifactError("INVALID_PREPARATION")
    except OSError:
        raise ReleaseArtifactError("INVALID_PREPARATION") from None

    private_workspace: tempfile.TemporaryDirectory[str] | None = None
    docker_environment: dict[str, str] | None = None
    docker_binary: Path | None = None
    owned_tags: list[_OwnedTag] = []
    primary_error: ReleaseArtifactError | None = None
    cleanup_succeeded = True
    manifest: dict[str, object] | None = None
    try:
        private_workspace = tempfile.TemporaryDirectory(
            prefix="vulnweave-release-artifacts-", dir=source_workspace
        )
        work_directory = Path(private_workspace.name)
        if os.name != "nt":
            work_directory.chmod(0o700)
        docker_environment = _docker_environment(work_directory)
        docker_binary = _docker_binary()
        source_root, source_report = _validate_prepared_source(
            preparation,
            workspace=source_workspace,
            config=config,
        )
        base_images = _load_base_image_lock()
        _validate_redis_source_inputs(source_root, base_images)
        _validate_network(
            docker_binary,
            managed=managed,
            cwd=work_directory,
            environment=docker_environment,
            limits=config.limits,
        )
        _validate_job_container(
            docker_binary,
            managed=managed,
            cwd=work_directory,
            environment=docker_environment,
            limits=config.limits,
        )
        run_token = os.urandom(12).hex()
        records: list[dict[str, object]] = []
        total_archive_bytes = 0
        for spec in config.images:
            image_tag = _safe_tag(spec.name, run_token)
            if spec.kind == "source-built":
                image_id = _build_source_image(
                    spec,
                    source_root=source_root,
                    image_tag=image_tag,
                    run_token=run_token,
                    platform_name=platform_name,
                    preparation=preparation,
                    binary=docker_binary,
                    work_directory=work_directory,
                    environment=docker_environment,
                    limits=config.limits,
                    owned_tags=owned_tags,
                )
            else:
                lock_name = spec.base_image_lock_name
                if lock_name is None or lock_name not in base_images:
                    raise ReleaseArtifactError("INVALID_CONFIGURATION")
                locked_reference, locked_digest = base_images[lock_name]
                image_id = _resolve_service_image(
                    spec,
                    locked_reference=locked_reference,
                    locked_digest=locked_digest,
                    binary=docker_binary,
                    managed=managed,
                    cwd=work_directory,
                    environment=docker_environment,
                    limits=config.limits,
                )
                _register_owned_tag(
                    image_tag,
                    image_id=image_id,
                    binary=docker_binary,
                    cwd=work_directory,
                    environment=docker_environment,
                    limits=config.limits,
                    owned_tags=owned_tags,
                )
                _docker_output(
                    docker_binary,
                    ["image", "tag", image_id, image_tag],
                    cwd=work_directory,
                    environment=docker_environment,
                    limits=config.limits,
                )
            identity = _inspect_image(
                image_tag,
                binary=docker_binary,
                cwd=work_directory,
                environment=docker_environment,
                limits=config.limits,
            )
            if (
                identity.image_id != image_id
                or image_tag not in identity.repo_tags
                or f"{identity.os}/{identity.architecture}" != platform_name
            ):
                raise ReleaseArtifactError("IMAGE_INVALID")
            if spec.kind == "source-built":
                expected_labels = {
                    "io.vulnweave.source-revision": preparation.source_revision,
                    "io.vulnweave.source-tree": preparation.source_tree,
                    "io.vulnweave.source-archive-sha256": (
                        preparation.source_archive_sha256
                    ),
                }
                if any(
                    identity.labels.get(key) != value
                    for key, value in expected_labels.items()
                ):
                    raise ReleaseArtifactError("IMAGE_INVALID")
                if spec.name == "minio" and (
                    identity.labels.get("org.opencontainers.image.revision")
                    != spec.preserved_upstream_revision
                    or identity.labels.get("io.vulnweave.minio.source-archive-sha256")
                    != spec.preserved_upstream_archive_sha256
                ):
                    raise ReleaseArtifactError("IMAGE_INVALID")
            else:
                lock_name = spec.base_image_lock_name
                if lock_name is None:
                    raise ReleaseArtifactError("INVALID_CONFIGURATION")
                locked_reference, locked_digest = base_images[lock_name]
                if not _matches_locked_repo_digest(
                    identity.repo_digests,
                    locked_reference=locked_reference,
                    locked_digest=locked_digest,
                ):
                    raise ReleaseArtifactError("IMAGE_INVALID")
            archive_path = work_directory / f"{spec.name}.image.tar"
            remaining_archive_bytes = (
                config.limits.maximum_total_image_archive_bytes - total_archive_bytes
            )
            maximum_archive_bytes = min(
                config.limits.maximum_image_archive_bytes,
                remaining_archive_bytes,
            )
            if maximum_archive_bytes <= 0:
                raise ReleaseArtifactError("IMAGE_INVALID")
            _save_image_archive(
                docker_binary,
                image_tag=image_tag,
                path=archive_path,
                cwd=work_directory,
                environment=docker_environment,
                maximum_bytes=maximum_archive_bytes,
                timeout_seconds=config.limits.docker_timeout_seconds,
            )
            archive_evidence = _validate_image_archive(
                archive_path,
                identity=identity,
                image_tag=image_tag,
                expected_platform=platform_name,
                spec=spec,
                preparation=preparation,
                limits=config.limits,
            )
            total_archive_bytes += archive_evidence.size_bytes
            if total_archive_bytes > config.limits.maximum_total_image_archive_bytes:
                raise ReleaseArtifactError("IMAGE_INVALID")
            image_manifest = _scan_image(
                preparation,
                spec=spec,
                identity=identity,
                image_tag=image_tag,
                archive=archive_path,
                archive_evidence=archive_evidence,
                work_directory=work_directory,
                config=config,
            )
            if spec.kind == "managed-service":
                lock_name = spec.base_image_lock_name
                if lock_name is None:
                    raise ReleaseArtifactError("INVALID_CONFIGURATION")
                locked_reference, locked_digest = base_images[lock_name]
                image_manifest["upstreamServiceImage"] = {
                    "reference": locked_reference,
                    "registryContentDigest": locked_digest,
                }
            records.append(image_manifest)
        if len(records) != 6:
            raise ReleaseArtifactError("IMAGE_INVALID")
        if not dogfood_scanner._database_pair_unchanged(preparation):
            raise ReleaseArtifactError("DATABASE_CHANGED")
        artifact_policy_digest, _ = _regular_sha256(
            CONFIG_PATH,
            maximum_bytes=_CONFIG_MAX_BYTES,
            code="INVALID_CONFIGURATION",
        )
        manifest = {
            "schemaVersion": _SCHEMA,
            "sourceRevision": preparation.source_revision,
            "sourceTree": preparation.source_tree,
            "sourceArchiveSha256": preparation.source_archive_sha256,
            "sourceScanReport": source_report,
            "scannerVersion": preparation.scanner_version,
            "scannerArtifactDigest": preparation.scanner_artifact_digest,
            "scannerConfigurationDigest": preparation.external_config_digest,
            "artifactPolicySha256": artifact_policy_digest,
            "vulnerabilityDatabaseSha256": (
                preparation._vulnerability_database.database_sha256
            ),
            "javaDatabaseSha256": preparation._java_database.database_sha256,
            "platform": platform_name,
            "images": records,
            "securityApproved": False,
            "registryPublished": False,
            "productionDeployed": False,
        }
    except ReleaseArtifactError as error:
        primary_error = error
    except Exception:
        primary_error = ReleaseArtifactError("ARTIFACT_CHECK_FAILED")
    finally:
        if owned_tags and docker_binary is not None and docker_environment is not None:
            cleanup_succeeded = _cleanup_tags(
                docker_binary,
                owned_tags,
                cwd=source_workspace,
                environment=docker_environment,
                limits=config.limits,
            )
        if private_workspace is not None:
            try:
                private_workspace.cleanup()
            except OSError:
                cleanup_succeeded = False
    if not cleanup_succeeded:
        raise ReleaseArtifactError("CLEANUP_FAILED") from None
    if primary_error is not None:
        raise primary_error from None
    if manifest is None:
        raise ReleaseArtifactError("ARTIFACT_CHECK_FAILED")
    try:
        public_size = len(
            json.dumps(
                manifest,
                ensure_ascii=True,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
        )
    except TypeError, ValueError, UnicodeEncodeError:
        raise ReleaseArtifactError("ARTIFACT_CHECK_FAILED") from None
    if public_size > 32 * 1024:
        raise ReleaseArtifactError("ARTIFACT_CHECK_FAILED")
    return ReleaseArtifactResult(public_manifest=manifest)


__all__ = [
    "ReleaseArtifactError",
    "ReleaseArtifactResult",
    "load_config",
    "run_release_artifact_checks",
]
