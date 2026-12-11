"""Bounded managed-only backup/restore smoke over actual dogfood data.

Importing this module is inert. The FULL managed acceptance caller supplies
the already populated, stopped ``scan_test_support`` context to
``run_backup_restore_smoke``; this module never seeds canonical rows or starts
an application service.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import date, datetime
from datetime import time as datetime_time
from decimal import Decimal
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Protocol, cast
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from sqlalchemy import MetaData, Table, create_engine, inspect, select, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.pool import NullPool

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_s3.type_defs import ObjectIdentifierTypeDef
    from sqlalchemy.orm import Session, sessionmaker


MAX_EVIDENCE_OBJECTS = 1_000
MAX_EVIDENCE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_DATABASE_ARCHIVE_BYTES = 1_073_741_824
MAX_DATABASE_TABLES = 128
MAX_ROWS_PER_TABLE = 250_000
MAX_TOTAL_ROWS = 1_000_000
MAX_ORGANISATIONS = 100
MAX_DOCKER_OUTPUT_BYTES = 16 * 1024
MAX_OBJECT_PAGE_COUNT = 10
MAX_COMMAND_SECONDS = 180
_CHUNK_SIZE = 64 * 1024
_UUID_HEX = re.compile(r"^[0-9a-f]{32}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REVISION = re.compile(r"^[0-9a-f]{40}$")
_PROJECT = re.compile(r"^vwevidence-[0-9]+-[0-9]+$")
_DATABASE = re.compile(r"^[a-z][a-z0-9_]{2,54}_test$")
_SCHEMA = re.compile(r"^vw_scan_it_[0-9a-f]{32}$")
_QUEUE = re.compile(r"^vulnweave:test:scans:[0-9a-f]{32}$")
_CONTAINER_ID = re.compile(r"^[0-9a-f]{64}$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PG_DUMP_VERSION = re.compile(r"^pg_dump \(PostgreSQL\) ([0-9]+)\.[0-9]+(?:\.[0-9]+)?$")
_PG_RESTORE_VERSION = re.compile(
    r"^pg_restore \(PostgreSQL\) ([0-9]+)\.[0-9]+(?:\.[0-9]+)?$"
)
_SOURCE_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,21}-it-[0-9a-f]{32}$")
_TARGET_DATABASE_PREFIX = "vwbackup_"
_TARGET_BUCKET_PREFIX = "vw-backup-test-"
_DATABASE_MARKER_PREFIX = "vulnweave-backup-smoke:"


class BackupSmokeError(RuntimeError):
    """Safe fixed failure for the managed backup/restore acceptance hook."""


class _EvidenceReader(Protocol):
    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = 100 * 1024 * 1024,
    ) -> IO[bytes]: ...


class _EvidenceStore(_EvidenceReader, Protocol):
    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None: ...


class _ScanServiceContext(Protocol):
    @property
    def engine(self) -> Engine: ...

    @property
    def sessions(self) -> sessionmaker[Session]: ...

    @property
    def store(self) -> _EvidenceReader: ...

    @property
    def s3(self) -> S3Client: ...

    @property
    def bucket(self) -> str: ...

    @property
    def redis_client(self) -> Any: ...

    @property
    def queue_name(self) -> str: ...


@dataclass(frozen=True, slots=True)
class _ManagedEnvironment:
    compose_project: str
    network_id: str
    job_container_id: str
    database_url: URL = field(repr=False)
    s3_endpoint: str = field(repr=False)
    base_bucket: str = field(repr=False)
    redis_url: str = field(repr=False)
    native_transport: NativeBackupTransport | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class NativePostgresToolchain:
    """Evidence supplied only after the readonly artifact bundle is verified."""

    probe_image_id: str
    pg_dump_sha256: str
    pg_restore_sha256: str
    pg_dump_version: str
    pg_restore_version: str


@dataclass(frozen=True, slots=True)
class NativeBackupTransport:
    fixture_container_id: str
    toolchain: NativePostgresToolchain
    database_url: URL = field(repr=False)


_NATIVE_PG_TOOLS = {
    "pg_dump": Path("/opt/itworx/pg18/bin/pg_dump"),
    "pg_restore": Path("/opt/itworx/pg18/bin/pg_restore"),
}


def _native_tool_path(tool: str, transport: NativeBackupTransport) -> Path:
    if tool not in _NATIVE_PG_TOOLS:
        raise BackupSmokeError("native PostgreSQL tool is invalid")
    path = _NATIVE_PG_TOOLS[tool]
    expected = (
        transport.toolchain.pg_dump_sha256
        if tool == "pg_dump"
        else transport.toolchain.pg_restore_sha256
    )
    if not _SHA256.fullmatch(expected):
        raise BackupSmokeError("native PostgreSQL tool evidence is invalid")
    try:
        for parent in path.parents:
            if not stat.S_ISDIR(parent.lstat().st_mode):
                raise BackupSmokeError("native PostgreSQL tool path is invalid")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != 0
                or before.st_mode & 0o022
                or not before.st_mode & 0o111
                or not 0 < before.st_size <= 64 * 1024 * 1024
            ):
                raise BackupSmokeError("native PostgreSQL tool identity is invalid")
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            after = os.fstat(stream.fileno())
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mode,
                before.st_uid,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mode,
                after.st_uid,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ) or digest != expected:
                raise BackupSmokeError("native PostgreSQL tool digest changed")
    except OSError:
        raise BackupSmokeError("native PostgreSQL tool is unavailable") from None
    return path


def _native_libpq_environment(
    transport: NativeBackupTransport, *, database: str
) -> dict[str, str]:
    url = transport.database_url
    if (
        not _DATABASE.fullmatch(database)
        or url.drivername != "postgresql+psycopg"
        or url.host != "postgres"
        or url.port != 5432
        or not url.username
        or not url.password
    ):
        raise BackupSmokeError("native PostgreSQL connection is invalid")
    return {
        "LC_ALL": "C",
        "PGHOST": "postgres",
        "PGPORT": "5432",
        "PGDATABASE": database,
        "PGUSER": url.username,
        "PGPASSWORD": url.password,
        "PGCONNECT_TIMEOUT": "5",
        "PGSSLMODE": "disable",
        "PGPASSFILE": "/dev/null",
        "PGSERVICEFILE": "/dev/null",
        "PGSYSCONFDIR": "/nonexistent",
    }


def _verify_native_postgres_toolchain(
    transport: NativeBackupTransport, source_engine: Engine
) -> int:
    for tool, expected in (
        ("pg_dump", transport.toolchain.pg_dump_version),
        ("pg_restore", transport.toolchain.pg_restore_version),
    ):
        if (
            type(expected) is not str
            or not 0 < len(expected) <= 256
            or any(not 32 <= ord(character) <= 126 for character in expected)
            or re.fullmatch(
                re.escape(tool) + r" \(PostgreSQL\) 18(?:\.[0-9]+)+(?: .+)?", expected
            )
            is None
        ):
            raise BackupSmokeError("native PostgreSQL tool version evidence is invalid")
        path = _native_tool_path(tool, transport)
        try:
            result = subprocess.run(  # noqa: S603 — fixed verified tool, no shell
                [str(path), "--version"],
                env={"LC_ALL": "C"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
            actual = result.stdout.decode("ascii").removesuffix("\n").removesuffix("\r")
            if result.returncode != 0 or len(result.stdout) > 258 or actual != expected:
                raise BackupSmokeError(
                    "native PostgreSQL tool version differs from evidence"
                )
        except OSError, UnicodeError, subprocess.TimeoutExpired:
            raise BackupSmokeError(
                "native PostgreSQL tool version is unavailable"
            ) from None
    if _server_major(source_engine) != 18:
        raise BackupSmokeError("native PostgreSQL server is not version 18")
    return 18


@dataclass(frozen=True, slots=True)
class _DockerContainerIdentity:
    container_id: str
    hostname: str
    project: str
    service: str
    state: str
    health: str
    network_ids: tuple[str, ...]
    network_aliases: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class _DockerNetworkIdentity:
    network_id: str
    project: str
    name: str
    container_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EvidenceMetadata:
    evidence_id: str
    organisation_id: str
    sha256: str
    object_key: str
    size_bytes: int
    content_type: str


@dataclass(frozen=True, slots=True)
class TableDigest:
    table_name: str
    row_count: int
    row_digest: str
    primary_key_columns: tuple[str, ...]
    primary_key_digest: str


@dataclass(frozen=True, slots=True)
class DatabaseSnapshot:
    schema: str
    migration_version: str
    tables: tuple[TableDigest, ...]
    table_set_digest: str
    table_rows_digest: str
    total_rows: int


@dataclass(frozen=True, slots=True)
class _CanonicalScan:
    scan_id: str
    organisation_id: str
    evidence_id: str
    status: str
    report_digest: str
    report_size_bytes: int
    retained_report_digest: str
    retained_report_size_bytes: int


@dataclass(frozen=True, slots=True)
class _SourceState:
    organisation_ids: tuple[str, ...]
    evidence: tuple[EvidenceMetadata, ...]
    organisation_evidence_counts: Mapping[str, int]
    total_evidence_bytes: int
    scan: _CanonicalScan
    primary_evidence: EvidenceMetadata


@dataclass(frozen=True, slots=True)
class BackupRestoreResult:
    public_manifest: dict[str, object]


def _managed_environment(
    environ: Mapping[str, str], *, platform: str
) -> _ManagedEnvironment:
    if (
        platform != "linux"
        or environ.get("REPOCHECK_TEST_SERVICES") != "1"
        or environ.get("GITEA_ACTIONS") != "true"
        or environ.get("REQUESTED_PROFILE") != "full"
    ):
        raise BackupSmokeError("managed full-runner guard refused this context")

    compose_project = environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", "")
    network_id = environ.get("REPOCHECK_TEST_NETWORK_ID", "")
    job_container_id = environ.get("REPOCHECK_TEST_JOB_CONTAINER_ID", "")
    if (
        not _PROJECT.fullmatch(compose_project)
        or not _CONTAINER_ID.fullmatch(network_id)
        or not _CONTAINER_ID.fullmatch(job_container_id)
    ):
        raise BackupSmokeError("managed Compose ownership was not established")

    try:
        database_url = make_url(environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        storage_url = urlsplit(environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        redis_url = urlsplit(environ.get("REPOCHECK_TEST_REDIS_URL", ""))
    except TypeError, ValueError:
        raise BackupSmokeError("managed service aliases are invalid") from None

    database = database_url.database or ""
    if (
        database_url.drivername != "postgresql+psycopg"
        or database_url.host != "postgres"
        or database_url.port != 5432
        or database_url.username != "vulnweave_test"
        or not _DATABASE.fullmatch(database)
        or not database_url.password
    ):
        raise BackupSmokeError("managed PostgreSQL alias is not disposable")
    if (
        storage_url.scheme != "http"
        or storage_url.hostname != "minio"
        or storage_url.port != 9000
        or storage_url.path not in {"", "/"}
        or storage_url.username is not None
        or storage_url.password is not None
        or storage_url.query
        or storage_url.fragment
    ):
        raise BackupSmokeError("managed object-store alias is not disposable")
    base_bucket = environ.get("REPOCHECK_TEST_S3_BUCKET", "")
    if not _BUCKET.fullmatch(base_bucket) or "test" not in base_bucket.lower():
        raise BackupSmokeError("managed object-store bucket is not disposable")
    if (
        redis_url.scheme != "redis"
        or redis_url.hostname != "redis"
        or redis_url.port != 6379
        or redis_url.path != "/0"
        or redis_url.username is not None
        or redis_url.password is not None
        or redis_url.query
        or redis_url.fragment
    ):
        raise BackupSmokeError("managed Redis alias is not disposable")

    return _ManagedEnvironment(
        compose_project=compose_project,
        network_id=network_id,
        job_container_id=job_container_id,
        database_url=database_url,
        s3_endpoint=environ["REPOCHECK_TEST_S3_ENDPOINT"],
        base_bucket=base_bucket,
        redis_url=environ["REPOCHECK_TEST_REDIS_URL"],
    )


def _managed_context_allowed(
    environ: Mapping[str, str] | None = None, *, platform: str | None = None
) -> bool:
    """Return whether the exact managed Linux/Gitea/FULL context is configured."""
    try:
        _managed_environment(
            os.environ if environ is None else environ,
            platform=sys.platform if platform is None else platform,
        )
    except BackupSmokeError:
        return False
    return True


def _source_schema_identity(
    database_url: URL | str,
    *,
    current_database: str,
    current_schema: str,
    native_transport: NativeBackupTransport | None = None,
) -> str:
    try:
        url = make_url(database_url)
    except TypeError, ValueError:
        raise BackupSmokeError("source database identity is invalid") from None
    options = url.query.get("options")
    schema = ""
    if isinstance(options, str) and options.startswith("-csearch_path="):
        schema = options.removeprefix("-csearch_path=")
    allowed_query = {"options"}
    if native_transport is not None and "connect_timeout" in url.query:
        timeout = url.query["connect_timeout"]
        if not isinstance(timeout, str) or timeout not in {"2", "3", "4", "5"}:
            raise BackupSmokeError("source is not the run-owned test schema")
        allowed_query.add("connect_timeout")
    if (
        url.drivername != "postgresql+psycopg"
        or url.host != "postgres"
        or url.port != 5432
        or not _DATABASE.fullmatch(url.database or "")
        or url.database != current_database
        or set(url.query) != allowed_query
        or not _SCHEMA.fullmatch(schema)
        or current_schema != schema
    ):
        raise BackupSmokeError("source is not the run-owned test schema")
    return schema


def _assert_context_database_matches_managed(
    context_url: URL, managed_url: URL
) -> None:
    fields = ("drivername", "username", "password", "host", "port", "database")
    if any(getattr(context_url, name) != getattr(managed_url, name) for name in fields):
        raise BackupSmokeError("source context does not match managed PostgreSQL")


def _parse_container_inspect(value: str) -> _DockerContainerIdentity:
    parts = value.strip().split("|")
    if len(parts) != 7:
        raise BackupSmokeError("managed container identity output is invalid")
    container_id, hostname, project, service, state, health, network_value = parts
    network_ids: list[str] = []
    network_aliases: dict[str, tuple[str, ...]] = {}
    for item in network_value.split(";"):
        if not item:
            continue
        network_id, separator, aliases_value = item.partition("~")
        if not separator or not _CONTAINER_ID.fullmatch(network_id):
            raise BackupSmokeError("managed container network identity is invalid")
        aliases = tuple(alias for alias in aliases_value.split(",") if alias)
        network_ids.append(network_id)
        network_aliases[network_id] = aliases
    if not _CONTAINER_ID.fullmatch(container_id) or not hostname:
        raise BackupSmokeError("managed container identity is invalid")
    return _DockerContainerIdentity(
        container_id,
        hostname,
        project,
        service,
        state,
        health,
        tuple(network_ids),
        network_aliases,
    )


def _parse_network_inspect(value: str) -> _DockerNetworkIdentity:
    parts = value.strip().split("|")
    if len(parts) != 4:
        raise BackupSmokeError("managed network identity output is invalid")
    network_id, project, name, container_value = parts
    container_ids = tuple(item for item in container_value.split(",") if item)
    if not _CONTAINER_ID.fullmatch(network_id) or any(
        not _CONTAINER_ID.fullmatch(item) for item in container_ids
    ):
        raise BackupSmokeError("managed network identity is invalid")
    return _DockerNetworkIdentity(network_id, project, name, container_ids)


def _assert_postgres_container_owned(
    identity: _DockerContainerIdentity,
    *,
    container_id: str,
    compose_project: str,
    network_id: str,
) -> None:
    _assert_service_container_owned(
        identity,
        container_id=container_id,
        compose_project=compose_project,
        network_id=network_id,
        service="postgres",
    )


def _assert_service_container_owned(
    identity: _DockerContainerIdentity,
    *,
    container_id: str,
    compose_project: str,
    network_id: str,
    service: str,
) -> None:
    if (
        identity.container_id != container_id
        or identity.project != compose_project
        or identity.service != service
        or identity.state != "running"
        or identity.health != "healthy"
        or network_id not in identity.network_ids
        or service not in identity.network_aliases.get(network_id, ())
    ):
        raise BackupSmokeError("managed service container ownership or health failed")


def _assert_job_container_owned(
    identity: _DockerContainerIdentity,
    *,
    container_id: str,
    network_id: str,
    hostname: str,
) -> None:
    if (
        identity.container_id != container_id
        or identity.hostname != hostname
        or identity.state != "running"
        or network_id not in identity.network_ids
    ):
        raise BackupSmokeError("managed job container ownership failed")


def _docker_capture(arguments: Sequence[str], *, timeout: int = 15) -> str:
    from dogfood_scanner import _capture_process

    try:
        executable = _docker_executable()
        # The shared capture stops reading and terminates the private process
        # group at the byte bound, before arbitrary output can accumulate.
        completed = _capture_process(
            [executable, *arguments],
            cwd=Path(__file__).resolve().parents[1],
            env=_docker_environment(),
            timeout_seconds=timeout,
            maximum_output_bytes=MAX_DOCKER_OUTPUT_BYTES,
        )
    except Exception:
        raise BackupSmokeError("managed container inspection failed") from None
    if completed.returncode != 0 or len(completed.stdout) > MAX_DOCKER_OUTPUT_BYTES:
        raise BackupSmokeError("managed container inspection failed")
    try:
        return completed.stdout.decode("ascii").strip()
    except UnicodeDecodeError:
        raise BackupSmokeError("managed container inspection was not ASCII") from None


def _docker_environment() -> dict[str, str]:
    allowed = (
        "PATH",
        "HOME",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "DOCKER_CONFIG",
        "XDG_RUNTIME_DIR",
        "LANG",
        "LC_ALL",
    )
    environment = {name: os.environ[name] for name in allowed if name in os.environ}
    environment.setdefault("LANG", "C")
    environment.setdefault("LC_ALL", "C")
    return environment


def _docker_executable() -> str:
    executable = shutil.which("docker")
    if executable is None or not Path(executable).is_absolute():
        raise BackupSmokeError("managed container CLI is unavailable")
    return executable


_CONTAINER_FORMAT = (
    "{{.Id}}|{{.Config.Hostname}}|"
    '{{index .Config.Labels "com.docker.compose.project"}}|'
    '{{index .Config.Labels "com.docker.compose.service"}}|'
    "{{.State.Status}}|"
    # Docker's inspect templates see a strict map: containers without a
    # healthcheck have no Health key, so read it with index instead of a field.
    '{{with index .State "Health"}}{{.Status}}{{else}}none{{end}}|'
    "{{range $name, $network := .NetworkSettings.Networks}}"
    "{{$network.NetworkID}}~{{range $network.Aliases}}{{.}},{{end}};{{end}}"
)
_NETWORK_FORMAT = (
    '{{.Id}}|{{index .Labels "com.docker.compose.project"}}|'
    '{{index .Labels "com.docker.compose.network"}}|'
    "{{range $id, $container := .Containers}}{{$id}},{{end}}"
)


def _resolve_managed_service_containers(managed: _ManagedEnvironment) -> str:
    network = _parse_network_inspect(
        _docker_capture(
            ["network", "inspect", "--format", _NETWORK_FORMAT, managed.network_id]
        )
    )
    if (
        network.network_id != managed.network_id
        or network.project != managed.compose_project
        or network.name != "default"
        or managed.job_container_id not in network.container_ids
    ):
        raise BackupSmokeError("managed Compose network ownership failed")

    job_identity = _parse_container_inspect(
        _docker_capture(
            [
                "inspect",
                "--type=container",
                "--format",
                _CONTAINER_FORMAT,
                managed.job_container_id,
            ]
        )
    )
    _assert_job_container_owned(
        job_identity,
        container_id=managed.job_container_id,
        network_id=managed.network_id,
        hostname=socket.gethostname(),
    )

    candidates = _docker_capture(
        [
            "ps",
            "--no-trunc",
            "--quiet",
            "--filter",
            f"label=com.docker.compose.project={managed.compose_project}",
            "--filter",
            "label=com.docker.compose.service=postgres",
            "--filter",
            "status=running",
        ]
    ).splitlines()
    if len(candidates) != 1 or not _CONTAINER_ID.fullmatch(candidates[0]):
        raise BackupSmokeError("exactly one managed PostgreSQL container is required")
    container_id = candidates[0]
    identity = _parse_container_inspect(
        _docker_capture(
            ["inspect", "--type=container", "--format", _CONTAINER_FORMAT, container_id]
        )
    )
    _assert_postgres_container_owned(
        identity,
        container_id=container_id,
        compose_project=managed.compose_project,
        network_id=managed.network_id,
    )
    if (
        container_id not in network.container_ids
        or container_id == managed.job_container_id
    ):
        raise BackupSmokeError("PostgreSQL is outside the managed network")

    for service in ("minio", "redis"):
        candidates = _docker_capture(
            [
                "ps",
                "--no-trunc",
                "--quiet",
                "--filter",
                f"label=com.docker.compose.project={managed.compose_project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
                "--filter",
                "status=running",
            ]
        ).splitlines()
        if len(candidates) != 1 or not _CONTAINER_ID.fullmatch(candidates[0]):
            raise BackupSmokeError("managed object and queue services were not unique")
        service_id = candidates[0]
        service_identity = _parse_container_inspect(
            _docker_capture(
                [
                    "inspect",
                    "--type=container",
                    "--format",
                    _CONTAINER_FORMAT,
                    service_id,
                ]
            )
        )
        _assert_service_container_owned(
            service_identity,
            container_id=service_id,
            compose_project=managed.compose_project,
            network_id=managed.network_id,
            service=service,
        )
        if service_id not in network.container_ids:
            raise BackupSmokeError("managed service is outside the owned network")
    return container_id


def _validate_evidence_metadata(
    record: Mapping[str, object] | object, expected_organisation_id: str
) -> EvidenceMetadata:
    from repocheck_api.evidence import ALLOWED_CONTENT_TYPES, MAX_EVIDENCE_BYTES

    expected_org = _canonical_uuid(expected_organisation_id)
    evidence_id = _record_value(record, "id")
    organisation_id = _record_value(record, "organisation_id")
    digest = _record_value(record, "sha256")
    object_key = _record_value(record, "object_key")
    size_bytes = _record_value(record, "size_bytes")
    immutable = _record_value(record, "immutable")
    content_type = _record_value(record, "content_type")
    if (
        not isinstance(evidence_id, str)
        or not _UUID.fullmatch(evidence_id)
        or _canonical_uuid(evidence_id) != evidence_id
        or organisation_id != expected_org
        or not isinstance(digest, str)
        or not _SHA256.fullmatch(digest)
        or object_key != f"{expected_org}/{digest[:2]}/{digest}"
        or isinstance(size_bytes, bool)
        or not isinstance(size_bytes, int)
        or not 0 <= size_bytes <= MAX_EVIDENCE_BYTES
        or immutable is not True
        or not isinstance(content_type, str)
        or content_type not in ALLOWED_CONTENT_TYPES
    ):
        raise BackupSmokeError("retained evidence metadata failed ownership checks")
    return EvidenceMetadata(
        evidence_id,
        expected_org,
        digest,
        object_key,
        size_bytes,
        content_type,
    )


def _record_value(record: Mapping[str, object] | object, name: str) -> object:
    if isinstance(record, Mapping):
        return record.get(name)
    return getattr(record, name, None)


def _canonical_uuid(value: str) -> str:
    if not isinstance(value, str):
        raise BackupSmokeError("canonical UUID is required")
    try:
        canonical = str(UUID(value))
    except ValueError:
        raise BackupSmokeError("canonical UUID is required") from None
    if canonical != value:
        raise BackupSmokeError("canonical UUID is required")
    return canonical


def _write_verified_evidence_backup(
    reader: _EvidenceReader,
    evidence: EvidenceMetadata,
    destination: Path,
    *,
    total_bytes_so_far: int = 0,
) -> str:
    if (
        isinstance(total_bytes_so_far, bool)
        or not isinstance(total_bytes_so_far, int)
        or total_bytes_so_far < 0
        or total_bytes_so_far + evidence.size_bytes > MAX_EVIDENCE_TOTAL_BYTES
    ):
        raise BackupSmokeError("retained evidence backup exceeded its size bound")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o600)
    except OSError:
        raise BackupSmokeError("private evidence backup could not be created") from None

    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(descriptor, "wb") as output:
            with reader.get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
                max_bytes=evidence.size_bytes,
            ) as payload:
                while True:
                    remaining = evidence.size_bytes - total
                    chunk = payload.read(min(_CHUNK_SIZE, remaining + 1))
                    if not chunk:
                        break
                    if not isinstance(chunk, bytes) or len(chunk) > remaining:
                        raise BackupSmokeError("retained evidence byte count changed")
                    total += len(chunk)
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        if total != evidence.size_bytes or digest.hexdigest() != evidence.sha256:
            raise BackupSmokeError("retained evidence bytes failed digest verification")
        return digest.hexdigest()
    except Exception as error:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        if isinstance(error, BackupSmokeError):
            raise
        raise BackupSmokeError(
            "retained evidence backup could not be verified"
        ) from None


def _verify_private_evidence_backup(path: Path, evidence: EvidenceMetadata) -> None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise BackupSmokeError("private evidence backup is not a regular file")
        if info.st_size != evidence.size_bytes:
            raise BackupSmokeError("private evidence backup size changed")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise BackupSmokeError("private evidence backup permissions are unsafe")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(descriptor, "rb") as payload:
            while True:
                chunk = payload.read(min(_CHUNK_SIZE, evidence.size_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > evidence.size_bytes:
                    raise BackupSmokeError("private evidence backup exceeded its size")
                digest.update(chunk)
        if total != evidence.size_bytes or digest.hexdigest() != evidence.sha256:
            raise BackupSmokeError("private evidence backup digest changed")
    except BackupSmokeError:
        raise
    except OSError, ValueError:
        raise BackupSmokeError(
            "private evidence backup is missing or unreadable"
        ) from None


@contextmanager
def _owned_target_resources(
    *,
    create_database: Callable[[], None],
    create_bucket: Callable[[], None],
    mark_database: Callable[[], None],
    drop_database: Callable[[], None],
    delete_bucket: Callable[[], None],
) -> Iterator[None]:
    database_created = False
    bucket_created = False
    try:
        create_database()
        database_created = True
        mark_database()
        create_bucket()
        bucket_created = True
        yield
    finally:
        failures = _cleanup_created_resources(
            database_created=database_created,
            bucket_created=bucket_created,
            drop_database=drop_database,
            delete_bucket=delete_bucket,
        )
        if failures:
            raise BackupSmokeError(
                "owned recovery resources could not be fully cleaned"
            )


def _cleanup_created_resources(
    *,
    database_created: bool,
    bucket_created: bool,
    drop_database: Callable[[], None],
    delete_bucket: Callable[[], None],
) -> tuple[str, ...]:
    failures: list[str] = []
    for created, label, cleanup in (
        (database_created, "database", drop_database),
        (bucket_created, "bucket", delete_bucket),
    ):
        if not created:
            continue
        try:
            cleanup()
        except Exception:
            failures.append(label)
    return tuple(failures)


def _json_value(value: object) -> object:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise BackupSmokeError("database snapshot contains a non-finite number")
        return value
    if isinstance(value, UUID):
        return {"$uuid": str(value)}
    if isinstance(value, datetime):
        return {"$datetime": value.isoformat()}
    if isinstance(value, date):
        return {"$date": value.isoformat()}
    if isinstance(value, datetime_time):
        return {"$time": value.isoformat()}
    if isinstance(value, Decimal):
        return {"$decimal": str(value)}
    if isinstance(value, bytes):
        return {
            "$bytesSha256": hashlib.sha256(value).hexdigest(),
            "$bytesSize": len(value),
        }
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise BackupSmokeError("database snapshot contains an invalid JSON key")
        return {key: _json_value(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    raise BackupSmokeError("database snapshot contains an unsupported value")


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
    except TypeError, ValueError, UnicodeEncodeError:
        raise BackupSmokeError("database snapshot could not be canonicalized") from None


def _digest_table_rows(
    table_name: str,
    column_names: Sequence[str],
    primary_key_columns: Sequence[str],
    rows: Iterable[Mapping[str, Any]],
) -> TableDigest:
    columns = tuple(column_names)
    primary_key = tuple(primary_key_columns)
    if (
        not table_name
        or not columns
        or not primary_key
        or len(set(columns)) != len(columns)
        or any(name not in columns for name in primary_key)
    ):
        raise BackupSmokeError("database table has no deterministic row identity")
    row_digest = hashlib.sha256()
    primary_key_digest = hashlib.sha256()
    row_count = 0
    for record in rows:
        if row_count >= MAX_ROWS_PER_TABLE:
            raise BackupSmokeError("database table row limit exceeded")
        try:
            values = {name: _json_value(record[name]) for name in columns}
            primary_key_values = [_json_value(record[name]) for name in primary_key]
        except KeyError, TypeError:
            raise BackupSmokeError("database snapshot row is incomplete") from None
        row_digest.update(
            _canonical_json({"table": table_name, "values": values}) + b"\n"
        )
        primary_key_digest.update(_canonical_json(primary_key_values) + b"\n")
        row_count += 1
    return TableDigest(
        table_name=table_name,
        row_count=row_count,
        row_digest=row_digest.hexdigest(),
        primary_key_columns=primary_key,
        primary_key_digest=primary_key_digest.hexdigest(),
    )


def _snapshot_schema(engine: Engine, schema: str) -> DatabaseSnapshot:
    if not _SCHEMA.fullmatch(schema):
        raise BackupSmokeError("database snapshot schema is not run-owned")
    snapshots: list[TableDigest] = []
    total_rows = 0
    try:
        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text("SET TRANSACTION READ ONLY"))
                connection.execute(text("SET LOCAL statement_timeout = '60s'"))
                table_names = sorted(inspect(connection).get_table_names(schema=schema))
                if not table_names or len(table_names) > MAX_DATABASE_TABLES:
                    raise BackupSmokeError("database table count is outside the bound")
                for table_name in table_names:
                    table = Table(
                        table_name,
                        MetaData(),
                        schema=schema,
                        autoload_with=connection,
                    )
                    primary_key = tuple(
                        column.name for column in table.primary_key.columns
                    )
                    if not primary_key:
                        raise BackupSmokeError("database table has no primary key")
                    statement = select(table).order_by(
                        *(table.c[name] for name in primary_key)
                    )
                    result = connection.execution_options(stream_results=True).execute(
                        statement
                    )
                    table_digest = _digest_table_rows(
                        table_name,
                        tuple(column.name for column in table.columns),
                        primary_key,
                        cast(
                            Iterable[Mapping[str, Any]],
                            result.mappings().yield_per(128),
                        ),
                    )
                    result.close()
                    total_rows += table_digest.row_count
                    if total_rows > MAX_TOTAL_ROWS:
                        raise BackupSmokeError("database total row limit exceeded")
                    snapshots.append(table_digest)

                version_table = next(
                    (
                        table
                        for table in snapshots
                        if table.table_name == "alembic_version"
                    ),
                    None,
                )
                if version_table is None or version_table.row_count != 1:
                    raise BackupSmokeError("database migration version is missing")
                reflected_version = Table(
                    "alembic_version",
                    MetaData(),
                    schema=schema,
                    autoload_with=connection,
                )
                versions = connection.execute(
                    select(reflected_version.c.version_num)
                ).all()
                if len(versions) != 1 or not isinstance(versions[0][0], str):
                    raise BackupSmokeError("database migration version is invalid")
                migration_version = versions[0][0]
                if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", migration_version):
                    raise BackupSmokeError("database migration version is invalid")
                transaction.commit()
            except Exception:
                transaction.rollback()
                raise
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("database snapshot failed") from None

    table_set_digest = hashlib.sha256(
        ("\n".join(table.table_name for table in snapshots) + "\n").encode("ascii")
    ).hexdigest()
    rows_material = [
        {
            "name": table.table_name,
            "rows": table.row_count,
            "rowDigest": table.row_digest,
            "primaryKeyColumns": list(table.primary_key_columns),
            "primaryKeyDigest": table.primary_key_digest,
        }
        for table in snapshots
    ]
    table_rows_digest = hashlib.sha256(_canonical_json(rows_material)).hexdigest()
    return DatabaseSnapshot(
        schema=schema,
        migration_version=migration_version,
        tables=tuple(snapshots),
        table_set_digest=table_set_digest,
        table_rows_digest=table_rows_digest,
        total_rows=total_rows,
    )


def _server_major(engine: Engine) -> int:
    try:
        with engine.connect() as connection:
            value: object = connection.execute(
                text("SELECT current_setting('server_version_num')")
            ).scalar_one()
    except Exception:
        raise BackupSmokeError(
            "PostgreSQL server version could not be verified"
        ) from None
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        raise BackupSmokeError("PostgreSQL server version is invalid")
    version_number = int(value)
    return version_number // 10_000


def _container_tool_major(
    container_id: str, *, tool: str, pattern: re.Pattern[str]
) -> int:
    output = _docker_capture(["exec", container_id, tool, "--version"])
    match = pattern.fullmatch(output)
    if match is None:
        raise BackupSmokeError("PostgreSQL backup tool version is invalid")
    return int(match.group(1))


def _verify_postgres_toolchain(container_id: str, source_engine: Engine) -> int:
    server_major = _server_major(source_engine)
    dump_major = _container_tool_major(
        container_id, tool="pg_dump", pattern=_PG_DUMP_VERSION
    )
    restore_major = _container_tool_major(
        container_id, tool="pg_restore", pattern=_PG_RESTORE_VERSION
    )
    return _validate_postgres_majors(server_major, dump_major, restore_major)


def _validate_postgres_majors(
    server_major: int, dump_major: int, restore_major: int
) -> int:
    if (
        server_major != 18
        or dump_major != server_major
        or restore_major != server_major
    ):
        raise BackupSmokeError("PostgreSQL server and backup tools are not version 18")
    return server_major


def _run_private_dump(
    container_id: str,
    *,
    database: str,
    schema: str,
    username: str,
    destination: Path,
    native_transport: NativeBackupTransport | None = None,
) -> tuple[str, int]:
    if not _DATABASE.fullmatch(database) or not _SCHEMA.fullmatch(schema):
        raise BackupSmokeError("source backup identity is invalid")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o600)
    except OSError:
        raise BackupSmokeError(
            "private database archive could not be created"
        ) from None

    arguments = [
        _docker_executable() if native_transport is None else "",
        "exec",
        container_id,
        "pg_dump",
        "--no-password",
        "--username",
        username,
        "--format=custom",
        "--no-owner",
        "--no-acl",
        f"--schema={schema}",
        f"--dbname={database}",
    ]
    child_environment = (
        _docker_environment()
        if native_transport is None
        else _native_libpq_environment(native_transport, database=database)
    )
    if native_transport is not None:
        arguments = [
            str(_native_tool_path("pg_dump", native_transport)),
            "--no-password",
            "--format=custom",
            "--no-owner",
            "--no-acl",
            f"--schema={schema}",
        ]
    process: subprocess.Popen[bytes] | None = None
    selector: selectors.BaseSelector | None = None
    total = 0
    digest = hashlib.sha256()
    deadline = time.monotonic() + MAX_COMMAND_SECONDS
    try:
        process = subprocess.Popen(  # noqa: S603 - fixed Docker CLI, validated IDs, no shell
            arguments,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=child_environment,
        )
        if process.stdout is None:
            raise BackupSmokeError("database archive stream was unavailable")
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            while True:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    raise BackupSmokeError(
                        "database archive command exceeded its time bound"
                    )
                ready = selector.select(min(0.5, remaining_time))
                for key, _ in ready:
                    chunk = os.read(key.fd, _CHUNK_SIZE)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if total + len(chunk) > MAX_DATABASE_ARCHIVE_BYTES:
                        raise BackupSmokeError(
                            "database archive exceeded its size bound"
                        )
                    total += len(chunk)
                    digest.update(chunk)
                    output.write(chunk)
                if process.poll() is not None and not selector.get_map():
                    break
            return_code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
            if return_code != 0 or total == 0:
                raise BackupSmokeError("database archive command failed")
            output.flush()
            os.fsync(output.fileno())
        return digest.hexdigest(), total
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("database archive command failed") from None
    finally:
        if selector is not None:
            with suppress(Exception):
                selector.close()
        if process is not None:
            if process.poll() is None:
                with suppress(Exception):
                    process.kill()
            with suppress(Exception):
                process.wait(timeout=2)
            if process.stdout is not None:
                with suppress(Exception):
                    process.stdout.close()
        if descriptor >= 0:
            with suppress(OSError):
                os.close(descriptor)
        if process is None or process.returncode != 0:
            with suppress(OSError):
                destination.unlink(missing_ok=True)


def _verify_private_archive(
    path: Path, *, expected_digest: str, expected_size: int
) -> None:
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_size != expected_size
            or not 0 < expected_size <= MAX_DATABASE_ARCHIVE_BYTES
            or (os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077)
        ):
            raise BackupSmokeError("private database archive failed verification")
        digest = hashlib.sha256()
        total = 0
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_ino != info.st_ino
            or opened.st_dev != info.st_dev
        ):
            os.close(descriptor)
            raise BackupSmokeError(
                "private database archive changed during verification"
            )
        with os.fdopen(descriptor, "rb") as archive:
            while True:
                chunk = archive.read(min(_CHUNK_SIZE, expected_size - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    raise BackupSmokeError("private database archive exceeded its size")
                digest.update(chunk)
        if total != expected_size or digest.hexdigest() != expected_digest:
            raise BackupSmokeError("private database archive digest changed")
    except BackupSmokeError:
        raise
    except OSError, ValueError:
        raise BackupSmokeError(
            "private database archive is missing or unreadable"
        ) from None


def _restore_private_dump(
    container_id: str,
    *,
    database: str,
    username: str,
    archive_path: Path,
    native_transport: NativeBackupTransport | None = None,
) -> None:
    if not _DATABASE.fullmatch(database):
        raise BackupSmokeError("target database identity is invalid")
    arguments = (
        [
            _docker_executable(),
            "exec",
            "-i",
            container_id,
            "pg_restore",
            "--no-password",
            "--username",
            username,
            "--exit-on-error",
            "--single-transaction",
            "--no-owner",
            "--no-privileges",
            f"--dbname={database}",
        ]
        if native_transport is None
        else [
            str(_native_tool_path("pg_restore", native_transport)),
            "--no-password",
            "--exit-on-error",
            "--single-transaction",
            "--no-owner",
            "--no-privileges",
            f"--dbname={database}",
        ]
    )
    child_environment = (
        _docker_environment()
        if native_transport is None
        else _native_libpq_environment(native_transport, database=database)
    )
    try:
        with archive_path.open("rb") as archive:
            completed = subprocess.run(  # noqa: S603 - fixed Docker CLI, validated IDs, no shell
                arguments,
                check=False,
                shell=False,
                stdin=archive,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=MAX_COMMAND_SECONDS,
                env=child_environment,
            )
    except Exception:
        raise BackupSmokeError("database restore command failed") from None
    if completed.returncode != 0:
        raise BackupSmokeError("database restore command failed")


def _validate_report_digest(value: object, size: object) -> str:
    if (
        not isinstance(value, str)
        or not value.startswith("sha256:")
        or not _SHA256.fullmatch(value.removeprefix("sha256:"))
        or isinstance(size, bool)
        or not isinstance(size, int)
        or not 1 <= size <= 100 * 1024 * 1024
    ):
        raise BackupSmokeError("canonical scan report metadata is invalid")
    return value


def _source_state(
    source: _ScanServiceContext,
    managed: _ManagedEnvironment,
    *,
    organisation_id: str,
    scan_id: str,
) -> tuple[str, _SourceState]:
    context_url = make_url(source.engine.url)
    _assert_context_database_matches_managed(context_url, managed.database_url)
    if not _QUEUE.fullmatch(source.queue_name):
        raise BackupSmokeError("source scan queue is not run-owned")
    if not _SOURCE_BUCKET.fullmatch(source.bucket):
        raise BackupSmokeError("source evidence bucket is not run-owned")
    expected_bucket_prefix = f"{managed.base_bucket[:22]}-it-"
    if not source.bucket.startswith(expected_bucket_prefix):
        raise BackupSmokeError("source evidence bucket is not managed")

    try:
        with source.engine.connect() as connection:
            database: object = connection.execute(
                text("SELECT current_database()")
            ).scalar_one()
            schema: object = connection.execute(
                text("SELECT current_schema()")
            ).scalar_one()
    except Exception:
        raise BackupSmokeError(
            "source database identity could not be verified"
        ) from None
    if not isinstance(database, str) or not isinstance(schema, str):
        raise BackupSmokeError("source database identity is invalid")
    schema = _source_schema_identity(
        context_url,
        current_database=database,
        current_schema=schema,
        native_transport=managed.native_transport,
    )

    from repocheck_api.models import (
        EvidenceObject,
        Organisation,
        Scan,
        ScanProcessingJob,
    )
    from sqlalchemy import func

    try:
        with source.sessions() as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            organisation_ids = tuple(
                session.scalars(
                    select(Organisation.id)
                    .order_by(Organisation.id)
                    .limit(MAX_ORGANISATIONS + 1)
                ).all()
            )
            if (
                not organisation_ids
                or len(organisation_ids) > MAX_ORGANISATIONS
                or organisation_id not in organisation_ids
                or any(
                    not isinstance(item, str) or _canonical_uuid(item) != item
                    for item in organisation_ids
                )
            ):
                raise BackupSmokeError("source organisations are outside the bound")
            records = session.scalars(
                select(EvidenceObject)
                .order_by(EvidenceObject.organisation_id, EvidenceObject.id)
                .limit(MAX_EVIDENCE_OBJECTS + 1)
            ).all()
            if len(records) > MAX_EVIDENCE_OBJECTS:
                raise BackupSmokeError("source evidence count exceeded its bound")
            evidence: list[EvidenceMetadata] = []
            organisation_evidence_counts = dict.fromkeys(organisation_ids, 0)
            total_bytes = 0
            for record in records:
                owner = record.organisation_id
                if owner not in organisation_evidence_counts:
                    raise BackupSmokeError("source evidence has a foreign organisation")
                metadata = _validate_evidence_metadata(record, owner)
                total_bytes += metadata.size_bytes
                if total_bytes > MAX_EVIDENCE_TOTAL_BYTES:
                    raise BackupSmokeError(
                        "source evidence total exceeded its size bound"
                    )
                organisation_evidence_counts[owner] += 1
                evidence.append(metadata)

            scan = session.scalar(
                select(Scan).where(
                    Scan.id == scan_id,
                    Scan.organisation_id == organisation_id,
                )
            )
            if scan is None or scan.status != "completed":
                raise BackupSmokeError("canonical source scan is not completed")
            report_digest = _validate_report_digest(
                scan.report_digest, scan.report_size_bytes
            )
            retained_digest = _validate_report_digest(
                scan.retained_report_digest, scan.retained_report_size_bytes
            )
            active_jobs = session.scalar(
                select(func.count())
                .select_from(ScanProcessingJob)
                .where(
                    (ScanProcessingJob.status.in_(("pending", "processing")))
                    | ScanProcessingJob.lease_token.is_not(None)
                )
            )
            if active_jobs != 0:
                raise BackupSmokeError("source database is not quiescent")
            active_transactions: int = session.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() "
                    "AND pid <> pg_backend_pid() "
                    "AND backend_type = 'client backend' "
                    "AND xact_start IS NOT NULL"
                )
            ).scalar_one()
            if active_transactions != 0:
                raise BackupSmokeError("source database has active client transactions")
            canonical_scan = _CanonicalScan(
                scan_id=scan.id,
                organisation_id=scan.organisation_id,
                evidence_id=scan.evidence_id,
                status=scan.status,
                report_digest=report_digest,
                report_size_bytes=scan.report_size_bytes,
                retained_report_digest=retained_digest,
                retained_report_size_bytes=scan.retained_report_size_bytes,
            )
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("source canonical data could not be verified") from None

    try:
        queue_depth = source.redis_client.llen(source.queue_name)
    except Exception:
        raise BackupSmokeError("source scan queue could not be inspected") from None
    if (
        isinstance(queue_depth, bool)
        or not isinstance(queue_depth, int)
        or queue_depth != 0
    ):
        raise BackupSmokeError("source scan queue is not empty")

    primary_evidence = next(
        (item for item in evidence if item.evidence_id == canonical_scan.evidence_id),
        None,
    )
    if (
        primary_evidence is None
        or primary_evidence.organisation_id != organisation_id
        or primary_evidence.sha256
        != canonical_scan.retained_report_digest.removeprefix("sha256:")
        or primary_evidence.size_bytes != canonical_scan.retained_report_size_bytes
    ):
        raise BackupSmokeError(
            "canonical scan evidence does not match its retained report"
        )
    return schema, _SourceState(
        organisation_ids=organisation_ids,
        evidence=tuple(evidence),
        organisation_evidence_counts=organisation_evidence_counts,
        total_evidence_bytes=total_bytes,
        scan=canonical_scan,
        primary_evidence=primary_evidence,
    )


def _target_names() -> tuple[str, str, str]:
    ownership_id = uuid4().hex
    database = f"{_TARGET_DATABASE_PREFIX}{ownership_id}_test"
    bucket = f"{_TARGET_BUCKET_PREFIX}{ownership_id}"
    marker = f"{_DATABASE_MARKER_PREFIX}{ownership_id}"
    if not _DATABASE.fullmatch(database) or not _BUCKET.fullmatch(bucket):
        raise BackupSmokeError("new recovery resource identity is invalid")
    return database, bucket, marker


def _admin_url(managed: _ManagedEnvironment) -> URL:
    query = {
        key: value
        for key, value in managed.database_url.query.items()
        if key != "options"
    }
    return managed.database_url.set(database="postgres", query=query)


def _target_url(managed: _ManagedEnvironment, database: str, schema: str) -> URL:
    if not _DATABASE.fullmatch(database) or not _SCHEMA.fullmatch(schema):
        raise BackupSmokeError("target database identity is invalid")
    query = {
        key: value
        for key, value in managed.database_url.query.items()
        if key != "options"
    }
    query["options"] = f"-csearch_path={schema}"
    return managed.database_url.set(database=database, query=query)


def _new_admin_engine(managed: _ManagedEnvironment) -> Engine:
    try:
        return create_engine(
            _admin_url(managed),
            poolclass=NullPool,
            pool_pre_ping=True,
            connect_args={
                "connect_timeout": 5,
                # Bound CREATE/COMMENT/DROP as well as connection establishment;
                # a blocked DROP must not prevent independent bucket cleanup.
                "options": "-cstatement_timeout=30000 -clock_timeout=5000",
            },
        )
    except Exception:
        raise BackupSmokeError("managed PostgreSQL admin connection failed") from None


def _create_database(engine: Engine, database: str) -> None:
    if not _DATABASE.fullmatch(database):
        raise BackupSmokeError("target database identity is invalid")
    try:
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as connection:
            connection.exec_driver_sql(
                f'CREATE DATABASE "{database}" TEMPLATE template0'
            )
    except Exception:
        raise BackupSmokeError("owned target database could not be created") from None


def _mark_database(engine: Engine, database: str, marker: str) -> None:
    if not _DATABASE.fullmatch(database) or not marker.startswith(
        _DATABASE_MARKER_PREFIX
    ):
        raise BackupSmokeError("target database ownership marker is invalid")
    marker_value = marker.removeprefix(_DATABASE_MARKER_PREFIX)
    if not _UUID_HEX.fullmatch(marker_value):
        raise BackupSmokeError("target database ownership marker is invalid")
    try:
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as connection:
            connection.exec_driver_sql(
                f"COMMENT ON DATABASE \"{database}\" IS '{marker}'"
            )
    except Exception:
        raise BackupSmokeError(
            "target database ownership could not be recorded"
        ) from None


def _drop_owned_database(engine: Engine, database: str, marker: str) -> None:
    marker_value = marker.removeprefix(_DATABASE_MARKER_PREFIX)
    if (
        not _DATABASE.fullmatch(database)
        or not _UUID_HEX.fullmatch(marker_value)
        or database != f"{_TARGET_DATABASE_PREFIX}{marker_value}_test"
    ):
        raise BackupSmokeError("owned target database identity is invalid")
    try:
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as connection:
            current_user: object = connection.exec_driver_sql(
                "SELECT current_user"
            ).scalar_one()
            row = connection.exec_driver_sql(
                "SELECT pg_get_userbyid(datdba), obj_description(oid, 'pg_database') "
                "FROM pg_database WHERE datname = %s",
                (database,),
            ).one_or_none()
            if row is None:
                return
            owner, recorded_marker = row
            if owner != current_user or recorded_marker not in (None, marker):
                raise BackupSmokeError("target database cleanup ownership failed")
            connection.exec_driver_sql(f'DROP DATABASE "{database}"')
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("owned target database cleanup failed") from None


def _head_bucket_is_missing(client: S3Client, bucket: str) -> bool:
    try:
        client.head_bucket(Bucket=bucket)
    except Exception as error:
        response = getattr(error, "response", None)
        if not isinstance(response, Mapping):
            raise BackupSmokeError("target bucket preflight failed") from None
        metadata = response.get("ResponseMetadata")
        code = response.get("Error")
        if (
            isinstance(metadata, Mapping)
            and metadata.get("HTTPStatusCode") == 404
            and isinstance(code, Mapping)
            and code.get("Code") in {"404", "NoSuchBucket", "NotFound"}
        ):
            return True
        raise BackupSmokeError("target bucket preflight failed") from None
    return False


def _list_bucket_keys(client: S3Client, bucket: str) -> tuple[str, ...]:
    keys: list[str] = []
    token: str | None = None
    for _ in range(MAX_OBJECT_PAGE_COUNT):
        try:
            if token is None:
                response = client.list_objects_v2(Bucket=bucket, MaxKeys=1_000)
            else:
                response = client.list_objects_v2(
                    Bucket=bucket,
                    MaxKeys=1_000,
                    ContinuationToken=token,
                )
        except Exception:
            raise BackupSmokeError(
                "target bucket contents could not be checked"
            ) from None
        contents = response.get("Contents", [])
        if not isinstance(contents, list):
            raise BackupSmokeError("target bucket listing is invalid")
        for item in contents:
            key = item.get("Key") if isinstance(item, Mapping) else None
            if not isinstance(key, str) or not key or len(key) > 512:
                raise BackupSmokeError("target bucket key is invalid")
            keys.append(key)
            if len(keys) > MAX_EVIDENCE_OBJECTS:
                raise BackupSmokeError("target bucket object count exceeded its bound")
        if response.get("IsTruncated") is not True:
            return tuple(sorted(keys))
        next_token = response.get("NextContinuationToken")
        if not isinstance(next_token, str) or not next_token or next_token == token:
            raise BackupSmokeError("target bucket pagination is invalid")
        token = next_token
    raise BackupSmokeError("target bucket page count exceeded its bound")


def _delete_owned_bucket(
    client: S3Client, bucket: str, owned_keys: Sequence[str]
) -> None:
    if not _BUCKET.fullmatch(bucket):
        raise BackupSmokeError("owned target bucket identity is invalid")
    actual_keys = _list_bucket_keys(client, bucket)
    owned = set(owned_keys)
    if len(owned) != len(owned_keys) or any(not key for key in owned):
        raise BackupSmokeError("owned target bucket key record is invalid")
    keys_to_delete = sorted(owned.intersection(actual_keys))
    for offset in range(0, len(keys_to_delete), 1_000):
        objects: list[ObjectIdentifierTypeDef] = [
            {"Key": key} for key in keys_to_delete[offset : offset + 1_000]
        ]
        if not objects:
            continue
        try:
            response = client.delete_objects(
                Bucket=bucket,
                Delete={"Objects": objects, "Quiet": True},
            )
        except Exception:
            raise BackupSmokeError("owned target evidence cleanup failed") from None
        if response.get("Errors"):
            raise BackupSmokeError("owned target evidence cleanup failed")
    remaining = _list_bucket_keys(client, bucket)
    if remaining:
        raise BackupSmokeError("target bucket contains unowned objects")
    try:
        client.delete_bucket(Bucket=bucket)
    except Exception:
        raise BackupSmokeError("owned target bucket cleanup failed") from None


def _private_directory() -> tempfile.TemporaryDirectory[str]:
    try:
        directory = tempfile.TemporaryDirectory(prefix="vulnweave-backup-smoke-")
        os.chmod(directory.name, 0o700)
        info = os.stat(directory.name, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            directory.cleanup()
            raise BackupSmokeError("private backup directory permissions are unsafe")
        return directory
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError(
            "private backup directory could not be created"
        ) from None


def _evidence_manifest_digest(evidence: Sequence[EvidenceMetadata]) -> str:
    manifest = [
        {
            "id": item.evidence_id,
            "organisationId": item.organisation_id,
            "sha256": item.sha256,
            "objectKey": item.object_key,
            "sizeBytes": item.size_bytes,
            "contentType": item.content_type,
            "immutable": True,
        }
        for item in evidence
    ]
    return hashlib.sha256(_canonical_json(manifest)).hexdigest()


def _copy_evidence_to_target(
    source: _ScanServiceContext,
    *,
    target_store: _EvidenceStore,
    evidence: Sequence[EvidenceMetadata],
    directory: Path,
    owned_keys: list[str],
) -> None:
    total = 0
    for item in evidence:
        path = directory / f"evidence-{item.evidence_id}.bin"
        _write_verified_evidence_backup(
            source.store,
            item,
            path,
            total_bytes_so_far=total,
        )
        total += item.size_bytes
        _verify_private_evidence_backup(path, item)
        owned_keys.append(item.object_key)
        try:
            with path.open("rb") as payload:
                target_store.put_if_absent(
                    item.object_key,
                    payload,
                    sha256=item.sha256,
                    size_bytes=item.size_bytes,
                    content_type=item.content_type,
                )
        except Exception:
            raise BackupSmokeError("retained evidence restore failed") from None


def _verify_restored_scan(
    engine: Engine, schema: str, source_scan: _CanonicalScan
) -> None:
    from repocheck_api.models import EvidenceObject, Scan
    from sqlalchemy.orm import Session as OrmSession

    try:
        with OrmSession(engine) as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            scan = session.scalar(
                select(Scan).where(
                    Scan.id == source_scan.scan_id,
                    Scan.organisation_id == source_scan.organisation_id,
                )
            )
            evidence = session.scalar(
                select(EvidenceObject).where(
                    EvidenceObject.id == source_scan.evidence_id,
                    EvidenceObject.organisation_id == source_scan.organisation_id,
                )
            )
            if (
                scan is None
                or evidence is None
                or scan.evidence_id != source_scan.evidence_id
                or scan.status != source_scan.status
                or scan.report_digest != source_scan.report_digest
                or scan.report_size_bytes != source_scan.report_size_bytes
                or scan.retained_report_digest != source_scan.retained_report_digest
                or scan.retained_report_size_bytes
                != source_scan.retained_report_size_bytes
                or evidence.sha256
                != source_scan.retained_report_digest.removeprefix("sha256:")
                or evidence.size_bytes != source_scan.retained_report_size_bytes
                or evidence.immutable is not True
            ):
                raise BackupSmokeError("restored canonical scan data did not match")
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError(
            "restored canonical scan could not be verified"
        ) from None


def _reconcile_target(
    engine: Engine,
    *,
    reader: _EvidenceReader,
    organisation_ids: Sequence[str],
    expected_counts: Mapping[str, int],
    primary_organisation_id: str,
) -> tuple[dict[str, object], ...]:
    from repocheck_api.evidence.reconcile import reconcile_evidence
    from sqlalchemy.orm import Session as OrmSession

    summaries: list[dict[str, object]] = []
    try:
        for organisation_id in organisation_ids:
            with OrmSession(engine) as session, session.begin():
                session.execute(text("SET TRANSACTION READ ONLY"))
                session.execute(text("SET LOCAL statement_timeout = '30s'"))
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                summary = reconcile_evidence(
                    session,
                    reader,
                    organisation_id=organisation_id,
                    page_size=100,
                )
            expected = expected_counts[organisation_id]
            _assert_reconciliation_matches(
                summary,
                expected_count=expected,
                require_nonempty=organisation_id == primary_organisation_id,
            )
            summaries.append(
                {
                    "organisationId": summary.organisation_id,
                    "status": summary.status,
                    "checked": summary.checked,
                    "verified": summary.verified,
                    "failed": summary.failed,
                }
            )
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("restored evidence reconciliation failed") from None
    return tuple(summaries)


def _assert_reconciliation_matches(
    summary: Any, *, expected_count: int, require_nonempty: bool
) -> None:
    expected_status = "verified" if expected_count else "empty"
    if (
        isinstance(expected_count, bool)
        or not isinstance(expected_count, int)
        or expected_count < 0
        or summary.checked != expected_count
        or summary.verified != expected_count
        or summary.failed != 0
        or summary.status != expected_status
        or (require_nonempty and expected_count == 0)
    ):
        raise BackupSmokeError("restored evidence reconciliation did not match")


def _queue_must_remain_empty(source: _ScanServiceContext) -> None:
    try:
        depth = source.redis_client.llen(source.queue_name)
    except Exception:
        raise BackupSmokeError(
            "scan queue could not be checked after restore"
        ) from None
    if isinstance(depth, bool) or not isinstance(depth, int) or depth != 0:
        raise BackupSmokeError("restore unexpectedly enqueued scan work")


def _run_backup_restore_smoke(
    source: _ScanServiceContext,
    managed: _ManagedEnvironment,
    *,
    organisation_id: str,
    scan_id: str,
    source_revision: str,
) -> BackupRestoreResult:
    transport = managed.native_transport
    container_id = (
        _resolve_managed_service_containers(managed)
        if transport is None
        else transport.fixture_container_id
    )
    schema, source_state = _source_state(
        source,
        managed,
        organisation_id=organisation_id,
        scan_id=scan_id,
    )
    postgres_major = (
        _verify_postgres_toolchain(container_id, source.engine)
        if transport is None
        else _verify_native_postgres_toolchain(transport, source.engine)
    )
    source_snapshot = _snapshot_schema(source.engine, schema)
    database_name, bucket_name, database_marker = _target_names()
    archive_path: Path
    archive_digest: str
    archive_size: int
    owned_keys: list[str] = []
    target_engine: Engine | None = None
    admin_engine = _new_admin_engine(managed)
    created_bucket = False

    def create_database() -> None:
        _create_database(admin_engine, database_name)

    def mark_database() -> None:
        _mark_database(admin_engine, database_name, database_marker)

    def create_bucket() -> None:
        nonlocal created_bucket
        if not _head_bucket_is_missing(source.s3, bucket_name):
            raise BackupSmokeError("random target bucket already exists")
        try:
            source.s3.create_bucket(Bucket=bucket_name)
        except Exception:
            raise BackupSmokeError("owned target bucket could not be created") from None
        created_bucket = True

    def drop_database() -> None:
        _drop_owned_database(admin_engine, database_name, database_marker)

    def delete_bucket() -> None:
        if created_bucket:
            _delete_owned_bucket(source.s3, bucket_name, owned_keys)

    try:
        with _private_directory() as private_directory:
            private_path = Path(private_directory)
            archive_path = private_path / "schema.dump"
            archive_digest, archive_size = _run_private_dump(
                container_id,
                database=managed.database_url.database or "",
                schema=schema,
                username=managed.database_url.username or "",
                destination=archive_path,
                **({"native_transport": transport} if transport is not None else {}),
            )
            _verify_private_archive(
                archive_path,
                expected_digest=archive_digest,
                expected_size=archive_size,
            )
            with _owned_target_resources(
                create_database=create_database,
                create_bucket=create_bucket,
                mark_database=mark_database,
                drop_database=drop_database,
                delete_bucket=delete_bucket,
            ):
                target_engine = create_engine(
                    _target_url(managed, database_name, schema),
                    poolclass=NullPool,
                    pool_pre_ping=True,
                    connect_args={"connect_timeout": 5},
                )
                try:
                    _restore_private_dump(
                        container_id,
                        database=database_name,
                        username=managed.database_url.username or "",
                        archive_path=archive_path,
                        **(
                            {"native_transport": transport}
                            if transport is not None
                            else {}
                        ),
                    )
                    if _server_major(target_engine) != postgres_major:
                        raise BackupSmokeError(
                            "restored PostgreSQL major version changed"
                        )
                    _copy_evidence_to_target(
                        source,
                        target_store=_build_target_store(source.s3, bucket_name),
                        evidence=source_state.evidence,
                        directory=private_path,
                        owned_keys=owned_keys,
                    )
                    target_keys = _list_bucket_keys(source.s3, bucket_name)
                    if target_keys != tuple(
                        sorted(item.object_key for item in source_state.evidence)
                    ):
                        raise BackupSmokeError(
                            "restored evidence object set did not match"
                        )
                    target_snapshot = _snapshot_schema(target_engine, schema)
                    if target_snapshot != source_snapshot:
                        raise BackupSmokeError(
                            "restored database snapshot did not match"
                        )
                    _verify_restored_scan(target_engine, schema, source_state.scan)
                    _queue_must_remain_empty(source)
                    reconciliation = _reconcile_target(
                        target_engine,
                        reader=_build_target_store(source.s3, bucket_name),
                        organisation_ids=source_state.organisation_ids,
                        expected_counts=source_state.organisation_evidence_counts,
                        primary_organisation_id=organisation_id,
                    )
                    _queue_must_remain_empty(source)
                    manifest: dict[str, object] = {
                        "version": "managed-backup-restore-v1",
                        "scope": "disposable-dogfood-backup-restore-smoke",
                        "status": "verified",
                        "sourceRevision": source_revision,
                        "organisationId": organisation_id,
                        "scanId": source_state.scan.scan_id,
                        "primaryEvidenceId": source_state.primary_evidence.evidence_id,
                        "postgresMajor": postgres_major,
                        "schema": schema,
                        "migrationVersion": source_snapshot.migration_version,
                        "database": {
                            "tableCount": len(source_snapshot.tables),
                            "rowCount": source_snapshot.total_rows,
                            "tableSetSha256": source_snapshot.table_set_digest,
                            "tableRowsSha256": source_snapshot.table_rows_digest,
                            "archiveSha256": archive_digest,
                            "archiveBytes": archive_size,
                        },
                        "evidence": {
                            "objectCount": len(source_state.evidence),
                            "bytes": source_state.total_evidence_bytes,
                            "metadataSha256": _evidence_manifest_digest(
                                source_state.evidence
                            ),
                            "organisations": list(reconciliation),
                        },
                        "queueDepthAfterRestore": 0,
                    }
                    if transport is not None:
                        manifest["version"] = "native-backup-restore-v2"
                        manifest["transport"] = "native-libpq"
                        manifest["fixtureContainerId"] = transport.fixture_container_id
                    return BackupRestoreResult(public_manifest=manifest)
                finally:
                    target_engine.dispose()
                    target_engine = None
    finally:
        if target_engine is not None:
            with suppress(Exception):
                target_engine.dispose()
        admin_engine.dispose()


def _build_target_store(client: S3Client, bucket: str) -> _EvidenceStore:
    from repocheck_api.evidence.storage import S3EvidenceStore

    return S3EvidenceStore(client, bucket)


def run_backup_restore_smoke(
    source: _ScanServiceContext,
    *,
    organisation_id: str,
    scan_id: str,
    source_revision: str,
    native_toolchain: NativePostgresToolchain | None = None,
    environ: Mapping[str, str] | None = None,
) -> BackupRestoreResult:
    """Back up and restore one managed, quiescent dogfood dataset.

    The managed environment guard is checked before touching the supplied
    service context. Exceptions intentionally use fixed messages so command,
    database, object-store and credential details cannot escape into evidence.
    """
    used_environment = os.environ if environ is None else environ
    if (
        "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ
        or "REPOCHECK_QUALIFICATION_PROVIDER" in used_environment
    ):
        from qualification_context import require_native_context

        context = require_native_context(environ=used_environment)
        if (
            context.schema_version != "itworx.native-source-qualification/v2"
            or native_toolchain is None
            or native_toolchain.probe_image_id != context.probe_image_id
            or source_revision != context.source_revision
        ):
            raise BackupSmokeError("verified native backup toolchain is required")
        database_url = make_url(used_environment["REPOCHECK_TEST_DATABASE_URL"])
        managed = _ManagedEnvironment(
            compose_project=context.compose_project,
            network_id=context.network_id,
            job_container_id=used_environment["REPOCHECK_TEST_JOB_CONTAINER_ID"],
            database_url=database_url,
            s3_endpoint=used_environment["REPOCHECK_TEST_S3_ENDPOINT"],
            base_bucket=used_environment["REPOCHECK_TEST_S3_BUCKET"],
            redis_url=used_environment["REPOCHECK_TEST_REDIS_URL"],
            native_transport=NativeBackupTransport(
                context.fixture_container_ids["postgres"],
                native_toolchain,
                database_url,
            ),
        )
    else:
        if native_toolchain is not None or not _managed_context_allowed(
            used_environment
        ):
            raise BackupSmokeError("managed full-runner guard refused this context")
        managed = _managed_environment(used_environment, platform=sys.platform)
    organisation_id = _canonical_uuid(organisation_id)
    scan_id = _canonical_uuid(scan_id)
    if not isinstance(source_revision, str) or not _REVISION.fullmatch(source_revision):
        raise BackupSmokeError("source revision must be a full lowercase commit id")
    try:
        return _run_backup_restore_smoke(
            source,
            managed,
            organisation_id=organisation_id,
            scan_id=scan_id,
            source_revision=source_revision,
        )
    except BackupSmokeError:
        raise
    except Exception:
        raise BackupSmokeError("managed backup and restore smoke failed") from None
