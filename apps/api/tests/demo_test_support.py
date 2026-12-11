"""Exercise the real offline demo CLI against owned disposable services."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import boto3
import redis
from botocore.config import Config
from mypy_boto3_s3 import S3Client
from mypy_boto3_s3.type_defs import ObjectIdentifierTypeDef
from repocheck_api.db import build_session_factory
from repocheck_api.demo.dataset import DEMO_ORGANISATION_ID, definition_digest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
DATA_SCHEMA = "vulnweave_demo_v1"
MARKER_KEY = ".vulnweave-demo/ownership-v1.json"
STANDALONE_PROJECT = "REPOCHECK_STANDALONE_DEMO_PROJECT"
_SERVICE_INSPECT = (
    '{{.Id}}|{{index .Config.Labels "com.docker.compose.project"}}|'
    '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|'
    "{{range $name, $network := .NetworkSettings.Networks}}{{$name}};{{end}}|"
    "{{range .Mounts}}{{.Type}}:{{.Name}}:{{.Destination}};{{end}}|"
    "{{json .NetworkSettings.Ports}}"
)


def _standalone_demo_services(environ: Mapping[str, str], platform: str) -> None:
    project = environ.get(STANDALONE_PROJECT, "")
    ids = environ.get("REPOCHECK_STANDALONE_DEMO_CONTAINERS", "").split()
    endpoint = environ.get("REPOCHECK_STANDALONE_DEMO_SOCKET", "")
    password = environ.get("REPOCHECK_TEST_S3_SECRET_KEY", "")
    error = "Standalone demo requires its own live loopback Compose services."
    if (
        platform != "linux"
        or environ.get("GITEA_ACTIONS") == "true"
        or environ.get("REPOCHECK_TEST_SERVICES") != "1"
        or not re.fullmatch(r"vulnweave-qa-[0-9a-f]{24}", project)
        or len(ids) != 3
        or len(set(ids)) != 3
        or not all(re.fullmatch(r"[0-9a-f]{64}", identity) for identity in ids)
        or not endpoint.startswith("unix:///")
        or not Path(endpoint.removeprefix("unix://")).is_socket()
        or not re.fullmatch(r"[0-9a-f]{48}", password)
        or environ.get("REPOCHECK_TEST_S3_ACCESS_KEY") != "vulnweave_test"
        or environ.get("REPOCHECK_TEST_S3_BUCKET") != "vulnweave-evidence-test"
        or environ.get("REPOCHECK_TEST_S3_REGION") != "us-east-1"
    ):
        raise RuntimeError(error)
    docker = shutil.which("docker")
    if not docker or not Path(docker).is_absolute():
        raise RuntimeError(error)
    # Read only service identity, mounts, networks and bindings. The full
    # container configuration includes the disposable credentials.
    try:
        inspected = subprocess.run(  # noqa: S603 - fixed query, validated container IDs
            [
                docker,
                "--host",
                endpoint,
                "container",
                "inspect",
                "--format",
                _SERVICE_INSPECT,
                *ids,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        ports = {}
        services = (
            ("postgres", 5432, "/var/lib/postgresql"),
            ("minio", 9000, "/data"),
            ("redis", 6379, "/data"),
        )
        for line, identity, (service, internal_port, mount) in zip(
            inspected.stdout.splitlines(), ids, services, strict=True
        ):
            expected = [
                identity,
                project,
                service,
                "running",
                f"{project}_default;",
                f"volume:{project}_{service}-data:{mount};",
            ]
            *facts, bindings_json = line.split("|")
            if facts != expected:
                raise RuntimeError(error)
            bindings = json.loads(bindings_json)
            exposed = {f"{internal_port}/tcp"}
            if service == "minio":
                exposed.add("9001/tcp")
            if not isinstance(bindings, dict) or set(bindings) != exposed:
                raise RuntimeError(error)
            for container_port, published in bindings.items():
                [binding] = published
                host_port = binding["HostPort"]
                if (
                    binding != {"HostIp": "127.0.0.1", "HostPort": host_port}
                    or not re.fullmatch(r"[1-9][0-9]{0,4}", host_port)
                    or int(host_port) > 65535
                ):
                    raise RuntimeError(error)
                if container_port == f"{internal_port}/tcp":
                    ports[service] = host_port
    except OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError:
        raise RuntimeError(error) from None
    required = {
        "REPOCHECK_TEST_DATABASE_URL": (
            f"postgresql+psycopg://vulnweave_test:{password}"
            f"@127.0.0.1:{ports['postgres']}/vulnweave_standalone_test"
        ),
        "REPOCHECK_TEST_S3_ENDPOINT": f"http://127.0.0.1:{ports['minio']}",
        "REPOCHECK_TEST_REDIS_URL": f"redis://127.0.0.1:{ports['redis']}/0",
    }
    if any(environ.get(key) != value for key, value in required.items()):
        raise RuntimeError(error)


def _guard_derived_demo(environ: Mapping[str, str]) -> None:
    if "REPOCHECK_DEMO_DATABASE_URL" not in environ:
        return
    base = make_url(environ["REPOCHECK_TEST_DATABASE_URL"])
    demo = make_url(environ["REPOCHECK_DEMO_DATABASE_URL"])
    if (
        re.fullmatch(r"vw_[0-9a-f]{32}_demo", demo.database or "") is None
        or demo != base.set(database=demo.database)
        or environ.get("REPOCHECK_ENV") != "development"
        or environ.get("REPOCHECK_DEMO_OFFLINE") != "1"
        or re.fullmatch(r"[0-9a-f]{64}", environ.get("REPOCHECK_DEMO_HMAC_KEY_HEX", ""))
        is None
        or any(
            environ.get("REPOCHECK_DEMO_" + demo_key)
            != environ.get("REPOCHECK_TEST_" + test_key)
            for demo_key, test_key in (
                ("S3_ENDPOINT_URL", "S3_ENDPOINT"),
                ("S3_ACCESS_KEY", "S3_ACCESS_KEY"),
                ("S3_SECRET_KEY", "S3_SECRET_KEY"),
                ("S3_REGION", "S3_REGION"),
                ("REDIS_URL", "REDIS_URL"),
            )
        )
    ):
        raise RuntimeError("Demo derived resource boundary is invalid.")


def guard_managed_demo(
    environ: Mapping[str, str], *, platform: str = sys.platform
) -> None:
    """Require the service boundary of the actual validation runner."""
    if (
        "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ
        or "REPOCHECK_QUALIFICATION_PROVIDER" in environ
    ):
        from qualification_context import require_native_context

        if platform != "linux":
            raise RuntimeError("Managed demo service boundary is required.")
        context = require_native_context(environ=environ)
        if context.schema_version != "itworx.native-source-qualification/v2":
            raise RuntimeError("Native demo requires the v2 qualification boundary.")
        _guard_derived_demo(environ)
        return
    if STANDALONE_PROJECT in os.environ or STANDALONE_PROJECT in environ:
        _standalone_demo_services(environ, platform)
        _guard_derived_demo(environ)
        return
    try:
        database = make_url(environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        storage = urlsplit(environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        queue = urlsplit(environ.get("REPOCHECK_TEST_REDIS_URL", ""))
        allowed = (
            platform == "linux"
            and environ.get("GITEA_ACTIONS") == "true"
            and environ.get("REPOCHECK_TEST_SERVICES") == "1"
            and environ.get("REQUESTED_PROFILE") in {"full", "test", "security"}
            and re.fullmatch(
                r"vwevidence-[0-9]+-[0-9]+",
                environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", ""),
            )
            is not None
            and database.drivername == "postgresql+psycopg"
            and database.host == "postgres"
            and database.port == 5432
            and (database.database or "").endswith("_test")
            and not database.query
            and storage.scheme == "http"
            and storage.hostname == "minio"
            and storage.port == 9000
            and storage.path in {"", "/"}
            and not storage.query
            and not storage.fragment
            and not storage.username
            and queue.scheme == "redis"
            and queue.hostname == "redis"
            and queue.port == 6379
            and queue.path == "/0"
            and not queue.query
            and not queue.fragment
        )
    except ValueError, TypeError:
        allowed = False
    if not allowed:
        raise RuntimeError("Managed demo service boundary is required.")


def run_demo_cli(
    environment: dict[str, str],
    operation: str,
    *,
    confirmation: str = "demo-v1",
    expect_success: bool = True,
    expected_error_code: str | None = None,
) -> dict[str, str]:
    guard_managed_demo(environment)
    if operation not in {"initialize", "reset"}:
        raise ValueError("Unsupported demo operation.")
    result = subprocess.run(  # noqa: S603 — fixed module and allowlisted operation; no shell.
        [
            sys.executable,
            "-m",
            "repocheck_api.demo",
            operation,
            "--offline",
            "--confirm",
            confirmation,
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        timeout=180,
        check=False,
    )
    # Never echo captured process output: providers may return sensitive diagnostics.
    if not expect_success:
        if result.returncode == 0:
            raise AssertionError(
                "Demo operation unexpectedly accepted an unsafe boundary."
            )
        if expected_error_code is not None:
            if re.fullmatch(r"DEMO_[A-Z0-9_]{1,64}", expected_error_code) is None:
                raise ValueError("Expected demo error code is invalid.")
            codes = re.findall(rb"\bDEMO_[A-Z0-9_]{1,64}\b", result.stderr)
            if codes != [expected_error_code.encode("ascii")]:
                raise AssertionError(
                    "Demo operation did not refuse at the expected boundary."
                )
        return {"operation": operation, "refused": "true"}
    match = re.fullmatch(
        rf"Demo {operation} complete: version=(demo-v1) definition_digest=sha256:([0-9a-f]{{64}})\s*",
        result.stdout.decode("utf-8", errors="replace"),
    )
    if result.returncode != 0 or match is None or match[2] != definition_digest():
        codes = re.findall(rb"\bDEMO_[A-Z0-9_]{1,64}\b", result.stderr)
        code = codes[-1].decode("ascii") if codes else "DEMO_ACCEPTANCE_FAILED"
        raise AssertionError(
            f"Actual demo CLI did not complete its canonical seed ({code})."
        )
    return {"operation": operation, "version": match[1], "definition_digest": match[2]}


@dataclass
class DemoServiceContext:
    environment: dict[str, str] = field(repr=False)
    database_url: URL = field(repr=False)
    data_url: URL = field(repr=False)
    engine: Engine = field(repr=False)
    sessions: sessionmaker[Session] = field(repr=False)
    s3: S3Client = field(repr=False)
    bucket: str
    redis_client: redis.Redis = field(repr=False)
    queue_name: str
    marker: dict[str, object]


def _cleanup_owned_services(
    s3: S3Client, bucket: str | None, redis_client: redis.Redis, queue_name: str | None
) -> None:
    first_error: Exception | None = None
    try:
        if bucket is not None:
            listing = s3.list_objects_v2(Bucket=bucket, MaxKeys=1000)
            assert not listing.get("IsTruncated"), (
                "Disposable demo cleanup exceeded its bound."
            )
            objects: list[ObjectIdentifierTypeDef] = [
                {"Key": item["Key"]} for item in listing.get("Contents", [])
            ]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
            s3.delete_bucket(Bucket=bucket)
    except Exception as error:
        first_error = error
    try:
        if queue_name is not None:
            redis_client.delete(queue_name)
    except Exception as error:
        if first_error is None:
            first_error = error
    if first_error is not None:
        raise first_error


@contextmanager
def managed_demo_database() -> Iterator[DemoServiceContext]:
    environment = os.environ.copy()
    guard_managed_demo(environment)
    base_url = make_url(environment["REPOCHECK_TEST_DATABASE_URL"])
    database_name = f"vw_{uuid4().hex}_demo"
    assert re.fullmatch(r"vw_[0-9a-f]{32}_demo", database_name)
    database_url = base_url.set(database=database_name)
    data_url = database_url.set(query={"options": f"-csearch_path={DATA_SCHEMA}"})
    administrator = create_engine(
        base_url,
        isolation_level="AUTOCOMMIT",
        poolclass=NullPool,
        connect_args={"connect_timeout": 5},
    )
    data_engine = create_engine(
        data_url, poolclass=NullPool, connect_args={"connect_timeout": 5}
    )
    marker_engine = create_engine(
        database_url, poolclass=NullPool, connect_args={"connect_timeout": 5}
    )
    s3: S3Client = boto3.client(
        "s3",
        endpoint_url=environment["REPOCHECK_TEST_S3_ENDPOINT"],
        aws_access_key_id=environment["REPOCHECK_TEST_S3_ACCESS_KEY"],
        aws_secret_access_key=environment["REPOCHECK_TEST_S3_SECRET_KEY"],
        region_name=environment.get("REPOCHECK_TEST_S3_REGION", "us-east-1"),
        config=Config(
            connect_timeout=3,
            read_timeout=10,
            retries={"max_attempts": 1},
            s3={"addressing_style": "path"},
        ),
    )
    redis_client = redis.Redis.from_url(
        environment["REPOCHECK_TEST_REDIS_URL"],
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    bucket: str | None = None
    queue_name: str | None = None
    created = False
    try:
        with administrator.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{database_name}"')
        created = True
        environment.update(
            {
                "REPOCHECK_ENV": "development",
                "REPOCHECK_DEMO_OFFLINE": "1",
                "REPOCHECK_DEMO_DATABASE_URL": database_url.render_as_string(
                    hide_password=False
                ),
                "REPOCHECK_DEMO_S3_ENDPOINT_URL": environment[
                    "REPOCHECK_TEST_S3_ENDPOINT"
                ],
                "REPOCHECK_DEMO_S3_ACCESS_KEY": environment[
                    "REPOCHECK_TEST_S3_ACCESS_KEY"
                ],
                "REPOCHECK_DEMO_S3_SECRET_KEY": environment[
                    "REPOCHECK_TEST_S3_SECRET_KEY"
                ],
                "REPOCHECK_DEMO_S3_REGION": environment.get(
                    "REPOCHECK_TEST_S3_REGION", "us-east-1"
                ),
                "REPOCHECK_DEMO_REDIS_URL": environment["REPOCHECK_TEST_REDIS_URL"],
                "REPOCHECK_DEMO_HMAC_KEY_HEX": secrets.token_hex(32),
            }
        )
        run_demo_cli(environment, "initialize")
        with marker_engine.connect() as connection:
            marker, digest = connection.execute(
                text(
                    "SELECT marker, marker_sha256 FROM vulnweave_demo_control.ownership WHERE singleton=true"
                )
            ).one()
        encoded = json.dumps(
            marker, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        assert hashlib.sha256(encoded).hexdigest() == digest
        assert marker["database_name"] == database_name
        assert marker["organisation_id"] == DEMO_ORGANISATION_ID
        assert marker["definition_digest"] == definition_digest()
        assert re.fullmatch(r"vulnweave-demo-v1-[0-9a-f]{32}", marker["bucket"])
        assert marker["queue_name"] == "vulnweave:demo-v1:" + marker[
            "bucket"
        ].removeprefix("vulnweave-demo-v1-")
        response = s3.get_object(Bucket=marker["bucket"], Key=MARKER_KEY)
        with response["Body"] as body:
            assert body.read(4097) == encoded
        bucket, queue_name = marker["bucket"], marker["queue_name"]
        yield DemoServiceContext(
            environment,
            database_url,
            data_url,
            data_engine,
            build_session_factory(data_engine),
            s3,
            bucket,
            redis_client,
            queue_name,
            marker,
        )
    finally:
        data_engine.dispose()
        marker_engine.dispose()
        try:
            # Only this fixture's proven bucket/key; production reset never deletes evidence.
            _cleanup_owned_services(s3, bucket, redis_client, queue_name)
        finally:
            try:
                s3.close()
            finally:
                try:
                    redis_client.close()
                finally:
                    try:
                        if created:
                            # No FORCE, termination, enumeration or shared cleanup.
                            with administrator.connect() as connection:
                                connection.exec_driver_sql(
                                    f'DROP DATABASE "{database_name}"'
                                )
                    finally:
                        administrator.dispose()
