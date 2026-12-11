"""Offline initialization and reset for the isolated demo dataset."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Never
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import Connection, Engine, create_engine, func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.pool import NullPool

SUPPORTED_DEMO_VERSION = "demo-v1"
SUPPORTED_STORY_PROFILE = "canonical-workflows-v1"
SUPPORTED_ESTATE_PROFILE = "canonical-estate-v1"
SUPPORTED_PLATFORM_PROFILE = "canonical-platform-v1"
SUPPORTED_EVIDENCE_PROFILE = "canonical-evidence-v1"
OFFLINE_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_OFFLINE"
DATABASE_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_DATABASE_URL"
S3_ENDPOINT_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_S3_ENDPOINT_URL"
S3_ACCESS_KEY_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_S3_ACCESS_KEY"
S3_SECRET_KEY_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_S3_SECRET_KEY"  # noqa: S105
S3_REGION_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_S3_REGION"
REDIS_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_REDIS_URL"
HMAC_ENVIRONMENT_VARIABLE = "REPOCHECK_DEMO_HMAC_KEY_HEX"

DATA_SCHEMA = "vulnweave_demo_v1"
CONTROL_SCHEMA = "vulnweave_demo_control"
CONTROL_TABLE = "ownership"
OWNER_MARKER_KEY = ".vulnweave-demo/ownership-v1.json"
BUCKET_PREFIX = "vulnweave-demo-v1-"
QUEUE_PREFIX = "vulnweave:demo-v1:"
HMAC_KEY_ID = "vulnweave-demo-v1-hmac"
MAX_MARKER_BYTES = 4_096
MAX_BUCKET_OBJECTS = 10_000
MAX_BUCKET_PAGES = MAX_BUCKET_OBJECTS // 1_000 + 1
_LOCK_CLASS_ID = 0x56574445
_LOCK_OBJECT_ID = 0x44454D4F
_DATA_TABLE_NAMES = frozenset({"alembic_version"})
_INSERT_DATABASE_MARKER_SQL = (
    'INSERT INTO "vulnweave_demo_control"."ownership" '
    "(singleton, marker, marker_sha256) "
    "VALUES (true, CAST(:marker AS jsonb), :digest)"
)
_SELECT_DATABASE_MARKER_SQL = (
    'SELECT marker::text, marker_sha256 FROM "vulnweave_demo_control"."ownership" '
    "WHERE singleton = true"
)
_DATABASE_CONNECT_TIMEOUT_SECONDS = 5
_SAFE_DATABASE_QUERY_KEYS = frozenset(
    {"sslmode", "sslrootcert", "target_session_attrs", "connect_timeout"}
)


class DemoResetError(RuntimeError):
    """A fixed, safe failure code for an offline demo operation."""

    def __init__(self, code: str) -> None:
        if not re.fullmatch(r"DEMO_[A-Z0-9_]{1,64}", code):
            code = "DEMO_OPERATION_FAILED"
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _DemoConfig:
    database_url: URL = field(repr=False)
    database_name: str
    s3_endpoint_url: str = field(repr=False)
    s3_access_key: str = field(repr=False)
    s3_secret_key: str = field(repr=False)
    s3_region: str
    redis_url: str = field(repr=False)
    hmac_key_hex: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class _DemoResult:
    operation: Literal["initialize", "reset"]
    version: str
    definition_digest: str
    story_profile: str | None = None
    story_definition_digest: str | None = None


def _parse_database_url(value: object) -> URL:
    if (
        type(value) is not str
        or not value
        or "#" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise DemoResetError("DEMO_DATABASE_URL_INVALID")
    try:
        url = make_url(value)
        # SQLAlchemy drops empty query values. Check the original pairs as well
        # so an empty or repeated timeout cannot disappear before validation.
        pairs = parse_qsl(
            urlsplit(value).query, keep_blank_values=True, strict_parsing=True
        )
    except Exception:
        raise DemoResetError("DEMO_DATABASE_URL_INVALID") from None
    if (
        url.drivername != "postgresql+psycopg"
        or not isinstance(url.database, str)
        or not url.database.endswith("_demo")
        or len(url.database) > 63
        or re.fullmatch(r"[a-z][a-z0-9_]*_demo", url.database) is None
        or not url.host
        or not url.username
        or url.password is None
    ):
        raise DemoResetError("DEMO_DATABASE_URL_INVALID")
    if (
        len({key for key, _ in pairs}) != len(pairs)
        or any(key not in _SAFE_DATABASE_QUERY_KEYS or not item for key, item in pairs)
        or any(
            key == "connect_timeout" and item != str(_DATABASE_CONNECT_TIMEOUT_SECONDS)
            for key, item in pairs
        )
    ):
        raise DemoResetError("DEMO_DATABASE_URL_INVALID")
    if any(
        key not in _SAFE_DATABASE_QUERY_KEYS
        or isinstance(item, tuple)
        or not isinstance(item, str)
        for key, item in url.query.items()
    ):
        raise DemoResetError("DEMO_DATABASE_URL_INVALID")
    hostname = url.host.lower()
    try:
        loopback = ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        loopback = hostname in {
            "localhost",
            "postgres",
            "host.docker.internal",
        }
    if not loopback and url.query.get("sslmode") != "verify-full":
        raise DemoResetError("DEMO_DATABASE_URL_INVALID")
    return url


def _validate_s3_endpoint(value: object) -> str:
    if type(value) is not str or not value:
        raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID") from None
    if (
        parts.scheme not in {"http", "https"}
        or host is None
        or parts.username is not None
        or parts.password is not None
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
        or (port is not None and not 1 <= port <= 65_535)
    ):
        raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID")
    if parts.scheme == "http":
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host.lower() in {
                "localhost",
                "minio",
                "host.docker.internal",
            }
        if not loopback:
            raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID")
    return value


def _validate_redis_url(value: object) -> str:
    if type(value) is not str or not value:
        raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID") from None
    if (
        parts.scheme not in {"redis", "rediss"}
        or parts.hostname is None
        or parts.query
        or parts.fragment
        or (port is not None and not 1 <= port <= 65_535)
    ):
        raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID")
    if parts.scheme == "redis" and parts.hostname.lower() not in {
        "localhost",
        "redis",
        "host.docker.internal",
    }:
        try:
            loopback = ipaddress.ip_address(parts.hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID")
    return value


def _load_config(environ: Mapping[str, str] | None = None) -> _DemoConfig:
    env = os.environ if environ is None else environ
    database_url = _parse_database_url(env.get(DATABASE_ENVIRONMENT_VARIABLE))
    endpoint = _validate_s3_endpoint(env.get(S3_ENDPOINT_ENVIRONMENT_VARIABLE))
    redis_url = _validate_redis_url(env.get(REDIS_ENVIRONMENT_VARIABLE))
    access_key = env.get(S3_ACCESS_KEY_ENVIRONMENT_VARIABLE)
    secret_key = env.get(S3_SECRET_KEY_ENVIRONMENT_VARIABLE)
    region = env.get(S3_REGION_ENVIRONMENT_VARIABLE, "us-east-1")
    hmac_key = env.get(HMAC_ENVIRONMENT_VARIABLE)
    if (
        not access_key
        or not secret_key
        or re.fullmatch(r"[a-z0-9-]{1,32}", region) is None
        or re.fullmatch(r"[0-9a-fA-F]{64}", hmac_key or "") is None
        or env.get("REPOCHECK_DEMO_S3_BUCKET") is not None
    ):
        raise DemoResetError("DEMO_CONFIGURATION_INVALID")
    return _DemoConfig(
        database_url=database_url,
        database_name=database_url.database or "",
        s3_endpoint_url=endpoint,
        s3_access_key=access_key,
        s3_secret_key=secret_key,
        s3_region=region,
        redis_url=redis_url,
        hmac_key_hex=SecretStr(hmac_key or ""),
    )


def _authorize_operation(*, offline_requested: bool, confirmed_version: str) -> None:
    if (
        offline_requested is not True
        or os.environ.get(OFFLINE_ENVIRONMENT_VARIABLE) != "1"
        or os.environ.get("REPOCHECK_ENV", "").lower() in {"prod", "production"}
    ):
        raise DemoResetError("DEMO_OFFLINE_GATE_REQUIRED")
    if confirmed_version != SUPPORTED_DEMO_VERSION:
        raise DemoResetError("DEMO_VERSION_CONFIRMATION_REQUIRED")


def _schema_scoped_url(url: URL) -> URL:
    query = dict(url.query)
    query["options"] = f"-csearch_path={DATA_SCHEMA}"
    return url.set(query=query)


def _create_database_engine(url: URL) -> Engine:
    try:
        return create_engine(
            url,
            poolclass=NullPool,
            pool_pre_ping=True,
            connect_args={
                "application_name": "vulnweave-demo-offline",
                "connect_timeout": _DATABASE_CONNECT_TIMEOUT_SECONDS,
            },
        )
    except Exception:
        raise DemoResetError("DEMO_DATABASE_CONFIGURATION_INVALID") from None


@contextmanager
def _exclusive_database_connection(engine: Engine) -> Iterator[Connection]:
    connection = engine.connect()
    acquired = False
    try:
        acquired = bool(
            connection.execute(
                text("SELECT pg_try_advisory_lock(:class_id, :object_id)"),
                {"class_id": _LOCK_CLASS_ID, "object_id": _LOCK_OBJECT_ID},
            ).scalar_one()
        )
        connection.commit()
        if not acquired:
            raise DemoResetError("DEMO_OPERATION_BUSY")
        yield connection
    finally:
        if acquired:
            with suppress(Exception):
                connection.rollback()
                connection.execute(
                    text("SELECT pg_advisory_unlock(:class_id, :object_id)"),
                    {"class_id": _LOCK_CLASS_ID, "object_id": _LOCK_OBJECT_ID},
                )
                connection.commit()
        connection.close()


def _assert_database_identity(connection: Connection, expected_name: str) -> None:
    actual_name: str = connection.execute(
        text("SELECT current_database()")
    ).scalar_one()
    if actual_name != expected_name:
        raise DemoResetError("DEMO_DATABASE_IDENTITY_MISMATCH")
    # Autovacuum workers are server maintenance that PostgreSQL schedules itself
    # in any recently written database; every other session still refuses.
    other_connections: int = connection.execute(
        text(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND pid <> pg_backend_pid() "
            "AND backend_type <> 'autovacuum worker'"
        )
    ).scalar_one()
    if type(other_connections) is not int or other_connections != 0:
        raise DemoResetError("DEMO_DATABASE_HAS_OTHER_CONNECTIONS")


def _is_system_schema(name: str) -> bool:
    return (
        name in {"pg_catalog", "information_schema", "public"}
        or re.fullmatch(r"pg_toast(?:_temp)?(?:_[0-9]+)?", name) is not None
        or re.fullmatch(r"pg_temp_[0-9]+", name) is not None
    )


def _user_schema_names(connection: Connection) -> set[str]:
    names: set[str] = set(
        connection.execute(text("SELECT nspname FROM pg_namespace")).scalars()
    )
    if "public" not in names:
        raise DemoResetError("DEMO_DATABASE_SCHEMA_INVENTORY_INVALID")
    return {name for name in names if not _is_system_schema(name)} | {"public"}


def _schema_relation_names(
    connection: Connection, schema: str
) -> tuple[set[str], set[str]]:
    rows = connection.execute(
        text(
            "SELECT c.relname, c.relkind "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "WHERE n.nspname = :schema"
        ),
        {"schema": schema},
    ).all()
    table_names = {name for name, kind in rows if kind in {"r", "p"}}
    unsafe_relations = {name for name, kind in rows if kind in {"v", "m", "S", "f"}}
    return table_names, unsafe_relations


def _schema_has_routines(connection: Connection, schema: str) -> bool:
    return bool(
        connection.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM pg_proc AS p "
                "JOIN pg_namespace AS n ON n.oid = p.pronamespace "
                "WHERE n.nspname = :schema AND p.prokind IN ('f', 'p', 'a', 'w')"
                ")"
            ),
            {"schema": schema},
        ).scalar_one()
    )


def _schema_has_user_defined_types(connection: Connection, schema: str) -> bool:
    return bool(
        connection.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM pg_type AS t "
                "JOIN pg_namespace AS n ON n.oid = t.typnamespace "
                "WHERE n.nspname = :schema AND ("
                "t.typtype IN ('d', 'e', 'r', 'm') OR "
                "(t.typtype = 'c' AND NOT EXISTS ("
                "SELECT 1 FROM pg_class AS relation "
                "WHERE relation.oid = t.typrelid "
                "AND relation.relnamespace = t.typnamespace "
                "AND relation.relkind IN ('r', 'p')"
                ")) OR "
                "(t.typtype = 'b' AND NOT EXISTS ("
                "SELECT 1 FROM pg_type AS element_type "
                "JOIN pg_class AS relation ON relation.oid = element_type.typrelid "
                "WHERE element_type.oid = t.typelem "
                "AND element_type.typtype = 'c' "
                "AND relation.relnamespace = element_type.typnamespace "
                "AND relation.relkind IN ('r', 'p')"
                "))"
                ")"
                ")"
            ),
            {"schema": schema},
        ).scalar_one()
    )


def _validate_schema_snapshot(
    *,
    operation: Literal["initialize", "reset"],
    user_schemas: set[str],
    public_relations: set[str],
    data_tables: set[str],
    control_tables: set[str],
    unsafe_relations: set[str],
    expected_data_tables: set[str],
) -> None:
    if public_relations or unsafe_relations:
        raise DemoResetError("DEMO_DATABASE_SCHEMA_INVENTORY_INVALID")
    if operation == "initialize":
        if user_schemas != {"public"} or data_tables or control_tables:
            raise DemoResetError("DEMO_DATABASE_NOT_EMPTY")
        return
    if (
        user_schemas != {"public", DATA_SCHEMA, CONTROL_SCHEMA}
        or data_tables != expected_data_tables
        or control_tables != {CONTROL_TABLE}
    ):
        raise DemoResetError("DEMO_DATABASE_SCHEMA_INVENTORY_INVALID")


def _database_schema_snapshot(
    connection: Connection,
    *,
    operation: Literal["initialize", "reset"],
    expected_data_tables: set[str],
) -> None:
    schemas = _user_schema_names(connection)
    public_tables, public_unsafe = _schema_relation_names(connection, "public")
    checked_schemas = (
        ("public",)
        if operation == "initialize"
        else ("public", DATA_SCHEMA, CONTROL_SCHEMA)
    )
    if operation == "initialize":
        data_tables: set[str] = set()
        control_tables: set[str] = set()
        unsafe_relations = public_unsafe
    else:
        data_tables, data_unsafe = _schema_relation_names(connection, DATA_SCHEMA)
        control_tables, control_unsafe = _schema_relation_names(
            connection, CONTROL_SCHEMA
        )
        unsafe_relations = public_unsafe | data_unsafe | control_unsafe
    if any(
        _schema_has_routines(connection, schema)
        or _schema_has_user_defined_types(connection, schema)
        for schema in checked_schemas
    ):
        unsafe_relations.add("routine-or-type")
    _validate_schema_snapshot(
        operation=operation,
        user_schemas=schemas,
        public_relations=public_tables | public_unsafe,
        data_tables=data_tables,
        control_tables=control_tables,
        unsafe_relations=unsafe_relations,
        expected_data_tables=expected_data_tables,
    )


def _canonical_json(value: dict[str, object]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _build_owner_marker(
    *,
    dataset: Any,
    database_name: str,
    bucket: str,
    queue_name: str,
) -> tuple[dict[str, object], bytes, str]:
    definition_digest = dataset.definition_digest()
    marker: dict[str, object] = {
        "bucket": bucket,
        "control_schema": CONTROL_SCHEMA,
        "data_schema": DATA_SCHEMA,
        "definition_digest": definition_digest,
        "database_name": database_name,
        "organisation_id": dataset.DEMO_ORGANISATION_ID,
        "organisation_slug": dataset.DEMO_ORGANISATION_SLUG,
        "owner_id": str(uuid4()),
        "queue_name": queue_name,
        "version": dataset.DEMO_VERSION,
    }
    encoded = _canonical_json(marker)
    return marker, encoded, hashlib.sha256(encoded).hexdigest()


def _validate_owner_marker(
    marker: object,
    *,
    marker_digest: object,
    dataset: Any,
    database_name: str,
) -> dict[str, object]:
    expected_keys = {
        "bucket",
        "control_schema",
        "data_schema",
        "definition_digest",
        "database_name",
        "organisation_id",
        "organisation_slug",
        "owner_id",
        "queue_name",
        "version",
    }
    if type(marker) is not dict or set(marker) != expected_keys:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    marker_values = marker
    bucket = marker_values.get("bucket")
    queue_name = marker_values.get("queue_name")
    owner_id = marker_values.get("owner_id")
    try:
        owner_is_uuid = isinstance(owner_id, str) and str(UUID(owner_id)) == owner_id
    except ValueError:
        owner_is_uuid = False
    expected_suffix = (
        bucket[len(BUCKET_PREFIX) :]
        if isinstance(bucket, str) and bucket.startswith(BUCKET_PREFIX)
        else ""
    )
    expected = {
        "control_schema": CONTROL_SCHEMA,
        "data_schema": DATA_SCHEMA,
        "definition_digest": dataset.definition_digest(),
        "database_name": database_name,
        "organisation_id": dataset.DEMO_ORGANISATION_ID,
        "organisation_slug": dataset.DEMO_ORGANISATION_SLUG,
        "version": dataset.DEMO_VERSION,
    }
    digest = hashlib.sha256(_canonical_json(marker_values)).hexdigest()
    if (
        not owner_is_uuid
        or type(marker_digest) is not str
        or marker_digest != digest
        or any(marker_values.get(key) != value for key, value in expected.items())
        or not isinstance(bucket, str)
        or re.fullmatch(r"[a-f0-9]{32}", expected_suffix) is None
        or queue_name != f"{QUEUE_PREFIX}{expected_suffix}"
    ):
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    return marker_values


def _bucket_name_from_suffix(suffix: str) -> str:
    if re.fullmatch(r"[a-f0-9]{32}", suffix) is None:
        raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID")
    return f"{BUCKET_PREFIX}{suffix}"


def _queue_name_from_suffix(suffix: str) -> str:
    if re.fullmatch(r"[a-f0-9]{32}", suffix) is None:
        raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID")
    return f"{QUEUE_PREFIX}{suffix}"


def _validate_queue_boundary(redis_client: Any, queue_name: str) -> None:
    try:
        key_type = redis_client.type(queue_name)
        if isinstance(key_type, bytes):
            key_type = key_type.decode("ascii", errors="strict")
        if key_type == "none":
            return
        if key_type != "list":
            raise DemoResetError("DEMO_QUEUE_BOUNDARY_INVALID")
        length = redis_client.llen(queue_name)
    except DemoResetError:
        raise
    except Exception:
        raise DemoResetError("DEMO_QUEUE_UNAVAILABLE") from None
    if type(length) is not int or length != 0:
        raise DemoResetError("DEMO_QUEUE_NOT_EMPTY")


def _valid_demo_evidence_key(key: object, organisation_id: str) -> bool:
    if not isinstance(key, str):
        return False
    match = re.fullmatch(
        re.escape(organisation_id) + r"/([0-9a-f]{2})/([0-9a-f]{64})", key
    )
    return match is not None and match.group(1) == match.group(2)[:2]


def _validate_bucket_keys(
    keys: Sequence[object], *, organisation_id: str, allow_marker: bool
) -> None:
    if len(keys) > MAX_BUCKET_OBJECTS:
        raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
    for key in keys:
        if allow_marker and key == OWNER_MARKER_KEY:
            continue
        if not _valid_demo_evidence_key(key, organisation_id):
            raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")


def _expected_data_tables(metadata: Any) -> set[str]:
    return set(metadata.tables) | _DATA_TABLE_NAMES


def _validated_migration_assets(directory: Path) -> Path:
    if (
        not stat.S_ISDIR(directory.lstat().st_mode)
        or not stat.S_ISREG((directory / "env.py").lstat().st_mode)
        or not stat.S_ISDIR((directory / "versions").lstat().st_mode)
    ):
        raise DemoResetError("DEMO_MIGRATION_FAILED")
    revisions = [
        path
        for path in (directory / "versions").glob("*.py")
        if path.name != "__init__.py"
    ]
    if not revisions or any(
        not stat.S_ISREG(path.lstat().st_mode) for path in revisions
    ):
        raise DemoResetError("DEMO_MIGRATION_FAILED")
    return directory


def _migration_directory() -> Path:
    """Resolve trusted packaged assets, or the exact editable source layout."""
    try:
        module = Path(__file__).resolve(strict=True)
        if module.parts[-3:] != ("repocheck_api", "demo", "reset.py"):
            raise DemoResetError("DEMO_MIGRATION_FAILED")
        packaged = module.parents[1] / "_migrations"
        if os.path.lexists(packaged):
            # An invalid installed bundle must never silently select source assets.
            return _validated_migration_assets(packaged)
        if module.parts[-4:] != ("src", "repocheck_api", "demo", "reset.py"):
            raise DemoResetError("DEMO_MIGRATION_FAILED")
        return _validated_migration_assets(module.parents[3] / "migrations")
    except Exception:
        raise DemoResetError("DEMO_MIGRATION_FAILED") from None


def _run_migrations(database_url: URL) -> None:
    prior_database_url = os.environ.get("REPOCHECK_DATABASE_URL")
    rendered_url = database_url.render_as_string(hide_password=False)
    os.environ["REPOCHECK_DATABASE_URL"] = rendered_url
    try:
        from alembic import command
        from alembic.config import Config

        migrations = _migration_directory()
        config = Config()
        config.set_main_option("script_location", str(migrations))
        config.set_main_option("sqlalchemy.url", rendered_url.replace("%", "%%"))
        command.upgrade(config, "head")
    except Exception:
        raise DemoResetError("DEMO_MIGRATION_FAILED") from None
    finally:
        if prior_database_url is None:
            os.environ.pop("REPOCHECK_DATABASE_URL", None)
        else:
            os.environ["REPOCHECK_DATABASE_URL"] = prior_database_url


def _create_s3_client(config: _DemoConfig) -> Any:
    try:
        import boto3
        from botocore.config import Config

        return boto3.client(
            "s3",
            region_name=config.s3_region,
            endpoint_url=config.s3_endpoint_url,
            aws_access_key_id=config.s3_access_key,
            aws_secret_access_key=config.s3_secret_key,
            config=Config(
                connect_timeout=3,
                read_timeout=10,
                retries={"max_attempts": 2, "mode": "standard"},
                s3={"addressing_style": "path"},
            ),
        )
    except Exception:
        raise DemoResetError("DEMO_STORAGE_CONFIGURATION_INVALID") from None


def _create_redis_clients(config: _DemoConfig, queue_name: str) -> tuple[Any, Any]:
    observer = None
    queue = None
    try:
        import redis

        from repocheck_api.scans.queue import RedisScanQueue

        observer = redis.Redis.from_url(
            config.redis_url,
            decode_responses=True,
            socket_connect_timeout=1,
            socket_timeout=2,
            max_connections=4,
        )
        queue = RedisScanQueue(config.redis_url, queue_name=queue_name)
        return observer, queue
    except Exception:
        if queue is not None:
            _safe_close(queue)
        if observer is not None:
            _safe_close(observer)
        raise DemoResetError("DEMO_QUEUE_CONFIGURATION_INVALID") from None


def _safe_close(resource: Any) -> None:
    with suppress(Exception):
        resource.close()


def _safe_dispose(engine: Engine) -> None:
    with suppress(Exception):
        engine.dispose()


def _s3_error_code(error: Exception) -> str:
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        return ""
    detail = response.get("Error")
    if not isinstance(detail, dict):
        return ""
    code = detail.get("Code")
    return code if isinstance(code, str) else ""


def _create_owned_bucket(client: Any, bucket: str, region: str) -> None:
    try:
        from botocore.exceptions import ClientError

        try:
            client.head_bucket(Bucket=bucket)
        except ClientError as error:
            if _s3_error_code(error) not in {"404", "NoSuchBucket", "NotFound"}:
                raise DemoResetError("DEMO_STORAGE_UNAVAILABLE") from None
        else:
            raise DemoResetError("DEMO_STORAGE_BUCKET_ALREADY_EXISTS")

        if region == "us-east-1":
            client.create_bucket(Bucket=bucket)
        else:
            client.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": region},
            )
        if _list_bucket_keys(client, bucket):
            raise DemoResetError("DEMO_STORAGE_BUCKET_NOT_EMPTY")
    except DemoResetError:
        raise
    except Exception:
        raise DemoResetError("DEMO_STORAGE_UNAVAILABLE") from None


def _list_bucket_keys(client: Any, bucket: str) -> list[str]:
    keys: list[str] = []
    continuation: str | None = None
    seen_tokens: set[str] = set()
    pages = 0
    try:
        while True:
            if pages >= MAX_BUCKET_PAGES:
                raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
            pages += 1
            request: dict[str, object] = {"Bucket": bucket, "MaxKeys": 1_000}
            if continuation is not None:
                request["ContinuationToken"] = continuation
            response = client.list_objects_v2(**request)
            contents = response.get("Contents", [])
            if not isinstance(contents, list):
                raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
            for item in contents:
                if not isinstance(item, dict) or not isinstance(item.get("Key"), str):
                    raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
                keys.append(item["Key"])
                if len(keys) > MAX_BUCKET_OBJECTS:
                    raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
            is_truncated = response.get("IsTruncated")
            if type(is_truncated) is not bool:
                raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
            if not is_truncated:
                return keys
            next_token = response.get("NextContinuationToken")
            if (
                not isinstance(next_token, str)
                or not next_token
                or next_token == continuation
                or next_token in seen_tokens
            ):
                raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
            seen_tokens.add(next_token)
            continuation = next_token
    except DemoResetError:
        raise
    except Exception:
        raise DemoResetError("DEMO_STORAGE_UNAVAILABLE") from None


def _put_owner_marker(client: Any, bucket: str, payload: bytes) -> None:
    if len(payload) > MAX_MARKER_BYTES:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    try:
        client.put_object(
            Bucket=bucket,
            Key=OWNER_MARKER_KEY,
            Body=payload,
            ContentType="application/json",
            IfNoneMatch="*",
        )
    except Exception:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_WRITE_FAILED") from None


def _read_owner_marker(client: Any, bucket: str) -> dict[str, object]:
    try:
        response = client.get_object(Bucket=bucket, Key=OWNER_MARKER_KEY)
        body = response.get("Body")
        if body is None:
            raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
        try:
            payload = body.read(MAX_MARKER_BYTES + 1)
        finally:
            with suppress(Exception):
                body.close()
    except DemoResetError:
        raise
    except Exception:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID") from None
    if not isinstance(payload, bytes) or len(payload) > MAX_MARKER_BYTES:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    try:
        marker = json.loads(payload)
    except ValueError, UnicodeError:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID") from None
    if type(marker) is not dict or _canonical_json(marker) != payload:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    return marker


def _write_database_marker(
    connection: Connection, marker: dict[str, object], marker_digest: str
) -> None:
    connection.exec_driver_sql(f'CREATE SCHEMA "{CONTROL_SCHEMA}"')
    connection.exec_driver_sql(f'CREATE SCHEMA "{DATA_SCHEMA}"')
    connection.exec_driver_sql(
        f'CREATE TABLE "{CONTROL_SCHEMA}"."{CONTROL_TABLE}" ('
        "singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton), "
        "marker jsonb NOT NULL, "
        "marker_sha256 varchar(64) NOT NULL CHECK (length(marker_sha256) = 64), "
        "created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    )
    connection.execute(
        text(_INSERT_DATABASE_MARKER_SQL),
        {"marker": _canonical_json(marker).decode("ascii"), "digest": marker_digest},
    )
    connection.commit()


def _load_database_marker(connection: Connection) -> tuple[dict[str, object], str]:
    try:
        rows = connection.execute(text(_SELECT_DATABASE_MARKER_SQL)).all()
    except Exception:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID") from None
    if (
        len(rows) != 1
        or not isinstance(rows[0][0], str)
        or not isinstance(rows[0][1], str)
    ):
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    try:
        marker = json.loads(rows[0][0])
    except ValueError, UnicodeError:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID") from None
    if type(marker) is not dict:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    return marker, rows[0][1]


def _verify_s3_ownership(
    client: Any,
    *,
    marker: dict[str, object],
    expected_marker_digest: str,
) -> None:
    bucket = marker.get("bucket")
    organisation_id = marker.get("organisation_id")
    if not isinstance(bucket, str) or not isinstance(organisation_id, str):
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
    try:
        client.head_bucket(Bucket=bucket)
    except Exception:
        raise DemoResetError("DEMO_STORAGE_UNAVAILABLE") from None
    s3_marker = _read_owner_marker(client, bucket)
    if (
        s3_marker != marker
        or hashlib.sha256(_canonical_json(s3_marker)).hexdigest()
        != expected_marker_digest
    ):
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_MISMATCH")
    keys = _list_bucket_keys(client, bucket)
    _validate_bucket_keys(keys, organisation_id=organisation_id, allow_marker=True)
    if OWNER_MARKER_KEY not in keys:
        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")


def _assert_org_scope_and_data(
    connection: Connection,
    *,
    metadata: Any,
    organisation_id: str,
    organisation_slug: str,
    organisation_name: str,
) -> bool:
    scoped = connection.execution_options(schema_translate_map={None: DATA_SCHEMA})
    organisations = scoped.execute(
        select(
            metadata.tables["organisations"].c.id,
            metadata.tables["organisations"].c.slug,
            metadata.tables["organisations"].c.name,
            metadata.tables["organisations"].c.mode,
        )
    ).all()
    if not organisations:
        for table in metadata.tables.values():
            if table.name == "alembic_version":
                continue
            count = scoped.execute(select(func.count()).select_from(table)).scalar_one()
            if type(count) is not int or count != 0:
                raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")
        return False
    if len(organisations) != 1 or tuple(organisations[0]) != (
        organisation_id,
        organisation_slug,
        organisation_name,
        "demo",
    ):
        raise DemoResetError("DEMO_ORGANISATION_MODE_INVALID")

    for table in metadata.tables.values():
        if "organisation_id" not in table.c:
            continue
        identifiers: set[object] = set(
            scoped.execute(select(table.c.organisation_id).distinct()).scalars().all()
        )
        if identifiers - {None, organisation_id}:
            raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")

    # Offline demo databases must not retain human sessions, OIDC transactions,
    # federation bindings or bearer-token material, even for the demo tenant.
    for table_name in (
        "api_tokens",
        "browser_sessions",
        "federated_identities",
        "oidc_login_transactions",
    ):
        table = metadata.tables[table_name]
        count = scoped.execute(select(func.count()).select_from(table)).scalar_one()
        if type(count) is not int or count != 0:
            raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")

    membership = metadata.tables["organisation_memberships"]
    user = metadata.tables["users"]
    demo_users: set[object] = set(
        scoped.execute(
            select(membership.c.user_id).where(
                membership.c.organisation_id == organisation_id
            )
        )
        .scalars()
        .all()
    )
    users: set[object] = set(scoped.execute(select(user.c.id)).scalars().all())
    if users - demo_users:
        raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")

    model_selections = metadata.tables["organisation_risk_model_selections"]
    risk_models = metadata.tables["risk_model_versions"]
    model_ids: set[object] = set(
        scoped.execute(
            select(model_selections.c.model_version_id).where(
                model_selections.c.organisation_id == organisation_id
            )
        )
        .scalars()
        .all()
    )
    from repocheck_api.risk.core import DEFAULT_RISK_MODEL_ID

    # Migrations register the immutable default model globally for every install.
    model_ids.add(DEFAULT_RISK_MODEL_ID)
    if set(scoped.execute(select(risk_models.c.id)).scalars().all()) - model_ids:
        raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")

    activations = metadata.tables["risk_model_activations"]
    activation_ids: set[object] = set(
        scoped.execute(
            select(model_selections.c.activation_id).where(
                model_selections.c.organisation_id == organisation_id
            )
        )
        .scalars()
        .all()
    )
    if set(scoped.execute(select(activations.c.id)).scalars().all()) - activation_ids:
        raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")

    # The organisations row itself was verified above as the single demo tenant.
    permitted_global_tables = {
        "alembic_version",
        "organisations",
        "api_tokens",
        "browser_sessions",
        "federated_identities",
        "oidc_login_transactions",
        "risk_model_activations",
        "risk_model_versions",
        "users",
    }
    for table in metadata.tables.values():
        if "organisation_id" in table.c or table.name in permitted_global_tables:
            continue
        count = scoped.execute(select(func.count()).select_from(table)).scalar_one()
        if type(count) is not int or count != 0:
            raise DemoResetError("DEMO_DATA_BOUNDARY_INVALID")
    return True


def _initialize_schemas_and_marker(
    connection: Connection,
    *,
    dataset: Any,
    database_name: str,
    bucket: str,
    queue_name: str,
    s3_client: Any,
    region: str,
) -> dict[str, object]:
    _create_owned_bucket(s3_client, bucket, region)
    if _list_bucket_keys(s3_client, bucket):
        raise DemoResetError("DEMO_STORAGE_BUCKET_NOT_EMPTY")
    marker, encoded, marker_digest = _build_owner_marker(
        dataset=dataset,
        database_name=database_name,
        bucket=bucket,
        queue_name=queue_name,
    )
    _put_owner_marker(s3_client, bucket, encoded)
    if _list_bucket_keys(s3_client, bucket) != [OWNER_MARKER_KEY]:
        raise DemoResetError("DEMO_STORAGE_BOUNDARY_INVALID")
    _write_database_marker(connection, marker, marker_digest)
    return marker


def _reset_data_schema(connection: Connection) -> None:
    try:
        connection.exec_driver_sql(f'DROP SCHEMA "{DATA_SCHEMA}" CASCADE')
        connection.exec_driver_sql(f'CREATE SCHEMA "{DATA_SCHEMA}"')
        connection.commit()
    except Exception:
        connection.rollback()
        raise DemoResetError("DEMO_SCHEMA_RESET_FAILED") from None


def _validate_seed_result(result: Any, *, dataset: Any) -> _DemoResult:
    version = getattr(result, "version", None)
    digest = getattr(result, "definition_digest", None)
    organisation_id = getattr(result, "organisation_id", None)
    if (
        version != dataset.DEMO_VERSION
        or digest != dataset.definition_digest()
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or organisation_id != dataset.DEMO_ORGANISATION_ID
    ):
        raise DemoResetError("DEMO_SEED_RESULT_INVALID")
    return _DemoResult(
        operation="initialize", version=version, definition_digest=digest
    )


def _execute_operation(
    operation: Literal["initialize", "reset"],
    *,
    confirmed_version: str,
    story_profile: str | None = None,
) -> _DemoResult:
    if story_profile is not None and story_profile not in {
        SUPPORTED_STORY_PROFILE,
        SUPPORTED_ESTATE_PROFILE,
        SUPPORTED_PLATFORM_PROFILE,
        SUPPORTED_EVIDENCE_PROFILE,
    }:
        raise DemoResetError("DEMO_STORY_PROFILE_UNSUPPORTED")
    try:
        from repocheck_api.demo import dataset
    except Exception:
        raise DemoResetError("DEMO_DATASET_UNAVAILABLE") from None
    if dataset.DEMO_VERSION != SUPPORTED_DEMO_VERSION:
        raise DemoResetError("DEMO_VERSION_UNSUPPORTED")
    if confirmed_version != dataset.DEMO_VERSION:
        raise DemoResetError("DEMO_VERSION_CONFIRMATION_REQUIRED")
    config = _load_config()
    try:
        from repocheck_api import models
        from repocheck_api.db import build_session_factory
        from repocheck_api.demo.seed import seed_demo
        from repocheck_api.evidence.storage import S3EvidenceStore
    except Exception:
        raise DemoResetError("DEMO_RUNTIME_UNAVAILABLE") from None

    database_engine = _create_database_engine(config.database_url)
    try:
        with _exclusive_database_connection(database_engine) as connection:
            _assert_database_identity(connection, config.database_name)
            connection.commit()
            expected_tables = _expected_data_tables(models.Base.metadata)
            _database_schema_snapshot(
                connection,
                operation=operation,
                expected_data_tables=expected_tables,
            )
            if operation == "initialize":
                marker: dict[str, object] | None = None
            else:
                raw_marker, marker_digest = _load_database_marker(connection)
                marker = _validate_owner_marker(
                    raw_marker,
                    marker_digest=marker_digest,
                    dataset=dataset,
                    database_name=config.database_name,
                )
                _assert_org_scope_and_data(
                    connection,
                    metadata=models.Base.metadata,
                    organisation_id=dataset.DEMO_ORGANISATION_ID,
                    organisation_slug=dataset.DEMO_ORGANISATION_SLUG,
                    organisation_name=dataset.DEMO_ORGANISATION_NAME,
                )
            connection.commit()

            with ExitStack() as resources:
                s3_client = _create_s3_client(config)
                resources.callback(_safe_close, s3_client)
                if marker is None:
                    suffix = uuid4().hex
                    bucket = _bucket_name_from_suffix(suffix)
                    queue_name = _queue_name_from_suffix(suffix)
                else:
                    marker_values = _validate_owner_marker(
                        marker,
                        marker_digest=hashlib.sha256(
                            _canonical_json(marker)
                        ).hexdigest(),
                        dataset=dataset,
                        database_name=config.database_name,
                    )
                    bucket_value = marker_values.get("bucket")
                    queue_value = marker_values.get("queue_name")
                    if not isinstance(bucket_value, str) or not isinstance(
                        queue_value, str
                    ):
                        raise DemoResetError("DEMO_OWNERSHIP_MARKER_INVALID")
                    bucket = bucket_value
                    queue_name = queue_value
                redis_observer, queue = _create_redis_clients(config, queue_name)
                resources.callback(_safe_close, redis_observer)
                resources.callback(_safe_close, queue)
                _validate_queue_boundary(redis_observer, queue_name)

                if marker is None:
                    marker = _initialize_schemas_and_marker(
                        connection,
                        dataset=dataset,
                        database_name=config.database_name,
                        bucket=bucket,
                        queue_name=queue_name,
                        s3_client=s3_client,
                        region=config.s3_region,
                    )
                else:
                    _verify_s3_ownership(
                        s3_client,
                        marker=marker,
                        expected_marker_digest=hashlib.sha256(
                            _canonical_json(marker)
                        ).hexdigest(),
                    )

                if operation == "reset":
                    _reset_data_schema(connection)

                data_url = _schema_scoped_url(config.database_url)
                _run_migrations(data_url)
                data_engine = _create_database_engine(data_url)
                resources.callback(_safe_dispose, data_engine)
                sessions = build_session_factory(data_engine)
                store = S3EvidenceStore(s3_client, bucket)
                if story_profile is None:
                    result = seed_demo(
                        sessions,
                        store,
                        queue=queue,
                        secret_hmac_key_hex=config.hmac_key_hex,
                        secret_hmac_key_id=HMAC_KEY_ID,
                    )
                else:
                    result = seed_demo(
                        sessions,
                        store,
                        queue=queue,
                        secret_hmac_key_hex=config.hmac_key_hex,
                        secret_hmac_key_id=HMAC_KEY_ID,
                        story_profile=story_profile,
                    )
                clean_result = _validate_seed_result(result, dataset=dataset)
                story_digest = None
                if story_profile is not None:
                    from repocheck_api.demo.story_index import (
                        DemoEstateStoryIndex,
                        DemoEvidenceStoryIndex,
                        DemoPlatformStoryIndex,
                        DemoStoryIndex,
                    )

                    try:
                        index_type = (
                            DemoEvidenceStoryIndex
                            if story_profile == SUPPORTED_EVIDENCE_PROFILE
                            else DemoPlatformStoryIndex
                            if story_profile == SUPPORTED_PLATFORM_PROFILE
                            else DemoEstateStoryIndex
                            if story_profile == SUPPORTED_ESTATE_PROFILE
                            else DemoStoryIndex
                        )
                        index = index_type.model_validate(
                            result.semantic_summary["domainStories"]
                        )
                        if (
                            index.profile != story_profile
                            or index.organisationId != dataset.DEMO_ORGANISATION_ID
                            or index.definitionDigest
                            != "sha256:"
                            + (
                                dataset.evidence_story_definition_digest()
                                if story_profile == SUPPORTED_EVIDENCE_PROFILE
                                else dataset.platform_story_definition_digest()
                                if story_profile == SUPPORTED_PLATFORM_PROFILE
                                else dataset.estate_story_definition_digest()
                                if story_profile == SUPPORTED_ESTATE_PROFILE
                                else dataset.story_definition_digest()
                            )
                        ):
                            raise ValueError("The selected demo stories are incomplete")
                        story_digest = index.definitionDigest
                    except KeyError, ValueError, TypeError:
                        raise DemoResetError("DEMO_SEED_RESULT_INVALID") from None
                if operation == "reset" or story_profile is not None:
                    clean_result = _DemoResult(
                        operation=operation,
                        version=clean_result.version,
                        definition_digest=clean_result.definition_digest,
                        story_profile=story_profile,
                        story_definition_digest=story_digest,
                    )
                _assert_org_scope_and_data(
                    connection,
                    metadata=models.Base.metadata,
                    organisation_id=dataset.DEMO_ORGANISATION_ID,
                    organisation_slug=dataset.DEMO_ORGANISATION_SLUG,
                    organisation_name=dataset.DEMO_ORGANISATION_NAME,
                )
                _validate_queue_boundary(redis_observer, queue_name)
                _verify_s3_ownership(
                    s3_client,
                    marker=marker,
                    expected_marker_digest=hashlib.sha256(
                        _canonical_json(marker)
                    ).hexdigest(),
                )
                return clean_result
    except DemoResetError:
        raise
    except Exception:
        raise DemoResetError("DEMO_OPERATION_FAILED") from None
    finally:
        database_engine.dispose()


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        del message
        self.print_usage(sys.stderr)
        self.exit(
            2, "Demo command usage is invalid; supplied values were not logged.\n"
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="python -m repocheck_api.demo",
        description="Initialize or reset the isolated offline demo dataset.",
    )
    subparsers = parser.add_subparsers(dest="operation", required=True)
    for operation in ("initialize", "reset"):
        command = subparsers.add_parser(operation)
        command.add_argument("--offline", action="store_true", required=True)
        command.add_argument("--confirm", required=True)
        command.add_argument(
            "--stories",
            choices=(
                SUPPORTED_STORY_PROFILE,
                SUPPORTED_ESTATE_PROFILE,
                SUPPORTED_PLATFORM_PROFILE,
                SUPPORTED_EVIDENCE_PROFILE,
            ),
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    prior_logging_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        try:
            _authorize_operation(
                offline_requested=args.offline,
                confirmed_version=args.confirm,
            )
            result = _execute_operation(
                args.operation,
                confirmed_version=args.confirm,
                story_profile=args.stories,
            )
        except DemoResetError as error:
            print(
                f"Demo operation refused or failed ({error.code}); sensitive diagnostics were redacted.",
                file=sys.stderr,
            )
            return 1
        except KeyboardInterrupt:
            print(
                "Demo operation interrupted; sensitive diagnostics were redacted.",
                file=sys.stderr,
            )
            return 130
        except BaseException:
            print(
                "Demo operation failed; sensitive diagnostics were redacted.",
                file=sys.stderr,
            )
            return 1
        print(
            f"Demo {result.operation} complete: version={result.version} "
            f"definition_digest=sha256:{result.definition_digest}"
            + (
                f" stories={result.story_profile} story_definition_digest={result.story_definition_digest}"
                if result.story_profile
                else ""
            )
        )
        return 0
    finally:
        logging.disable(prior_logging_disable)


__all__ = ["DemoResetError", "main"]
