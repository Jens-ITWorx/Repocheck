from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import boto3
import pytest
import redis
from alembic import command
from alembic.config import Config as AlembicConfig
from botocore.config import Config
from mypy_boto3_s3 import S3Client
from mypy_boto3_s3.type_defs import ObjectIdentifierTypeDef
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Organisation, Scan
from repocheck_api.scans.queue import RedisScanQueue
from repocheck_api.scans.schemas import IngestEnvelope, parse_envelope
from repocheck_api.scans.service import ScanIngestResult, ingest_scan
from repocheck_api.settings import Settings
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.orm import Session, sessionmaker


@dataclass(frozen=True, slots=True)
class ScanServiceConfig:
    database_url: URL
    s3_endpoint: str
    base_bucket: str
    s3_access_key: str
    s3_secret_key: str
    s3_region: str
    redis_url: str


@dataclass(slots=True)
class ScanServiceContext:
    engine: Engine
    sessions: sessionmaker[Session]
    store: S3EvidenceStore
    s3: S3Client
    bucket: str
    region: str
    redis_client: redis.Redis
    queue: RedisScanQueue
    queue_name: str


DEFAULT_TRIVY_REPORT = b'{"SchemaVersion":2,"Results":[]}'


def _scan_config() -> ScanServiceConfig:
    env_names = {
        "database_url": "REPOCHECK_TEST_DATABASE_URL",
        "s3_endpoint": "REPOCHECK_TEST_S3_ENDPOINT",
        "base_bucket": "REPOCHECK_TEST_S3_BUCKET",
        "s3_access_key": "REPOCHECK_TEST_S3_ACCESS_KEY",
        "s3_secret_key": "REPOCHECK_TEST_S3_SECRET_KEY",
        "redis_url": "REPOCHECK_TEST_REDIS_URL",
    }
    values = {key: os.environ.get(env, "") for key, env in env_names.items()}
    missing = [env_names[key] for key, value in values.items() if not value]
    if missing:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but required isolated-service settings are "
            f"missing: {', '.join(missing)}",
            pytrace=False,
        )

    database_url = make_url(values["database_url"])
    if database_url.drivername != "postgresql+psycopg":
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must use postgresql+psycopg",
            pytrace=False,
        )
    if database_url.host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must point to a local disposable service",
            pytrace=False,
        )
    if not (database_url.database or "").lower().endswith("_test"):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a database ending in _test",
            pytrace=False,
        )

    endpoint = values["s3_endpoint"].rstrip("/")
    endpoint_parts = urlsplit(endpoint)
    if endpoint_parts.scheme != "http" or endpoint_parts.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
        "minio",
    }:
        pytest.fail(
            "REPOCHECK_TEST_S3_ENDPOINT must point to a local HTTP service",
            pytrace=False,
        )
    if "test" not in values["base_bucket"].lower():
        pytest.fail(
            "REPOCHECK_TEST_S3_BUCKET must be explicitly disposable",
            pytrace=False,
        )

    redis_parts = urlsplit(values["redis_url"])
    if (
        redis_parts.scheme != "redis"
        or redis_parts.hostname not in {"127.0.0.1", "localhost", "::1", "redis"}
        or redis_parts.query
        or redis_parts.fragment
    ):
        pytest.fail(
            "REPOCHECK_TEST_REDIS_URL must point to an isolated local Redis service",
            pytrace=False,
        )

    return ScanServiceConfig(
        database_url=database_url,
        s3_endpoint=endpoint,
        base_bucket=values["base_bucket"],
        s3_access_key=values["s3_access_key"],
        s3_secret_key=values["s3_secret_key"],
        s3_region=os.environ.get("REPOCHECK_TEST_S3_REGION", "us-east-1"),
        redis_url=values["redis_url"],
    )


def _alembic_config(database_url: URL) -> AlembicConfig:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option(
        "sqlalchemy.url",
        database_url.render_as_string(hide_password=False).replace("%", "%%"),
    )
    return config


def create_actor(
    context: ScanServiceContext,
    *,
    organisation_id: str | None = None,
    actor_id: str | None = None,
) -> Actor:
    if organisation_id is None:
        organisation_id = str(uuid4())
        with context.sessions() as session:
            session.add(
                Organisation(
                    id=organisation_id,
                    slug=f"scan-integration-{uuid4().hex}",
                    name="Scan integration test",
                    mode="real",
                )
            )
            session.commit()
    return Actor(
        actor_type="user",
        actor_id=actor_id or str(uuid4()),
        organisation_id=organisation_id,
        role="administrator",
    )


def make_envelope(
    report: bytes = DEFAULT_TRIVY_REPORT,
    *,
    revision: str = "a" * 40,
    run_id: str = "scan-integration-run",
) -> IngestEnvelope:
    import json

    metadata = {
        "schemaVersion": "1",
        "source": {
            "kind": "trivy",
            "version": "0.57.1",
            "adapterHint": "trivy-json",
        },
        "subject": {"type": "repository", "revision": revision},
        "execution": {
            "runId": run_id,
            "environment": "test",
            "startedAt": "2026-09-30T10:00:00Z",
            "completedAt": "2026-09-30T10:01:00Z",
        },
        "report": {
            "format": "trivy-json",
            "sha256": sha256(report).hexdigest(),
            "size": len(report),
        },
    }
    return parse_envelope(json.dumps(metadata).encode())


def ingest_test_scan(
    context: ScanServiceContext,
    actor: Actor,
    *,
    report: bytes = DEFAULT_TRIVY_REPORT,
    key: str = "scan-integration-key",
    envelope: IngestEnvelope | None = None,
) -> Scan:
    with context.sessions() as session:
        result: ScanIngestResult = ingest_scan(
            session,
            context.store,
            actor,
            envelope or make_envelope(report),
            BytesIO(report),
            idempotency_key=key,
            request_id="scan-integration-test",
        )
        session.commit()
        return result.scan


def ingest_test_evidence(
    context: ScanServiceContext,
    actor: Actor,
    report: bytes = DEFAULT_TRIVY_REPORT,
) -> None:
    with context.sessions() as session:
        ingest_evidence(
            session,
            context.store,
            actor,
            BytesIO(report),
            sha256=sha256(report).hexdigest(),
            content_type="application/json",
            evidence_class="sbom",
            request_id="scan-integration-preexisting-evidence",
        )
        session.commit()


@contextmanager
def isolated_scan_services() -> Iterator[ScanServiceContext]:
    config = _scan_config()
    schema = f"vw_scan_it_{uuid4().hex}"
    bucket = f"{config.base_bucket[:22]}-it-{uuid4().hex}"
    queue_name = f"vulnweave:test:scans:{uuid4().hex}"
    if not re.fullmatch(r"vw_scan_it_[0-9a-f]{32}", schema):
        pytest.fail("generated integration schema name was invalid", pytrace=False)
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{2,62}", bucket):
        pytest.fail("generated integration bucket name was invalid", pytrace=False)
    if not re.fullmatch(r"vulnweave:test:scans:[0-9a-f]{32}", queue_name):
        pytest.fail("generated integration queue key was invalid", pytrace=False)

    patcher = pytest.MonkeyPatch()
    patcher.setenv(
        "REPOCHECK_DATABASE_URL",
        config.database_url.render_as_string(hide_password=False),
    )
    patcher.setenv("REPOCHECK_S3_ENDPOINT", config.s3_endpoint)
    patcher.setenv("REPOCHECK_S3_ACCESS_KEY", config.s3_access_key)
    patcher.setenv("REPOCHECK_S3_SECRET_KEY", config.s3_secret_key)
    patcher.setenv("REPOCHECK_S3_BUCKET", bucket)
    patcher.setenv("REPOCHECK_S3_REGION", config.s3_region)
    patcher.setenv("REPOCHECK_EVIDENCE_MAX_BYTES", "104857600")
    patcher.setenv("REPOCHECK_REDIS_URL", config.redis_url)

    base_engine = create_engine(config.database_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    s3: S3Client = boto3.client(
        "s3",
        endpoint_url=config.s3_endpoint,
        aws_access_key_id=config.s3_access_key,
        aws_secret_access_key=config.s3_secret_key,
        region_name=config.s3_region,
        config=Config(s3={"addressing_style": "path"}),
    )
    redis_client: redis.Redis = redis.Redis.from_url(
        config.redis_url,
        decode_responses=True,
        socket_connect_timeout=1,
        socket_timeout=3,
        max_connections=4,
    )
    queue = RedisScanQueue(config.redis_url, queue_name=queue_name)
    schema_created = False
    bucket_created = False
    redis_checked = False
    try:
        redis_client.ping()
        redis_checked = True

        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True

        query = dict(config.database_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = config.database_url.set(query=query)
        patcher.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        command.upgrade(_alembic_config(schema_url), "head")
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        with schema_engine.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_schema()").scalar_one()
                == schema
            )

        s3.create_bucket(Bucket=bucket)
        bucket_created = True
        store = S3EvidenceStore.from_settings(Settings.from_env())
        yield ScanServiceContext(
            engine=schema_engine,
            sessions=sessionmaker(
                bind=schema_engine,
                class_=Session,
                expire_on_commit=False,
                autoflush=False,
            ),
            store=store,
            s3=s3,
            bucket=bucket,
            region=config.s3_region,
            redis_client=redis_client,
            queue=queue,
            queue_name=queue_name,
        )
    finally:
        try:
            if schema_engine is not None:
                schema_engine.dispose()
            try:
                if bucket_created:
                    paginator = s3.get_paginator("list_objects_v2")
                    for page in paginator.paginate(Bucket=bucket):
                        objects: list[ObjectIdentifierTypeDef] = [
                            {"Key": item["Key"]} for item in page.get("Contents", [])
                        ]
                        if objects:
                            s3.delete_objects(
                                Bucket=bucket,
                                Delete={"Objects": objects, "Quiet": True},
                            )
                    s3.delete_bucket(Bucket=bucket)
            finally:
                if schema_created:
                    with base_engine.begin() as connection:
                        connection.exec_driver_sql(
                            f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'
                        )
        finally:
            try:
                if redis_checked:
                    with suppress(Exception):
                        redis_client.delete(queue_name)
            finally:
                try:
                    redis_client.close()
                finally:
                    try:
                        queue.close()
                    finally:
                        try:
                            base_engine.dispose()
                        finally:
                            patcher.undo()


@pytest.fixture(scope="module")
def scan_services() -> Iterator[ScanServiceContext]:
    with isolated_scan_services() as context:
        yield context
