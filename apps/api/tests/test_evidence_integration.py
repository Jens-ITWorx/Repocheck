from __future__ import annotations

import os
import re
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import Barrier
from typing import TYPE_CHECKING
from urllib.parse import urlsplit
from uuid import uuid4

import boto3
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from botocore.config import Config
from botocore.exceptions import ClientError
from repocheck_api.evidence import EvidenceStoreError
from repocheck_api.evidence.bucket_init import ensure_bucket
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, EvidenceObject, Organisation, User
from repocheck_api.settings import Settings
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import URL, Connection, Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_s3.type_defs import ObjectIdentifierTypeDef


pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL/MinIO tests",
)


@dataclass(frozen=True, slots=True)
class IntegrationConfig:
    database_url: URL
    endpoint: str
    base_bucket: str
    access_key: str
    secret_key: str
    region: str


@dataclass(slots=True)
class IntegrationContext:
    engine: Engine
    sessions: sessionmaker[Session]
    store: S3EvidenceStore
    s3: S3Client
    bucket: str
    region: str


def _integration_config() -> IntegrationConfig:
    names = {
        "database_url": "REPOCHECK_TEST_DATABASE_URL",
        "endpoint": "REPOCHECK_TEST_S3_ENDPOINT",
        "base_bucket": "REPOCHECK_TEST_S3_BUCKET",
        "access_key": "REPOCHECK_TEST_S3_ACCESS_KEY",
        "secret_key": "REPOCHECK_TEST_S3_SECRET_KEY",
    }
    values = {key: os.environ.get(env_name, "") for key, env_name in names.items()}
    missing = [names[key] for key, value in values.items() if not value]
    if missing:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but required isolated-service settings are "
            f"missing: {', '.join(missing)}",
            pytrace=False,
        )

    database_url = make_url(values["database_url"])
    database_host = database_url.host or ""
    if database_url.drivername != "postgresql+psycopg":
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must use postgresql+psycopg",
            pytrace=False,
        )
    if database_host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must point to a local disposable service",
            pytrace=False,
        )
    if not (database_url.database or "").lower().endswith("_test"):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a database ending in _test",
            pytrace=False,
        )

    endpoint = values["endpoint"].rstrip("/")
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
            "REPOCHECK_TEST_S3_BUCKET must be an explicitly disposable test bucket",
            pytrace=False,
        )

    return IntegrationConfig(
        database_url=database_url,
        endpoint=endpoint,
        base_bucket=values["base_bucket"],
        access_key=values["access_key"],
        secret_key=values["secret_key"],
        region=os.environ.get("REPOCHECK_TEST_S3_REGION", "us-east-1"),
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


@pytest.fixture(scope="module")
def evidence_services() -> Iterator[IntegrationContext]:
    config = _integration_config()
    schema = f"vw_evidence_it_{uuid4().hex}"
    bucket = f"{config.base_bucket[:26]}-it-{uuid4().hex}"
    if not re.fullmatch(r"vw_evidence_it_[0-9a-f]{32}", schema):
        pytest.fail("generated integration schema name was invalid", pytrace=False)

    patcher = pytest.MonkeyPatch()
    patcher.setenv(
        "REPOCHECK_DATABASE_URL",
        config.database_url.render_as_string(hide_password=False),
    )
    patcher.setenv("REPOCHECK_S3_ENDPOINT", config.endpoint)
    patcher.setenv("REPOCHECK_S3_ACCESS_KEY", config.access_key)
    patcher.setenv("REPOCHECK_S3_SECRET_KEY", config.secret_key)
    patcher.setenv("REPOCHECK_S3_BUCKET", bucket)
    patcher.setenv("REPOCHECK_S3_REGION", config.region)
    patcher.setenv("REPOCHECK_EVIDENCE_MAX_BYTES", "104857600")

    base_engine = create_engine(config.database_url, pool_pre_ping=True)
    schema_engine = None
    s3: S3Client = boto3.client(
        "s3",
        endpoint_url=config.endpoint,
        aws_access_key_id=config.access_key,
        aws_secret_access_key=config.secret_key,
        region_name=config.region,
        config=Config(s3={"addressing_style": "path"}),
    )
    bucket_created = False
    schema_created = False
    try:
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
        migration_config = _alembic_config(schema_url)
        command.upgrade(migration_config, "head")

        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        with schema_engine.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_schema()").scalar_one()
                == schema
            )

        s3.create_bucket(Bucket=bucket)
        bucket_created = True
        store = S3EvidenceStore.from_settings(Settings.from_env())
        yield IntegrationContext(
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
            region=config.region,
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
            base_engine.dispose()
            patcher.undo()


def _actor(context: IntegrationContext) -> Actor:
    suffix = uuid4().hex
    organisation = Organisation(
        id=str(uuid4()),
        slug=f"evidence-{suffix}",
        name="Evidence integration test",
        mode="real",
    )
    user = User(
        id=str(uuid4()),
        external_subject=f"evidence-integration-{suffix}",
        display_name="Evidence Integration Test",
    )
    with context.sessions() as session:
        session.add_all([organisation, user])
        session.commit()
    return Actor(
        actor_type="user",
        actor_id=user.id,
        organisation_id=organisation.id,
        role="administrator",
    )


def test_reconciliation_checks_every_page_in_read_only_postgres_transaction(
    evidence_services: IntegrationContext,
) -> None:
    from repocheck_api.evidence.reconcile import reconcile_evidence

    actor = _actor(evidence_services)
    for index in range(3):
        _ingest(evidence_services, actor, f'{{"restore_item":{index}}}'.encode())
    # A different organisation's unavailable object must not affect this result.
    foreign_actor = _actor(evidence_services)
    foreign, _ = _ingest(evidence_services, foreign_actor, b'{"foreign":true}')
    evidence_services.s3.delete_object(
        Bucket=evidence_services.bucket, Key=foreign.object_key
    )
    with evidence_services.sessions() as session:
        session.connection().exec_driver_sql("SET TRANSACTION READ ONLY")
        assert (
            session.connection()
            .exec_driver_sql("SHOW transaction_read_only")
            .scalar_one()
            == "on"
        )
        summary = reconcile_evidence(
            session,
            evidence_services.store,
            organisation_id=actor.organisation_id,
            page_size=1,
        )
        assert (summary.checked, summary.verified, summary.failed) == (3, 3, 0)
        assert summary.status == "verified"


@pytest.mark.parametrize("damage", ["missing", "same_size_corruption", "truncated"])
def test_reconciliation_reports_real_restored_object_damage(
    evidence_services: IntegrationContext,
    damage: str,
) -> None:
    from repocheck_api.evidence.reconcile import ReconcileIssue, reconcile_evidence

    actor = _actor(evidence_services)
    evidence, _ = _ingest(evidence_services, actor, b'{"value":1}')
    if damage == "missing":
        evidence_services.s3.delete_object(
            Bucket=evidence_services.bucket, Key=evidence.object_key
        )
    else:
        # Deliberately damage only this fixture's isolated object, simulating
        # a broken restore outside the application's immutable write boundary.
        evidence_services.s3.put_object(
            Bucket=evidence_services.bucket,
            Key=evidence.object_key,
            Body=b'{"value":2}' if damage == "same_size_corruption" else b"{",
        )
    issues: list[ReconcileIssue] = []
    with evidence_services.sessions() as session:
        session.connection().exec_driver_sql("SET TRANSACTION READ ONLY")
        summary = reconcile_evidence(
            session,
            evidence_services.store,
            organisation_id=actor.organisation_id,
            on_issue=issues.append,
        )
        assert (summary.checked, summary.verified, summary.failed) == (1, 0, 1)
        assert summary.status == "failed"
        expected = (
            "EVIDENCE_OBJECT_UNAVAILABLE"
            if damage == "missing"
            else "EVIDENCE_OBJECT_INTEGRITY"
        )
        assert [(issue.evidence_id, issue.code) for issue in issues] == [
            (evidence.id, expected)
        ]
        persisted = session.get(EvidenceObject, evidence.id)
        assert persisted is not None
        assert persisted.sha256 == evidence.sha256
        assert persisted.object_key == evidence.object_key


def test_reconciliation_rejects_foreign_object_key_after_corrupt_restore(
    evidence_services: IntegrationContext,
) -> None:
    from unittest.mock import Mock

    from repocheck_api.evidence.reconcile import ReconcileIssue, reconcile_evidence

    actor = _actor(evidence_services)
    foreign_actor = _actor(evidence_services)
    payload = b'{"restore_owner":true}'
    evidence, _ = _ingest(evidence_services, actor, payload)
    foreign_key = (
        f"{foreign_actor.organisation_id}/{evidence.sha256[:2]}/{evidence.sha256}"
    )
    evidence_services.s3.put_object(
        Bucket=evidence_services.bucket,
        Key=foreign_key,
        Body=payload,
    )
    with evidence_services.sessions.begin() as session:
        persisted = session.get(EvidenceObject, evidence.id)
        assert persisted is not None
        persisted.object_key = foreign_key
    reader = Mock(wraps=evidence_services.store)
    issues: list[ReconcileIssue] = []
    with evidence_services.sessions() as session:
        session.connection().exec_driver_sql("SET TRANSACTION READ ONLY")
        summary = reconcile_evidence(
            session,
            reader,
            organisation_id=actor.organisation_id,
            on_issue=issues.append,
        )
    reader.get_verified.assert_not_called()
    assert (summary.checked, summary.verified, summary.failed) == (1, 0, 1)
    assert issues == [ReconcileIssue(evidence.id, "EVIDENCE_METADATA_INTEGRITY")]


def test_reconciliation_cli_proves_success_failure_and_empty_exit_status(
    evidence_services: IntegrationContext,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from repocheck_api.evidence import reconcile

    read_only_states: list[str] = []
    original_build_engine = reconcile.build_engine

    def observed_build_engine(database_url: str) -> Engine:
        engine = original_build_engine(database_url)

        @event.listens_for(engine, "after_cursor_execute")
        def record_read_only(
            connection: Connection,
            _cursor: object,
            statement: str,
            _parameters: object,
            _context: object,
            _executemany: bool,
        ) -> None:
            if statement == "SET TRANSACTION READ ONLY":
                read_only_states.append(
                    connection.exec_driver_sql(
                        "SHOW transaction_read_only"
                    ).scalar_one()
                )

        return engine

    monkeypatch.setattr(reconcile, "build_engine", observed_build_engine)
    main = reconcile.main

    monkeypatch.setenv("REPOCHECK_ENV", "production")
    actor = _actor(evidence_services)
    args = ["--organisation-id", actor.organisation_id, "--page-size", "1"]
    assert main(args) == 2
    empty_lines = capsys.readouterr()
    assert json.loads(empty_lines.out.splitlines()[-1])["status"] == "empty"
    evidence, _ = _ingest(evidence_services, actor, b'{"restored":true}')
    assert main(args) == 0
    verified_lines = capsys.readouterr()
    verified = json.loads(verified_lines.out.splitlines()[-1])
    assert (verified["checked"], verified["verified"], verified["failed"]) == (1, 1, 0)
    assert verified["status"] == "verified"
    evidence_services.s3.delete_object(
        Bucket=evidence_services.bucket, Key=evidence.object_key
    )
    assert main(args) == 1
    failure_lines = capsys.readouterr()
    records = [json.loads(line) for line in failure_lines.out.splitlines()]
    assert records[-1]["status"] == "failed"
    assert records[-1]["failed"] == 1
    assert any(
        record.get("code") == "EVIDENCE_OBJECT_UNAVAILABLE" for record in records
    )
    assert read_only_states == ["on", "on", "on"]
    for output in (empty_lines, verified_lines, failure_lines):
        assert evidence.object_key not in output.out + output.err
        assert "restored" not in output.out + output.err


def _ingest(
    context: IntegrationContext,
    actor: Actor,
    payload: bytes,
) -> tuple[EvidenceObject, bool]:
    with context.sessions() as session:
        return ingest_evidence(
            session,
            context.store,
            actor,
            BytesIO(payload),
            sha256=sha256(payload).hexdigest(),
            content_type="application/json",
            evidence_class="sbom",
            request_id="evidence-integration-test",
        )


def test_s3_and_postgres_persist_verified_evidence_metadata(
    evidence_services: IntegrationContext,
) -> None:
    actor = _actor(evidence_services)
    payload = b'{"bomFormat":"CycloneDX","components":[]}'
    digest = sha256(payload).hexdigest()

    evidence, deduplicated = _ingest(evidence_services, actor, payload)

    assert deduplicated is False
    assert evidence.organisation_id == actor.organisation_id
    assert evidence.sha256 == digest
    assert evidence.object_key == f"{actor.organisation_id}/{digest[:2]}/{digest}"
    assert evidence.content_type == "application/json"
    assert evidence.size_bytes == len(payload)
    assert evidence.evidence_class == "sbom"
    assert evidence.source_identity == f"user:{actor.actor_id}"
    assert evidence.immutable is True

    with evidence_services.sessions() as session:
        persisted = session.get(EvidenceObject, evidence.id)
        assert persisted is not None
        assert persisted.sha256 == digest
        audit = session.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "evidence.stored",
                AuditEvent.target_id == evidence.id,
            )
        )
        assert audit is not None
        assert audit.organisation_id == actor.organisation_id
        assert audit.payload["sha256"] == digest

    stored = evidence_services.s3.get_object(
        Bucket=evidence_services.bucket,
        Key=evidence.object_key,
    )
    assert stored["ContentType"] == "application/json"
    assert stored["Body"].read() == payload
    stored["Body"].close()


def test_duplicate_ingest_reuses_same_object_and_metadata(
    evidence_services: IntegrationContext,
) -> None:
    actor = _actor(evidence_services)
    payload = b'{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:test-duplicate"}'

    first, first_duplicate = _ingest(evidence_services, actor, payload)
    second, second_duplicate = _ingest(evidence_services, actor, payload)

    assert first_duplicate is False
    assert second_duplicate is True
    assert second.id == first.id
    assert second.object_key == first.object_key


def test_identical_content_has_organisation_scoped_storage_keys(
    evidence_services: IntegrationContext,
) -> None:
    first_actor = _actor(evidence_services)
    second_actor = _actor(evidence_services)
    payload = b'{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:tenant-separation"}'

    first, first_duplicate = _ingest(evidence_services, first_actor, payload)
    second, second_duplicate = _ingest(evidence_services, second_actor, payload)

    assert first_duplicate is False
    assert second_duplicate is False
    assert first.sha256 == second.sha256
    assert first.organisation_id != second.organisation_id
    assert first.object_key != second.object_key
    assert first.id != second.id
    for evidence in (first, second):
        stored = evidence_services.s3.get_object(
            Bucket=evidence_services.bucket,
            Key=evidence.object_key,
        )
        assert stored["Body"].read() == payload
        stored["Body"].close()


def test_concurrent_same_org_uploads_converge_on_one_s3_object_and_row(
    evidence_services: IntegrationContext,
) -> None:
    actor = _actor(evidence_services)
    payload = b'{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:race"}'
    barrier = Barrier(2)

    def worker() -> tuple[EvidenceObject, bool]:
        barrier.wait(timeout=10)
        with evidence_services.sessions() as session:
            return ingest_evidence(
                session,
                evidence_services.store,
                actor,
                BytesIO(payload),
                sha256=sha256(payload).hexdigest(),
                content_type="application/json",
                evidence_class="sbom",
                request_id="evidence-integration-race",
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: worker(), range(2)))

    first, second = results
    assert first[0].id == second[0].id
    assert sorted((first[1], second[1])) == [False, True]
    digest = sha256(payload).hexdigest()
    key = f"{actor.organisation_id}/{digest[:2]}/{digest}"
    stored = evidence_services.s3.get_object(
        Bucket=evidence_services.bucket,
        Key=key,
    )
    assert stored["Body"].read() == payload
    stored["Body"].close()
    with evidence_services.sessions() as session:
        rows: Sequence[EvidenceObject] = session.scalars(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == actor.organisation_id,
                EvidenceObject.sha256 == digest,
            )
        ).all()
    assert len(rows) == 1


def test_existing_corrupt_s3_object_rejects_ingest_without_database_row(
    evidence_services: IntegrationContext,
) -> None:
    actor = _actor(evidence_services)
    payload = b'{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:corrupt"}'
    digest = sha256(payload).hexdigest()
    key = f"{actor.organisation_id}/{digest[:2]}/{digest}"
    evidence_services.s3.put_object(
        Bucket=evidence_services.bucket,
        Key=key,
        Body=b"corrupt bytes",
        ContentType="application/json",
    )

    with pytest.raises(EvidenceStoreError) as error:
        _ingest(evidence_services, actor, payload)

    assert error.value.code == "EVIDENCE_STORAGE_INTEGRITY"
    with evidence_services.sessions() as session:
        row = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == actor.organisation_id,
                EvidenceObject.sha256 == digest,
            )
        )
    assert row is None


def test_bucket_initializer_creates_missing_bucket_and_preserves_existing_objects(
    evidence_services: IntegrationContext,
) -> None:
    bucket = f"vweave-test-init-{uuid4().hex}"
    sentinel_key = "initializer-preservation-sentinel"
    sentinel = b"pre-existing evidence sentinel"
    bucket_created = False

    try:
        try:
            evidence_services.s3.head_bucket(Bucket=bucket)
        except ClientError as error:
            response = error.response
            details = response.get("Error", {})
            metadata = response.get("ResponseMetadata", {})
            assert metadata.get("HTTPStatusCode") == 404
            assert details.get("Code") in {"404", "NotFound", "NoSuchBucket"}
        else:
            pytest.fail("generated test bucket unexpectedly already exists")

        ensure_bucket(evidence_services.s3, bucket, evidence_services.region)
        bucket_created = True
        evidence_services.s3.put_object(
            Bucket=bucket,
            Key=sentinel_key,
            Body=sentinel,
            ContentType="text/plain",
        )

        ensure_bucket(evidence_services.s3, bucket, evidence_services.region)

        stored = evidence_services.s3.get_object(Bucket=bucket, Key=sentinel_key)
        try:
            assert stored["Body"].read() == sentinel
        finally:
            stored["Body"].close()
    finally:
        if bucket_created:
            paginator = evidence_services.s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket):
                objects: list[ObjectIdentifierTypeDef] = [
                    {"Key": item["Key"]} for item in page.get("Contents", [])
                ]
                if objects:
                    evidence_services.s3.delete_objects(
                        Bucket=bucket,
                        Delete={"Objects": objects, "Quiet": True},
                    )
            evidence_services.s3.delete_bucket(Bucket=bucket)
