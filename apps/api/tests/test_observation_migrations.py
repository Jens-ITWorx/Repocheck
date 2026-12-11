from __future__ import annotations

import json
import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import URL, Engine, make_url

_REVISION_BEFORE = "20261001_0003"
_REVISION_AFTER = "20261001_0004"


def _alembic_config(database_url: URL | str) -> AlembicConfig:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    rendered = (
        database_url.render_as_string(hide_password=False)
        if isinstance(database_url, URL)
        else database_url
    )
    config.set_main_option("sqlalchemy.url", rendered.replace("%", "%%"))
    return config


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _foreign_keys_on(connection, _record) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _seed_legacy_rows(engine: Engine) -> dict[str, str]:
    values = {
        "organisation_id": str(uuid4()),
        "evidence_id": str(uuid4()),
        "scan_id": str(uuid4()),
        "job_id": str(uuid4()),
        "key_id": str(uuid4()),
        "audit_id": str(uuid4()),
        "actor_id": str(uuid4()),
    }
    digest = "a" * 64
    values["digest"] = digest
    values["object_key"] = f"{values['organisation_id']}/{digest[:2]}/{digest}"
    values["key_hash"] = "b" * 64
    values["request_digest"] = "c" * 64
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id, slug, name, mode) "
                "VALUES (:id, :slug, 'Preserved migration fixture', 'real')"
            ),
            {
                "id": values["organisation_id"],
                "slug": f"observation-migration-{uuid4().hex}",
            },
        )
        connection.execute(
            text(
                "INSERT INTO evidence_objects "
                "(id, organisation_id, sha256, object_key, content_type, size_bytes, "
                "evidence_class, source_identity, immutable) "
                "VALUES (:id, :organisation_id, :sha256, :object_key, "
                "'application/json', 32, 'raw_scan_report', "
                "'user:migration-test', TRUE)"
            ),
            {
                "id": values["evidence_id"],
                "organisation_id": values["organisation_id"],
                "sha256": digest,
                "object_key": values["object_key"],
            },
        )
        connection.execute(
            text(
                "INSERT INTO scans "
                "(id, organisation_id, evidence_id, source_identity, source_kind, "
                "scanner_version, adapter_hint, report_format, report_digest, "
                "target_type, target_identity, scope_fingerprint, "
                "scope_fingerprint_version, request_digest, request_digest_version, "
                "status, adapter_version) "
                "VALUES (:id, :organisation_id, :evidence_id, 'user:migration-test', "
                "'trivy', '0.58.2', 'trivy-json', 'trivy-json', :report_digest, "
                "'repository', :target_identity, :scope_fingerprint, 'scan-scope-v1', "
                ":request_digest, 'scan-request-v1', 'accepted', 'legacy-adapter')"
            ),
            {
                "id": values["scan_id"],
                "organisation_id": values["organisation_id"],
                "evidence_id": values["evidence_id"],
                "report_digest": f"sha256:{digest}",
                "target_identity": f"git:sha1:{'d' * 40}",
                "scope_fingerprint": "e" * 64,
                "request_digest": values["request_digest"],
            },
        )
        connection.execute(
            text(
                "INSERT INTO scan_ingest_keys "
                "(id, organisation_id, actor_type, actor_id, endpoint, key_hash, "
                "request_digest, request_digest_version, scan_id) "
                "VALUES (:id, :organisation_id, 'user', :actor_id, "
                "'POST:/api/v1/scans/ingest', :key_hash, :request_digest, "
                "'scan-request-v1', :scan_id)"
            ),
            {
                "id": values["key_id"],
                "organisation_id": values["organisation_id"],
                "actor_id": values["actor_id"],
                "key_hash": values["key_hash"],
                "request_digest": values["request_digest"],
                "scan_id": values["scan_id"],
            },
        )
        connection.execute(
            text(
                "INSERT INTO scan_processing_jobs "
                "(id, organisation_id, scan_id, status, attempts) "
                "VALUES (:id, :organisation_id, :scan_id, 'pending', 0)"
            ),
            {
                "id": values["job_id"],
                "organisation_id": values["organisation_id"],
                "scan_id": values["scan_id"],
            },
        )
        connection.execute(
            text(
                "INSERT INTO audit_events "
                "(id, organisation_id, actor_type, actor_id, action, target_type, "
                "target_id, payload) "
                "VALUES (:id, :organisation_id, 'user', :actor_id, "
                "'migration.preserved', 'scan', :scan_id, :payload)"
            ),
            {
                "id": values["audit_id"],
                "organisation_id": values["organisation_id"],
                "actor_id": values["actor_id"],
                "scan_id": values["scan_id"],
                "payload": json.dumps({"preserve": True}),
            },
        )
    return values


def _assert_upgrade_then_downgrade(config: AlembicConfig, engine: Engine) -> None:
    values = _seed_legacy_rows(engine)
    command.upgrade(config, _REVISION_AFTER)

    inspector = inspect(engine)
    scan_columns = {column["name"] for column in inspector.get_columns("scans")}
    assert {"adapter_id", "normalization_metadata"} <= scan_columns
    scan_indexes = {index["name"]: index for index in inspector.get_indexes("scans")}
    assert bool(scan_indexes["uq_scans_org_id_evidence"]["unique"])
    assert tuple(scan_indexes["uq_scans_org_id_evidence"]["column_names"]) == (
        "organisation_id",
        "id",
        "evidence_id",
    )
    observation_uniques = {
        tuple(item["column_names"])
        for item in inspector.get_unique_constraints("observations")
    }
    assert (
        "organisation_id",
        "scan_id",
        "fingerprint_version",
        "fingerprint",
    ) in observation_uniques
    observation_indexes = {
        index["name"] for index in inspector.get_indexes("observations")
    }
    assert {
        "ix_observations_org_scan",
        "ix_observations_org_fingerprint",
    } <= observation_indexes
    foreign_keys = inspector.get_foreign_keys("observations")
    bindings = {
        tuple(item["constrained_columns"]): tuple(item["referred_columns"])
        for item in foreign_keys
    }
    assert bindings[("organisation_id", "scan_id", "evidence_id")] == (
        "organisation_id",
        "id",
        "evidence_id",
    )
    assert bindings[("organisation_id", "evidence_id")] == (
        "organisation_id",
        "id",
    )

    observation_id = str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO observations "
                "(id, organisation_id, scan_id, evidence_id, finding_type, rule_id, "
                "component_identity, installed_version, subject_type, "
                "subject_identity, "
                "scanner_severity, fingerprint_version, fingerprint, adapter_id, "
                "adapter_version, evidence_locator, location, normalized_payload) "
                "VALUES (:id, :organisation_id, :scan_id, :evidence_id, "
                "'vulnerability', 'CVE-2026-0001', 'pkg:example', '1.0', 'repository', "
                ":subject_identity, 'HIGH', 'vulnerability-v1', :fingerprint, "
                "'trivy-json', '1', '/Results/0', :location, :payload)"
            ),
            {
                "id": observation_id,
                "organisation_id": values["organisation_id"],
                "scan_id": values["scan_id"],
                "evidence_id": values["evidence_id"],
                "subject_identity": f"git:sha1:{'d' * 40}",
                "fingerprint": "f" * 64,
                "location": json.dumps({"path": "requirements.txt", "resource": None}),
                "payload": json.dumps(
                    {
                        "schemaVersion": "normalized-observation-v1",
                        "findingType": "vulnerability",
                    }
                ),
            },
        )

    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT id FROM observations WHERE id=:id"),
                {"id": observation_id},
            ).scalar_one()
            == observation_id
        )
        scan = connection.execute(
            text("SELECT id, evidence_id, adapter_version FROM scans WHERE id=:id"),
            {"id": values["scan_id"]},
        ).one()
        assert scan == (values["scan_id"], values["evidence_id"], "legacy-adapter")

    command.downgrade(config, _REVISION_BEFORE)
    inspector = inspect(engine)
    assert "observations" not in inspector.get_table_names()
    downgraded_scan_columns = {
        column["name"] for column in inspector.get_columns("scans")
    }
    assert "adapter_id" not in downgraded_scan_columns
    assert "normalization_metadata" not in downgraded_scan_columns
    assert "uq_scans_org_id_evidence" not in {
        index["name"] for index in inspector.get_indexes("scans")
    }
    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT id FROM evidence_objects WHERE id=:id"),
                {"id": values["evidence_id"]},
            ).scalar_one()
            == values["evidence_id"]
        )
        assert (
            connection.execute(
                text("SELECT id FROM scans WHERE id=:id"),
                {"id": values["scan_id"]},
            ).scalar_one()
            == values["scan_id"]
        )
        assert (
            connection.execute(
                text("SELECT id FROM scan_processing_jobs WHERE id=:id"),
                {"id": values["job_id"]},
            ).scalar_one()
            == values["job_id"]
        )
        assert (
            connection.execute(
                text("SELECT id FROM scan_ingest_keys WHERE id=:id"),
                {"id": values["key_id"]},
            ).scalar_one()
            == values["key_id"]
        )
        assert (
            connection.execute(
                text("SELECT id FROM audit_events WHERE id=:id"),
                {"id": values["audit_id"]},
            ).scalar_one()
            == values["audit_id"]
        )


def test_populated_sqlite_0003_upgrade_and_downgrade_preserves_related_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'observations-migration.db'}"
    config = _alembic_config(database_url)
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    command.upgrade(config, _REVISION_BEFORE)

    engine = create_engine(database_url)
    _enable_sqlite_foreign_keys(engine)
    try:
        _assert_upgrade_then_downgrade(config, engine)
    finally:
        engine.dispose()


def _test_database_url() -> URL:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    database_url = make_url(value)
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
    return database_url


def test_populated_postgresql_0003_upgrade_and_downgrade_preserves_related_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.environ.get("REPOCHECK_TEST_SERVICES") != "1":
        pytest.skip(
            "set REPOCHECK_TEST_SERVICES=1 to enable "
            "isolated PostgreSQL migration tests"
        )
    base_url = _test_database_url()
    schema = f"vw_observation_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        config = _alembic_config(schema_url)
        monkeypatch.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        command.upgrade(config, _REVISION_BEFORE)
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        _assert_upgrade_then_downgrade(config, schema_engine)
    finally:
        try:
            if schema_engine is not None:
                schema_engine.dispose()
            if schema_created:
                with base_engine.begin() as connection:
                    connection.exec_driver_sql(
                        f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'
                    )
        finally:
            base_engine.dispose()
