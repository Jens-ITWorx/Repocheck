from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError

_REVISION_BEFORE = "20261001_0004"
_REVISION_AFTER = "20261001_0005"
_TRANSFORM_VERSION = "trivy-secret-projection-v1"
_SCAN_SIZE_UPDATE_SQL = {
    "report_size_bytes": text("UPDATE scans SET report_size_bytes=:size WHERE id=:id"),
    "retained_report_size_bytes": text(
        "UPDATE scans SET retained_report_size_bytes=:size WHERE id=:id"
    ),
}


def _alembic_config(database_url: str) -> AlembicConfig:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def _integer_value(values: dict[str, object], key: str) -> int:
    value = values[key]
    if type(value) is not int:
        raise AssertionError(f"{key} fixture value must be an integer")
    return value


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _foreign_keys_on(connection, _record) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _seed_4a_rows(engine: Engine) -> dict[str, object]:
    values: dict[str, object] = {
        "organisation_id": str(uuid4()),
        "evidence_id": str(uuid4()),
        "scan_id": str(uuid4()),
        "job_id": str(uuid4()),
        "key_id": str(uuid4()),
        "audit_id": str(uuid4()),
        "observation_id": str(uuid4()),
        "actor_id": str(uuid4()),
        "report": b'{"SchemaVersion":2,"Results":[]}',
    }
    report = values["report"]
    assert isinstance(report, bytes)
    digest = __import__("hashlib").sha256(report).hexdigest()
    values["digest"] = digest
    values["request_digest"] = "c" * 64
    values["scope_fingerprint"] = "d" * 64
    values["execution_fingerprint"] = "e" * 64
    values["key_hash"] = "f" * 64
    values["object_key"] = f"{values['organisation_id']}/{digest[:2]}/{digest}"
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id, slug, name, mode) "
                "VALUES (:id, :slug, 'Part B migration fixture', 'real')"
            ),
            {
                "id": values["organisation_id"],
                "slug": f"part-b-migration-{uuid4().hex}",
            },
        )
        connection.execute(
            text(
                "INSERT INTO evidence_objects "
                "(id, organisation_id, sha256, object_key, content_type, size_bytes, "
                "evidence_class, source_identity, immutable) "
                "VALUES (:id, :organisation_id, :sha256, :object_key, "
                "'application/json', :size_bytes, 'raw_scan_report', "
                "'user:migration-test', TRUE)"
            ),
            {
                "id": values["evidence_id"],
                "organisation_id": values["organisation_id"],
                "sha256": digest,
                "object_key": values["object_key"],
                "size_bytes": len(report),
            },
        )
        connection.execute(
            text(
                "INSERT INTO scans "
                "(id, organisation_id, evidence_id, source_identity, source_kind, "
                "scanner_version, adapter_hint, report_format, report_digest, "
                "target_type, target_identity, scope_fingerprint, "
                "scope_fingerprint_version, request_digest, request_digest_version, "
                "execution_fingerprint, execution_fingerprint_version, status, "
                "adapter_version) "
                "VALUES (:id, :organisation_id, :evidence_id, 'user:migration-test', "
                "'trivy', '0.58.2', 'trivy-json', 'trivy-json', :report_digest, "
                "'repository', :target_identity, :scope_fingerprint, 'scan-scope-v1', "
                ":request_digest, 'scan-request-v1', :execution_fingerprint, "
                "'scan-execution-v1', 'accepted', 'legacy-adapter')"
            ),
            {
                "id": values["scan_id"],
                "organisation_id": values["organisation_id"],
                "evidence_id": values["evidence_id"],
                "report_digest": f"sha256:{digest}",
                "target_identity": f"git:sha1:{'a' * 40}",
                "scope_fingerprint": values["scope_fingerprint"],
                "request_digest": values["request_digest"],
                "execution_fingerprint": values["execution_fingerprint"],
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
                "INSERT INTO scan_processing_jobs (id, organisation_id, scan_id, "
                "status, attempts) VALUES (:id, :organisation_id, :scan_id, "
                "'pending', 0)"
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
                "target_id, payload) VALUES (:id, :organisation_id, 'user', :actor_id, "
                "'scan.accepted', 'scan', :scan_id, :payload)"
            ),
            {
                "id": values["audit_id"],
                "organisation_id": values["organisation_id"],
                "actor_id": values["actor_id"],
                "scan_id": values["scan_id"],
                "payload": json.dumps(
                    {
                        "evidence_id": values["evidence_id"],
                        "report_digest": f"sha256:{digest}",
                        "report_size_bytes": len(report),
                        "scope_fingerprint": values["scope_fingerprint"],
                    }
                ),
            },
        )
        connection.execute(
            text(
                "INSERT INTO observations "
                "(id, organisation_id, scan_id, evidence_id, finding_type, rule_id, "
                "component_identity, installed_version, subject_type, subject_identity, "
                "scanner_severity, fingerprint_version, fingerprint, adapter_id, "
                "adapter_version, evidence_locator, location, normalized_payload) "
                "VALUES (:id, :organisation_id, :scan_id, :evidence_id, "
                "'vulnerability', 'CVE-2026-1111', 'pkg:example/old@1.0', '1.0', "
                "'repository', :subject_identity, 'HIGH', 'vulnerability-v1', :fingerprint, "
                "'trivy-json', '1', '/Results/0/Vulnerabilities/0', :location, :payload)"
            ),
            {
                "id": values["observation_id"],
                "organisation_id": values["organisation_id"],
                "scan_id": values["scan_id"],
                "evidence_id": values["evidence_id"],
                "subject_identity": f"git:sha1:{'a' * 40}",
                "fingerprint": "9" * 64,
                "location": json.dumps({"path": "requirements.txt", "resource": None}),
                "payload": json.dumps(
                    {
                        "schemaVersion": "normalized-observation-v1",
                        "findingType": "vulnerability",
                    }
                ),
            },
        )
    values["report_digest"] = f"sha256:{digest}"
    values["report_size_bytes"] = len(report)
    return values


@contextmanager
def _sqlite_4a_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[AlembicConfig, Engine, dict[str, object]]]:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'secret-projection.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    config = _alembic_config(database_url)
    command.upgrade(config, _REVISION_BEFORE)
    engine = create_engine(database_url)
    _enable_sqlite_foreign_keys(engine)
    try:
        yield config, engine, _seed_4a_rows(engine)
    finally:
        engine.dispose()


def _assert_backfilled_and_preserved(
    engine: Engine,
    values: dict[str, object],
    *,
    transformed: bool = False,
) -> None:
    scan_columns = {column["name"] for column in inspect(engine).get_columns("scans")}
    assert {
        "report_size_bytes",
        "retained_report_digest",
        "retained_report_size_bytes",
        "evidence_transform_version",
        "secret_manifest",
    } <= scan_columns
    observation_columns = {
        column["name"] for column in inspect(engine).get_columns("observations")
    }
    assert "secret_key_id" in observation_columns
    with engine.connect() as connection:
        scan = connection.execute(
            text(
                "SELECT report_digest, report_size_bytes, retained_report_digest, "
                "retained_report_size_bytes, evidence_transform_version, secret_manifest, "
                "request_digest, execution_fingerprint, execution_fingerprint_version "
                "FROM scans WHERE id=:id"
            ),
            {"id": values["scan_id"]},
        ).one()
        if transformed:
            assert scan[:5] == (
                values["report_digest"],
                values["report_size_bytes"],
                "sha256:" + "8" * 64,
                _integer_value(values, "report_size_bytes") - 1,
                _TRANSFORM_VERSION,
            )
        else:
            assert scan[:6] == (
                values["report_digest"],
                values["report_size_bytes"],
                values["report_digest"],
                values["report_size_bytes"],
                None,
                None,
            )
        assert scan[6:] == (
            values["request_digest"],
            values["execution_fingerprint"],
            "scan-execution-v1",
        )
        assert (
            connection.execute(
                text("SELECT request_digest FROM scan_ingest_keys WHERE id=:id"),
                {"id": values["key_id"]},
            ).scalar_one()
            == values["request_digest"]
        )
        assert (
            connection.execute(
                text("SELECT id FROM scan_processing_jobs WHERE id=:id"),
                {"id": values["job_id"]},
            ).scalar_one()
            == values["job_id"]
        )
        audit_payload: object = connection.execute(
            text("SELECT payload FROM audit_events WHERE id=:id"),
            {"id": values["audit_id"]},
        ).scalar_one()
        if isinstance(audit_payload, str):
            audit_payload = json.loads(audit_payload)
        assert isinstance(audit_payload, dict)
        assert audit_payload["report_digest"] == values["report_digest"]
        assert audit_payload["report_size_bytes"] == values["report_size_bytes"]
        observation_payload: object = connection.execute(
            text("SELECT normalized_payload FROM observations WHERE id=:id"),
            {"id": values["observation_id"]},
        ).scalar_one()
        if isinstance(observation_payload, str):
            observation_payload = json.loads(observation_payload)
        assert isinstance(observation_payload, dict)
        assert observation_payload == {
            "schemaVersion": "normalized-observation-v1",
            "findingType": "vulnerability",
        }
        assert (
            connection.execute(
                text("SELECT secret_key_id FROM observations WHERE id=:id"),
                {"id": values["observation_id"]},
            ).scalar_one()
            is None
        )


def _insert_transformed_manifest(engine: Engine, values: dict[str, object]) -> None:
    retained_digest = "sha256:" + "8" * 64
    manifest = {
        "schemaVersion": "server-secret-manifest-v1",
        "organisationId": values["organisation_id"],
        "scanId": values["scan_id"],
        "evidenceId": values["evidence_id"],
        "originalReportDigest": values["report_digest"],
        "originalReportSizeBytes": values["report_size_bytes"],
        "retainedReportDigest": retained_digest,
        "retainedReportSizeBytes": _integer_value(values, "report_size_bytes") - 1,
        "transformVersion": _TRANSFORM_VERSION,
        "keyId": "migration-test-key-v1",
        "records": [],
    }
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE scans SET retained_report_digest=:digest, "
                "retained_report_size_bytes=:size, evidence_transform_version=:version, "
                "secret_manifest=:manifest WHERE id=:id"
            ),
            {
                "digest": retained_digest,
                "size": _integer_value(values, "report_size_bytes") - 1,
                "version": _TRANSFORM_VERSION,
                "manifest": json.dumps(manifest),
                "id": values["scan_id"],
            },
        )


def test_populated_sqlite_backfill_preserves_v1_rows_and_untransformed_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _sqlite_4a_database(tmp_path, monkeypatch) as (config, engine, values):
        command.upgrade(config, _REVISION_AFTER)
        _assert_backfilled_and_preserved(engine, values)

        command.downgrade(config, _REVISION_BEFORE)
        columns = {column["name"] for column in inspect(engine).get_columns("scans")}
        assert (
            not {
                "report_size_bytes",
                "retained_report_digest",
                "retained_report_size_bytes",
                "evidence_transform_version",
                "secret_manifest",
            }
            & columns
        )
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT id FROM observations WHERE id=:id"),
                    {"id": values["observation_id"]},
                ).scalar_one()
                == values["observation_id"]
            )
            assert (
                connection.execute(
                    text("SELECT id FROM scan_ingest_keys WHERE id=:id"),
                    {"id": values["key_id"]},
                ).scalar_one()
                == values["key_id"]
            )


@pytest.mark.parametrize(
    "mismatch",
    ["scan-digest", "audit-size", "evidence-size-zero", "evidence-size-oversize"],
)
def test_sqlite_upgrade_aborts_before_ddl_on_legacy_integrity_mismatch(
    mismatch: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _sqlite_4a_database(tmp_path, monkeypatch) as (config, engine, values):
        with engine.begin() as connection:
            if mismatch == "scan-digest":
                connection.execute(
                    text("UPDATE scans SET report_digest=:digest WHERE id=:id"),
                    {"digest": "sha256:" + "7" * 64, "id": values["scan_id"]},
                )
            elif mismatch.startswith("evidence-size-"):
                size = 0 if mismatch.endswith("zero") else 104_857_601
                connection.execute(
                    text("UPDATE evidence_objects SET size_bytes=:size WHERE id=:id"),
                    {"size": size, "id": values["evidence_id"]},
                )
            else:
                payload = {
                    "report_digest": values["report_digest"],
                    "report_size_bytes": _integer_value(values, "report_size_bytes")
                    + 1,
                }
                connection.execute(
                    text("UPDATE audit_events SET payload=:payload WHERE id=:id"),
                    {
                        "payload": json.dumps(payload),
                        "id": values["audit_id"],
                    },
                )

        with pytest.raises(RuntimeError, match="backfill integrity check failed"):
            command.upgrade(config, _REVISION_AFTER)

        columns = {column["name"] for column in inspect(engine).get_columns("scans")}
        assert "report_size_bytes" not in columns


def test_sqlite_downgrade_refuses_any_transformed_scan_without_data_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _sqlite_4a_database(tmp_path, monkeypatch) as (config, engine, values):
        command.upgrade(config, _REVISION_AFTER)
        _insert_transformed_manifest(engine, values)

        with pytest.raises(RuntimeError, match="transformed scans exist"):
            command.downgrade(config, _REVISION_BEFORE)

        _assert_backfilled_and_preserved(engine, values, transformed=True)
        with engine.connect() as connection:
            transformed = connection.execute(
                text(
                    "SELECT evidence_transform_version, secret_manifest "
                    "FROM scans WHERE id=:id"
                ),
                {"id": values["scan_id"]},
            ).one()
            assert transformed[0] == _TRANSFORM_VERSION
            manifest = transformed[1]
            if isinstance(manifest, str):
                manifest = json.loads(manifest)
            assert manifest["scanId"] == values["scan_id"]


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("report_size_bytes", 0),
        ("report_size_bytes", 104_857_601),
        ("retained_report_size_bytes", 0),
        ("retained_report_size_bytes", 104_857_601),
    ],
)
def test_sqlite_migration_enforces_report_size_bounds(
    column: str,
    value: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _sqlite_4a_database(tmp_path, monkeypatch) as (config, engine, values):
        command.upgrade(config, _REVISION_AFTER)
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    _SCAN_SIZE_UPDATE_SQL[column],
                    {"size": value, "id": values["scan_id"]},
                )


def test_sqlite_migration_rejects_manifest_without_transform_and_tracks_secret_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _sqlite_4a_database(tmp_path, monkeypatch) as (config, engine, values):
        command.upgrade(config, _REVISION_AFTER)
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text("UPDATE scans SET secret_manifest='{}' WHERE id=:id"),
                    {"id": values["scan_id"]},
                )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE observations SET secret_key_id='test-key' WHERE id=:id"
                    ),
                    {"id": values["observation_id"]},
                )

        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE observations SET finding_type='secret', "
                    "secret_key_id='test-key-v1' WHERE id=:id"
                ),
                {"id": values["observation_id"]},
            )
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT secret_key_id FROM observations WHERE id=:id"),
                    {"id": values["observation_id"]},
                ).scalar_one()
                == "test-key-v1"
            )


def _postgres_test_url() -> str:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    url = make_url(value)
    if url.drivername != "postgresql+psycopg":
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must use postgresql+psycopg", pytrace=False
        )
    if url.host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must point to a local disposable service",
            pytrace=False,
        )
    if not (url.database or "").lower().endswith("_test"):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a database ending in _test",
            pytrace=False,
        )
    return value


def test_populated_postgresql_backfill_and_guarded_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.environ.get("REPOCHECK_TEST_SERVICES") != "1":
        pytest.skip(
            "set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL migration tests"
        )
    base_url = make_url(_postgres_test_url())
    schema = f"vw_secret_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    patcher = pytest.MonkeyPatch()
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        rendered_url = schema_url.render_as_string(hide_password=False)
        patcher.setenv("REPOCHECK_DATABASE_URL", rendered_url)
        config = _alembic_config(rendered_url)
        command.upgrade(config, _REVISION_BEFORE)
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        values = _seed_4a_rows(schema_engine)

        # The migration must validate both legacy identities before issuing any
        # DDL. Restore each damaged value after checking the failed attempt so
        # the same populated schema can exercise the successful backfill path.
        corruptions = (
            (
                "UPDATE scans SET report_digest=:value WHERE id=:id",
                "sha256:" + "7" * 64,
                "UPDATE scans SET report_digest=:value WHERE id=:id",
                values["report_digest"],
            ),
            (
                "UPDATE audit_events SET payload=:value WHERE id=:id",
                json.dumps(
                    {
                        "evidence_id": values["evidence_id"],
                        "report_digest": values["report_digest"],
                        "report_size_bytes": _integer_value(values, "report_size_bytes")
                        + 1,
                        "scope_fingerprint": values["scope_fingerprint"],
                    }
                ),
                "UPDATE audit_events SET payload=:value WHERE id=:id",
                json.dumps(
                    {
                        "evidence_id": values["evidence_id"],
                        "report_digest": values["report_digest"],
                        "report_size_bytes": values["report_size_bytes"],
                        "scope_fingerprint": values["scope_fingerprint"],
                    }
                ),
            ),
        )
        for corrupt_sql, corrupt_value, restore_sql, restore_value in corruptions:
            target_id = (
                values["scan_id"]
                if "UPDATE scans" in corrupt_sql
                else values["audit_id"]
            )
            with schema_engine.begin() as connection:
                connection.execute(
                    text(corrupt_sql), {"value": corrupt_value, "id": target_id}
                )
            with pytest.raises(RuntimeError, match="backfill integrity check failed"):
                command.upgrade(config, _REVISION_AFTER)
            assert "report_size_bytes" not in {
                column["name"] for column in inspect(schema_engine).get_columns("scans")
            }
            with schema_engine.begin() as connection:
                connection.execute(
                    text(restore_sql), {"value": restore_value, "id": target_id}
                )

        command.upgrade(config, _REVISION_AFTER)
        _assert_backfilled_and_preserved(schema_engine, values)

        # Exercise PostgreSQL's own CHECK behavior, including SQL three-valued
        # logic: a NULL transform version cannot make a non-NULL manifest pass.
        for column in ("report_size_bytes", "retained_report_size_bytes"):
            for invalid_size in (-1, 0, 104_857_601):
                with pytest.raises(IntegrityError):
                    with schema_engine.begin() as connection:
                        connection.execute(
                            _SCAN_SIZE_UPDATE_SQL[column],
                            {"size": invalid_size, "id": values["scan_id"]},
                        )
        with pytest.raises(IntegrityError):
            with schema_engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE scans SET evidence_transform_version=NULL, "
                        "secret_manifest='{}'::jsonb WHERE id=:id"
                    ),
                    {"id": values["scan_id"]},
                )

        # An unchanged 4A deployment can roll back the migration without losing
        # any pre-existing scan, job, evidence, audit, or observation rows.
        command.downgrade(config, _REVISION_BEFORE)
        scan_columns = {
            column["name"] for column in inspect(schema_engine).get_columns("scans")
        }
        observation_columns = {
            column["name"]
            for column in inspect(schema_engine).get_columns("observations")
        }
        assert (
            not {
                "report_size_bytes",
                "retained_report_digest",
                "retained_report_size_bytes",
                "evidence_transform_version",
                "secret_manifest",
            }
            & scan_columns
        )
        assert "secret_key_id" not in observation_columns
        with schema_engine.connect() as connection:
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
                    text("SELECT id FROM audit_events WHERE id=:id"),
                    {"id": values["audit_id"]},
                ).scalar_one()
                == values["audit_id"]
            )

        command.upgrade(config, _REVISION_AFTER)
        _assert_backfilled_and_preserved(schema_engine, values)
        _insert_transformed_manifest(schema_engine, values)

        with pytest.raises(RuntimeError, match="transformed scans exist"):
            command.downgrade(config, _REVISION_BEFORE)
        _assert_backfilled_and_preserved(schema_engine, values, transformed=True)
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
            patcher.undo()
