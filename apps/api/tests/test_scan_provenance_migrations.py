from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.models import (
    EvidenceObject,
    IssuedScanRun,
    Organisation,
    Project,
    Repository,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    RepositoryBranchRunCounter,
    RepositoryRevision,
    Scan,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
    ServiceIdentity,
)
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

_BEFORE = "20261001_0005"
_AFTER = "20261001_0006"
_LEGACY_SELECTS = {
    "scans": text(
        "SELECT id, organisation_id, evidence_id, report_digest, report_size_bytes, "
        "retained_report_digest, retained_report_size_bytes, target_identity, "
        "scope_fingerprint, request_digest, status, created_at FROM scans WHERE id=:id"
    ),
    "scan_ingest_keys": text(
        "SELECT id, organisation_id, actor_type, actor_id, endpoint, key_hash, "
        "request_digest, request_digest_version, scan_id, created_at "
        "FROM scan_ingest_keys WHERE id=:id"
    ),
    "scan_processing_jobs": text(
        "SELECT id, organisation_id, scan_id, status, attempts, available_at, created_at "
        "FROM scan_processing_jobs WHERE id=:id"
    ),
}

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL migration tests",
)


def _database_url() -> URL:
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
    return url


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


@contextmanager
def _migrated_schema(revision: str) -> Iterator[tuple[Engine, AlembicConfig]]:
    base_url = _database_url()
    schema = f"vw_provenance_migration_{uuid4().hex}"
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
        patcher.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        config = _alembic_config(schema_url)
        command.upgrade(config, revision)
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        yield schema_engine, config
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


def _seed_legacy_scan(engine: Engine) -> dict[str, str]:
    ids = {
        name: str(uuid4())
        for name in ("org", "service", "evidence", "scan", "key", "job")
    }
    digest = "a" * 64
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id, slug, name, mode) "
                "VALUES (:id, :slug, 'Pre-provenance migration', 'real')"
            ),
            {"id": ids["org"], "slug": f"before-{uuid4().hex}"},
        )
        connection.execute(
            text(
                "INSERT INTO service_identities (id, organisation_id, name, kind) "
                "VALUES (:id, :org, 'legacy-runner', 'scanner')"
            ),
            {"id": ids["service"], "org": ids["org"]},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_objects "
                "(id, organisation_id, sha256, object_key, content_type, size_bytes, "
                "evidence_class, source_identity) "
                "VALUES (:id, :org, :digest, :object_key, 'application/json', 12, "
                "'raw_scan_report', 'service:legacy-runner')"
            ),
            {
                "id": ids["evidence"],
                "org": ids["org"],
                "digest": digest,
                "object_key": f"{ids['org']}/{digest[:2]}/{digest}",
            },
        )
        connection.execute(
            text(
                "INSERT INTO scans "
                "(id, organisation_id, evidence_id, source_identity, source_kind, "
                "scanner_version, adapter_hint, report_format, report_digest, "
                "report_size_bytes, retained_report_digest, retained_report_size_bytes, "
                "evidence_transform_version, secret_manifest, target_type, target_identity, "
                "scope_fingerprint, scope_fingerprint_version, request_digest, "
                "request_digest_version, status) "
                "VALUES (:id, :org, :evidence, 'service:legacy-runner', 'trivy', "
                "'0.57.1', 'trivy-json', 'trivy-json', :report_digest, 12, "
                ":report_digest, 12, NULL, NULL, 'repository', :target, :scope, "
                "'scan-scope-v1', :request_digest, 'scan-request-v1', 'accepted')"
            ),
            {
                "id": ids["scan"],
                "org": ids["org"],
                "evidence": ids["evidence"],
                "report_digest": f"sha256:{digest}",
                "target": f"git:sha1:{'b' * 40}",
                "scope": "c" * 64,
                "request_digest": "d" * 64,
            },
        )
        connection.execute(
            text(
                "INSERT INTO scan_ingest_keys "
                "(id, organisation_id, actor_type, actor_id, endpoint, key_hash, "
                "request_digest, request_digest_version, scan_id) "
                "VALUES (:id, :org, 'service', :actor, 'POST:/api/v1/scans/ingest', "
                ":key_hash, :request_digest, 'scan-request-v1', :scan)"
            ),
            {
                "id": ids["key"],
                "org": ids["org"],
                "actor": ids["service"],
                "key_hash": "e" * 64,
                "request_digest": "d" * 64,
                "scan": ids["scan"],
            },
        )
        connection.execute(
            text(
                "INSERT INTO scan_processing_jobs (id, organisation_id, scan_id, status) "
                "VALUES (:id, :org, :scan, 'pending')"
            ),
            {"id": ids["job"], "org": ids["org"], "scan": ids["scan"]},
        )
        for table, row_id in (
            ("scans", ids["scan"]),
            ("scan_ingest_keys", ids["key"]),
            ("scan_processing_jobs", ids["job"]),
        ):
            ids[f"{table}_before"] = repr(
                connection.execute(
                    _LEGACY_SELECTS[table],
                    {"id": row_id},
                ).one()
            )
    return ids


def test_populated_upgrade_preserves_v1_and_downgrade_preflights_all_new_data() -> None:
    with _migrated_schema(_BEFORE) as (engine, config):
        ids = _seed_legacy_scan(engine)
        command.upgrade(config, _AFTER)

        inspector = inspect(engine)
        assert set(
            (
                "projects",
                "repositories",
                "repository_revisions",
                "repository_branches",
                "repository_branch_head_events",
                "repository_branch_run_counters",
                "scan_profiles",
                "repository_inventory_verifiers",
                "scan_profile_trust",
                "immutable_target_run_counters",
                "issued_scan_runs",
                "scan_run_receipts",
            )
        ) <= set(inspector.get_table_names())
        assert ("organisation_id", "id") in {
            tuple(constraint["column_names"])
            for constraint in inspector.get_unique_constraints("service_identities")
        }
        legacy_id = {
            "scans": "scan",
            "scan_ingest_keys": "key",
            "scan_processing_jobs": "job",
        }
        with engine.connect() as connection:
            for table, key in (
                ("scans", "scans_before"),
                ("scan_ingest_keys", "scan_ingest_keys_before"),
                ("scan_processing_jobs", "scan_processing_jobs_before"),
            ):
                assert (
                    repr(
                        connection.execute(
                            _LEGACY_SELECTS[table],
                            {"id": ids[legacy_id[table]]},
                        ).one()
                    )
                    == ids[key]
                )
            assert connection.execute(
                text(
                    "SELECT issued_run_id, receipt_id, provenance_snapshot, "
                    "provenance_digest, coverage_equivalence_fingerprint, "
                    "coverage_equivalence_version FROM scans WHERE id=:id"
                ),
                {"id": ids["scan"]},
            ).one() == (None, None, None, None, None, None)

        project_id = str(uuid4())
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO projects "
                    "(id, organisation_id, slug, name, created_by_actor_type, "
                    "created_by_actor_id) VALUES (:id, :org, 'guarded', 'guarded', "
                    "'service', :actor)"
                ),
                {"id": project_id, "org": ids["org"], "actor": ids["service"]},
            )
        with pytest.raises(RuntimeError, match="provenance records exist"):
            command.downgrade(config, _BEFORE)
        assert "projects" in inspect(engine).get_table_names()
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM projects WHERE id=:id"), {"id": project_id}
            )

        command.downgrade(config, _BEFORE)
        inspector = inspect(engine)
        assert not set(("projects", "issued_scan_runs", "scan_run_receipts")) & set(
            inspector.get_table_names()
        )
        assert "issued_run_id" not in {
            column["name"] for column in inspector.get_columns("scans")
        }
        assert ("organisation_id", "id") not in {
            tuple(constraint["column_names"])
            for constraint in inspector.get_unique_constraints("service_identities")
        }
        with engine.connect() as connection:
            for table, key, id_key in (
                ("scans", "scans_before", "scan"),
                ("scan_ingest_keys", "scan_ingest_keys_before", "key"),
                ("scan_processing_jobs", "scan_processing_jobs_before", "job"),
            ):
                assert (
                    repr(
                        connection.execute(
                            _LEGACY_SELECTS[table],
                            {"id": ids[id_key]},
                        ).one()
                    )
                    == ids[key]
                )
        command.upgrade(config, _AFTER)
        assert "scan_run_receipts" in inspect(engine).get_table_names()


def _assert_integrity_error(session: Session, value: object) -> None:
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            session.add(value)
            session.flush()


def _base_scan_values(
    *,
    organisation_id: str,
    evidence_id: str,
    run_id: str,
    receipt_id: str,
    report_digest: str,
    report_size_bytes: int,
    subject_identity: str,
) -> Scan:
    return Scan(
        id=str(uuid4()),
        organisation_id=organisation_id,
        evidence_id=evidence_id,
        source_identity="service:trusted-test",
        source_kind="trivy",
        scanner_version="0.57.1",
        adapter_hint="trivy-json",
        report_format="trivy-json",
        report_digest=report_digest,
        report_size_bytes=report_size_bytes,
        retained_report_digest=report_digest,
        retained_report_size_bytes=report_size_bytes,
        evidence_transform_version=None,
        secret_manifest=None,
        target_type="repository",
        target_identity=subject_identity,
        scope_fingerprint="a" * 64,
        scope_fingerprint_version="scan-scope-v2",
        request_digest="b" * 64,
        request_digest_version="scan-request-v2",
        status="accepted",
        issued_run_id=run_id,
        receipt_id=receipt_id,
        provenance_snapshot={"schemaVersion": "scan-provenance-snapshot-v1"},
        provenance_digest="c" * 64,
        coverage_equivalence_fingerprint="d" * 64,
        coverage_equivalence_version="scan-coverage-v1",
    )


def test_postgresql_provenance_composite_constraints_reject_tenant_lineage_and_receipt_mismatch() -> (
    None
):
    with _migrated_schema("head") as (engine, _config):
        now = datetime.now(UTC)
        org_a, org_b = str(uuid4()), str(uuid4())
        service_a, service_b = str(uuid4()), str(uuid4())
        project_a, repository_a, repository_b = str(uuid4()), str(uuid4()), str(uuid4())
        revision_a, revision_b = str(uuid4()), str(uuid4())
        branch_a, event_a, counter_a = str(uuid4()), str(uuid4()), str(uuid4())
        profile_id, trust_id = str(uuid4()), str(uuid4())
        run_a, run_b = str(uuid4()), str(uuid4())
        receipt_a, receipt_b = str(uuid4()), str(uuid4())
        subject = f"git:sha1:{'1' * 40}"
        report_a, report_b = "sha256:" + "e" * 64, "sha256:" + "f" * 64
        with Session(engine) as session:
            session.add_all(
                [
                    Organisation(
                        id=org_a,
                        slug=f"provenance-a-{uuid4().hex}",
                        name="A",
                        mode="real",
                    ),
                    Organisation(
                        id=org_b,
                        slug=f"provenance-b-{uuid4().hex}",
                        name="B",
                        mode="real",
                    ),
                ]
            )
            session.flush()
            session.add_all(
                [
                    ServiceIdentity(
                        id=service_a,
                        organisation_id=org_a,
                        name="trusted-a",
                        kind="scanner",
                    ),
                    ServiceIdentity(
                        id=service_b,
                        organisation_id=org_b,
                        name="trusted-b",
                        kind="scanner",
                    ),
                    Project(
                        id=project_a,
                        organisation_id=org_a,
                        slug="project-a",
                        name="A",
                        created_by_actor_type="service",
                        created_by_actor_id=service_a,
                    ),
                ]
            )
            session.flush()
            session.add_all(
                [
                    Repository(
                        id=repository_a,
                        organisation_id=org_a,
                        project_id=project_a,
                        canonical_key="repo-a",
                        created_by_actor_type="service",
                        created_by_actor_id=service_a,
                    ),
                    Repository(
                        id=repository_b,
                        organisation_id=org_a,
                        project_id=project_a,
                        canonical_key="repo-b",
                        created_by_actor_type="service",
                        created_by_actor_id=service_a,
                    ),
                ]
            )
            session.flush()
            session.add_all(
                [
                    RepositoryRevision(
                        id=revision_a,
                        organisation_id=org_a,
                        repository_id=repository_a,
                        object_format="sha1",
                        revision="1" * 40,
                        verified_by_service_identity_id=service_a,
                        verification_source="migration-test",
                        verification_digest="2" * 64,
                    ),
                    RepositoryRevision(
                        id=revision_b,
                        organisation_id=org_a,
                        repository_id=repository_b,
                        object_format="sha1",
                        revision="3" * 40,
                        verified_by_service_identity_id=service_a,
                        verification_source="migration-test",
                        verification_digest="4" * 64,
                    ),
                ]
            )
            session.flush()
            session.add(
                RepositoryBranch(
                    id=branch_a,
                    organisation_id=org_a,
                    repository_id=repository_a,
                    canonical_ref="refs/heads/main",
                    head_generation=1,
                    head_revision_id=revision_a,
                    created_by_actor_type="service",
                    created_by_actor_id=service_a,
                )
            )
            session.flush()
            session.add(
                RepositoryBranchHeadEvent(
                    id=event_a,
                    organisation_id=org_a,
                    repository_id=repository_a,
                    branch_id=branch_a,
                    revision_id=revision_a,
                    generation=1,
                    expected_generation=0,
                    verifier_service_identity_id=service_a,
                    verification_source="migration-test",
                    proof_digest="5" * 64,
                )
            )
            session.flush()
            session.add(
                RepositoryBranchRunCounter(
                    id=counter_a,
                    organisation_id=org_a,
                    branch_id=branch_a,
                    generation=1,
                    last_sequence=2,
                )
            )
            session.add(
                ScanProfile(
                    id=profile_id,
                    organisation_id=org_a,
                    profile_key="trivy-full",
                    profile_version=1,
                    profile_digest="6" * 64,
                    profile_snapshot={"schemaVersion": "trivy-scan-profile-v1"},
                    created_by_actor_type="service",
                    created_by_actor_id=service_a,
                )
            )
            session.flush()
            session.add(
                ScanProfileTrust(
                    id=trust_id,
                    organisation_id=org_a,
                    repository_id=repository_a,
                    scan_profile_id=profile_id,
                    scope_subject_type="repository",
                    scope_subject_identity=None,
                    issuer_service_identity_id=service_a,
                    report_uploader_service_identity_id=service_a,
                    receipt_producer_service_identity_id=service_a,
                    granted_by_actor_type="service",
                    granted_by_actor_id=service_a,
                )
            )
            session.flush()

            def run(run_id: str, sequence: int) -> IssuedScanRun:
                return IssuedScanRun(
                    id=run_id,
                    organisation_id=org_a,
                    scan_profile_id=profile_id,
                    profile_digest="6" * 64,
                    profile_snapshot={"schemaVersion": "trivy-scan-profile-v1"},
                    trust_id=trust_id,
                    trust_subject_type="repository",
                    trust_subject_identity=None,
                    immutable_target_counter_id=None,
                    issuer_service_identity_id=service_a,
                    report_uploader_service_identity_id=service_a,
                    receipt_producer_service_identity_id=service_a,
                    subject_type="repository",
                    subject_identity=subject,
                    repository_id=repository_a,
                    repository_revision_id=revision_a,
                    branch_id=branch_a,
                    branch_head_event_id=event_a,
                    branch_generation=1,
                    assessment_sequence=sequence,
                    run_digest=("7" if sequence == 1 else "8") * 64,
                    run_snapshot={"runId": run_id},
                    issued_at=now,
                    expires_at=now + timedelta(minutes=10),
                )

            session.add_all([run(run_a, 1), run(run_b, 2)])
            session.flush()
            session.add_all(
                [
                    ScanRunReceipt(
                        id=receipt_a,
                        organisation_id=org_a,
                        issued_scan_run_id=run_a,
                        receipt_producer_service_identity_id=service_a,
                        profile_digest="6" * 64,
                        subject_type="repository",
                        subject_identity=subject,
                        report_digest=report_a,
                        report_size_bytes=17,
                        source_started_at=now,
                        source_completed_at=now,
                        outcome="succeeded",
                        analyzer_outcomes=[],
                        receipt_digest="9" * 64,
                        receipt_snapshot={"receiptId": receipt_a},
                    ),
                    ScanRunReceipt(
                        id=receipt_b,
                        organisation_id=org_a,
                        issued_scan_run_id=run_b,
                        receipt_producer_service_identity_id=service_a,
                        profile_digest="6" * 64,
                        subject_type="repository",
                        subject_identity=subject,
                        report_digest=report_b,
                        report_size_bytes=19,
                        source_started_at=now,
                        source_completed_at=now,
                        outcome="succeeded",
                        analyzer_outcomes=[],
                        receipt_digest="a" * 64,
                        receipt_snapshot={"receiptId": receipt_b},
                    ),
                ]
            )
            evidence = EvidenceObject(
                id=str(uuid4()),
                organisation_id=org_a,
                sha256="b" * 64,
                object_key=f"{org_a}/bb/{'b' * 64}",
                content_type="application/json",
                size_bytes=17,
                evidence_class="raw_scan_report",
                source_identity="service:trusted-test",
            )
            session.add(evidence)
            session.commit()

            _assert_integrity_error(
                session,
                Repository(
                    id=str(uuid4()),
                    organisation_id=org_b,
                    project_id=project_a,
                    canonical_key="cross-tenant",
                    created_by_actor_type="service",
                    created_by_actor_id=service_b,
                ),
            )
            _assert_integrity_error(
                session,
                RepositoryBranch(
                    id=str(uuid4()),
                    organisation_id=org_a,
                    repository_id=repository_b,
                    canonical_ref="refs/heads/wrong",
                    head_generation=1,
                    head_revision_id=revision_a,
                    created_by_actor_type="service",
                    created_by_actor_id=service_a,
                ),
            )
            _assert_integrity_error(
                session,
                IssuedScanRun(
                    id=str(uuid4()),
                    organisation_id=org_a,
                    scan_profile_id=profile_id,
                    profile_digest="6" * 64,
                    profile_snapshot={"schemaVersion": "trivy-scan-profile-v1"},
                    trust_id=trust_id,
                    trust_subject_type="repository",
                    trust_subject_identity=None,
                    immutable_target_counter_id=None,
                    issuer_service_identity_id=service_a,
                    report_uploader_service_identity_id=service_a,
                    receipt_producer_service_identity_id=service_a,
                    subject_type="repository",
                    subject_identity=subject,
                    repository_id=repository_a,
                    repository_revision_id=revision_a,
                    branch_id=branch_a,
                    branch_head_event_id=event_a,
                    branch_generation=2,
                    assessment_sequence=3,
                    run_digest="c" * 64,
                    run_snapshot={"invalid": True},
                    issued_at=now,
                    expires_at=now + timedelta(minutes=10),
                ),
            )
            _assert_integrity_error(
                session,
                RepositoryBranchRunCounter(
                    id=str(uuid4()),
                    organisation_id=org_a,
                    branch_id=branch_a,
                    generation=2,
                    last_sequence=0,
                ),
            )
            _assert_integrity_error(
                session,
                _base_scan_values(
                    organisation_id=org_a,
                    evidence_id=evidence.id,
                    run_id=run_a,
                    receipt_id=receipt_b,
                    report_digest=report_b,
                    report_size_bytes=19,
                    subject_identity=subject,
                ),
            )
            _assert_integrity_error(
                session,
                _base_scan_values(
                    organisation_id=org_a,
                    evidence_id=evidence.id,
                    run_id=run_a,
                    receipt_id=receipt_a,
                    report_digest="sha256:" + "c" * 64,
                    report_size_bytes=17,
                    subject_identity=subject,
                ),
            )
