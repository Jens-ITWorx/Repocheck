from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from repocheck_api.db import Base


def _sha256_hex_check(column: str) -> str:
    # Nested replace works on both PostgreSQL and SQLite, unlike GLOB/regex.
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


_EVIDENCE_SHA256_HEX_CHECK = _sha256_hex_check("sha256")
_MAX_SCAN_REPORT_BYTES = 104_857_600


def new_id() -> str:
    return str(uuid.uuid7())


class Organisation(Base):
    __tablename__ = "organisations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default="real")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    external_subject: Mapped[str] = mapped_column(
        String(200),
        unique=True,
        nullable=False,
    )
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    email: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OrganisationMembership(Base):
    __tablename__ = "organisation_memberships"
    __table_args__ = (
        CheckConstraint(
            "revision BETWEEN 1 AND 9007199254740991", name="ck_membership_revision"
        ),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role: Mapped[str] = mapped_column(String(40), nullable=False)
    revision: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=1, server_default="1"
    )


class ProjectMembership(Base):
    __tablename__ = "project_memberships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_project_memberships_org_user",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_project_memberships_org_project",
            ondelete="RESTRICT",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class ServiceIdentity(Base):
    __tablename__ = "service_identities"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "name",
            name="uq_service_identity_org_name",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_service_identities_org_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    service_identity_id: Mapped[str] = mapped_column(
        ForeignKey("service_identities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AgentProjectSummaryBinding(Base):
    __tablename__ = "agent_project_summary_bindings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_agent_summary_identity_same_org",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_agent_summary_project_same_org",
            ondelete="CASCADE",
        ),
        Index("ix_agent_summary_project", "organisation_id", "project_id"),
    )

    service_identity_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    project_id: Mapped[str] = mapped_column(String(36), nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    target_type: Mapped[str] = mapped_column(String(80), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(36))
    request_id: Mapped[str | None] = mapped_column(String(120))
    payload: Mapped[dict[str, object]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class EvidenceObject(Base):
    __tablename__ = "evidence_objects"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "sha256",
            name="uq_evidence_objects_org_sha256",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_evidence_objects_org_id",
        ),
        UniqueConstraint("object_key", name="uq_evidence_objects_object_key"),
        CheckConstraint(
            "length(sha256) = 64", name="ck_evidence_objects_sha256_length"
        ),
        CheckConstraint(
            "sha256 = lower(sha256)", name="ck_evidence_objects_sha256_lowercase"
        ),
        CheckConstraint(
            _EVIDENCE_SHA256_HEX_CHECK,
            name="ck_evidence_objects_sha256_hex",
        ),
        CheckConstraint("size_bytes >= 0", name="ck_evidence_objects_size_nonnegative"),
        CheckConstraint("immutable = true", name="ck_evidence_objects_immutable"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[str] = mapped_column(String(120), nullable=False)
    size_bytes: Mapped[int] = mapped_column(nullable=False)
    evidence_class: Mapped[str] = mapped_column(String(40), nullable=False)
    source_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    immutable: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_scans_organisation_id_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "issued_run_id",
            name="uq_scans_org_id_issued_run",
        ),
        UniqueConstraint(
            "organisation_id",
            "issued_run_id",
            name="uq_scans_org_issued_run",
        ),
        Index(
            "uq_scans_org_id_evidence",
            "organisation_id",
            "id",
            "evidence_id",
            unique=True,
        ),
        UniqueConstraint(
            "organisation_id",
            "execution_fingerprint",
            name="uq_scans_org_execution_fingerprint",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_scans_org_evidence",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "issued_run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_scans_org_issued_run",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "receipt_id",
                "issued_run_id",
                "report_digest",
                "report_size_bytes",
            ],
            [
                "scan_run_receipts.organisation_id",
                "scan_run_receipts.id",
                "scan_run_receipts.issued_scan_run_id",
                "scan_run_receipts.report_digest",
                "scan_run_receipts.report_size_bytes",
            ],
            name="fk_scans_org_receipt_run_report",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('accepted', 'processing', 'completed', 'failed')",
            name="ck_scans_status",
        ),
        CheckConstraint(
            "length(report_digest) = 71 AND substr(report_digest, 1, 7) = 'sha256:'",
            name="ck_scans_report_digest_format",
        ),
        CheckConstraint(
            _sha256_hex_check("substr(report_digest, 8)"),
            name="ck_scans_report_digest_hex",
        ),
        CheckConstraint(
            f"report_size_bytes BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES}",
            name="ck_scans_report_size_bounds",
        ),
        CheckConstraint(
            "length(retained_report_digest) = 71 AND "
            "substr(retained_report_digest, 1, 7) = 'sha256:' AND "
            "retained_report_digest = lower(retained_report_digest) AND "
            f"({_sha256_hex_check('substr(retained_report_digest, 8)')})",
            name="ck_scans_retained_report_digest_format",
        ),
        CheckConstraint(
            f"retained_report_size_bytes BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES}",
            name="ck_scans_retained_report_size_bounds",
        ),
        CheckConstraint(
            "evidence_transform_version IS NULL OR "
            "evidence_transform_version = 'trivy-secret-projection-v1'",
            name="ck_scans_evidence_transform_version",
        ),
        CheckConstraint(
            "(evidence_transform_version IS NULL AND secret_manifest IS NULL AND "
            "report_digest = retained_report_digest AND "
            "report_size_bytes = retained_report_size_bytes) OR "
            "(evidence_transform_version IS NOT NULL AND "
            "evidence_transform_version = 'trivy-secret-projection-v1' AND "
            "secret_manifest IS NOT NULL)",
            name="ck_scans_projection_metadata_pair",
        ),
        CheckConstraint(
            "scope_fingerprint = lower(scope_fingerprint) AND "
            f"({_sha256_hex_check('scope_fingerprint')})",
            name="ck_scans_scope_fingerprint_hex",
        ),
        CheckConstraint(
            "length(scope_fingerprint) = 64",
            name="ck_scans_scope_fingerprint_length",
        ),
        CheckConstraint(
            "length(request_digest) = 64",
            name="ck_scans_request_digest_length",
        ),
        CheckConstraint(
            "request_digest = lower(request_digest) AND "
            f"({_sha256_hex_check('request_digest')})",
            name="ck_scans_request_digest_hex",
        ),
        CheckConstraint(
            "(execution_fingerprint IS NULL AND execution_fingerprint_version IS NULL) "
            "OR (execution_fingerprint IS NOT NULL AND "
            "length(execution_fingerprint) = 64 AND "
            "execution_fingerprint = lower(execution_fingerprint) AND "
            f"({_sha256_hex_check('execution_fingerprint')}) AND "
            "execution_fingerprint_version IS NOT NULL)",
            name="ck_scans_execution_fingerprint_pair",
        ),
        CheckConstraint(
            "source_completed_at IS NULL OR source_started_at IS NULL "
            "OR source_completed_at >= source_started_at",
            name="ck_scans_source_time_order",
        ),
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="ck_scans_processing_time_order",
        ),
        CheckConstraint(
            "(issued_run_id IS NULL AND receipt_id IS NULL AND "
            "provenance_snapshot IS NULL AND provenance_digest IS NULL) OR "
            "(issued_run_id IS NOT NULL AND receipt_id IS NOT NULL AND "
            "provenance_snapshot IS NOT NULL AND provenance_digest IS NOT NULL)",
            name="ck_scans_provenance_pair",
        ),
        CheckConstraint(
            "(coverage_equivalence_fingerprint IS NULL AND "
            "coverage_equivalence_version IS NULL) OR "
            "(coverage_equivalence_fingerprint IS NOT NULL AND "
            "length(coverage_equivalence_fingerprint) = 64 AND "
            "coverage_equivalence_fingerprint = "
            "lower(coverage_equivalence_fingerprint) AND "
            f"({_sha256_hex_check('coverage_equivalence_fingerprint')}) AND "
            "coverage_equivalence_version IS NOT NULL)",
            name="ck_scans_coverage_equivalence_pair",
        ),
        CheckConstraint(
            "provenance_digest IS NULL OR (length(provenance_digest) = 64 AND "
            "provenance_digest = lower(provenance_digest) AND "
            f"({_sha256_hex_check('provenance_digest')}))",
            name="ck_scans_provenance_digest",
        ),
        Index(
            "ix_scans_org_source_target_scope",
            "organisation_id",
            "source_identity",
            "target_type",
            "target_identity",
            "scope_fingerprint",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(40), nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(128), nullable=False)
    adapter_hint: Mapped[str | None] = mapped_column(String(80))
    report_format: Mapped[str] = mapped_column(String(80), nullable=False)
    report_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    report_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    retained_report_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    retained_report_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_transform_version: Mapped[str | None] = mapped_column(String(80))
    secret_manifest: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    target_type: Mapped[str] = mapped_column(String(40), nullable=False)
    target_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    scope_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    scope_fingerprint_version: Mapped[str] = mapped_column(String(40), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    request_digest_version: Mapped[str] = mapped_column(String(40), nullable=False)
    execution_fingerprint: Mapped[str | None] = mapped_column(String(64))
    execution_fingerprint_version: Mapped[str | None] = mapped_column(String(40))
    source_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="accepted")
    error_stage: Mapped[str | None] = mapped_column(String(40))
    error_code: Mapped[str | None] = mapped_column(String(80))
    safe_error_summary: Mapped[str | None] = mapped_column(String(240))
    adapter_version: Mapped[str | None] = mapped_column(String(80))
    adapter_id: Mapped[str | None] = mapped_column(String(80))
    normalization_metadata: Mapped[dict[str, object] | None] = mapped_column(JSON)
    issued_run_id: Mapped[str | None] = mapped_column(String(36))
    receipt_id: Mapped[str | None] = mapped_column(String(36))
    provenance_snapshot: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    provenance_digest: Mapped[str | None] = mapped_column(String(64))
    coverage_equivalence_fingerprint: Mapped[str | None] = mapped_column(String(64))
    coverage_equivalence_version: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ScanIngestKey(Base):
    __tablename__ = "scan_ingest_keys"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "actor_type",
            "actor_id",
            "endpoint",
            "key_hash",
            name="uq_scan_ingest_keys_scope_hash",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_scan_ingest_keys_org_scan",
            ondelete="CASCADE",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(
            "length(key_hash) = 64", name="ck_scan_ingest_keys_hash_length"
        ),
        CheckConstraint(
            f"key_hash = lower(key_hash) AND ({_sha256_hex_check('key_hash')})",
            name="ck_scan_ingest_keys_hash_hex",
        ),
        CheckConstraint(
            "length(request_digest) = 64",
            name="ck_scan_ingest_keys_request_digest_length",
        ),
        CheckConstraint(
            "request_digest = lower(request_digest) AND "
            f"({_sha256_hex_check('request_digest')})",
            name="ck_scan_ingest_keys_request_digest_hex",
        ),
        Index("ix_scan_ingest_keys_scan_id", "scan_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(120), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    request_digest_version: Mapped[str] = mapped_column(String(40), nullable=False)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ScanProcessingJob(Base):
    __tablename__ = "scan_processing_jobs"
    __table_args__ = (
        UniqueConstraint("organisation_id", "scan_id", name="uq_scan_jobs_org_scan"),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_scan_jobs_org_scan",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'failed')",
            name="ck_scan_jobs_status",
        ),
        CheckConstraint("attempts >= 0", name="ck_scan_jobs_attempts_nonnegative"),
        CheckConstraint(
            "(lease_token IS NULL AND lease_expires_at IS NULL) OR "
            "(lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_scan_jobs_lease_pair",
        ),
        Index("ix_scan_processing_jobs_claim", "status", "available_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    lease_token: Mapped[str | None] = mapped_column(String(36))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Observation(Base):
    """Immutable, tenant-scoped snapshot of one normalized scanner result."""

    __tablename__ = "observations"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_observations_org_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "scan_id",
            "id",
            name="uq_observations_org_scan_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "scan_id",
            "fingerprint_version",
            "fingerprint",
            name="uq_observations_org_scan_fingerprint",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id", "evidence_id"],
            ["scans.organisation_id", "scans.id", "scans.evidence_id"],
            name="fk_observations_org_scan_evidence",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_observations_org_evidence",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "finding_type IN ('vulnerability', 'secret', "
            "'misconfiguration', 'license')",
            name="ck_observations_finding_type",
        ),
        CheckConstraint(
            "scanner_severity IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_observations_scanner_severity",
        ),
        CheckConstraint(
            "length(id) = 36 AND length(organisation_id) = 36 "
            "AND length(scan_id) = 36 AND length(evidence_id) = 36",
            name="ck_observations_uuid_lengths",
        ),
        CheckConstraint(
            "length(rule_id) > 0 AND length(rule_id) <= 128",
            name="ck_observations_rule_id_length",
        ),
        CheckConstraint(
            "component_identity IS NULL OR "
            "(length(component_identity) > 0 AND length(component_identity) <= 2048)",
            name="ck_observations_component_identity_length",
        ),
        CheckConstraint(
            "installed_version IS NULL OR "
            "(length(installed_version) > 0 AND length(installed_version) <= 256)",
            name="ck_observations_installed_version_length",
        ),
        CheckConstraint(
            "length(subject_type) > 0 AND length(subject_type) <= 40",
            name="ck_observations_subject_type_length",
        ),
        CheckConstraint(
            "length(subject_identity) > 0 AND length(subject_identity) <= 256",
            name="ck_observations_subject_identity_length",
        ),
        CheckConstraint(
            "length(fingerprint_version) > 0 AND length(fingerprint_version) <= 40",
            name="ck_observations_fingerprint_version_length",
        ),
        CheckConstraint(
            "length(fingerprint) = 64",
            name="ck_observations_fingerprint_length",
        ),
        CheckConstraint(
            "fingerprint = lower(fingerprint) AND "
            f"({_sha256_hex_check('fingerprint')})",
            name="ck_observations_fingerprint_hex",
        ),
        CheckConstraint(
            "length(adapter_id) > 0 AND length(adapter_id) <= 80",
            name="ck_observations_adapter_id_length",
        ),
        CheckConstraint(
            "length(adapter_version) > 0 AND length(adapter_version) <= 80",
            name="ck_observations_adapter_version_length",
        ),
        CheckConstraint(
            "length(evidence_locator) > 0 AND length(evidence_locator) <= 2048",
            name="ck_observations_evidence_locator_length",
        ),
        CheckConstraint(
            "(finding_type = 'secret' AND secret_key_id IS NOT NULL AND "
            "length(secret_key_id) BETWEEN 1 AND 128) OR "
            "(finding_type != 'secret' AND secret_key_id IS NULL)",
            name="ck_observations_secret_key_id",
        ),
        Index("ix_observations_org_scan", "organisation_id", "scan_id"),
        Index(
            "ix_observations_org_fingerprint",
            "organisation_id",
            "fingerprint_version",
            "fingerprint",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    component_identity: Mapped[str | None] = mapped_column(String(2048))
    installed_version: Mapped[str | None] = mapped_column(String(256))
    subject_type: Mapped[str] = mapped_column(String(40), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    scanner_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    fingerprint_version: Mapped[str] = mapped_column(String(40), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    adapter_id: Mapped[str] = mapped_column(String(80), nullable=False)
    adapter_version: Mapped[str] = mapped_column(String(80), nullable=False)
    evidence_locator: Mapped[str] = mapped_column(String(2048), nullable=False)
    secret_key_id: Mapped[str | None] = mapped_column(String(128))
    location: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    normalized_payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_projects_org_id"),
        UniqueConstraint("organisation_id", "slug", name="uq_projects_org_slug"),
        CheckConstraint(
            "length(slug) BETWEEN 1 AND 80", name="ck_projects_slug_length"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    created_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProjectArchive(Base):
    __tablename__ = "project_archives"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_project_archives_org_project",
            ondelete="RESTRICT",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    archived_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_repositories_org_id"),
        UniqueConstraint(
            "organisation_id",
            "project_id",
            "canonical_key",
            name="uq_repositories_org_project_key",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_repositories_org_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(canonical_key) BETWEEN 1 AND 512",
            name="ck_repositories_canonical_key_length",
        ),
        CheckConstraint(
            "display_uri IS NULL OR length(display_uri) <= 1024",
            name="ck_repositories_display_uri_length",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    project_id: Mapped[str] = mapped_column(String(36), nullable=False)
    canonical_key: Mapped[str] = mapped_column(String(512), nullable=False)
    display_uri: Mapped[str | None] = mapped_column(String(1024))
    created_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryRevision(Base):
    __tablename__ = "repository_revisions"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_repository_revisions_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "id",
            name="uq_repository_revisions_org_repo_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "object_format",
            "revision",
            name="uq_repository_revisions_org_repo_hash",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_revisions_org_repository",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "verified_by_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_revisions_org_verifier",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(object_format = 'sha1' AND length(revision) = 40) OR "
            "(object_format = 'sha256' AND length(revision) = 64)",
            name="ck_repository_revisions_format_length",
        ),
        CheckConstraint(
            f"revision = lower(revision) AND ({_sha256_hex_check('revision')})",
            name="ck_repository_revisions_hex",
        ),
        CheckConstraint(
            "length(verification_source) BETWEEN 1 AND 120",
            name="ck_repository_revisions_source_length",
        ),
        CheckConstraint(
            "length(verification_digest) = 64 AND "
            "verification_digest = lower(verification_digest) AND "
            f"({_sha256_hex_check('verification_digest')})",
            name="ck_repository_revisions_proof_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    object_format: Mapped[str] = mapped_column(String(8), nullable=False)
    revision: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_by_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    verification_source: Mapped[str] = mapped_column(String(120), nullable=False)
    verification_ref: Mapped[str | None] = mapped_column(String(256))
    verification_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryBranch(Base):
    __tablename__ = "repository_branches"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_repository_branches_org_id"),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "id",
            name="uq_repository_branches_org_repo_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "canonical_ref",
            name="uq_repository_branches_org_repo_ref",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_branches_org_repository",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id", "head_revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            name="fk_repository_branches_org_repo_head_revision",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(canonical_ref) BETWEEN 1 AND 256",
            name="ck_repository_branches_ref_length",
        ),
        CheckConstraint(
            "(head_generation = 0 AND head_revision_id IS NULL) OR "
            "(head_generation > 0 AND head_revision_id IS NOT NULL)",
            name="ck_repository_branches_head_pair",
        ),
        CheckConstraint(
            "head_generation >= 0", name="ck_repository_branches_generation"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    canonical_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    head_generation: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )
    head_revision_id: Mapped[str | None] = mapped_column(String(36))
    is_tracked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryBranchHeadEvent(Base):
    __tablename__ = "repository_branch_head_events"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_repository_branch_head_events_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "branch_id",
            "generation",
            name="uq_repository_branch_head_events_org_branch_generation",
        ),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "branch_id",
            "id",
            "generation",
            "revision_id",
            name="uq_repository_branch_head_events_exact_head",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id", "branch_id"],
            [
                "repository_branches.organisation_id",
                "repository_branches.repository_id",
                "repository_branches.id",
            ],
            name="fk_repository_branch_head_events_org_branch",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id", "revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            name="fk_repository_branch_head_events_org_revision",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "verifier_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_branch_head_events_org_verifier",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "generation > 0 AND expected_generation >= 0 AND "
            "generation = expected_generation + 1",
            name="ck_repository_branch_head_events_generation_cas",
        ),
        CheckConstraint(
            "length(verification_source) BETWEEN 1 AND 120",
            name="ck_repository_branch_head_events_source_length",
        ),
        CheckConstraint(
            "length(proof_digest) = 64 AND proof_digest = lower(proof_digest) AND "
            f"({_sha256_hex_check('proof_digest')})",
            name="ck_repository_branch_head_events_proof_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    branch_id: Mapped[str] = mapped_column(String(36), nullable=False)
    revision_id: Mapped[str] = mapped_column(String(36), nullable=False)
    generation: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expected_generation: Mapped[int] = mapped_column(BigInteger, nullable=False)
    verifier_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    verification_source: Mapped[str] = mapped_column(String(120), nullable=False)
    source_event_ref: Mapped[str | None] = mapped_column(String(256))
    proof_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryBranchRunCounter(Base):
    __tablename__ = "repository_branch_run_counters"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_repository_branch_run_counters_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "branch_id",
            "generation",
            name="uq_repository_branch_run_counters_org_branch_generation",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "branch_id", "generation"],
            [
                "repository_branch_head_events.organisation_id",
                "repository_branch_head_events.branch_id",
                "repository_branch_head_events.generation",
            ],
            name="fk_repository_branch_run_counters_org_head",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "last_sequence >= 0",
            name="ck_repository_branch_run_counters_sequence",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    branch_id: Mapped[str] = mapped_column(String(36), nullable=False)
    generation: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )


class ScanProfile(Base):
    __tablename__ = "scan_profiles"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_scan_profiles_org_id"),
        UniqueConstraint(
            "organisation_id",
            "profile_key",
            "profile_version",
            name="uq_scan_profiles_org_key_version",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            name="uq_scan_profiles_org_id_digest",
        ),
        CheckConstraint(
            "length(profile_key) BETWEEN 1 AND 120",
            name="ck_scan_profiles_key_length",
        ),
        CheckConstraint(
            "profile_version > 0", name="ck_scan_profiles_version_positive"
        ),
        CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) "
            f"AND ({_sha256_hex_check('profile_digest')})",
            name="ck_scan_profiles_digest",
        ),
        CheckConstraint(
            "(retired_at IS NULL AND retired_by_actor_type IS NULL AND "
            "retired_by_actor_id IS NULL) OR "
            "(retired_at IS NOT NULL AND retired_by_actor_type IS NOT NULL AND "
            "retired_by_actor_id IS NOT NULL)",
            name="ck_scan_profiles_retirement_pair",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    profile_key: Mapped[str] = mapped_column(String(120), nullable=False)
    profile_version: Mapped[int] = mapped_column(Integer, nullable=False)
    profile_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_by_actor_type: Mapped[str | None] = mapped_column(String(30))
    retired_by_actor_id: Mapped[str | None] = mapped_column(String(36))


class RepositoryInventoryVerifier(Base):
    __tablename__ = "repository_inventory_verifiers"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_repository_inventory_verifiers_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "repository_id",
            "service_identity_id",
            name="uq_repository_inventory_verifiers_binding",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_inventory_verifiers_org_repository",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_inventory_verifiers_org_service",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND "
            "revoked_by_actor_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND "
            "revoked_by_actor_id IS NOT NULL)",
            name="ck_repository_inventory_verifiers_revocation_pair",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    service_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    granted_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    granted_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_actor_type: Mapped[str | None] = mapped_column(String(30))
    revoked_by_actor_id: Mapped[str | None] = mapped_column(String(36))


class ScanProfileTrust(Base):
    __tablename__ = "scan_profile_trust"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_scan_profile_trust_org_id"),
        UniqueConstraint(
            "organisation_id",
            "id",
            "repository_id",
            "scan_profile_id",
            "scope_subject_type",
            "scope_subject_identity",
            "issuer_service_identity_id",
            "report_uploader_service_identity_id",
            "receipt_producer_service_identity_id",
            name="uq_scan_profile_trust_exact_binding",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "scan_profile_id",
            "issuer_service_identity_id",
            "report_uploader_service_identity_id",
            "receipt_producer_service_identity_id",
            name="uq_scan_profile_trust_actor_binding",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "repository_id",
            "scope_subject_type",
            name="uq_scan_profile_trust_repository_scope",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "scope_subject_type",
            "scope_subject_identity",
            name="uq_scan_profile_trust_immutable_scope",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_scan_profile_trust_org_repository",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_scan_profile_trust_org_profile",
            ondelete="RESTRICT",
        ),
        *(
            ForeignKeyConstraint(
                ["organisation_id", field],
                ["service_identities.organisation_id", "service_identities.id"],
                name=f"fk_scan_profile_trust_org_{field.removesuffix('_id')}",
                ondelete="RESTRICT",
            )
            for field in (
                "issuer_service_identity_id",
                "report_uploader_service_identity_id",
                "receipt_producer_service_identity_id",
            )
        ),
        CheckConstraint(
            "(repository_id IS NOT NULL AND scope_subject_type IN "
            "('repository', 'filesystem') AND scope_subject_identity IS NULL) OR "
            "(repository_id IS NULL AND scope_subject_type IN "
            "('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND "
            "length(scope_subject_identity) = 71 AND "
            "substr(scope_subject_identity, 1, 7) = 'sha256:' AND "
            f"({_sha256_hex_check('substr(scope_subject_identity, 8)')}) )",
            name="ck_scan_profile_trust_exact_scope",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND "
            "revoked_by_actor_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND "
            "revoked_by_actor_id IS NOT NULL)",
            name="ck_scan_profile_trust_revocation_pair",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str | None] = mapped_column(String(36))
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scope_subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    scope_subject_identity: Mapped[str | None] = mapped_column(String(256))
    issuer_service_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    report_uploader_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    receipt_producer_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    granted_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    granted_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_actor_type: Mapped[str | None] = mapped_column(String(30))
    revoked_by_actor_id: Mapped[str | None] = mapped_column(String(36))


class ImmutableTargetRunCounter(Base):
    __tablename__ = "immutable_target_run_counters"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_immutable_target_run_counters_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_run_counters_exact_scope",
        ),
        UniqueConstraint(
            "organisation_id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_run_counters_scope",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_immutable_target_run_counters_org_profile",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND "
            "length(subject_identity) = 71 AND "
            "substr(subject_identity, 1, 7) = 'sha256:' AND "
            f"({_sha256_hex_check('substr(subject_identity, 8)')})",
            name="ck_immutable_target_run_counters_digest_target",
        ),
        CheckConstraint(
            "last_sequence >= 0",
            name="ck_immutable_target_run_counters_sequence",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(71), nullable=False)
    last_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )


class ImmutableTargetDigestRunCounter(Base):
    __tablename__ = "immutable_target_digest_run_counters"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_immutable_target_digest_run_counters_org_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_digest_run_counters_scope",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_digest_run_counters_exact_scope",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_immutable_target_digest_run_counters_profile",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) "
            f"AND ({_sha256_hex_check('profile_digest')})",
            name="ck_immutable_target_digest_run_counters_profile_digest",
        ),
        CheckConstraint(
            "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND "
            "length(subject_identity) = 71 AND "
            "substr(subject_identity, 1, 7) = 'sha256:' AND "
            f"({_sha256_hex_check('substr(subject_identity, 8)')})",
            name="ck_immutable_target_digest_run_counters_target",
        ),
        CheckConstraint(
            "last_sequence >= 0",
            name="ck_immutable_target_digest_run_counters_sequence",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(71), nullable=False)
    last_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )


class IssuedScanRun(Base):
    __tablename__ = "issued_scan_runs"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_issued_scan_runs_org_id"),
        UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            "receipt_producer_service_identity_id",
            name="uq_issued_scan_runs_receipt_binding",
        ),
        UniqueConstraint(
            "organisation_id",
            "branch_id",
            "branch_generation",
            "assessment_sequence",
            name="uq_issued_scan_runs_branch_sequence",
        ),
        UniqueConstraint(
            "organisation_id",
            "immutable_target_digest_counter_id",
            "assessment_sequence",
            name="uq_issued_scan_runs_digest_counter_sequence",
        ),
        Index(
            "uq_issued_scan_runs_immutable_target_sequence",
            "organisation_id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            "assessment_sequence",
            unique=True,
            postgresql_where=text("repository_id IS NULL"),
            sqlite_where=text("repository_id IS NULL"),
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_issued_scan_runs_org_profile_digest",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "trust_id",
                "scan_profile_id",
                "issuer_service_identity_id",
                "report_uploader_service_identity_id",
                "receipt_producer_service_identity_id",
            ],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.scan_profile_id",
                "scan_profile_trust.issuer_service_identity_id",
                "scan_profile_trust.report_uploader_service_identity_id",
                "scan_profile_trust.receipt_producer_service_identity_id",
            ],
            name="fk_issued_scan_runs_trust_actors",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "trust_id", "repository_id", "trust_subject_type"],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.repository_id",
                "scan_profile_trust.scope_subject_type",
            ],
            name="fk_issued_scan_runs_trust_repository_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "trust_id",
                "trust_subject_type",
                "trust_subject_identity",
            ],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.scope_subject_type",
                "scan_profile_trust.scope_subject_identity",
            ],
            name="fk_issued_scan_runs_trust_immutable_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "repository_id",
                "branch_id",
                "branch_head_event_id",
                "branch_generation",
                "repository_revision_id",
            ],
            [
                "repository_branch_head_events.organisation_id",
                "repository_branch_head_events.repository_id",
                "repository_branch_head_events.branch_id",
                "repository_branch_head_events.id",
                "repository_branch_head_events.generation",
                "repository_branch_head_events.revision_id",
            ],
            name="fk_issued_scan_runs_exact_branch_head",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "branch_id", "branch_generation"],
            [
                "repository_branch_run_counters.organisation_id",
                "repository_branch_run_counters.branch_id",
                "repository_branch_run_counters.generation",
            ],
            name="fk_issued_scan_runs_branch_counter",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "immutable_target_counter_id",
                "scan_profile_id",
                "subject_type",
                "subject_identity",
            ],
            [
                "immutable_target_run_counters.organisation_id",
                "immutable_target_run_counters.id",
                "immutable_target_run_counters.scan_profile_id",
                "immutable_target_run_counters.subject_type",
                "immutable_target_run_counters.subject_identity",
            ],
            name="fk_issued_scan_runs_immutable_target_counter",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "immutable_target_digest_counter_id",
                "profile_digest",
                "subject_type",
                "subject_identity",
            ],
            [
                "immutable_target_digest_run_counters.organisation_id",
                "immutable_target_digest_run_counters.id",
                "immutable_target_digest_run_counters.profile_digest",
                "immutable_target_digest_run_counters.subject_type",
                "immutable_target_digest_run_counters.subject_identity",
            ],
            name="fk_issued_scan_runs_immutable_target_digest_counter",
            ondelete="RESTRICT",
        ),
        *(
            ForeignKeyConstraint(
                ["organisation_id", field],
                ["service_identities.organisation_id", "service_identities.id"],
                name=f"fk_issued_scan_runs_org_{field.removesuffix('_id')}",
                ondelete="RESTRICT",
            )
            for field in (
                "issuer_service_identity_id",
                "report_uploader_service_identity_id",
                "receipt_producer_service_identity_id",
            )
        ),
        CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) "
            f"AND ({_sha256_hex_check('profile_digest')})",
            name="ck_issued_scan_runs_profile_digest",
        ),
        CheckConstraint(
            "length(run_digest) = 64 AND run_digest = lower(run_digest) AND "
            f"({_sha256_hex_check('run_digest')})",
            name="ck_issued_scan_runs_run_digest",
        ),
        CheckConstraint(
            "assessment_sequence > 0",
            name="ck_issued_scan_runs_sequence_positive",
        ),
        CheckConstraint(
            "expires_at > issued_at",
            name="ck_issued_scan_runs_expiry_order",
        ),
        CheckConstraint(
            "(cancelled_at IS NULL AND cancelled_by_actor_type IS NULL AND "
            "cancelled_by_actor_id IS NULL) OR "
            "(cancelled_at IS NOT NULL AND cancelled_by_actor_type IS NOT NULL AND "
            "cancelled_by_actor_id IS NOT NULL)",
            name="ck_issued_scan_runs_cancellation_pair",
        ),
        CheckConstraint(
            "(subject_type IN ('repository', 'filesystem') AND "
            "repository_id IS NOT NULL AND repository_revision_id IS NOT NULL AND "
            "branch_id IS NOT NULL AND branch_head_event_id IS NOT NULL AND "
            "branch_generation IS NOT NULL AND trust_subject_identity IS NULL AND "
            "immutable_target_counter_id IS NULL AND "
            "immutable_target_digest_counter_id IS NULL) OR "
            "(subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND "
            "repository_id IS NULL AND repository_revision_id IS NULL AND "
            "branch_id IS NULL AND branch_head_event_id IS NULL AND "
            "branch_generation IS NULL AND trust_subject_identity = subject_identity AND "
            "immutable_target_counter_id IS NOT NULL)",
            name="ck_issued_scan_runs_target_lineage_pair",
        ),
        CheckConstraint(
            "subject_type IN ('repository', 'filesystem', 'artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') "
            "AND length(subject_identity) BETWEEN 1 AND 256",
            name="ck_issued_scan_runs_subject_shape",
        ),
        CheckConstraint(
            "repository_id IS NULL OR immutable_target_digest_counter_id IS NULL",
            name="ck_issued_scan_runs_digest_counter_source_pair",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    trust_id: Mapped[str] = mapped_column(String(36), nullable=False)
    trust_subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    trust_subject_identity: Mapped[str | None] = mapped_column(String(256))
    immutable_target_counter_id: Mapped[str | None] = mapped_column(String(36))
    immutable_target_digest_counter_id: Mapped[str | None] = mapped_column(String(36))
    issuer_service_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    report_uploader_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    receipt_producer_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    repository_id: Mapped[str | None] = mapped_column(String(36))
    repository_revision_id: Mapped[str | None] = mapped_column(String(36))
    branch_id: Mapped[str | None] = mapped_column(String(36))
    branch_head_event_id: Mapped[str | None] = mapped_column(String(36))
    branch_generation: Mapped[int | None] = mapped_column(BigInteger)
    assessment_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    run_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    run_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_by_actor_type: Mapped[str | None] = mapped_column(String(30))
    cancelled_by_actor_id: Mapped[str | None] = mapped_column(String(36))


class ScanRunReceipt(Base):
    __tablename__ = "scan_run_receipts"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_scan_run_receipts_org_id"),
        UniqueConstraint(
            "organisation_id",
            "issued_scan_run_id",
            name="uq_scan_run_receipts_org_run",
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "issued_scan_run_id",
            "report_digest",
            "report_size_bytes",
            name="uq_scan_run_receipts_exact_report_binding",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "issued_scan_run_id",
                "profile_digest",
                "subject_type",
                "subject_identity",
                "receipt_producer_service_identity_id",
            ],
            [
                "issued_scan_runs.organisation_id",
                "issued_scan_runs.id",
                "issued_scan_runs.profile_digest",
                "issued_scan_runs.subject_type",
                "issued_scan_runs.subject_identity",
                "issued_scan_runs.receipt_producer_service_identity_id",
            ],
            name="fk_scan_run_receipts_exact_run_producer_profile_target",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(report_digest) = 71 AND "
            "substr(report_digest, 1, 7) = 'sha256:' AND "
            "report_digest = lower(report_digest) AND "
            f"({_sha256_hex_check('substr(report_digest, 8)')})",
            name="ck_scan_run_receipts_report_digest",
        ),
        CheckConstraint(
            f"report_size_bytes BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES}",
            name="ck_scan_run_receipts_report_size",
        ),
        CheckConstraint(
            "outcome IN ('succeeded', 'partial', 'failed')",
            name="ck_scan_run_receipts_outcome",
        ),
        CheckConstraint(
            "source_completed_at >= source_started_at",
            name="ck_scan_run_receipts_source_time_order",
        ),
        CheckConstraint(
            "length(receipt_digest) = 64 AND receipt_digest = lower(receipt_digest) "
            f"AND ({_sha256_hex_check('receipt_digest')})",
            name="ck_scan_run_receipts_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    issued_scan_run_id: Mapped[str] = mapped_column(String(36), nullable=False)
    receipt_producer_service_identity_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    profile_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    report_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    report_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    source_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    source_completed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    analyzer_outcomes: Mapped[list[dict[str, object]]] = mapped_column(
        JSON, nullable=False
    )
    receipt_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    receipt_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_findings_org_id"),
        UniqueConstraint(
            "organisation_id",
            "finding_type",
            "fingerprint_version",
            "fingerprint",
            name="uq_findings_org_identity",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_findings_org_repository",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "finding_type IN ('vulnerability', 'misconfiguration', 'secret', 'license')",
            name="ck_findings_type",
        ),
        CheckConstraint(
            "length(fingerprint_version) BETWEEN 1 AND 64",
            name="ck_findings_fingerprint_version_length",
        ),
        CheckConstraint(
            "length(fingerprint) = 64 AND fingerprint = lower(fingerprint) AND "
            f"({_sha256_hex_check('fingerprint')})",
            name="ck_findings_fingerprint",
        ),
        CheckConstraint(
            "lineage_kind IN ('repository', 'immutable') AND "
            "((lineage_kind = 'repository' AND repository_id IS NOT NULL AND "
            "subject_type IS NULL AND subject_identity IS NULL) OR "
            "(lineage_kind = 'immutable' AND repository_id IS NULL AND "
            "subject_type IS NOT NULL AND subject_identity IS NOT NULL))",
            name="ck_findings_lineage_pair",
        ),
        CheckConstraint(
            "state IN ('active', 'resolved', 'historical') AND "
            "operational_state IN ('active', 'resolved', 'untracked', 'historical')",
            name="ck_findings_state_values",
        ),
        CheckConstraint(
            "(state = 'resolved' AND resolved_at IS NOT NULL) OR "
            "(state != 'resolved' AND resolved_at IS NULL)",
            name="ck_findings_resolution_pair",
        ),
        CheckConstraint(
            "length(metadata_digest) = 64 AND metadata_digest = lower(metadata_digest) "
            f"AND ({_sha256_hex_check('metadata_digest')})",
            name="ck_findings_metadata_digest",
        ),
        CheckConstraint("last_event_sequence >= 0", name="ck_findings_event_sequence"),
        CheckConstraint("first_seen_at <= last_seen_at", name="ck_findings_seen_order"),
        Index("ix_findings_org_state_seen", "organisation_id", "state", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_type: Mapped[str] = mapped_column(String(24), nullable=False)
    fingerprint_version: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    identity_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    lineage_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    repository_id: Mapped[str | None] = mapped_column(String(36))
    subject_type: Mapped[str | None] = mapped_column(String(40))
    subject_identity: Mapped[str | None] = mapped_column(String(256))
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    operational_state: Mapped[str] = mapped_column(String(16), nullable=False)
    metadata_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_event_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingScope(Base):
    __tablename__ = "finding_scopes"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_finding_scopes_org_id"),
        UniqueConstraint(
            "organisation_id",
            "fingerprint_version",
            "fingerprint",
            name="uq_finding_scopes_org_fingerprint",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id", "branch_id"],
            [
                "repository_branches.organisation_id",
                "repository_branches.repository_id",
                "repository_branches.id",
            ],
            name="fk_finding_scopes_org_repository_branch",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_finding_scopes_org_profile_digest",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "lineage_kind IN ('repository', 'immutable') AND "
            "provenance_kind IN ('v1', 'v2') AND "
            "((lineage_kind = 'repository' AND repository_id IS NOT NULL AND "
            "branch_id IS NOT NULL AND subject_type IS NULL AND "
            "subject_identity IS NULL AND scan_profile_id IS NOT NULL AND "
            "profile_digest IS NOT NULL AND provenance_kind = 'v2') OR "
            "(lineage_kind = 'immutable' AND repository_id IS NULL AND "
            "branch_id IS NULL AND subject_type IS NOT NULL AND "
            "subject_identity IS NOT NULL AND ((provenance_kind = 'v1' AND "
            "scan_profile_id IS NULL AND profile_digest IS NULL) OR "
            "(provenance_kind = 'v2' AND scan_profile_id IS NOT NULL AND "
            "profile_digest IS NOT NULL))))",
            name="ck_finding_scopes_lineage_profile_pair",
        ),
        CheckConstraint(
            "length(fingerprint_version) BETWEEN 1 AND 64",
            name="ck_finding_scopes_fingerprint_version_length",
        ),
        CheckConstraint(
            "length(fingerprint) = 64 AND fingerprint = lower(fingerprint) AND "
            f"({_sha256_hex_check('fingerprint')})",
            name="ck_finding_scopes_fingerprint",
        ),
        CheckConstraint(
            "profile_digest IS NULL OR (length(profile_digest) = 64 AND "
            "profile_digest = lower(profile_digest) AND "
            f"({_sha256_hex_check('profile_digest')}))",
            name="ck_finding_scopes_profile_digest",
        ),
        CheckConstraint(
            "subject_type IS NULL OR length(subject_type) BETWEEN 1 AND 40",
            name="ck_finding_scopes_subject_type_length",
        ),
        CheckConstraint(
            "subject_identity IS NULL OR length(subject_identity) BETWEEN 1 AND 256",
            name="ck_finding_scopes_subject_identity_length",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    fingerprint_version: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    lineage_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    repository_id: Mapped[str | None] = mapped_column(String(36))
    branch_id: Mapped[str | None] = mapped_column(String(36))
    subject_type: Mapped[str | None] = mapped_column(String(40))
    subject_identity: Mapped[str | None] = mapped_column(String(256))
    scan_profile_id: Mapped[str | None] = mapped_column(String(36))
    profile_digest: Mapped[str | None] = mapped_column(String(64))
    provenance_kind: Mapped[str] = mapped_column(String(8), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingScanAssessment(Base):
    __tablename__ = "finding_scan_assessments"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_scan_assessments_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "scope_id",
            "id",
            name="uq_finding_scan_assessments_org_scope_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "scan_id",
            name="uq_finding_scan_assessments_org_scan",
        ),
        UniqueConstraint(
            "organisation_id",
            "scan_id",
            "id",
            name="uq_finding_scan_assessments_org_scan_id",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_scan_assessments_org_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_finding_scan_assessments_org_scan",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id", "issued_run_id"],
            ["scans.organisation_id", "scans.id", "scans.issued_run_id"],
            name="fk_finding_scan_assessments_exact_scan_run",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "issued_run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_finding_scan_assessments_org_run",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "((issued_run_id IS NULL AND branch_generation IS NULL AND "
            "assessment_sequence IS NULL AND provenance_digest IS NULL AND "
            "proof_digest IS NULL AND current_head_matched = false) OR "
            "(issued_run_id IS NOT NULL AND assessment_sequence IS NOT NULL AND "
            "assessment_sequence > 0 AND "
            "provenance_digest IS NOT NULL AND proof_digest IS NOT NULL))",
            name="ck_finding_scan_assessments_run_proof_pair",
        ),
        CheckConstraint(
            "branch_generation IS NULL OR branch_generation > 0",
            name="ck_finding_scan_assessments_generation_positive",
        ),
        CheckConstraint(
            "assessment_sequence IS NULL OR assessment_sequence > 0",
            name="ck_finding_scan_assessments_sequence_positive",
        ),
        CheckConstraint(
            "provenance_digest IS NULL OR (length(provenance_digest) = 64 AND "
            "provenance_digest = lower(provenance_digest) AND "
            f"({_sha256_hex_check('provenance_digest')}))",
            name="ck_finding_scan_assessments_provenance_digest",
        ),
        CheckConstraint(
            "proof_digest IS NULL OR (length(proof_digest) = 64 AND "
            "proof_digest = lower(proof_digest) AND "
            f"({_sha256_hex_check('proof_digest')}))",
            name="ck_finding_scan_assessments_proof_digest",
        ),
        Index(
            "ix_finding_scan_assessments_scope_created",
            "organisation_id",
            "scope_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scope_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    issued_run_id: Mapped[str | None] = mapped_column(String(36))
    branch_generation: Mapped[int | None] = mapped_column(BigInteger)
    assessment_sequence: Mapped[int | None] = mapped_column(BigInteger)
    provenance_digest: Mapped[str | None] = mapped_column(String(64))
    proof_digest: Mapped[str | None] = mapped_column(String(64))
    coverage_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    current_head_matched: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingScopeTypeCursor(Base):
    __tablename__ = "finding_scope_type_cursors"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_scope_type_cursors_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "scope_id",
            "finding_type",
            name="uq_finding_scope_type_cursors_scope_type",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_scope_type_cursors_org_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id", "assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_scope_type_cursors_exact_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "finding_type IN ('vulnerability', 'misconfiguration', 'secret', 'license')",
            name="ck_finding_scope_type_cursors_type",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scope_id: Mapped[str] = mapped_column(String(36), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(24), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)


class FindingPresence(Base):
    __tablename__ = "finding_presences"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_finding_presences_org_id"),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "scope_id",
            name="uq_finding_presences_org_finding_scope",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            name="uq_finding_presences_org_finding_id",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_presences_org_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_presences_org_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id", "first_observed_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_first_assessment",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id", "last_positive_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_last_positive_assessment",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scope_id", "last_applied_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_last_applied_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "state IN ('active', 'resolved', 'historical')",
            name="ck_finding_presences_state",
        ),
        CheckConstraint(
            "(state = 'resolved' AND resolved_at IS NOT NULL AND "
            "last_applied_assessment_id IS NOT NULL) OR "
            "(state = 'active' AND resolved_at IS NULL AND "
            "last_applied_assessment_id IS NOT NULL) OR "
            "(state = 'historical' AND resolved_at IS NULL)",
            name="ck_finding_presences_resolution_pair",
        ),
        CheckConstraint(
            "length(metadata_digest) = 64 AND metadata_digest = lower(metadata_digest) "
            f"AND ({_sha256_hex_check('metadata_digest')})",
            name="ck_finding_presences_metadata_digest",
        ),
        CheckConstraint(
            "first_seen_at <= last_seen_at", name="ck_finding_presences_seen_order"
        ),
        Index(
            "ix_finding_presences_org_scope_state",
            "organisation_id",
            "scope_id",
            "state",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scope_id: Mapped[str] = mapped_column(String(36), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    first_observed_assessment_id: Mapped[str] = mapped_column(
        String(36), nullable=False
    )
    last_positive_assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    last_applied_assessment_id: Mapped[str | None] = mapped_column(String(36))
    metadata_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FindingObservation(Base):
    __tablename__ = "finding_observations"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_finding_observations_org_id",
        ),
        UniqueConstraint(
            "organisation_id",
            "observation_id",
            name="uq_finding_observations_org_observation",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "observation_id",
            name="uq_finding_observations_org_finding_observation",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_observations_org_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id", "observation_id"],
            ["observations.organisation_id", "observations.scan_id", "observations.id"],
            name="fk_finding_observations_exact_scan_observation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id", "assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scan_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_observations_exact_scan_assessment",
            ondelete="RESTRICT",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingEvent(Base):
    __tablename__ = "finding_events"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_finding_events_org_id"),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "sequence",
            name="uq_finding_events_org_finding_sequence",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "assessment_id",
            name="uq_finding_events_org_finding_assessment",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_events_org_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id", "presence_id"],
            [
                "finding_presences.organisation_id",
                "finding_presences.finding_id",
                "finding_presences.id",
            ],
            name="fk_finding_events_exact_presence",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "assessment_id"],
            ["finding_scan_assessments.organisation_id", "finding_scan_assessments.id"],
            name="fk_finding_events_org_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "event_kind IN ('new', 'unchanged', 'changed', 'resolved', 'regressed', 'historical')",
            name="ck_finding_events_kind",
        ),
        CheckConstraint("sequence > 0", name="ck_finding_events_sequence_positive"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    presence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RiskModelVersion(Base):
    __tablename__ = "risk_model_versions"
    __table_args__ = (
        UniqueConstraint("version", name="uq_risk_model_versions_version"),
        UniqueConstraint(
            "id", "definition_digest", name="uq_risk_model_versions_id_digest"
        ),
        CheckConstraint(
            "version IS NOT NULL AND length(version) BETWEEN 1 AND 64",
            name="ck_risk_model_versions_version",
        ),
        CheckConstraint(
            "definition_digest IS NOT NULL AND length(definition_digest) = 64 "
            "AND definition_digest = lower(definition_digest) AND "
            f"({_sha256_hex_check('definition_digest')})",
            name="ck_risk_model_versions_definition_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    definition: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingRiskContext(Base):
    __tablename__ = "finding_risk_contexts"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_risk_contexts_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "finding_id", name="uq_finding_risk_contexts_finding"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_risk_contexts_org_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "context_digest IS NOT NULL AND length(context_digest) = 64 "
            "AND context_digest = lower(context_digest) AND "
            f"({_sha256_hex_check('context_digest')})",
            name="ck_finding_risk_contexts_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    context_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RiskModelActivation(Base):
    __tablename__ = "risk_model_activations"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_risk_model_activations_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "sequence", name="uq_risk_model_activations_sequence"
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "model_version_id",
            "model_definition_digest",
            "sequence",
            name="uq_risk_model_activations_exact_selection",
        ),
        ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_risk_model_activations_model_digest",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "sequence IS NOT NULL AND sequence > 0",
            name="ck_risk_model_activations_sequence_positive",
        ),
        CheckConstraint(
            "reason IS NOT NULL AND reason = 'model_activation'",
            name="ck_risk_model_activations_reason",
        ),
        CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            f"({_sha256_hex_check('model_definition_digest')})",
            name="ck_risk_model_activations_model_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    model_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    model_definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="model_activation",
        server_default="model_activation",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OrganisationRiskModelSelection(Base):
    __tablename__ = "organisation_risk_model_selections"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", name="uq_organisation_risk_model_selections_org"
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_organisation_risk_model_selections_org_id"
        ),
        ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_organisation_risk_model_selections_model_digest",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "activation_id",
                "model_version_id",
                "model_definition_digest",
                "activation_sequence",
            ],
            [
                "risk_model_activations.organisation_id",
                "risk_model_activations.id",
                "risk_model_activations.model_version_id",
                "risk_model_activations.model_definition_digest",
                "risk_model_activations.sequence",
            ],
            name="fk_organisation_risk_model_selections_exact_activation",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "activation_sequence IS NOT NULL AND activation_sequence > 0",
            name="ck_organisation_risk_model_selections_sequence_positive",
        ),
        CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            f"({_sha256_hex_check('model_definition_digest')})",
            name="ck_organisation_risk_model_selections_model_digest",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey(
            "organisations.id",
            name="fk_organisation_risk_model_selections_org",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    model_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    model_definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activation_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    activation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RiskEvaluation(Base):
    __tablename__ = "risk_evaluations"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_risk_evaluations_org_id"),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            name="uq_risk_evaluations_exact_cursor",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "model_version_id",
            "input_digest",
            name="uq_risk_evaluations_replay",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_risk_evaluations_org_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_risk_evaluations_model_digest",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "input_digest IS NOT NULL AND length(input_digest) = 64 "
            "AND input_digest = lower(input_digest) AND "
            f"({_sha256_hex_check('input_digest')})",
            name="ck_risk_evaluations_input_digest",
        ),
        CheckConstraint(
            "evaluation_digest IS NOT NULL AND length(evaluation_digest) = 64 "
            "AND evaluation_digest = lower(evaluation_digest) AND "
            f"({_sha256_hex_check('evaluation_digest')})",
            name="ck_risk_evaluations_evaluation_digest",
        ),
        CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            f"({_sha256_hex_check('model_definition_digest')})",
            name="ck_risk_evaluations_model_digest",
        ),
        CheckConstraint(
            "score IS NOT NULL AND band IS NOT NULL AND ("
            "(score BETWEEN 0 AND 24 AND band = 'low') OR "
            "(score BETWEEN 25 AND 49 AND band = 'moderate') OR "
            "(score BETWEEN 50 AND 69 AND band = 'high') OR "
            "(score BETWEEN 70 AND 84 AND band = 'severe') OR "
            "(score BETWEEN 85 AND 100 AND band = 'immediate'))",
            name="ck_risk_evaluations_score_band",
        ),
        CheckConstraint(
            "band IS NOT NULL AND band IN ('low', 'moderate', 'high', 'severe', 'immediate')",
            name="ck_risk_evaluations_band",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    model_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    model_definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    evaluation_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    input_snapshot: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    contributions: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    band: Mapped[str] = mapped_column(String(16), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingRiskCursor(Base):
    __tablename__ = "finding_risk_cursors"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_risk_cursors_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            name="uq_finding_risk_cursors_finding",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_risk_cursors_org_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id", "evaluation_id"],
            [
                "risk_evaluations.organisation_id",
                "risk_evaluations.finding_id",
                "risk_evaluations.id",
            ],
            name="fk_finding_risk_cursors_exact_evaluation",
            ondelete="RESTRICT",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evaluation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FederatedIdentity(Base):
    __tablename__ = "federated_identities"
    __table_args__ = (
        UniqueConstraint(
            "issuer", "subject", name="uq_federated_identities_issuer_subject"
        ),
        UniqueConstraint("id", "user_id", name="uq_federated_identities_id_user"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    __table_args__ = (
        UniqueConstraint("secret_hash", name="uq_browser_sessions_secret_hash"),
        CheckConstraint(
            "length(secret_hash) = 64 AND secret_hash = lower(secret_hash) AND "
            + _sha256_hex_check("secret_hash"),
            name="ck_browser_sessions_secret_hash",
        ),
        CheckConstraint(
            "provider_role IN ('Administrator', 'SupportAgent', 'ReadOnly')",
            name="ck_browser_sessions_provider_role",
        ),
        CheckConstraint("expires_at > created_at", name="ck_browser_sessions_expiry"),
        ForeignKeyConstraint(
            ["organisation_id", "user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_browser_sessions_org_user_membership",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["federated_identity_id", "user_id"],
            ["federated_identities.id", "federated_identities.user_id"],
            name="fk_browser_sessions_identity_user",
            ondelete="CASCADE",
        ),
        Index("ix_browser_sessions_user_id", "user_id"),
        Index("ix_browser_sessions_expires_at", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    federated_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provider_role: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OidcLoginTransaction(Base):
    __tablename__ = "oidc_login_transactions"
    __table_args__ = (
        CheckConstraint(
            "length(state_hash) = 64 AND state_hash = lower(state_hash) AND "
            + _sha256_hex_check("state_hash"),
            name="ck_oidc_login_transactions_state_hash",
        ),
        CheckConstraint(
            "length(binding_hash) = 64 AND binding_hash = lower(binding_hash) AND "
            + _sha256_hex_check("binding_hash"),
            name="ck_oidc_login_transactions_binding_hash",
        ),
        CheckConstraint(
            "expires_at > created_at", name="ck_oidc_login_transactions_expiry"
        ),
        Index("ix_oidc_login_transactions_expires_at", "expires_at"),
    )

    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    binding_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    pkce_verifier: Mapped[str] = mapped_column(String(128), nullable=False)
    requested_organisation_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ThreatIntelSnapshot(Base):
    """Immutable canonical feed and its first accepted receipt."""

    __tablename__ = "threat_intel_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "provider", "id", name="uq_intel_snapshot_binding"
        ),
        UniqueConstraint(
            "organisation_id",
            "provider",
            "content_digest",
            name="uq_intel_snapshot_content",
        ),
        CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_snapshot_provider"
        ),
        CheckConstraint(
            "length(content_digest) = 64 AND " + _sha256_hex_check("content_digest"),
            name="ck_intel_snapshot_digest",
        ),
        CheckConstraint("source_at <= fetched_at", name="ck_intel_snapshot_time"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    source_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ThreatIntelRecord(Base):
    """Immutable CVE binding; absent CVEs never erase retained source facts."""

    __tablename__ = "threat_intel_records"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "provider",
            "cve_id",
            "source_at",
            name="uq_intel_record_source",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_intel_record_snapshot",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_record_provider"
        ),
        CheckConstraint("length(cve_id) BETWEEN 13 AND 32", name="ck_intel_record_cve"),
        CheckConstraint("length(source_date) = 10", name="ck_intel_record_date"),
        Index(
            "ix_intel_record_lookup",
            "organisation_id",
            "provider",
            "cve_id",
            "source_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    source_date: Mapped[str] = mapped_column(String(10), nullable=False)
    source_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)


class ThreatIntelProviderState(Base):
    """Mutable scheduling projection; never the authority for retained facts."""

    __tablename__ = "threat_intel_provider_states"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_intel_state_snapshot",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_state_provider"
        ),
        CheckConstraint(
            "consecutive_failures BETWEEN 0 AND 31", name="ck_intel_state_failures"
        ),
        CheckConstraint(
            "last_error_code IS NULL OR last_error_code = 'INTELLIGENCE_PROVIDER_UNAVAILABLE'",
            name="ck_intel_state_error",
        ),
        CheckConstraint(
            "last_success_at IS NULL OR last_success_at <= last_attempt_at",
            name="ck_intel_state_success_time",
        ),
        CheckConstraint(
            "next_attempt_at >= last_attempt_at", name="ck_intel_state_retry_time"
        ),
        CheckConstraint(
            "(refresh_token IS NULL AND lease_expires_at IS NULL) OR (refresh_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_intel_state_lease_pair",
        ),
        CheckConstraint(
            "refresh_token IS NULL OR (length(refresh_token) = 64 AND "
            + _sha256_hex_check("refresh_token")
            + ")",
            name="ck_intel_state_lease_token",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    provider: Mapped[str] = mapped_column(String(16), primary_key=True)
    snapshot_id: Mapped[str | None] = mapped_column(String(36))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    last_error_code: Mapped[str | None] = mapped_column(String(48))
    refresh_token: Mapped[str | None] = mapped_column(String(64))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RiskContextVersion(Base):
    """Immutable exact intelligence and preserved runtime/asset factor capture."""

    __tablename__ = "risk_context_versions"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            "cve_id",
            name="uq_risk_context_version_binding",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "content_digest",
            name="uq_risk_context_version_content",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_risk_context_version_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(content_digest) = 64 AND " + _sha256_hex_check("content_digest"),
            name="ck_risk_context_version_digest",
        ),
        CheckConstraint(
            "length(cve_id) BETWEEN 13 AND 32", name="ck_risk_context_version_cve"
        ),
        CheckConstraint(
            "length(CAST(payload AS TEXT)) BETWEEN 2 AND 8192 AND CAST(payload AS TEXT) <> 'null'",
            name="ck_risk_context_version_payload",
        ),
        Index("ix_risk_context_version_finding", "organisation_id", "finding_id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RiskContextIntelSource(Base):
    """Restrict deletion of the exact tenant/provider/CVE records used by risk."""

    __tablename__ = "risk_context_intel_sources"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "finding_id", "context_id", "cve_id"],
            [
                "risk_context_versions.organisation_id",
                "risk_context_versions.finding_id",
                "risk_context_versions.id",
                "risk_context_versions.cve_id",
            ],
            name="fk_risk_context_source_context",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_risk_context_source_snapshot",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "provider", "cve_id", "source_at"],
            [
                "threat_intel_records.organisation_id",
                "threat_intel_records.provider",
                "threat_intel_records.cve_id",
                "threat_intel_records.source_at",
            ],
            name="fk_risk_context_source_record",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')",
            name="ck_risk_context_source_provider",
        ),
        CheckConstraint(
            "length(cve_id) BETWEEN 13 AND 32", name="ck_risk_context_source_cve"
        ),
        Index(
            "ix_risk_context_source_snapshot",
            "organisation_id",
            "provider",
            "snapshot_id",
        ),
    )
    context_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ProjectSlaPolicyVersion(Base):
    """Immutable explicit operator policy, scoped to an exact tenant/project."""

    __tablename__ = "project_sla_policy_versions"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "project_id", "version", name="uq_sla_policy_version"
        ),
        UniqueConstraint(
            "organisation_id",
            "project_id",
            "id",
            "content_digest",
            name="uq_sla_policy_binding",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_sla_policy_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(version) BETWEEN 1 AND 64", name="ck_sla_policy_version"
        ),
        CheckConstraint(
            "length(content_digest) = 64 AND " + _sha256_hex_check("content_digest"),
            name="ck_sla_policy_digest",
        ),
        CheckConstraint(
            "length(CAST(definition AS TEXT)) BETWEEN 2 AND 2048 AND CAST(definition AS TEXT) <> 'null'",
            name="ck_sla_policy_definition",
        ),
        CheckConstraint("created_by_actor_type = 'user'", name="ck_sla_policy_actor"),
        Index("ix_sla_policy_project", "organisation_id", "project_id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    project_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    definition: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProjectSlaPolicyActivation(Base):
    """Append-only activation/deactivation selection history with exact audit."""

    __tablename__ = "project_sla_policy_activations"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "project_id",
            "sequence",
            name="uq_sla_activation_sequence",
        ),
        UniqueConstraint(
            "organisation_id",
            "project_id",
            "id",
            "sequence",
            name="uq_sla_activation_binding",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_sla_activation_project",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id", "policy_version_id", "content_digest"],
            [
                "project_sla_policy_versions.organisation_id",
                "project_sla_policy_versions.project_id",
                "project_sla_policy_versions.id",
                "project_sla_policy_versions.content_digest",
            ],
            name="fk_sla_activation_policy",
            ondelete="RESTRICT",
        ),
        CheckConstraint("sequence > 0", name="ck_sla_activation_sequence"),
        CheckConstraint(
            "(action = 'activate' AND policy_version_id IS NOT NULL AND content_digest IS NOT NULL) OR (action = 'deactivate' AND policy_version_id IS NULL AND content_digest IS NULL)",
            name="ck_sla_activation_action",
        ),
        CheckConstraint(
            "content_digest IS NULL OR (length(content_digest) = 64 AND "
            + _sha256_hex_check("content_digest")
            + ")",
            name="ck_sla_activation_digest",
        ),
        CheckConstraint("actor_type = 'user'", name="ck_sla_activation_actor"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    project_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_version_id: Mapped[str | None] = mapped_column(String(36))
    content_digest: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    activated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProjectSlaPolicySelection(Base):
    """Current projection selecting one exact append-only history row."""

    __tablename__ = "project_sla_policy_selections"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_sla_selection_project",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id", "activation_id", "sequence"],
            [
                "project_sla_policy_activations.organisation_id",
                "project_sla_policy_activations.project_id",
                "project_sla_policy_activations.id",
                "project_sla_policy_activations.sequence",
            ],
            name="fk_sla_selection_activation",
            ondelete="RESTRICT",
        ),
        CheckConstraint("sequence > 0", name="ck_sla_selection_sequence"),
    )
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    project_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    activation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)


FINDING_WORK_STATUSES = (
    "untriaged",
    "triaged",
    "fix_planned",
    "remediating",
    "verifying",
    "closed",
)
FINDING_WORK_EVENT_KINDS = (
    "status_changed",
    "assigned",
    "planned",
    "lifecycle_closed",
    "lifecycle_reopened",
)


class FindingWorkItem(Base):
    """Current operational work state for one Finding; absent means untriaged.

    Scan lifecycle (``Finding.state``/``operational_state``) stays the only
    authority for resolution. ``closed`` is written by the lifecycle hook only.
    """

    __tablename__ = "finding_work_items"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_work_items_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ("
            + ", ".join(f"'{status}'" for status in FINDING_WORK_STATUSES)
            + ")",
            name="ck_finding_work_items_status",
        ),
        CheckConstraint("version > 0", name="ck_finding_work_items_version"),
        Index(
            "ix_finding_work_items_assignee",
            "organisation_id",
            "assignee_user_id",
            "status",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    finding_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    assignee_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    due_on: Mapped[date | None] = mapped_column(Date)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class FindingWorkEvent(Base):
    """Append-only work timeline; ``sequence`` equals the item version it produced."""

    __tablename__ = "finding_work_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_work_events_finding",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organisation_id",
            "finding_id",
            "sequence",
            name="uq_finding_work_events_sequence",
        ),
        CheckConstraint("sequence > 0", name="ck_finding_work_events_sequence"),
        CheckConstraint(
            "kind IN ("
            + ", ".join(f"'{kind}'" for kind in FINDING_WORK_EVENT_KINDS)
            + ")",
            name="ck_finding_work_events_kind",
        ),
        CheckConstraint(
            "(actor_type = 'user' AND actor_id IS NOT NULL AND audit_event_id IS NOT NULL "
            "AND kind IN ('status_changed', 'assigned', 'planned')) OR "
            "(actor_type = 'system' AND actor_id IS NULL AND audit_event_id IS NULL "
            "AND kind IN ('lifecycle_closed', 'lifecycle_reopened'))",
            name="ck_finding_work_events_actor",
        ),
        CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_work_events_note",
        ),
        Index(
            "ix_finding_work_events_finding",
            "organisation_id",
            "finding_id",
            "sequence",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(36))
    previous: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    current: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    note: Mapped[str | None] = mapped_column(String(500))
    audit_event_id: Mapped[str | None] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT")
    )
    request_id: Mapped[str | None] = mapped_column(String(120))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


FINDING_EXCEPTION_KINDS = (
    "accepted_risk",
    "not_affected",
    "false_positive",
    "suppression",
)
FINDING_EXCEPTION_STATUSES = ("requested", "active", "rejected", "revoked")
VEX_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
FINDING_EXCEPTION_EVENT_KINDS = ("requested", "approved", "rejected", "revoked")


def _sql_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


class FindingException(Base):
    """One explicit, expiring deviation for exactly one Finding (T02).

    Stored ``status`` never says ``expired``: an ``active`` row whose
    ``expires_at`` has passed is ineffective on every read, so expiry does not
    depend on a worker. Rows never change Finding, evidence or Risk data.
    """

    __tablename__ = "finding_exceptions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_exceptions_finding",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("organisation_id", "id", name="uq_finding_exceptions_org_id"),
        CheckConstraint(
            _sql_in("kind", FINDING_EXCEPTION_KINDS),
            name="ck_finding_exceptions_kind",
        ),
        CheckConstraint(
            _sql_in("status", FINDING_EXCEPTION_STATUSES),
            name="ck_finding_exceptions_status",
        ),
        CheckConstraint(
            "(kind = 'not_affected' AND "
            + _sql_in("vex_justification", VEX_JUSTIFICATIONS)
            + ") OR (kind != 'not_affected' AND vex_justification IS NULL)",
            name="ck_finding_exceptions_vex",
        ),
        CheckConstraint(
            "kind != 'accepted_risk' OR compensating_controls IS NOT NULL",
            name="ck_finding_exceptions_controls",
        ),
        CheckConstraint(
            "length(justification) BETWEEN 1 AND 2000 AND "
            "(compensating_controls IS NULL OR "
            "length(compensating_controls) BETWEEN 1 AND 2000)",
            name="ck_finding_exceptions_text",
        ),
        CheckConstraint(
            "expires_at > requested_at", name="ck_finding_exceptions_expiry"
        ),
        # Separation of duties is a storage invariant, not only an API check.
        CheckConstraint(
            "(status = 'requested' AND decided_by_user_id IS NULL AND decided_at IS NULL) OR "
            "(status IN ('active', 'rejected') AND decided_by_user_id IS NOT NULL "
            "AND decided_at IS NOT NULL AND decided_by_user_id != requested_by_user_id) OR "
            "(status = 'revoked' AND revoked_by_user_id IS NOT NULL AND revoked_at IS NOT NULL "
            "AND (decided_by_user_id IS NULL OR decided_by_user_id != requested_by_user_id))",
            name="ck_finding_exceptions_decision",
        ),
        CheckConstraint("version > 0", name="ck_finding_exceptions_version"),
        Index(
            "ix_finding_exceptions_finding",
            "organisation_id",
            "finding_id",
            "requested_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    justification: Mapped[str] = mapped_column(String(2000), nullable=False)
    vex_justification: Mapped[str | None] = mapped_column(String(64))
    compensating_controls: Mapped[str | None] = mapped_column(String(2000))
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    owner_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    requested_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    review_on: Mapped[date | None] = mapped_column(Date)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    decided_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    renews_exception_id: Mapped[str | None] = mapped_column(String(36))
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class FindingExceptionEvent(Base):
    """Append-only exception history; ``sequence`` is the version it produced."""

    __tablename__ = "finding_exception_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "exception_id"],
            ["finding_exceptions.organisation_id", "finding_exceptions.id"],
            name="fk_finding_exception_events_exception",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organisation_id",
            "exception_id",
            "sequence",
            name="uq_finding_exception_events_sequence",
        ),
        CheckConstraint("sequence > 0", name="ck_finding_exception_events_sequence"),
        CheckConstraint(
            _sql_in("kind", FINDING_EXCEPTION_EVENT_KINDS),
            name="ck_finding_exception_events_kind",
        ),
        CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_exception_events_note",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    exception_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    note: Mapped[str | None] = mapped_column(String(500))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


REMEDIATION_STATUSES = (
    "planned",
    "verification_pending",
    "verified",
    "failed",
    "cancelled",
)
REMEDIATION_EVENT_KINDS = (
    "created",
    "fix_submitted",
    "verification_recorded",
    "cancelled",
)
REMEDIATION_RESULTS = ("verified", "failed", "inconclusive")


class FindingRemediation(Base):
    """One attempt to fix one repository Finding, judged only by scan evidence (T03).

    Nothing a person submits (a description, a pull request, a commit) can set
    ``verified``: only ``verify_remediation`` does, from a retained, newer,
    coverage-complete assessment at the exact fix revision. A failed attempt
    stays; a new attempt is a new row.
    """

    __tablename__ = "finding_remediations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_remediations_finding",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_remediations_org_id"
        ),
        CheckConstraint(
            _sql_in("status", REMEDIATION_STATUSES),
            name="ck_finding_remediations_status",
        ),
        CheckConstraint(
            "length(strategy) BETWEEN 1 AND 2000",
            name="ck_finding_remediations_strategy",
        ),
        CheckConstraint(
            "(fix_revision_id IS NULL AND fix_revision IS NULL) OR "
            "(fix_revision_id IS NOT NULL AND fix_revision IS NOT NULL AND "
            "length(fix_revision) IN (40, 64))",
            name="ck_finding_remediations_fix_pair",
        ),
        CheckConstraint(
            "(status = 'planned' AND fix_revision_id IS NULL) OR "
            "(status IN ('verification_pending', 'verified', 'failed') AND "
            "fix_revision_id IS NOT NULL) OR status = 'cancelled'",
            name="ck_finding_remediations_fix_status",
        ),
        CheckConstraint(
            "(status IN ('verified', 'failed', 'cancelled')) = (closed_at IS NOT NULL)",
            name="ck_finding_remediations_closed",
        ),
        CheckConstraint(
            "pull_request_url IS NULL OR length(pull_request_url) BETWEEN 9 AND 500",
            name="ck_finding_remediations_pull_request",
        ),
        CheckConstraint("version > 0", name="ck_finding_remediations_version"),
        Index(
            "ix_finding_remediations_finding",
            "organisation_id",
            "finding_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    strategy: Mapped[str] = mapped_column(String(2000), nullable=False)
    fix_versions: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    baseline_assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    baseline_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    baseline_scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    fix_revision_id: Mapped[str | None] = mapped_column(String(36))
    fix_revision: Mapped[str | None] = mapped_column(String(64))
    pull_request_url: Mapped[str | None] = mapped_column(String(500))
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class FindingRemediationEvent(Base):
    """Append-only remediation history; ``sequence`` is the version it produced."""

    __tablename__ = "finding_remediation_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "remediation_id"],
            ["finding_remediations.organisation_id", "finding_remediations.id"],
            name="fk_finding_remediation_events_remediation",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organisation_id",
            "remediation_id",
            "sequence",
            name="uq_finding_remediation_events_sequence",
        ),
        CheckConstraint("sequence > 0", name="ck_finding_remediation_events_sequence"),
        CheckConstraint(
            _sql_in("kind", REMEDIATION_EVENT_KINDS),
            name="ck_finding_remediation_events_kind",
        ),
        CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_remediation_events_note",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    remediation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    note: Mapped[str | None] = mapped_column(String(500))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class FindingRemediationVerification(Base):
    """Immutable server decision for one verification request, with its evidence."""

    __tablename__ = "finding_remediation_verifications"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_finding_remediation_verifications_org_id"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "remediation_id"],
            ["finding_remediations.organisation_id", "finding_remediations.id"],
            name="fk_finding_remediation_verifications_remediation",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organisation_id",
            "remediation_id",
            "sequence",
            name="uq_finding_remediation_verifications_sequence",
        ),
        CheckConstraint(
            _sql_in("result", REMEDIATION_RESULTS),
            name="ck_finding_remediation_verifications_result",
        ),
        # A conclusive result always names the assessment it rests on.
        CheckConstraint(
            "result = 'inconclusive' OR assessment_id IS NOT NULL",
            name="ck_finding_remediation_verifications_evidence",
        ),
        CheckConstraint(
            "length(reason) BETWEEN 1 AND 64",
            name="ck_finding_remediation_verifications_reason",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    remediation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(String(64), nullable=False)
    fix_revision: Mapped[str] = mapped_column(String(64), nullable=False)
    assessment_id: Mapped[str | None] = mapped_column(String(36))
    scan_id: Mapped[str | None] = mapped_column(String(36))
    evidence: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


SBOM_SPEC_VERSIONS = ("1.4", "1.5", "1.6")
SPDX_SPEC_VERSIONS = ("SPDX-2.2", "SPDX-2.3")
SBOM_ADAPTER_VERSIONS = ("cyclonedx-json-v1", "cyclonedx-json-v2", "spdx-json-v1")
SBOM_SUBJECT_KINDS = ("artifact", "repository_revision")


class Sbom(Base):
    """One adapter-versioned projection of a retained SBOM for one subject.

    The original document stays in ``evidence_objects``; these rows are a
    bounded projection of it. Reprocessing with a newer adapter adds a new row
    that ``supersedes`` the previous one and never rewrites it (S02).
    Component presence is inventory, not a Finding and not reachability.
    """

    __tablename__ = "sboms"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_sboms_org_id"),
        UniqueConstraint(
            "organisation_id",
            "evidence_id",
            "subject_identity",
            "adapter_version",
            name="uq_sboms_evidence_subject_adapter",
        ),
        UniqueConstraint(
            "organisation_id", "supersedes_sbom_id", name="uq_sboms_supersedes"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "supersedes_sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_sboms_supersedes",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_sboms_evidence",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_revision_id"],
            ["repository_revisions.organisation_id", "repository_revisions.id"],
            name="fk_sboms_repository_revision",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("subject_kind", SBOM_SUBJECT_KINDS)
            + " AND ((subject_kind = 'artifact' AND repository_revision_id IS NULL "
            "AND repository_id IS NULL AND length(subject_identity) = 71) OR "
            "(subject_kind = 'repository_revision' AND repository_revision_id IS NOT NULL "
            "AND repository_id IS NOT NULL))",
            name="ck_sboms_subject",
        ),
        CheckConstraint(
            "(format = 'cyclonedx-json' AND "
            + _sql_in("spec_version", SBOM_SPEC_VERSIONS)
            + " AND adapter_version IN ('cyclonedx-json-v1', 'cyclonedx-json-v2')) OR "
            "(format = 'spdx-json' AND "
            + _sql_in("spec_version", SPDX_SPEC_VERSIONS)
            + " AND adapter_version = 'spdx-json-v1')",
            name="ck_sboms_format",
        ),
        CheckConstraint(
            "component_count >= 0 AND dependency_count >= 0 AND "
            "skipped_count >= 0 AND cycle_count >= 0 AND ignored_count >= 0",
            name="ck_sboms_counts",
        ),
        Index("ix_sboms_org_created", "organisation_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    subject_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    subject_identity: Mapped[str] = mapped_column(String(256), nullable=False)
    repository_id: Mapped[str | None] = mapped_column(String(36))
    repository_revision_id: Mapped[str | None] = mapped_column(String(36))
    format: Mapped[str] = mapped_column(String(32), nullable=False)
    spec_version: Mapped[str] = mapped_column(String(8), nullable=False)
    adapter_version: Mapped[str] = mapped_column(String(32), nullable=False)
    serial_number: Mapped[str | None] = mapped_column(String(256))
    component_count: Mapped[int] = mapped_column(Integer, nullable=False)
    dependency_count: Mapped[int] = mapped_column(Integer, nullable=False)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False)
    cycle_count: Mapped[int] = mapped_column(Integer, nullable=False)
    ignored_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    supersedes_sbom_id: Mapped[str | None] = mapped_column(String(36))
    warnings: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    registered_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    registered_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class Component(Base):
    """A tenant-wide component identity: an exact PURL, else group/name/version."""

    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_components_org_id"),
        UniqueConstraint(
            "organisation_id", "identity_key", name="uq_components_identity"
        ),
        CheckConstraint(
            "length(identity_key) = 64 AND " + _sha256_hex_check("identity_key"),
            name="ck_components_identity_key",
        ),
        CheckConstraint(
            "length(name) BETWEEN 1 AND 256 AND length(ecosystem) BETWEEN 1 AND 64 AND "
            "(purl IS NULL OR (length(purl) BETWEEN 5 AND 1024 AND substr(purl, 1, 4) = 'pkg:'))",
            name="ck_components_fields",
        ),
        Index("ix_components_org_purl", "organisation_id", "purl"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)
    purl: Mapped[str | None] = mapped_column(String(1024))
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    group: Mapped[str | None] = mapped_column(String(256))
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    version: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ComponentOccurrence(Base):
    """One component entry (by ``bom-ref``) inside one SBOM."""

    __tablename__ = "component_occurrences"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_component_occurrences_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "sbom_id",
            "bom_ref",
            name="uq_component_occurrences_ref",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_component_occurrences_sbom",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "component_id"],
            ["components.organisation_id", "components.id"],
            name="fk_component_occurrences_component",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(bom_ref) BETWEEN 1 AND 512 AND "
            "(scope IS NULL OR scope IN ('required', 'optional', 'excluded'))",
            name="ck_component_occurrences_fields",
        ),
        Index("ix_component_occurrences_component", "organisation_id", "component_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    sbom_id: Mapped[str] = mapped_column(String(36), nullable=False)
    component_id: Mapped[str] = mapped_column(String(36), nullable=False)
    bom_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    is_root: Mapped[bool] = mapped_column(Boolean, nullable=False)
    direct: Mapped[bool | None] = mapped_column(Boolean)
    scope: Mapped[str | None] = mapped_column(String(16))
    licenses: Mapped[list[str]] = mapped_column(JSON, nullable=False)


class ComponentDependency(Base):
    """A declared dependency edge between two occurrences of the same SBOM."""

    __tablename__ = "component_dependencies"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_component_dependencies_sbom",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "from_occurrence_id"],
            ["component_occurrences.organisation_id", "component_occurrences.id"],
            name="fk_component_dependencies_from",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "to_occurrence_id"],
            ["component_occurrences.organisation_id", "component_occurrences.id"],
            name="fk_component_dependencies_to",
            ondelete="RESTRICT",
        ),
        Index("ix_component_dependencies_sbom", "organisation_id", "sbom_id"),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    sbom_id: Mapped[str] = mapped_column(String(36), nullable=False)
    from_occurrence_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    to_occurrence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


POLICY_KINDS = ("pull_request", "release", "estate")
POLICY_ORIGINS = ("builtin", "registered")
POLICY_DECISIONS = ("pass", "warn", "block")


class PolicyVersion(Base):
    """An immutable typed policy definition (G01).

    Built-in versions are global and identified by a name-derived id; registered
    versions belong to one organisation. Rows are never updated or deleted.
    """

    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint(
            "id", "definition_digest", name="uq_policy_versions_id_digest"
        ),
        UniqueConstraint(
            "organisation_id", "version", name="uq_policy_versions_org_version"
        ),
        CheckConstraint(_sql_in("kind", POLICY_KINDS), name="ck_policy_versions_kind"),
        CheckConstraint(
            "(origin = 'builtin' AND organisation_id IS NULL "
            "AND created_by_user_id IS NULL) OR "
            "(origin = 'registered' AND organisation_id IS NOT NULL "
            "AND created_by_user_id IS NOT NULL)",
            name="ck_policy_versions_origin",
        ),
        CheckConstraint(
            "length(definition_digest) = 64 AND "
            f"({_sha256_hex_check('definition_digest')})",
            name="ck_policy_versions_digest",
        ),
        CheckConstraint(
            "length(version) BETWEEN 1 AND 64 AND length(title) BETWEEN 1 AND 120",
            name="ck_policy_versions_text",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str | None] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT")
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    definition: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class PolicyActivation(Base):
    """Append-only activation history; the highest sequence is the active version."""

    __tablename__ = "policy_activations"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_policy_activations_org_id"),
        UniqueConstraint(
            "organisation_id",
            "kind",
            "sequence",
            name="uq_policy_activations_sequence",
        ),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_activations_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("kind", POLICY_KINDS), name="ck_policy_activations_kind"
        ),
        CheckConstraint("sequence > 0", name="ck_policy_activations_sequence"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_policy_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("policy_versions.id", ondelete="RESTRICT")
    )
    actor_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    activated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class PolicyEvaluation(Base):
    """One immutable decision: exact policy version, recorded input and result."""

    __tablename__ = "policy_evaluations"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_policy_evaluations_org_id"),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_evaluations_version",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_policy_evaluations_activation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "target_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_policy_evaluations_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "baseline_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_policy_evaluations_baseline",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("kind", ("pull_request",)), name="ck_policy_evaluations_kind"
        ),
        CheckConstraint(
            _sql_in("decision", POLICY_DECISIONS)
            + " AND "
            + _sql_in("pre_exception_decision", POLICY_DECISIONS),
            name="ck_policy_evaluations_decision",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_policy_evaluations_actor"
        ),
        CheckConstraint(
            "target_scan_id != baseline_scan_id", name="ck_policy_evaluations_pair"
        ),
        CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_digest) = 64 AND "
            f"({_sha256_hex_check('input_digest')}) AND "
            f"({_sha256_hex_check('evaluation_digest')})",
            name="ck_policy_evaluations_digests",
        ),
        Index(
            "ix_policy_evaluations_target",
            "organisation_id",
            "target_scan_id",
            "evaluated_at",
        ),
        Index("ix_policy_evaluations_recent", "organisation_id", "evaluated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    policy_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activation_id: Mapped[str | None] = mapped_column(String(36))
    target_scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    baseline_scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repository_id: Mapped[str | None] = mapped_column(String(36))
    input: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    evaluation_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    pre_exception_decision: Mapped[str] = mapped_column(String(8), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


GITEA_DELIVERY_OUTCOMES = (
    "accepted",
    "duplicate_head",
    "ignored_event",
    "ignored_unbound",
    "ignored_stale",
)
POLICY_CHECK_STATUSES = ("waiting", "evaluated", "evidence_missing", "superseded")
POLICY_CHECK_REASONS = ("target_scan_missing", "baseline_scan_missing")
COMMIT_STATUS_STATES = ("pending", "success", "warning", "failure", "error")
STATUS_DELIVERY_STATUSES = ("queued", "delivered", "failed", "superseded")


class GiteaRepositoryBinding(Base):
    """Binds exactly one Gitea repository to one Repocheck repository (G02)."""

    __tablename__ = "gitea_repository_bindings"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_gitea_repository_bindings_org_id"
        ),
        UniqueConstraint(
            "gitea_repository_id", name="uq_gitea_repository_bindings_provider"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_gitea_repository_bindings_repository",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "gitea_repository_id > 0 AND length(full_name) BETWEEN 3 AND 256",
            name="ck_gitea_repository_bindings_identity",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    gitea_repository_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    full_name: Mapped[str] = mapped_column(String(256), nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class GiteaWebhookDelivery(Base):
    """One authenticated webhook delivery; the unique id makes replays no-ops."""

    __tablename__ = "gitea_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint("delivery_id", name="uq_gitea_webhook_deliveries_delivery"),
        CheckConstraint(
            _sql_in("outcome", GITEA_DELIVERY_OUTCOMES),
            name="ck_gitea_webhook_deliveries_outcome",
        ),
        CheckConstraint(
            "length(delivery_id) BETWEEN 1 AND 64 AND length(event) BETWEEN 1 AND 40",
            name="ck_gitea_webhook_deliveries_text",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    delivery_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event: Mapped[str] = mapped_column(String(40), nullable=False)
    binding_id: Mapped[str | None] = mapped_column(
        ForeignKey("gitea_repository_bindings.id", ondelete="RESTRICT")
    )
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class GiteaPullRequest(Base):
    """The newest known state of one pull request of a bound repository."""

    __tablename__ = "gitea_pull_requests"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_gitea_pull_requests_org_id"),
        UniqueConstraint("binding_id", "number", name="uq_gitea_pull_requests_number"),
        ForeignKeyConstraint(
            ["organisation_id", "binding_id"],
            [
                "gitea_repository_bindings.organisation_id",
                "gitea_repository_bindings.id",
            ],
            name="fk_gitea_pull_requests_binding",
            ondelete="RESTRICT",
        ),
        CheckConstraint("number > 0", name="ck_gitea_pull_requests_number"),
        CheckConstraint(
            "state IN ('open', 'closed')", name="ck_gitea_pull_requests_state"
        ),
        CheckConstraint(
            "length(head_sha) IN (40, 64) AND length(baseline_sha) IN (40, 64) "
            "AND length(base_ref) BETWEEN 1 AND 255",
            name="ck_gitea_pull_requests_refs",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    binding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    baseline_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    base_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    from_fork: Mapped[bool] = mapped_column(Boolean, nullable=False)
    provider_updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class PolicyCheck(Base):
    """The policy check for one exact pull request head (G02)."""

    __tablename__ = "policy_checks"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_policy_checks_org_id"),
        UniqueConstraint(
            "pull_request_id",
            "head_sha",
            "baseline_sha",
            name="uq_policy_checks_commit_pair",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "pull_request_id"],
            ["gitea_pull_requests.organisation_id", "gitea_pull_requests.id"],
            name="fk_policy_checks_pull_request",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "policy_evaluation_id"],
            ["policy_evaluations.organisation_id", "policy_evaluations.id"],
            name="fk_policy_checks_evaluation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_checks_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("status", POLICY_CHECK_STATUSES), name="ck_policy_checks_status"
        ),
        CheckConstraint(
            "(status = 'evaluated' AND policy_evaluation_id IS NOT NULL "
            "AND decision IS NOT NULL AND reason IS NULL) OR "
            "(status = 'evidence_missing' AND policy_evaluation_id IS NULL "
            "AND decision IS NOT NULL AND policy_version_id IS NOT NULL AND "
            + _sql_in("reason", POLICY_CHECK_REASONS)
            + ") OR (status IN ('waiting', 'superseded') AND decision IS NULL)",
            name="ck_policy_checks_decision",
        ),
        CheckConstraint(
            "decision IS NULL OR " + _sql_in("decision", POLICY_DECISIONS),
            name="ck_policy_checks_decision_value",
        ),
        CheckConstraint(
            "length(head_sha) IN (40, 64) AND length(baseline_sha) IN (40, 64)",
            name="ck_policy_checks_refs",
        ),
        Index("ix_policy_checks_waiting", "status", "wait_until"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    pull_request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    baseline_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    decision: Mapped[str | None] = mapped_column(String(8))
    reason: Mapped[str | None] = mapped_column(String(32))
    policy_evaluation_id: Mapped[str | None] = mapped_column(String(36))
    policy_version_id: Mapped[str | None] = mapped_column(String(36))
    definition_digest: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    wait_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CommitStatusDelivery(Base):
    """Transactional outbox for one commit status; only the newest per check counts."""

    __tablename__ = "commit_status_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_commit_status_deliveries_org_id"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "check_id"],
            ["policy_checks.organisation_id", "policy_checks.id"],
            name="fk_commit_status_deliveries_check",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("state", COMMIT_STATUS_STATES),
            name="ck_commit_status_deliveries_state",
        ),
        CheckConstraint(
            _sql_in("status", STATUS_DELIVERY_STATUSES),
            name="ck_commit_status_deliveries_status",
        ),
        CheckConstraint(
            "attempts >= 0 AND length(description) BETWEEN 1 AND 140 "
            "AND length(commit_sha) IN (40, 64)",
            name="ck_commit_status_deliveries_values",
        ),
        Index("ix_commit_status_deliveries_due", "status", "next_attempt_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    check_id: Mapped[str] = mapped_column(String(36), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False)
    description: Mapped[str] = mapped_column(String(140), nullable=False)
    target_path: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_error: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ReleaseEvaluation(Base):
    """One immutable release readiness decision for one artifact digest (G03)."""

    __tablename__ = "release_evaluations"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_release_evaluations_org_id"),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_release_evaluations_version",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_release_evaluations_activation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_release_evaluations_scan",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(artifact_digest) = 71 AND "
            "substr(artifact_digest, 1, 7) = 'sha256:' AND "
            f"({_sha256_hex_check('substr(artifact_digest, 8)')})",
            name="ck_release_evaluations_digest",
        ),
        CheckConstraint(
            _sql_in("decision", POLICY_DECISIONS)
            + " AND "
            + _sql_in("pre_exception_decision", POLICY_DECISIONS),
            name="ck_release_evaluations_decision",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_release_evaluations_actor"
        ),
        CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_digest) = 64 AND "
            "length(evidence_digest) = 64 AND "
            f"({_sha256_hex_check('input_digest')}) AND "
            f"({_sha256_hex_check('evaluation_digest')}) AND "
            f"({_sha256_hex_check('evidence_digest')})",
            name="ck_release_evaluations_digests",
        ),
        Index(
            "ix_release_evaluations_artifact",
            "organisation_id",
            "artifact_digest",
            "evaluated_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    policy_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activation_id: Mapped[str | None] = mapped_column(String(36))
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    scan_id: Mapped[str | None] = mapped_column(String(36))
    input: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    evaluation_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    pre_exception_decision: Mapped[str] = mapped_column(String(8), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ExceptionExpiryNotice(Base):
    """Records that an exception's expiry was announced, exactly once per kind."""

    __tablename__ = "exception_expiry_notices"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "exception_id",
            "kind",
            name="uq_exception_expiry_notices_once",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "exception_id"],
            ["finding_exceptions.organisation_id", "finding_exceptions.id"],
            name="fk_exception_expiry_notices_exception",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "kind IN ('expiring', 'expired')", name="ck_exception_expiry_notices_kind"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    exception_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


LESSON_STATUSES = ("proposed", "active", "rejected", "superseded", "deprecated")
LESSON_CONFIDENCES = ("low", "medium", "high")


class Lesson(Base):
    """A curated security lesson; its content lives in immutable versions (L01)."""

    __tablename__ = "lessons"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lessons_org_id"),
        UniqueConstraint("organisation_id", "key", name="uq_lessons_org_key"),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_lessons_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint("length(key) BETWEEN 3 AND 64", name="ck_lessons_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(64), nullable=False)
    # NULL: the whole organisation; otherwise only this project.
    project_id: Mapped[str | None] = mapped_column(String(36))
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LessonVersion(Base):
    """Immutable content of one lesson version; only its review state changes."""

    __tablename__ = "lesson_versions"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lesson_versions_org_id"),
        UniqueConstraint(
            "organisation_id",
            "lesson_id",
            "version",
            name="uq_lesson_versions_number",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "lesson_id"],
            ["lessons.organisation_id", "lessons.id"],
            name="fk_lesson_versions_lesson",
            ondelete="RESTRICT",
        ),
        CheckConstraint("version > 0", name="ck_lesson_versions_version"),
        CheckConstraint(
            _sql_in("status", LESSON_STATUSES), name="ck_lesson_versions_status"
        ),
        CheckConstraint(
            _sql_in("confidence", LESSON_CONFIDENCES),
            name="ck_lesson_versions_confidence",
        ),
        CheckConstraint(
            "length(title) BETWEEN 1 AND 120 AND length(instruction) BETWEEN 1 AND 1000 "
            "AND length(problem) BETWEEN 1 AND 2000",
            name="ck_lesson_versions_text",
        ),
        CheckConstraint(
            f"length(content_digest) = 64 AND ({_sha256_hex_check('content_digest')})",
            name="ck_lesson_versions_digest",
        ),
        CheckConstraint(
            "(status = 'proposed' AND reviewed_by_user_id IS NULL AND reviewed_at IS NULL) OR "
            "(status != 'proposed' AND reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND reviewed_by_user_id != author_user_id)",
            name="ck_lesson_versions_review",
        ),
        Index("ix_lesson_versions_status", "organisation_id", "status", "lesson_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    lesson_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    problem: Mapped[str] = mapped_column(String(2000), nullable=False)
    instruction: Mapped[str] = mapped_column(String(1000), nullable=False)
    applies_to: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    exceptions: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    evidence: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    contradicts: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    author_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    reviewed_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LessonRetrieval(Base):
    """Append-only record of one retrieval and the exact versions it returned."""

    __tablename__ = "lesson_retrievals"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lesson_retrievals_org_id"),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_lesson_retrievals_actor"
        ),
        CheckConstraint(
            f"length(query_digest) = 64 AND ({_sha256_hex_check('query_digest')})",
            name="ck_lesson_retrievals_digest",
        ),
        Index("ix_lesson_retrievals_recent", "organisation_id", "retrieved_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    project_id: Mapped[str | None] = mapped_column(String(36))
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    query_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    retrieved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LessonUse(Base):
    """One returned lesson version; history survives deprecation (use-reference)."""

    __tablename__ = "lesson_uses"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "retrieval_id"],
            ["lesson_retrievals.organisation_id", "lesson_retrievals.id"],
            name="fk_lesson_uses_retrieval",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_uses_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint("rank > 0", name="ck_lesson_uses_rank"),
        Index("ix_lesson_uses_version", "organisation_id", "lesson_version_id"),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    retrieval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    lesson_version_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)


AGENT_TASK_STATUSES = ("prepared", "started", "cancelled")
AGENT_TASK_EVENT_KINDS = (
    "prepared",
    "started",
    "branch_linked",
    "pr_linked",
    "cancelled",
)


class AgentTask(Base):
    """A human-prepared, bounded remediation task for one agent identity (A02).

    The context package is frozen at preparation. Preparing grants no right to
    change code beyond the listed capabilities, which expire.
    """

    __tablename__ = "agent_tasks"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_agent_tasks_org_id"),
        UniqueConstraint(
            "organisation_id", "idempotency_key", name="uq_agent_tasks_idempotency"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_agent_tasks_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "agent_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_agent_tasks_identity",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "pull_request_id"],
            ["gitea_pull_requests.organisation_id", "gitea_pull_requests.id"],
            name="fk_agent_tasks_pull_request",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("status", AGENT_TASK_STATUSES), name="ck_agent_tasks_status"
        ),
        CheckConstraint(
            "length(base_revision) IN (40, 64) AND length(context_digest) = 64 AND "
            f"({_sha256_hex_check('context_digest')})",
            name="ck_agent_tasks_values",
        ),
        CheckConstraint("expires_at > created_at", name="ck_agent_tasks_expiry"),
        CheckConstraint(
            "(status = 'prepared' AND started_at IS NULL) OR "
            "(status = 'started' AND started_at IS NOT NULL AND provider IS NOT NULL "
            "AND model IS NOT NULL AND harness IS NOT NULL) OR "
            "(status = 'cancelled' AND cancelled_at IS NOT NULL AND cancelled_by_user_id IS NOT NULL)",
            name="ck_agent_tasks_state",
        ),
        CheckConstraint("version > 0", name="ck_agent_tasks_version"),
        Index("ix_agent_tasks_finding", "organisation_id", "finding_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    base_revision: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    capabilities: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False)
    context: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    context_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    provider: Mapped[str | None] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(128))
    harness: Mapped[str | None] = mapped_column(String(64))
    harness_version: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    branch_name: Mapped[str | None] = mapped_column(String(200))
    pull_request_id: Mapped[str | None] = mapped_column(String(36))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class AgentTaskEvent(Base):
    """Append-only task history with the acting identity and its audit event."""

    __tablename__ = "agent_task_events"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "task_id", "sequence", name="uq_agent_task_events_seq"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_agent_task_events_task",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("kind", AGENT_TASK_EVENT_KINDS), name="ck_agent_task_events_kind"
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_agent_task_events_actor"
        ),
        CheckConstraint("sequence > 0", name="ck_agent_task_events_sequence"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    task_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


AGENT_OUTCOME_RESULTS = ("fixed", "not_fixed", "inconclusive")
AGENT_OUTCOME_REASONS = (
    "pull_request_not_linked",
    "head_not_scanned",
    "head_scan_failed",
    "baseline_not_scanned",
    "evidence_not_independent",
    "comparison_not_authoritative",
    "finding_not_in_baseline",
)


class AgentTaskOutcome(Base):
    """One server-computed verification attempt of an agent task (A03).

    Append-only: a failed or inconclusive attempt stays visible next to later
    ones. Nothing an agent says is input; only retained scans are.
    """

    __tablename__ = "agent_task_outcomes"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_agent_task_outcomes_org_id"),
        UniqueConstraint(
            "organisation_id", "task_id", "sequence", name="uq_agent_task_outcomes_seq"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_agent_task_outcomes_task",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "target_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_agent_task_outcomes_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "baseline_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_agent_task_outcomes_baseline",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("result", AGENT_OUTCOME_RESULTS),
            name="ck_agent_task_outcomes_result",
        ),
        CheckConstraint(
            "(result = 'inconclusive' AND "
            + _sql_in("reason", AGENT_OUTCOME_REASONS)
            + ") OR (result != 'inconclusive' AND reason IS NULL "
            "AND target_scan_id IS NOT NULL AND baseline_scan_id IS NOT NULL)",
            name="ck_agent_task_outcomes_reason",
        ),
        CheckConstraint(
            "sequence > 0 AND (head_sha IS NULL OR length(head_sha) IN (40, 64)) "
            "AND length(delta_digest) = 64 AND "
            f"({_sha256_hex_check('delta_digest')})",
            name="ck_agent_task_outcomes_values",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_agent_task_outcomes_actor"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    task_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    head_sha: Mapped[str | None] = mapped_column(String(64))
    target_scan_id: Mapped[str | None] = mapped_column(String(36))
    baseline_scan_id: Mapped[str | None] = mapped_column(String(36))
    result: Mapped[str] = mapped_column(String(12), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(40))
    delta: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    delta_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_check_id: Mapped[str | None] = mapped_column(String(36))
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


PROVENANCE_PREDICATES = (
    "https://slsa.dev/provenance/v1",
    "https://slsa.dev/provenance/v0.2",
)
PROVENANCE_BINDINGS = ("statement_subject", "uploader_declared")


class ProvenanceStatement(Base):
    """One parsed provenance statement bound to one artifact digest (E01).

    The raw evidence is the authority; this row holds bounded, allowlisted
    fields. Verification is always ``unverified`` until signatures and trust
    decisions exist (E02).
    """

    __tablename__ = "provenance_statements"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_provenance_statements_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "evidence_id",
            "artifact_digest",
            name="uq_provenance_statements_binding",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_provenance_statements_evidence",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(artifact_digest) = 71 AND "
            "substr(artifact_digest, 1, 7) = 'sha256:' AND "
            f"({_sha256_hex_check('substr(artifact_digest, 8)')}) AND "
            "length(statement_sha256) = 64 AND "
            f"({_sha256_hex_check('statement_sha256')})",
            name="ck_provenance_statements_digests",
        ),
        CheckConstraint(
            _sql_in("predicate_type", PROVENANCE_PREDICATES)
            + " AND envelope IN ('statement', 'dsse') AND "
            + _sql_in("subject_binding", PROVENANCE_BINDINGS)
            + " AND verification = 'unverified'",
            name="ck_provenance_statements_kinds",
        ),
        CheckConstraint(
            "subject_count >= 0 AND material_count >= 0",
            name="ck_provenance_statements_counts",
        ),
        Index(
            "ix_provenance_statements_artifact",
            "organisation_id",
            "artifact_digest",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    subject_binding: Mapped[str] = mapped_column(String(20), nullable=False)
    envelope: Mapped[str] = mapped_column(String(12), nullable=False)
    statement_type: Mapped[str] = mapped_column(String(64), nullable=False)
    predicate_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parser_version: Mapped[str] = mapped_column(String(32), nullable=False)
    statement_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    builder_id: Mapped[str | None] = mapped_column(String(2048))
    build_type: Mapped[str | None] = mapped_column(String(2048))
    invocation_id: Mapped[str | None] = mapped_column(String(256))
    build_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    build_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    subjects: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False)
    subject_count: Mapped[int] = mapped_column(Integer, nullable=False)
    materials: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False)
    material_count: Mapped[int] = mapped_column(Integer, nullable=False)
    materials_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    verification: Mapped[str] = mapped_column(String(16), nullable=False)
    registered_by_actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    registered_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


LESSON_CANDIDATE_STATUSES = ("open", "promoted", "dismissed", "superseded")
LESSON_DISMISS_REASONS = (
    "false_positive",
    "not_generalisable",
    "temporary_workaround",
    "duplicate",
    "contradicts_policy",
)
LESSON_FEEDBACK_KINDS = (
    "relevant",
    "irrelevant",
    "ambiguous",
    "conflict",
    "false_positive",
)


class LessonCandidate(Base):
    """A lesson suggested by recurrence and verified fixes (L03); never active itself."""

    __tablename__ = "lesson_candidates"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lesson_candidates_org_id"),
        ForeignKeyConstraint(
            ["organisation_id", "lesson_id"],
            ["lessons.organisation_id", "lessons.id"],
            name="fk_lesson_candidates_lesson",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("status", LESSON_CANDIDATE_STATUSES),
            name="ck_lesson_candidates_status",
        ),
        CheckConstraint(
            _sql_in("confidence", LESSON_CONFIDENCES),
            name="ck_lesson_candidates_confidence",
        ),
        CheckConstraint(
            "(status = 'promoted' AND lesson_id IS NOT NULL AND decided_by_user_id IS NOT NULL) OR "
            "(status = 'dismissed' AND lesson_id IS NULL AND decided_by_user_id IS NOT NULL AND "
            + _sql_in("dismiss_reason", LESSON_DISMISS_REASONS)
            + ") OR (status IN ('open', 'superseded') AND lesson_id IS NULL "
            "AND dismiss_reason IS NULL)",
            name="ck_lesson_candidates_decision",
        ),
        CheckConstraint(
            "length(pattern_key) BETWEEN 3 AND 160", name="ck_lesson_candidates_pattern"
        ),
        Index(
            "ix_lesson_candidates_pattern", "organisation_id", "pattern_key", "status"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    pattern_key: Mapped[str] = mapped_column(String(160), nullable=False)
    generator_version: Mapped[str] = mapped_column(String(32), nullable=False)
    signals: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    suggestion: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    evidence: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    flags: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    decided_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    dismiss_reason: Mapped[str | None] = mapped_column(String(32))
    lesson_id: Mapped[str | None] = mapped_column(String(36))


class LessonFeedback(Base):
    """Structured feedback on one lesson version; it never changes the lesson."""

    __tablename__ = "lesson_feedback"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "lesson_version_id",
            "actor_type",
            "actor_id",
            "retrieval_key",
            name="uq_lesson_feedback_once",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_feedback_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("kind", LESSON_FEEDBACK_KINDS), name="ck_lesson_feedback_kind"
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_lesson_feedback_actor"
        ),
        Index("ix_lesson_feedback_version", "organisation_id", "lesson_version_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    lesson_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    # The retrieval id, or "direct" for feedback given from the lesson page.
    retrieval_key: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


LESSON_TASK_RETRIEVAL_PURPOSES = ("task_preparation", "agent_request")


class LessonTaskRetrieval(Base):
    """Attributes one lesson retrieval to the agent task it served (L04).

    Append-only. A retrieval without a row here is an unattributed use.
    """

    __tablename__ = "lesson_task_retrievals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "retrieval_id"],
            ["lesson_retrievals.organisation_id", "lesson_retrievals.id"],
            name="fk_lesson_task_retrievals_retrieval",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_lesson_task_retrievals_task",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("purpose", LESSON_TASK_RETRIEVAL_PURPOSES),
            name="ck_lesson_task_retrievals_purpose",
        ),
        Index("ix_lesson_task_retrievals_task", "organisation_id", "task_id"),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    retrieval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(36), nullable=False)
    purpose: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


TRUST_KEY_ALGORITHMS = ("ecdsa-p256-sha256", "ed25519")
PROVENANCE_VERIFICATION_RESULTS = ("trusted", "untrusted", "unverified")
PROVENANCE_VERIFICATION_REASONS = (
    "trusted_key",
    "not_signed",
    "no_signatures",
    "no_trusted_key",
    "key_revoked",
    "key_expired",
    "key_not_yet_valid",
    "builder_not_allowed",
    "statement_changed",
)


class ProvenanceTrustRoot(Base):
    """A public key an organisation trusts to sign provenance (E02).

    Immutable apart from revocation; rotation adds a new root. The key id is
    the SHA-256 of the DER SubjectPublicKeyInfo.
    """

    __tablename__ = "provenance_trust_roots"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_provenance_trust_roots_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "key_id", name="uq_provenance_trust_roots_key"
        ),
        UniqueConstraint(
            "organisation_id", "name", name="uq_provenance_trust_roots_name"
        ),
        CheckConstraint(
            _sql_in("algorithm", TRUST_KEY_ALGORITHMS),
            name="ck_provenance_trust_roots_algorithm",
        ),
        CheckConstraint(
            f"length(key_id) = 64 AND ({_sha256_hex_check('key_id')})",
            name="ck_provenance_trust_roots_key_id",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_provenance_trust_roots_validity",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_user_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by_user_id IS NOT NULL)",
            name="ck_provenance_trust_roots_revocation",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(24), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(String(4096), nullable=False)
    # Exact builder ids this key may vouch for; empty means any builder.
    builder_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )


class ProvenanceVerification(Base):
    """One append-only signature and trust decision for a statement (E02).

    A later revocation never rewrites an earlier decision; a new attempt does.
    """

    __tablename__ = "provenance_verifications"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "statement_id",
            "sequence",
            name="uq_provenance_verifications_seq",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "statement_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            name="fk_provenance_verifications_statement",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "trust_root_id"],
            ["provenance_trust_roots.organisation_id", "provenance_trust_roots.id"],
            name="fk_provenance_verifications_root",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("result", PROVENANCE_VERIFICATION_RESULTS),
            name="ck_provenance_verifications_result",
        ),
        CheckConstraint(
            _sql_in("reason", PROVENANCE_VERIFICATION_REASONS),
            name="ck_provenance_verifications_reason",
        ),
        CheckConstraint(
            "(result = 'trusted' AND reason = 'trusted_key' AND trust_root_id IS NOT NULL "
            "AND signature_valid) OR (result != 'trusted' AND reason != 'trusted_key')",
            name="ck_provenance_verifications_trusted",
        ),
        CheckConstraint(
            "sequence > 0 AND signature_count >= 0",
            name="ck_provenance_verifications_values",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')",
            name="ck_provenance_verifications_actor",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    statement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    verifier_version: Mapped[str] = mapped_column(String(32), nullable=False)
    result: Mapped[str] = mapped_column(String(12), nullable=False)
    reason: Mapped[str] = mapped_column(String(32), nullable=False)
    signature_count: Mapped[int] = mapped_column(Integer, nullable=False)
    # Whether some signature was cryptographically valid for some known key,
    # independent of whether that key is trusted right now.
    signature_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    trust_root_id: Mapped[str | None] = mapped_column(String(36))
    key_id: Mapped[str | None] = mapped_column(String(64))
    builder_id: Mapped[str | None] = mapped_column(String(512))
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LessonEmbedding(Base):
    """A lesson version's text embedding from the local embedder (L02).

    Derived data: recomputable from the immutable version content at any time.
    ``embedding`` is the portable copy; on PostgreSQL with pgvector a vector
    column and HNSW index are added by the migration for nearest-neighbour search.
    """

    __tablename__ = "lesson_embeddings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_embeddings_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "dimensions BETWEEN 1 AND 4096", name="ck_lesson_embeddings_dimensions"
        ),
        CheckConstraint(
            f"length(content_digest) = 64 AND ({_sha256_hex_check('content_digest')})",
            name="ck_lesson_embeddings_digest",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), primary_key=True
    )
    lesson_version_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    model: Mapped[str] = mapped_column(String(80), primary_key=True)
    dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    # The lesson version content digest the vector was computed from.
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    embedding: Mapped[list[float]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


# Additive lookup metadata; existing Finding columns and risk contracts stay exact.
Index(
    "ix_findings_action_queue",
    Finding.organisation_id,
    Finding.operational_state,
    Finding.first_seen_at,
    Finding.id,
)
# Finding Explorer default order (firstSeenAt desc, findingId desc) per tenant.
Index(
    "ix_findings_org_first_seen",
    Finding.organisation_id,
    Finding.first_seen_at,
    Finding.id,
)
# Finding Explorer order by last-seen time (lastSeenAt, findingId) per tenant.
Index(
    "ix_findings_org_last_seen",
    Finding.organisation_id,
    Finding.last_seen_at,
    Finding.id,
)
# Repository filter and the (organisation_id, repository_id) foreign key.
Index("ix_findings_org_repository", Finding.organisation_id, Finding.repository_id)
# Every audit proof lookup filters one tenant and one target id.
Index(
    "ix_audit_events_org_target",
    AuditEvent.organisation_id,
    AuditEvent.target_id,
    AuditEvent.target_type,
)


class SecurityPassport(Base):
    """Immutable metadata manifest bound to one retained release evaluation."""

    __tablename__ = "security_passports"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_security_passports_org_id"),
        UniqueConstraint(
            "organisation_id",
            "id",
            "manifest_digest",
            name="uq_security_passports_exact_manifest",
        ),
        UniqueConstraint(
            "organisation_id", "evaluation_id", name="uq_security_passports_evaluation"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evaluation_id"],
            ["release_evaluations.organisation_id", "release_evaluations.id"],
            name="fk_security_passports_evaluation",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_security_passports_actor"
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_security_passports_digest",
        ),
        Index(
            "ix_security_passports_artifact",
            "organisation_id",
            "artifact_digest",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    evaluation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class SecurityPassportEvidencePin(Base):
    __tablename__ = "security_passport_evidence_pins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "passport_id"],
            ["security_passports.organisation_id", "security_passports.id"],
            name="fk_security_passport_pins_passport",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_security_passport_pins_evidence",
            ondelete="RESTRICT",
        ),
    )

    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    passport_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class Collector(Base):
    """One stable, single-host collector identity; no inventory/control rights."""

    __tablename__ = "collectors"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_collectors_org_id"),
        UniqueConstraint(
            "organisation_id", "stable_identity", name="uq_collectors_org_stable"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_collectors_service_identity",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "last_sequence >= 0 AND last_sequence <= 9007199254740991",
            name="ck_collectors_sequence",
        ),
        CheckConstraint(
            "protocol_version BETWEEN 1 AND 999", name="ck_collectors_protocol"
        ),
        Index("ix_collectors_org_created", "organisation_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    service_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    stable_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(80), nullable=False)
    protocol_version: Mapped[int] = mapped_column(Integer, nullable=False)
    capabilities: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_heartbeat_digest: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    inventory_profile: Mapped[str | None] = mapped_column(String(40))


class CollectorEnrollment(Base):
    __tablename__ = "collector_enrollments"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_collector_enrollments_hash"),
        CheckConstraint(
            "length(token_hash) = 64 AND " + _sha256_hex_check("token_hash"),
            name="ck_collector_enrollments_hash",
        ),
        Index("ix_collector_enrollments_host", "organisation_id", "host_identity"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    host_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    inventory_profile: Mapped[str | None] = mapped_column(String(40))


class CollectorCredential(Base):
    """Separate credential namespace: never accepted as a generic API token."""

    __tablename__ = "collector_credentials"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_collector_credentials_org_id"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_collector_credentials_collector",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("token_hash", name="uq_collector_credentials_hash"),
        CheckConstraint(
            "length(token_hash) = 64 AND " + _sha256_hex_check("token_hash"),
            name="ck_collector_credentials_hash",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    inventory_profile: Mapped[str | None] = mapped_column(String(40))


class RuntimeHost(Base):
    __tablename__ = "runtime_hosts"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_runtime_hosts_org_id"),
        UniqueConstraint(
            "organisation_id", "collector_id", name="uq_runtime_hosts_collector"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_hosts_collector",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_hosts_generation",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "revision >= 0 AND last_sequence >= 0 AND last_sequence <= 9007199254740991",
            name="ck_runtime_hosts_sequences",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    credential_generation: Mapped[str] = mapped_column(String(36), nullable=False)
    last_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RuntimeInventorySnapshot(Base):
    __tablename__ = "runtime_inventory_snapshots"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_runtime_snapshots_org_id"),
        UniqueConstraint(
            "organisation_id",
            "host_id",
            "credential_generation",
            "sequence",
            name="uq_runtime_snapshots_sequence",
        ),
        UniqueConstraint(
            "organisation_id",
            "host_id",
            "revision",
            name="uq_runtime_snapshots_revision",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_snapshots_host",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_snapshots_generation",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "sequence BETWEEN 1 AND 9007199254740991 AND revision >= 1",
            name="ck_runtime_snapshots_sequence",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_runtime_snapshots_digest",
        ),
        Index("ix_runtime_snapshots_host", "organisation_id", "host_id", "revision"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    credential_generation: Mapped[str] = mapped_column(String(36), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    acknowledgement: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    complete: Mapped[bool] = mapped_column(Boolean, nullable=False)
    collection_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RuntimeInventoryHistoryReceipt(Base):
    """Immutable reduced inventory history, separately retained from detail JSON."""

    __tablename__ = "runtime_inventory_history_receipts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            ondelete="RESTRICT",
            name="fk_runtime_history_snapshot",
        ),
        CheckConstraint(
            "projection_version = 'collector-normalized-history-v1'",
            name="ck_runtime_history_version",
        ),
        CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_runtime_history_actor"
        ),
        *(
            CheckConstraint(
                "length(" + field + ") = 64 AND " + _sha256_hex_check(field),
                name="ck_runtime_history_" + suffix,
            )
            for field, suffix in (
                ("source_manifest_digest", "manifest"),
                ("source_metadata_digest", "metadata"),
                ("projection_digest", "projection"),
            )
        ),
        Index("ix_runtime_history_retention", "organisation_id", "history_until"),
    )
    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    projection_version: Mapped[str] = mapped_column(String(40), nullable=False)
    source_manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    source_metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    projection_json: Mapped[str] = mapped_column(Text, nullable=False)
    projection_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    history_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(120), nullable=False)


class RuntimeInventoryEvent(Base):
    __tablename__ = "runtime_inventory_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_events_host",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_events_snapshot",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "previous_snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_events_previous",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "kind IN ('workload_appeared','workload_disappeared','workload_changed','image_appeared','image_disappeared','image_changed')",
            name="ck_runtime_events_kind",
        ),
        Index("ix_runtime_events_host", "organisation_id", "host_id", "occurred_at"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    previous_snapshot_id: Mapped[str | None] = mapped_column(String(36))
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    subject_id: Mapped[str] = mapped_column(String(71), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RuntimeScanProfile(Base):
    __tablename__ = "runtime_scan_profiles"
    __table_args__ = (
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_runtime_scan_profiles_digest",
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_runtime_scan_profiles_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "manifest_digest",
            name="uq_runtime_scan_profiles_manifest",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_runtime_scan_profiles_core",
            ondelete="RESTRICT",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RuntimeScanGrant(Base):
    __tablename__ = "runtime_scan_grants"
    __table_args__ = (
        CheckConstraint(
            "length(token_hash) = 64 AND " + _sha256_hex_check("token_hash"),
            name="ck_runtime_scan_grants_hash",
        ),
        UniqueConstraint("organisation_id", "id", name="uq_runtime_scan_grants_org_id"),
        UniqueConstraint("token_hash", name="uq_runtime_scan_grants_token"),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_scan_grants_collector",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_scan_grants_generation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["runtime_scan_profiles.organisation_id", "runtime_scan_profiles.id"],
            name="fk_runtime_scan_grants_profile",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "producer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_runtime_scan_grants_producer",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "issuer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_runtime_scan_grants_issuer",
            ondelete="RESTRICT",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    credential_generation: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    producer_id: Mapped[str] = mapped_column(String(36), nullable=False)
    issuer_id: Mapped[str] = mapped_column(String(36), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RuntimeScanJob(Base):
    __tablename__ = "runtime_scan_jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued','leased','processing','completed','failed','cancelled','expired') AND attempts BETWEEN 0 AND 3 AND selection IN ('running','selected')",
            name="ck_runtime_scan_jobs_state",
        ),
        CheckConstraint(
            "length(config_digest) = 71 AND substr(config_digest,1,7) = 'sha256:' AND "
            + _sha256_hex_check("substr(config_digest,8)"),
            name="ck_runtime_scan_jobs_digest",
        ),
        UniqueConstraint("organisation_id", "id", name="uq_runtime_scan_jobs_org_id"),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_scan_jobs_collector",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_scan_jobs_host",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_scan_jobs_inventory",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "grant_id"],
            ["runtime_scan_grants.organisation_id", "runtime_scan_grants.id"],
            name="fk_runtime_scan_jobs_grant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "source_job_id"],
            ["runtime_scan_jobs.organisation_id", "runtime_scan_jobs.id"],
            name="fk_runtime_scan_jobs_source",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_runtime_scan_jobs_scan",
            ondelete="RESTRICT",
        ),
        Index(
            "ix_runtime_scan_jobs_claim",
            "organisation_id",
            "collector_id",
            "status",
            "created_at",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    grant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    config_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    selection: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_job_id: Mapped[str | None] = mapped_column(String(36))
    scan_id: Mapped[str | None] = mapped_column(String(36))
    error_code: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RuntimeScanAttempt(Base):
    __tablename__ = "runtime_scan_attempts"
    __table_args__ = (
        CheckConstraint(
            "number BETWEEN 1 AND 3 AND length(lease_hash) = 64 AND "
            + _sha256_hex_check("lease_hash"),
            name="ck_runtime_scan_attempts_lease",
        ),
        CheckConstraint(
            "accepted_at IS NULL OR (execution IS NOT NULL AND closed_at IS NOT NULL)",
            name="ck_runtime_scan_attempts_accepted",
        ),
        UniqueConstraint(
            "organisation_id", "run_id", name="uq_runtime_scan_attempts_run"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["runtime_scan_jobs.organisation_id", "runtime_scan_jobs.id"],
            name="fk_runtime_scan_attempts_job",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_runtime_scan_attempts_run",
            ondelete="RESTRICT",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    job_id: Mapped[str] = mapped_column(String(36), nullable=False)
    run_id: Mapped[str] = mapped_column(String(36), nullable=False)
    receipt_id: Mapped[str] = mapped_column(String(36), nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    lease_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    lease_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    binding: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    execution: Mapped[dict[str, object] | None] = mapped_column(JSON(none_as_null=True))
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EstateEvaluation(Base):
    """Immutable host facts, policy version and explainable estate recommendations."""

    __tablename__ = "estate_evaluations"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_estate_evaluations_org_id"),
        UniqueConstraint(
            "organisation_id", "scheduled_job_id", name="uq_estate_evaluations_job"
        ),
        UniqueConstraint(
            "organisation_id",
            "scheduled_job_id",
            "id",
            name="uq_estate_evaluations_exact_job",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scheduled_job_id"],
            ["estate_jobs.organisation_id", "estate_jobs.id"],
            ondelete="RESTRICT",
            name="fk_estate_evaluations_job",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scheduled_job_id", "scheduled_attempt_id"],
            [
                "estate_job_attempts.organisation_id",
                "estate_job_attempts.job_id",
                "estate_job_attempts.id",
            ],
            ondelete="RESTRICT",
            name="fk_estate_evaluations_attempt",
        ),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_estate_evaluations_policy",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_estate_evaluations_activation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_evaluations_collector",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_estate_evaluations_host",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_estate_evaluations_snapshot",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "decision IN ('pass','warn','block') AND pre_exception_decision IN ('pass','warn','block')",
            name="ck_estate_evaluations_decision",
        ),
        CheckConstraint(
            "(actor_type = 'user' AND scheduled_job_id IS NULL AND scheduled_attempt_id IS NULL) OR (actor_type = 'system' AND scheduled_job_id IS NOT NULL AND scheduled_attempt_id IS NOT NULL AND actor_id = scheduled_job_id)",
            name="ck_estate_evaluations_actor",
        ),
        CheckConstraint(
            "snapshot_id IS NULL OR host_id IS NOT NULL",
            name="ck_estate_evaluations_snapshot_host",
        ),
        CheckConstraint(
            " AND ".join(
                f"length({column}) = 64 AND ({_sha256_hex_check(column)})"
                for column in (
                    "definition_digest",
                    "input_digest",
                    "evidence_digest",
                    "evaluation_digest",
                )
            ),
            name="ck_estate_evaluations_digests",
        ),
        Index(
            "ix_estate_evaluations_host_history",
            "organisation_id",
            "collector_id",
            "evaluated_at",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str | None] = mapped_column(String(36))
    snapshot_id: Mapped[str | None] = mapped_column(String(36))
    policy_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activation_id: Mapped[str | None] = mapped_column(String(36))
    input: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    input_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    evaluation_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    pre_exception_decision: Mapped[str] = mapped_column(String(8), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    scheduled_job_id: Mapped[str | None] = mapped_column(String(36))
    scheduled_attempt_id: Mapped[str | None] = mapped_column(String(36))
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    audit_event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), nullable=False
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class AssessmentProfile(Base):
    __tablename__ = "assessment_profiles"
    __table_args__ = (
        CheckConstraint(
            " AND ".join(
                f"length({column}) = 64 AND ({_sha256_hex_check(column)})"
                for column in ("manifest_digest",)
            ),
            name="ck_assessment_profiles_hashes",
        ),
        UniqueConstraint("organisation_id", "id", name="uq_assessment_profiles_org_id"),
        UniqueConstraint(
            "organisation_id", "manifest_digest", name="uq_assessment_profiles_manifest"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            ondelete="RESTRICT",
            name="fk_assessment_profiles_core",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    scan_profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AssessmentQualification(Base):
    __tablename__ = "assessment_qualifications"
    __table_args__ = (
        CheckConstraint(
            " AND ".join(
                f"length({column}) = 64 AND ({_sha256_hex_check(column)})"
                for column in ("envelope_digest", "token_hash")
            ),
            name="ck_assessment_qualifications_hashes",
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_assessment_qualifications_org_id"
        ),
        UniqueConstraint("token_hash", name="uq_assessment_qualifications_token"),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            ondelete="RESTRICT",
            name="fk_assessment_qualifications_profile",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "producer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            ondelete="RESTRICT",
            name="fk_assessment_qualifications_producer",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "issuer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            ondelete="RESTRICT",
            name="fk_assessment_qualifications_issuer",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    producer_id: Mapped[str] = mapped_column(String(36), nullable=False)
    issuer_id: Mapped[str] = mapped_column(String(36), nullable=False)
    envelope: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    envelope_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AssessmentQualificationEvidencePin(Base):
    __tablename__ = "assessment_qualification_evidence_pins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "assessment_qualifications.organisation_id",
                "assessment_qualifications.id",
            ],
            ondelete="RESTRICT",
            name="fk_assessment_qualification_pins_qualification",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_assessment_qualification_pins_evidence",
        ),
    )
    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    qualification_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class ExternalAssessmentJob(Base):
    __tablename__ = "external_assessment_jobs"
    __table_args__ = (
        CheckConstraint(
            " AND ".join(
                f"length({column}) = 64 AND ({_sha256_hex_check(column)})"
                for column in ("request_key", "request_digest")
            ),
            name="ck_external_assessments_hashes",
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_external_assessments_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "request_key", name="uq_external_assessments_request_key"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            ondelete="RESTRICT",
            name="fk_external_assessments_profile",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_external_assessments_scan",
        ),
        CheckConstraint(
            "status IN ('queued','leased','processing','failed','cancelled','expired') AND attempts BETWEEN 0 AND 3",
            name="ck_external_assessments_state",
        ),
        Index(
            "ix_external_assessments_claim",
            "organisation_id",
            "profile_id",
            "status",
            "created_at",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_key: Mapped[str] = mapped_column(String(64), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    repository_url: Mapped[str] = mapped_column(String(512), nullable=False)
    requested_ref: Mapped[str | None] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[str | None] = mapped_column(String(36))
    error_code: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ExternalAssessmentAttempt(Base):
    __tablename__ = "external_assessment_attempts"
    __table_args__ = (
        CheckConstraint(
            " AND ".join(
                f"length({column}) = 64 AND ({_sha256_hex_check(column)})"
                for column in ("lease_hash",)
            ),
            name="ck_external_assessment_attempts_hashes",
        ),
        UniqueConstraint(
            "organisation_id", "id", name="uq_external_assessment_attempts_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "run_id", name="uq_external_assessment_attempts_run"
        ),
        UniqueConstraint(
            "organisation_id",
            "job_id",
            "number",
            name="uq_external_assessment_attempts_number",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["external_assessment_jobs.organisation_id", "external_assessment_jobs.id"],
            ondelete="RESTRICT",
            name="fk_external_assessment_attempts_job",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "assessment_qualifications.organisation_id",
                "assessment_qualifications.id",
            ],
            ondelete="RESTRICT",
            name="fk_external_assessment_attempts_qualification",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            ondelete="RESTRICT",
            name="fk_external_assessment_attempts_run",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "fetch_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_external_assessment_attempts_fetch",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "tree_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_external_assessment_attempts_tree",
        ),
        CheckConstraint(
            "number BETWEEN 1 AND 3 AND (accepted_at IS NULL OR (execution IS NOT NULL AND closed_at IS NOT NULL AND run_id IS NOT NULL))",
            name="ck_external_assessment_attempts_state",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    job_id: Mapped[str] = mapped_column(String(36), nullable=False)
    qualification_id: Mapped[str] = mapped_column(String(36), nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    lease_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    lease_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    run_id: Mapped[str | None] = mapped_column(String(36))
    receipt_id: Mapped[str | None] = mapped_column(String(36))
    fetch_evidence_id: Mapped[str | None] = mapped_column(String(36))
    tree_evidence_id: Mapped[str | None] = mapped_column(String(36))
    source: Mapped[dict[str, object] | None] = mapped_column(JSON(none_as_null=True))
    binding: Mapped[dict[str, object] | None] = mapped_column(JSON(none_as_null=True))
    execution: Mapped[dict[str, object] | None] = mapped_column(JSON(none_as_null=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LabChallengeVersion(Base):
    """Immutable B01 challenge metadata; only withdrawal is mutable.

    The same-tenant source evidence FK is the retention pin. Source contents
    remain in immutable storage and are never copied into human browse DTOs.
    """

    __tablename__ = "lab_challenge_versions"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lab_challenges_org_id"),
        UniqueConstraint(
            "organisation_id",
            "challenge_key",
            "version",
            name="uq_lab_challenges_version",
        ),
        ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            ondelete="RESTRICT",
            name="fk_lab_challenges_org",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "source_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_lab_challenges_source",
        ),
        CheckConstraint(
            "challenge_key = 'python-http-upload-v1' AND version BETWEEN 1 AND 1000000",
            name="ck_lab_challenges_contract",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_lab_challenges_manifest_digest",
        ),
        CheckConstraint(
            "length(request_digest) = 64 AND " + _sha256_hex_check("request_digest"),
            name="ck_lab_challenges_request_digest",
        ),
        CheckConstraint(
            "length(starting_tree_digest) = 64 AND "
            + _sha256_hex_check("starting_tree_digest"),
            name="ck_lab_challenges_tree_digest",
        ),
        CheckConstraint(
            "length(registered_by_user_id) = 36 AND ((withdrawn_at IS NULL AND withdrawn_by_user_id IS NULL) OR (withdrawn_at IS NOT NULL AND withdrawn_by_user_id IS NOT NULL AND length(withdrawn_by_user_id) = 36))",
            name="ck_lab_challenges_actors",
        ),
        Index(
            "ix_lab_challenges_org_registered", "organisation_id", "registered_at", "id"
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    challenge_key: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    starting_tree_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    source_evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    registered_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    withdrawn_by_user_id: Mapped[str | None] = mapped_column(String(36))


class NexusCapture(Base):
    """Server-assembled normalized history, never a client-uploaded scene."""

    __tablename__ = "nexus_captures"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_nexus_captures_org_id"),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_nexus_captures_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            ondelete="RESTRICT",
            name="fk_nexus_captures_org",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "payload_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_nexus_captures_payload",
        ),
        CheckConstraint(
            "scene_type IN ('security_universe','runtime_constellation','blast_radius','remediation_flow','learning_convergence')",
            name="ck_nexus_captures_scene",
        ),
        CheckConstraint(
            "captured_at >= started_at AND expires_at > captured_at",
            name="ck_nexus_captures_times",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_nexus_captures_manifest",
        ),
        CheckConstraint(
            "length(scope_digest) = 64 AND " + _sha256_hex_check("scope_digest"),
            name="ck_nexus_captures_scope",
        ),
        CheckConstraint(
            "length(request_digest) = 64 AND " + _sha256_hex_check("request_digest"),
            name="ck_nexus_captures_request",
        ),
        Index(
            "ix_nexus_captures_scope_time",
            "organisation_id",
            "scene_type",
            "scope_digest",
            "captured_at",
            "id",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    scene_type: Mapped[str] = mapped_column(String(32), nullable=False)
    selector: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    scope_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    captured_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class NexusCaptureSourcePin(Base):
    __tablename__ = "nexus_capture_source_pins"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "capture_id",
            "source_kind",
            "source_id",
            name="uq_nexus_capture_pins_source",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "capture_id"],
            ["nexus_captures.organisation_id", "nexus_captures.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_capture",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "inventory_snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_inventory_snapshot",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_scan",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "risk_evaluation_id"],
            ["risk_evaluations.organisation_id", "risk_evaluations.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_risk_evaluation",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_lesson_version",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "remediation_verification_id"],
            [
                "finding_remediation_verifications.organisation_id",
                "finding_remediation_verifications.id",
            ],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_remediation_verification",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_sbom",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_evidence",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "agent_outcome_id"],
            ["agent_task_outcomes.organisation_id", "agent_task_outcomes.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_pins_agent_outcome",
        ),
        CheckConstraint(
            "(source_kind = 'inventory_snapshot' AND source_id = inventory_snapshot_id AND inventory_snapshot_id IS NOT NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'scan' AND source_id = scan_id AND scan_id IS NOT NULL AND inventory_snapshot_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'risk_evaluation' AND source_id = risk_evaluation_id AND risk_evaluation_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'lesson_version' AND source_id = lesson_version_id AND lesson_version_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'remediation_verification' AND source_id = remediation_verification_id AND remediation_verification_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'sbom' AND source_id = sbom_id AND sbom_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'evidence' AND source_id = evidence_id AND evidence_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'agent_outcome' AND source_id = agent_outcome_id AND agent_outcome_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL)",
            name="ck_nexus_capture_pins_exact_source",
        ),
        Index("ix_nexus_capture_pins_expiry", "organisation_id", "pin_until", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    capture_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_digest: Mapped[str | None] = mapped_column(String(71))
    pin_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    inventory_snapshot_id: Mapped[str | None] = mapped_column(String(36))
    scan_id: Mapped[str | None] = mapped_column(String(36))
    risk_evaluation_id: Mapped[str | None] = mapped_column(String(36))
    lesson_version_id: Mapped[str | None] = mapped_column(String(36))
    remediation_verification_id: Mapped[str | None] = mapped_column(String(36))
    sbom_id: Mapped[str | None] = mapped_column(String(36))
    evidence_id: Mapped[str | None] = mapped_column(String(36))
    agent_outcome_id: Mapped[str | None] = mapped_column(String(36))


class NexusCapturePruneEvent(Base):
    """Own pin-release/eligibility ledger; it never claims S3 bytes were deleted."""

    __tablename__ = "nexus_capture_prune_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "capture_id"],
            ["nexus_captures.organisation_id", "nexus_captures.id"],
            ondelete="RESTRICT",
            name="fk_nexus_capture_prune_capture",
        ),
        CheckConstraint(
            "kind IN ('pins_released','history_eligible')",
            name="ck_nexus_capture_prune_kind",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    capture_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)


class EstateSchedule(Base):
    __tablename__ = "estate_schedules"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_estate_schedules_org_id"),
        UniqueConstraint(
            "organisation_id", "collector_id", name="uq_estate_schedules_collector"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_schedules_collector",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "revision >= 0 AND interval_seconds BETWEEN 3600 AND 604800 AND ((enabled AND next_due_at IS NOT NULL) OR (NOT enabled AND next_due_at IS NULL))",
            name="ck_estate_schedules_state",
        ),
        Index("ix_estate_schedules_due", "enabled", "next_due_at", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    next_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class EstateJob(Base):
    __tablename__ = "estate_jobs"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_estate_jobs_org_id"),
        UniqueConstraint(
            "organisation_id",
            "schedule_id",
            "active_slot",
            name="uq_estate_jobs_pending_slot",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "schedule_id"],
            ["estate_schedules.organisation_id", "estate_schedules.id"],
            name="fk_estate_jobs_schedule",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_jobs_collector",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_estate_jobs_policy",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_estate_jobs_activation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "id", "evaluation_id"],
            [
                "estate_evaluations.organisation_id",
                "estate_evaluations.scheduled_job_id",
                "estate_evaluations.id",
            ],
            name="fk_estate_jobs_evaluation",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        CheckConstraint(
            "attempt_count BETWEEN 0 AND 3 AND schedule_revision >= 1 AND ((status IN ('queued','leased') AND active_slot IS NOT NULL AND active_slot = 1) OR (status IN ('completed','failed','cancelled') AND active_slot IS NULL))",
            name="ck_estate_jobs_slot",
        ),
        CheckConstraint(
            "(status = 'queued' AND worker_id IS NULL AND started_at IS NULL AND finished_at IS NULL AND evaluation_id IS NULL AND error_code IS NULL) OR (status = 'leased' AND worker_id IS NOT NULL AND started_at IS NOT NULL AND finished_at IS NULL AND evaluation_id IS NULL AND error_code IS NULL) OR (status = 'completed' AND worker_id IS NOT NULL AND started_at IS NOT NULL AND finished_at IS NOT NULL AND evaluation_id IS NOT NULL AND error_code IS NULL) OR (status IN ('failed','cancelled') AND finished_at IS NOT NULL AND evaluation_id IS NULL AND error_code IS NOT NULL)",
            name="ck_estate_jobs_status",
        ),
        CheckConstraint(
            "error_code IS NULL OR error_code IN ('ESTATE_JOB_RETRY_EXHAUSTED','ESTATE_JOB_INTEGRITY_ERROR','ESTATE_JOB_INPUT_UNAVAILABLE','ESTATE_JOB_CANCELLED')",
            name="ck_estate_jobs_error",
        ),
        CheckConstraint(
            "length(request_digest) = 64 AND " + _sha256_hex_check("request_digest"),
            name="ck_estate_jobs_digest",
        ),
        Index("ix_estate_jobs_pending", "status", "enqueued_at", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(36), nullable=False)
    schedule_id: Mapped[str] = mapped_column(String(36), nullable=False)
    schedule_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    scheduled_for: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    enqueued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    policy_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    activation_id: Mapped[str | None] = mapped_column(String(36))
    activation_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    request: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    active_slot: Mapped[int | None] = mapped_column(Integer)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    evaluation_id: Mapped[str | None] = mapped_column(String(36))
    worker_id: Mapped[str | None] = mapped_column(String(36))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(64))


class EstateJobAttempt(Base):
    __tablename__ = "estate_job_attempts"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_estate_attempts_org_id"),
        UniqueConstraint(
            "organisation_id", "job_id", "id", name="uq_estate_attempts_exact_job"
        ),
        UniqueConstraint(
            "organisation_id", "job_id", "number", name="uq_estate_attempts_number"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["estate_jobs.organisation_id", "estate_jobs.id"],
            name="fk_estate_attempts_job",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "number BETWEEN 1 AND 3 AND lease_until > started_at AND (closed_at IS NULL OR closed_at >= started_at) AND ((status = 'leased' AND closed_at IS NULL) OR (status IN ('completed','expired','cancelled','failed') AND closed_at IS NOT NULL))",
            name="ck_estate_attempts_state",
        ),
        CheckConstraint(
            "length(lease_hash) = 64 AND " + _sha256_hex_check("lease_hash"),
            name="ck_estate_attempts_lease_hash",
        ),
        CheckConstraint(
            "length(claim_digest) = 64 AND " + _sha256_hex_check("claim_digest"),
            name="ck_estate_attempts_claim_digest",
        ),
        Index("ix_estate_attempts_recovery", "status", "lease_until", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    job_id: Mapped[str] = mapped_column(String(36), nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    worker_id: Mapped[str] = mapped_column(String(36), nullable=False)
    lease_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    claim_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    lease_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ThreatIntelProviderConfiguration(Base):
    """Human opt-in configuration, separate from durable provider scheduling state."""

    __tablename__ = "threat_intel_provider_configurations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "updated_by_user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_intel_configuration_member",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "provider IN ('cisa-kev','first-epss')",
            name="ck_intel_configuration_provider",
        ),
        CheckConstraint(
            "revision BETWEEN 1 AND 9007199254740991",
            name="ck_intel_configuration_revision",
        ),
        Index(
            "ix_intel_configuration_due",
            "enabled",
            "updated_at",
            "organisation_id",
            "provider",
        ),
    )
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey(
            "organisations.id", name="fk_intel_configuration_org", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    provider: Mapped[str] = mapped_column(String(16), primary_key=True)
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    requested_cves: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class IntelligenceRiskCursor(Base):
    """Bounded worker progress only; it never owns or pins a Finding or score."""

    __tablename__ = "intelligence_risk_cursors"
    __table_args__ = (
        CheckConstraint(
            "after_finding_id IS NULL OR length(after_finding_id) = 36",
            name="ck_intel_risk_cursor_id",
        ),
        Index("ix_intel_risk_cursor_fairness", "last_pass_at", "organisation_id"),
    )
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey(
            "organisations.id", name="fk_intel_risk_cursor_org", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    after_finding_id: Mapped[str | None] = mapped_column(String(36))
    last_pass_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LabExecutionProfile(Base):
    __tablename__ = "lab_execution_profiles"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_lab_execution_profiles_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "manifest_digest",
            name="uq_lab_execution_profiles_manifest",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_lab_execution_profiles_digest",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class LabExecutionQualification(Base):
    __tablename__ = "lab_execution_qualifications"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_lab_execution_qualifications_org_id"
        ),
        UniqueConstraint(
            "credential_hash", name="uq_lab_execution_qualifications_credential"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            name="fk_lab_execution_qualifications_profile",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_lab_execution_qualifications_producer",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(envelope_digest) = 64 AND " + _sha256_hex_check("envelope_digest"),
            name="ck_lab_execution_qualifications_digest",
        ),
        Index(
            "ix_lab_execution_qualifications_profile",
            "organisation_id",
            "profile_id",
            "expires_at",
            "id",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    envelope: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    envelope_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    trusted_public_key: Mapped[str] = mapped_column(String(43), nullable=False)
    service_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    credential_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    imported_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LabExecutionQualificationPin(Base):
    __tablename__ = "lab_execution_qualification_pins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_pins_qualification",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_pins_evidence",
            ondelete="RESTRICT",
        ),
    )
    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    qualification_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class LabExecutionRun(Base):
    __tablename__ = "lab_execution_runs"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lab_execution_runs_org_id"),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_lab_execution_runs_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "challenge_version_id"],
            ["lab_challenge_versions.organisation_id", "lab_challenge_versions.id"],
            name="fk_lab_execution_runs_challenge",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            name="fk_lab_execution_runs_profile",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "candidate_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_runs_candidate",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('queued','leased','completed','failed','cancelled') AND attempt_count BETWEEN 0 AND 3",
            name="ck_lab_execution_runs_state",
        ),
        CheckConstraint(
            "(status IN ('queued','leased') AND finished_at IS NULL) OR (status IN ('completed','failed','cancelled') AND finished_at IS NOT NULL)",
            name="ck_lab_execution_runs_finished",
        ),
        CheckConstraint(
            "candidate_bytes BETWEEN 1 AND 262144",
            name="ck_lab_execution_runs_candidate_size",
        ),
        CheckConstraint(
            " AND ".join(
                "length(" + c + ") = 64 AND (" + _sha256_hex_check(c) + ")"
                for c in (
                    "request_digest",
                    "manifest_digest",
                    "challenge_manifest_digest",
                    "candidate_digest",
                    "candidate_sha256",
                )
            ),
            name="ck_lab_execution_runs_digests",
        ),
        Index(
            "ix_lab_execution_runs_queue",
            "organisation_id",
            "profile_id",
            "status",
            "created_at",
            "id",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    challenge_manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    candidate_evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    candidate_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    candidate_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    candidate_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(64))


class LabCandidatePlan(Base):
    """Immutable prospective supplied-candidate exercise, not model provenance."""

    __tablename__ = "lab_candidate_plans"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_lab_candidate_plans_org_id"),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_lab_candidate_plans_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_org",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "challenge_version_id"],
            ["lab_challenge_versions.organisation_id", "lab_challenge_versions.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_challenge",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_profile",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "created_by_user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_creator",
        ),
        *(
            CheckConstraint(
                "length(" + field + ") = 64 AND " + _sha256_hex_check(field),
                name="ck_lab_candidate_plans_" + suffix,
            )
            for field, suffix in (
                ("request_digest", "request"),
                ("manifest_digest", "manifest"),
            )
        ),
        Index("ix_lab_candidate_plans_history", "organisation_id", "created_at", "id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    manifest: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class LabCandidatePlanSlot(Base):
    """Immutable request reservation; run state is resolved from the real run."""

    __tablename__ = "lab_candidate_plan_slots"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "plan_id"],
            ["lab_candidate_plans.organisation_id", "lab_candidate_plans.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plan_slots_plan",
        ),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_lab_candidate_plan_slots_request"
        ),
        UniqueConstraint(
            "organisation_id",
            "plan_id",
            "ordinal",
            name="uq_lab_candidate_plan_slots_ordinal",
        ),
        UniqueConstraint(
            "organisation_id",
            "plan_id",
            "variant_key",
            "replication",
            name="uq_lab_candidate_plan_slots_replication",
        ),
        CheckConstraint(
            "ordinal BETWEEN 1 AND 4 AND replication BETWEEN 1 AND 2 AND variant_key IN ('baseline','variant')",
            name="ck_lab_candidate_plan_slots_assignment",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    plan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    variant_key: Mapped[str] = mapped_column(String(16), nullable=False)
    replication: Mapped[int] = mapped_column(Integer, nullable=False)


class LabExecutionAttempt(Base):
    __tablename__ = "lab_execution_attempts"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_lab_execution_attempts_org_id"
        ),
        UniqueConstraint(
            "organisation_id",
            "run_id",
            "id",
            name="uq_lab_execution_attempts_exact_run",
        ),
        UniqueConstraint(
            "organisation_id",
            "run_id",
            "number",
            name="uq_lab_execution_attempts_number",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["lab_execution_runs.organisation_id", "lab_execution_runs.id"],
            name="fk_lab_execution_attempts_run",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_attempts_qualification",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "number BETWEEN 1 AND 3 AND lease_until > started_at AND run_expires_at > started_at AND ((status = 'leased' AND closed_at IS NULL) OR (status IN ('accepted','expired','failed','cancelled') AND closed_at IS NOT NULL))",
            name="ck_lab_execution_attempts_state",
        ),
        CheckConstraint(
            "length(lease_hash) = 64 AND ("
            + _sha256_hex_check("lease_hash")
            + ") AND length(claim_digest) = 64 AND ("
            + _sha256_hex_check("claim_digest")
            + ")",
            name="ck_lab_execution_attempts_digests",
        ),
        Index(
            "ix_lab_execution_attempts_expiry",
            "organisation_id",
            "qualification_id",
            "status",
            "lease_until",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    run_id: Mapped[str] = mapped_column(String(36), nullable=False)
    qualification_id: Mapped[str] = mapped_column(String(36), nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    nonce: Mapped[str] = mapped_column(String(36), nullable=False)
    lease_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    claim_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    lease_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    run_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LabExecutionResult(Base):
    __tablename__ = "lab_execution_results"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_lab_execution_results_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "run_id", name="uq_lab_execution_results_run"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "run_id", "attempt_id"],
            [
                "lab_execution_attempts.organisation_id",
                "lab_execution_attempts.run_id",
                "lab_execution_attempts.id",
            ],
            name="fk_lab_execution_results_attempt",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_results_evidence",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_results_qualification",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            " AND ".join(
                "length(" + c + ") = 64 AND (" + _sha256_hex_check(c) + ")"
                for c in ("receipt_digest", "result_digest")
            ),
            name="ck_lab_execution_results_digests",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    run_id: Mapped[str] = mapped_column(String(36), nullable=False)
    attempt_id: Mapped[str] = mapped_column(String(36), nullable=False)
    qualification_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    receipt: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    receipt_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    scores: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    result_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class SecurityPassportEvidenceSnapshot(Base):
    """Additive issuance-time blob verification; never rewrites Passport v1."""

    __tablename__ = "security_passport_evidence_snapshots"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_passport_snapshots_org_id"),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_passport_snapshots_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "passport_id", "passport_manifest_digest"],
            [
                "security_passports.organisation_id",
                "security_passports.id",
                "security_passports.manifest_digest",
            ],
            name="fk_passport_snapshots_exact_passport",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "provenance_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            name="fk_passport_snapshots_provenance",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND ("
            + _sha256_hex_check("manifest_digest")
            + ") AND length(passport_manifest_digest) = 64 AND ("
            + _sha256_hex_check("passport_manifest_digest")
            + ")",
            name="ck_passport_snapshots_digests",
        ),
        CheckConstraint(
            "(provenance_id IS NULL AND provenance_metadata_digest IS NULL) OR (provenance_id IS NOT NULL AND provenance_metadata_digest IS NOT NULL AND length(provenance_metadata_digest) = 64 AND ("
            + _sha256_hex_check("provenance_metadata_digest")
            + "))",
            name="ck_passport_snapshots_provenance",
        ),
        Index(
            "ix_passport_snapshots_history",
            "organisation_id",
            "passport_id",
            "created_at",
            "id",
        ),
        Index("ix_passport_snapshots_daily", "organisation_id", "created_at"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    passport_id: Mapped[str] = mapped_column(String(36), nullable=False)
    passport_manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    provenance_id: Mapped[str | None] = mapped_column(String(36))
    provenance_metadata_digest: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)


class SecurityPassportSnapshotEvidencePin(Base):
    __tablename__ = "security_passport_snapshot_evidence_pins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "security_passport_evidence_snapshots.organisation_id",
                "security_passport_evidence_snapshots.id",
            ],
            name="fk_passport_snapshot_pins_snapshot",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_passport_snapshot_pins_evidence",
            ondelete="RESTRICT",
        ),
    )
    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class ArtifactEvidenceRecord(Base):
    """Authenticated immutable claims, never independent test-execution proof."""

    __tablename__ = "artifact_evidence_records"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_artifact_evidence_org_id"),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_artifact_evidence_request"
        ),
        UniqueConstraint(
            "organisation_id",
            "id",
            "metadata_digest",
            name="uq_artifact_evidence_exact",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_artifact_evidence_object",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "provenance_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            ondelete="RESTRICT",
            name="fk_artifact_evidence_provenance",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id", "repository_revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            ondelete="RESTRICT",
            name="fk_artifact_evidence_revision",
        ),
        CheckConstraint(
            "created_by_actor_type IN ('user', 'service')",
            name="ck_artifact_evidence_actor",
        ),
        CheckConstraint(
            "length(artifact_digest) = 71 AND artifact_digest LIKE 'sha256:%'",
            name="ck_artifact_evidence_artifact",
        ),
        CheckConstraint(
            "length(statement_digest) = 64 AND "
            + _sha256_hex_check("statement_digest"),
            name="ck_artifact_evidence_statement",
        ),
        CheckConstraint(
            "length(metadata_digest) = 64 AND " + _sha256_hex_check("metadata_digest"),
            name="ck_artifact_evidence_metadata",
        ),
        Index(
            "ix_artifact_evidence_artifact",
            "organisation_id",
            "artifact_digest",
            "created_at",
            "id",
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provenance_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repository_revision_id: Mapped[str] = mapped_column(String(36), nullable=False)
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    statement_json: Mapped[str] = mapped_column(Text, nullable=False)
    statement_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by_actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class SecurityPassportSupplement(Base):
    __tablename__ = "security_passport_supplements"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "id", name="uq_passport_supplements_org_id"
        ),
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_passport_supplements_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "passport_id", "passport_manifest_digest"],
            [
                "security_passports.organisation_id",
                "security_passports.id",
                "security_passports.manifest_digest",
            ],
            ondelete="RESTRICT",
            name="fk_passport_supplements_parent",
        ),
        ForeignKeyConstraint(
            [
                "organisation_id",
                "artifact_evidence_id",
                "artifact_evidence_metadata_digest",
            ],
            [
                "artifact_evidence_records.organisation_id",
                "artifact_evidence_records.id",
                "artifact_evidence_records.metadata_digest",
            ],
            ondelete="RESTRICT",
            name="fk_passport_supplements_record",
        ),
        CheckConstraint(
            "length(manifest_digest) = 64 AND " + _sha256_hex_check("manifest_digest"),
            name="ck_passport_supplements_manifest",
        ),
        Index(
            "ix_passport_supplements_history",
            "organisation_id",
            "passport_id",
            "created_at",
            "id",
        ),
        Index("ix_passport_supplements_daily", "organisation_id", "created_at"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    passport_id: Mapped[str] = mapped_column(String(36), nullable=False)
    passport_manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    artifact_evidence_metadata_digest: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    artifact_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class SecurityPassportSupplementEvidencePin(Base):
    __tablename__ = "security_passport_supplement_evidence_pins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organisation_id", "supplement_id"],
            [
                "security_passport_supplements.organisation_id",
                "security_passport_supplements.id",
            ],
            ondelete="RESTRICT",
            name="fk_passport_supplement_pin_parent",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_passport_supplement_pin_object",
        ),
    )
    organisation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    supplement_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True)


class EvidenceDisposal(Base):
    """Durable intent and historical metadata for retiring unreferenced reports."""

    __tablename__ = "evidence_disposals"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_evidence_disposals_request"
        ),
        CheckConstraint(
            "status IN ('pending', 'deleted', 'already_missing', 'protected', 'cancelled')",
            name="ck_evidence_disposals_status",
        ),
        CheckConstraint(
            "(status = 'pending' AND completed_at IS NULL AND completed_by_user_id IS NULL) OR (status <> 'pending' AND completed_at IS NOT NULL AND completed_by_user_id IS NOT NULL)",
            name="ck_evidence_disposals_completion",
        ),
        CheckConstraint(
            "size_bytes >= 0 AND size_bytes <= 104857600",
            name="ck_evidence_disposals_size",
        ),
        CheckConstraint(
            "length(sha256) = 64 AND " + _sha256_hex_check("sha256"),
            name="ck_evidence_disposals_sha256",
        ),
        CheckConstraint(
            "length(metadata_digest) = 64 AND " + _sha256_hex_check("metadata_digest"),
            name="ck_evidence_disposals_metadata",
        ),
        CheckConstraint(
            "policy_version = 'orphan-raw-report-v1'",
            name="ck_evidence_disposals_policy",
        ),
        CheckConstraint(
            "(apply_started_at IS NULL AND started_by_user_id IS NULL) OR (apply_started_at IS NOT NULL AND started_by_user_id IS NOT NULL)",
            name="ck_evidence_disposals_started",
        ),
        CheckConstraint(
            "status NOT IN ('deleted', 'already_missing') OR apply_started_at IS NOT NULL",
            name="ck_evidence_disposals_retired",
        ),
        CheckConstraint(
            "status NOT IN ('protected', 'cancelled') OR apply_started_at IS NULL",
            name="ck_evidence_disposals_unstarted",
        ),
        Index("ix_evidence_disposals_pending", "organisation_id", "sha256", "status"),
        Index("ix_evidence_disposals_evidence", "organisation_id", "evidence_id"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_by_user_id: Mapped[str | None] = mapped_column(String(36))
    apply_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_by_user_id: Mapped[str | None] = mapped_column(String(36))


class EvidenceBlobRetirement(Base):
    """Raw-byte retirement which preserves the referenced evidence identity."""

    __tablename__ = "evidence_blob_retirements"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_blob_retirement_request"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_blob_retirement_evidence",
        ),
        CheckConstraint(
            "policy_version = 'referenced-raw-report-v1'",
            name="ck_blob_retirement_policy",
        ),
        CheckConstraint(
            "status IN ('prepared','started','deleted','already_missing','cancelled')",
            name="ck_blob_retirement_status",
        ),
        CheckConstraint(
            "size_bytes BETWEEN 1 AND 104857600", name="ck_blob_retirement_size"
        ),
        CheckConstraint(
            "(status IN ('prepared','started') AND completed_at IS NULL AND completed_by_user_id IS NULL) OR (status IN ('deleted','already_missing','cancelled') AND completed_at IS NOT NULL AND completed_by_user_id IS NOT NULL)",
            name="ck_blob_retirement_completion",
        ),
        CheckConstraint(
            "(status IN ('prepared','cancelled') AND started_at IS NULL AND started_by_user_id IS NULL) OR (status IN ('started','deleted','already_missing') AND started_at IS NOT NULL AND started_by_user_id IS NOT NULL)",
            name="ck_blob_retirement_started",
        ),
        *(
            CheckConstraint(
                "length(" + field + ") = 64 AND " + _sha256_hex_check(field),
                name="ck_blob_retirement_" + field,
            )
            for field in ("sha256", "metadata_digest")
        ),
        Index(
            "uq_blob_retirement_active_evidence",
            "organisation_id",
            "evidence_id",
            unique=True,
            postgresql_where=text("status <> 'cancelled'"),
            sqlite_where=text("status <> 'cancelled'"),
        ),
        Index(
            "uq_blob_retirement_active_digest",
            "organisation_id",
            "sha256",
            unique=True,
            postgresql_where=text("status <> 'cancelled'"),
            sqlite_where=text("status <> 'cancelled'"),
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    prepared_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    prepared_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )


class RuntimeInventoryRetirement(Base):
    __tablename__ = "runtime_inventory_retirements"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "request_id", name="uq_inventory_retirement_request"
        ),
        UniqueConstraint(
            "organisation_id", "snapshot_id", name="uq_inventory_retirement_snapshot"
        ),
        ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            ondelete="RESTRICT",
            name="fk_inventory_retirement_snapshot",
        ),
        CheckConstraint(
            "policy_version IN ('incomplete-inventory-v1', 'complete-inventory-v1')",
            name="ck_inventory_retirement_policy",
        ),
        CheckConstraint(
            "retired_bytes > 0 AND retired_bytes <= 1048576",
            name="ck_inventory_retirement_bytes",
        ),
        *(
            CheckConstraint(
                "length(" + field + ") = 64 AND " + _sha256_hex_check(field),
                name="ck_inventory_retirement_" + suffix,
            )
            for field, suffix in (
                ("source_manifest_digest", "manifest"),
                ("source_metadata_digest", "metadata"),
                ("projection_digest", "projection"),
            )
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    source_metadata_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    projection_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    retired_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    retired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    retired_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )


NOTIFICATION_KINDS = (
    "work_overdue",
    "work_assigned",
    "exception_review",
    "exception_expiring",
    "exception_expired",
    "scan_failed",
    "status_delivery_failed",
    "assessment_failed",
    "test",
)
NOTIFICATION_STATUSES = ("queued", "delivered", "failed")


class NotificationOutbox(Base):
    """Idempotent outbound notification; one row per organisation and dedupe key.

    Title and body are short plain text built from identifiers and fixed
    labels only; the channel URL and token never reach this table.
    """

    __tablename__ = "notification_outbox"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "dedupe_key", name="uq_notification_outbox_dedupe"
        ),
        CheckConstraint(
            _sql_in("kind", NOTIFICATION_KINDS), name="ck_notification_outbox_kind"
        ),
        CheckConstraint(
            _sql_in("status", NOTIFICATION_STATUSES),
            name="ck_notification_outbox_status",
        ),
        CheckConstraint(
            "attempts >= 0 AND length(dedupe_key) BETWEEN 1 AND 160 "
            "AND length(title) BETWEEN 1 AND 120 AND length(body) BETWEEN 1 AND 500 "
            "AND (target_path IS NULL OR length(target_path) BETWEEN 1 AND 200)",
            name="ck_notification_outbox_values",
        ),
        Index("ix_notification_outbox_due", "status", "next_attempt_at"),
        Index("ix_notification_outbox_recent", "organisation_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(160), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    body: Mapped[str] = mapped_column(String(500), nullable=False)
    target_path: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_status_code: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


WATCH_PROVIDERS = ("github", "gitea")
WATCH_DECISIONS = (
    "enqueued",
    "manual",
    "unchanged",
    "running",
    "profile_unavailable",
    "provider_not_allowed",
    "queue_full",
)


def _git_sha_check(column: str) -> str:
    return (
        f"{column} IS NULL OR (length({column}) = 40 AND ({_sha256_hex_check(column)}))"
    )


class RepositoryWatch(Base):
    """Scheduled external assessment of one repository branch (W01).

    A watch only decides *when* to queue an ordinary external assessment; the
    qualified executor still resolves, fetches and scans the source. Resolved
    SHAs here are provider-asserted bookkeeping for the skip-unchanged rule,
    never revision authority for the linked inventory repository.
    """

    __tablename__ = "repository_watches"
    __table_args__ = (
        UniqueConstraint("organisation_id", "id", name="uq_repository_watches_org_id"),
        UniqueConstraint(
            "organisation_id",
            "repository_url",
            "branch",
            name="uq_repository_watches_target",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_repository_watches_project",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_watches_repository",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            name="fk_repository_watches_profile",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organisation_id", "last_assessment_id"],
            ["external_assessment_jobs.organisation_id", "external_assessment_jobs.id"],
            name="fk_repository_watches_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            _sql_in("provider", WATCH_PROVIDERS), name="ck_repository_watches_provider"
        ),
        CheckConstraint(
            "interval_seconds BETWEEN 21600 AND 604800 AND revision >= 1 "
            "AND ((enabled AND next_due_at IS NOT NULL) "
            "OR (NOT enabled AND next_due_at IS NULL)) "
            "AND length(repository_url) BETWEEN 1 AND 512 "
            "AND length(branch) BETWEEN 1 AND 200",
            name="ck_repository_watches_state",
        ),
        CheckConstraint(
            "last_decision IS NULL OR " + _sql_in("last_decision", WATCH_DECISIONS),
            name="ck_repository_watches_decision",
        ),
        CheckConstraint(
            f"({_git_sha_check('last_resolved_sha')}) "
            f"AND ({_git_sha_check('last_completed_sha')}) "
            "AND ((last_completed_sha IS NULL) = (last_completed_at IS NULL))",
            name="ck_repository_watches_shas",
        ),
        Index("ix_repository_watches_due", "enabled", "next_due_at", "id"),
        Index("ix_repository_watches_project", "organisation_id", "project_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organisation_id: Mapped[str] = mapped_column(
        ForeignKey("organisations.id", ondelete="RESTRICT"), nullable=False
    )
    project_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repository_id: Mapped[str] = mapped_column(String(36), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    repository_url: Mapped[str] = mapped_column(String(512), nullable=False)
    branch: Mapped[str] = mapped_column(String(200), nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    next_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_decision: Mapped[str | None] = mapped_column(String(32))
    last_resolved_sha: Mapped[str | None] = mapped_column(String(40))
    last_assessment_id: Mapped[str | None] = mapped_column(String(36))
    last_completed_sha: Mapped[str | None] = mapped_column(String(40))
    last_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
