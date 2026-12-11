"""Retain original scan identity and server-owned projected evidence metadata.

Revision ID: 20261001_0005
Revises: 20261001_0004
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "20261001_0005"
down_revision = "20261001_0004"
branch_labels = None
depends_on = None

_TRANSFORM_VERSION = "trivy-secret-projection-v1"
_MAX_SCAN_REPORT_BYTES = 104_857_600


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _legacy_scan_backfill_rows(connection: sa.Connection) -> list[dict[str, Any]]:
    rows = connection.execute(
        sa.text(
            "SELECT s.id, s.organisation_id, s.evidence_id, s.report_digest, "
            "e.sha256 AS evidence_sha256, e.size_bytes AS evidence_size_bytes "
            "FROM scans AS s LEFT JOIN evidence_objects AS e "
            "ON e.organisation_id = s.organisation_id AND e.id = s.evidence_id"
        )
    ).mappings()
    backfill: list[dict[str, Any]] = []
    sizes_by_scan: dict[str, int] = {}
    for row in rows:
        evidence_digest = row["evidence_sha256"]
        evidence_size = row["evidence_size_bytes"]
        if (
            not isinstance(evidence_digest, str)
            or not isinstance(evidence_size, int)
            or isinstance(evidence_size, bool)
            or not 1 <= evidence_size <= _MAX_SCAN_REPORT_BYTES
            or row["report_digest"] != f"sha256:{evidence_digest}"
        ):
            raise RuntimeError(
                "secret projection migration backfill integrity check failed"
            )
        scan_id = row["id"]
        if not isinstance(scan_id, str):
            raise RuntimeError(
                "secret projection migration backfill integrity check failed"
            )
        sizes_by_scan[scan_id] = evidence_size
        backfill.append(
            {
                "scan_id": scan_id,
                "report_digest": f"sha256:{evidence_digest}",
                "report_size_bytes": evidence_size,
                "retained_report_digest": f"sha256:{evidence_digest}",
                "retained_report_size_bytes": evidence_size,
            }
        )

    audits = connection.execute(
        sa.text(
            "SELECT target_id, payload FROM audit_events "
            "WHERE action = 'scan.accepted' AND target_type = 'scan'"
        )
    ).mappings()
    for audit in audits:
        scan_id = audit["target_id"]
        if scan_id not in sizes_by_scan:
            continue
        payload = audit["payload"]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "secret projection migration backfill integrity check failed"
                ) from exc
        if not isinstance(payload, Mapping):
            raise RuntimeError(
                "secret projection migration backfill integrity check failed"
            )
        if "report_size_bytes" in payload:
            audit_size = payload["report_size_bytes"]
            if (
                not isinstance(audit_size, int)
                or isinstance(audit_size, bool)
                or audit_size != sizes_by_scan[scan_id]
            ):
                raise RuntimeError(
                    "secret projection migration backfill integrity check failed"
                )
    return backfill


def _add_postgresql_constraints() -> None:
    op.create_check_constraint(
        "ck_scans_report_size_bounds",
        "scans",
        f"report_size_bytes BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES}",
    )
    op.create_check_constraint(
        "ck_scans_retained_report_digest_format",
        "scans",
        "length(retained_report_digest) = 71 AND "
        "substr(retained_report_digest, 1, 7) = 'sha256:' AND "
        "retained_report_digest = lower(retained_report_digest) AND "
        f"({_sha256_hex_check('substr(retained_report_digest, 8)')})",
    )
    op.create_check_constraint(
        "ck_scans_retained_report_size_bounds",
        "scans",
        f"retained_report_size_bytes BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES}",
    )
    op.create_check_constraint(
        "ck_scans_evidence_transform_version",
        "scans",
        "evidence_transform_version IS NULL OR "
        f"evidence_transform_version = '{_TRANSFORM_VERSION}'",
    )
    op.create_check_constraint(
        "ck_scans_projection_metadata_pair",
        "scans",
        "(evidence_transform_version IS NULL AND secret_manifest IS NULL AND "
        "report_digest = retained_report_digest AND "
        "report_size_bytes = retained_report_size_bytes) OR "
        f"(evidence_transform_version IS NOT NULL AND "
        f"evidence_transform_version = '{_TRANSFORM_VERSION}' AND "
        "secret_manifest IS NOT NULL AND json_typeof(secret_manifest) = 'object')",
    )
    op.create_check_constraint(
        "ck_observations_secret_key_id",
        "observations",
        "(finding_type = 'secret' AND secret_key_id IS NOT NULL AND "
        "length(secret_key_id) BETWEEN 1 AND 128) OR "
        "(finding_type != 'secret' AND secret_key_id IS NULL)",
    )


def _add_sqlite_projection_triggers() -> None:
    invalid = (
        "NEW.report_size_bytes IS NULL OR "
        f"NEW.report_size_bytes NOT BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES} OR "
        "NEW.retained_report_size_bytes IS NULL OR "
        f"NEW.retained_report_size_bytes NOT BETWEEN 1 AND {_MAX_SCAN_REPORT_BYTES} OR "
        "NEW.retained_report_digest IS NULL OR "
        "length(NEW.retained_report_digest) != 71 OR "
        "substr(NEW.retained_report_digest, 1, 7) != 'sha256:' OR "
        "NEW.retained_report_digest != lower(NEW.retained_report_digest) OR "
        f"NOT ({_sha256_hex_check('substr(NEW.retained_report_digest, 8)')}) OR "
        "(NEW.evidence_transform_version IS NOT NULL AND "
        f"NEW.evidence_transform_version != '{_TRANSFORM_VERSION}') OR "
        "(NEW.evidence_transform_version IS NULL AND "
        "(NEW.secret_manifest IS NOT NULL OR "
        "NEW.report_digest != NEW.retained_report_digest OR "
        "NEW.report_size_bytes != NEW.retained_report_size_bytes)) OR "
        "(NEW.evidence_transform_version IS NOT NULL AND "
        "(NEW.secret_manifest IS NULL OR NOT json_valid(NEW.secret_manifest) OR "
        "json_type(NEW.secret_manifest) != 'object'))"
    )
    message = "scan projection metadata integrity constraint"
    for operation in ("INSERT", "UPDATE"):
        suffix = operation.lower()
        op.execute(
            sa.text(
                f"CREATE TRIGGER trg_scans_projection_{suffix} "
                f"BEFORE {operation} ON scans FOR EACH ROW WHEN ({invalid}) "
                f"BEGIN SELECT RAISE(ABORT, '{message}'); END"
            )
        )
    invalid_observation = (
        "(NEW.finding_type = 'secret' AND "
        "(NEW.secret_key_id IS NULL OR length(NEW.secret_key_id) NOT BETWEEN 1 AND 128)) "
        "OR (NEW.finding_type != 'secret' AND NEW.secret_key_id IS NOT NULL)"
    )
    for operation in ("INSERT", "UPDATE"):
        suffix = operation.lower()
        op.execute(
            sa.text(
                f"CREATE TRIGGER trg_observations_secret_key_{suffix} "
                f"BEFORE {operation} ON observations FOR EACH ROW "
                f"WHEN ({invalid_observation}) "
                "BEGIN SELECT RAISE(ABORT, "
                "'observation secret key metadata integrity constraint'); END"
            )
        )


def upgrade() -> None:
    connection = op.get_bind()
    # Validate all old rows before any schema mutation. Evidence is the source
    # of truth for both original and retained metadata in the unchanged 4A era.
    backfill = _legacy_scan_backfill_rows(connection)

    op.add_column("scans", sa.Column("report_size_bytes", sa.Integer()))
    op.add_column("scans", sa.Column("retained_report_digest", sa.String(length=71)))
    op.add_column("scans", sa.Column("retained_report_size_bytes", sa.Integer()))
    op.add_column(
        "scans", sa.Column("evidence_transform_version", sa.String(length=80))
    )
    op.add_column("scans", sa.Column("secret_manifest", sa.JSON()))
    op.add_column("observations", sa.Column("secret_key_id", sa.String(length=128)))

    for row in backfill:
        connection.execute(
            sa.text(
                "UPDATE scans SET report_size_bytes=:report_size_bytes, "
                "retained_report_digest=:retained_report_digest, "
                "retained_report_size_bytes=:retained_report_size_bytes "
                "WHERE id=:scan_id"
            ),
            row,
        )

    if connection.dialect.name == "postgresql":
        for column in (
            "report_size_bytes",
            "retained_report_digest",
            "retained_report_size_bytes",
        ):
            op.alter_column("scans", column, nullable=False)
        _add_postgresql_constraints()
    elif connection.dialect.name == "sqlite":
        _add_sqlite_projection_triggers()
    else:
        raise RuntimeError(
            "secret projection migration supports PostgreSQL and SQLite only"
        )


def downgrade() -> None:
    connection = op.get_bind()
    transformed_count: int = int(
        connection.execute(
            sa.text(
                "SELECT count(*) FROM scans WHERE evidence_transform_version IS NOT NULL"
            )
        ).scalar_one()
    )
    if transformed_count:
        raise RuntimeError(
            "cannot downgrade secret projection while transformed scans exist"
        )
    secret_observation_count: int = int(
        connection.execute(
            sa.text("SELECT count(*) FROM observations WHERE secret_key_id IS NOT NULL")
        ).scalar_one()
    )
    if secret_observation_count:
        raise RuntimeError(
            "cannot downgrade secret projection while keyed secret observations exist"
        )

    if connection.dialect.name == "postgresql":
        for constraint in (
            "ck_scans_projection_metadata_pair",
            "ck_scans_evidence_transform_version",
            "ck_scans_retained_report_size_bounds",
            "ck_scans_retained_report_digest_format",
            "ck_scans_report_size_bounds",
        ):
            op.drop_constraint(constraint, "scans", type_="check")
        op.drop_constraint(
            "ck_observations_secret_key_id", "observations", type_="check"
        )
    elif connection.dialect.name == "sqlite":
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_scans_projection_insert"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_scans_projection_update"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_observations_secret_key_insert"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_observations_secret_key_update"))

    op.drop_column("observations", "secret_key_id")

    for column in (
        "secret_manifest",
        "evidence_transform_version",
        "retained_report_size_bytes",
        "retained_report_digest",
        "report_size_bytes",
    ):
        op.drop_column("scans", column)
