"""Read-only, bounded retention planning; this module grants no delete authority.

The initial lane covers only unreferenced raw scan reports. A mapped foreign key
of any kind protects an object, even when it is not one of today's named pins.
This does not implement retention of referenced reports or Collector history.
An execution lane must separately fence uploads/references and recheck the live
database schema and object identity before making any storage change.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TextIO, cast
from uuid import UUID

from sqlalchemy import Table, and_, exists, select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence import MAX_EVIDENCE_BYTES
from repocheck_api.models import EvidenceObject, Organisation
from repocheck_api.settings import Settings

RAW_REPORT_RETENTION = timedelta(days=90)
MAX_PAGE_SIZE = 1000
_SHA256 = re.compile(r"[0-9a-f]{64}")


class RetentionPreviewError(RuntimeError):
    """Safe fixed code; never contains storage paths or driver messages."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class RetentionCandidate:
    evidence_id: str
    sha256: str
    size_bytes: int
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RetentionPreview:
    organisation_id: str
    assessed_at: datetime
    checked_count: int
    protected_count: int
    invalid_count: int
    not_expired_count: int
    candidates: tuple[RetentionCandidate, ...]
    truncated: bool
    next_after_id: str | None

    def to_payload(self) -> dict[str, object]:
        """Export bounded identities only, without keys or source metadata."""
        return {
            "schemaVersion": "evidence-retention-preview-v1",
            "readOnly": True,
            "physicalBytesDeleted": False,
            "scope": "unreferenced_raw_scan_reports",
            "referenceGuard": "all_mapped_foreign_keys",
            "organisationId": self.organisation_id,
            "assessedAt": _timestamp(self.assessed_at),
            "checkedCount": self.checked_count,
            "protectedCount": self.protected_count,
            "invalidCount": self.invalid_count,
            "notExpiredCount": self.not_expired_count,
            "candidateCount": len(self.candidates),
            "candidates": [
                {
                    "evidenceId": row.evidence_id,
                    "digest": "sha256:" + row.sha256,
                    "sizeBytes": row.size_bytes,
                    "expiresAt": _timestamp(row.expires_at),
                }
                for row in self.candidates
            ],
            "truncated": self.truncated,
            "nextAfterId": self.next_after_id,
        }


def _canonical_uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("a canonical UUID is required")
    try:
        canonical = str(UUID(value))
    except ValueError:
        raise ValueError("a canonical UUID is required") from None
    if canonical != value:
        raise ValueError("a canonical UUID is required")
    return canonical


def _utc(value: object) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError("a database timestamp is required")
    # SQLite drops timezone information; the persisted domain clock is UTC.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _reference_guards() -> list[ColumnElement[bool]]:
    evidence = cast(Table, EvidenceObject.__table__)
    guards: list[ColumnElement[bool]] = []
    try:
        for table in sorted(
            evidence.metadata.tables.values(), key=lambda t: t.fullname
        ):
            for constraint in sorted(
                table.foreign_key_constraints,
                key=lambda item: tuple(
                    sorted(element.parent.name for element in item.elements)
                ),
            ):
                elements = list(constraint.elements)
                targets = [element.column.table for element in elements]
                if not any(target is evidence for target in targets):
                    # A different mapped table with the same name is ambiguous.
                    if any(target.name == evidence.name for target in targets):
                        raise RetentionPreviewError(
                            "EVIDENCE_RETENTION_SCHEMA_UNAVAILABLE"
                        )
                    continue
                if not elements or any(target is not evidence for target in targets):
                    raise RetentionPreviewError("EVIDENCE_RETENTION_SCHEMA_UNAVAILABLE")
                child = table.alias(f"retention_ref_{len(guards)}")
                bindings = [
                    child.c[element.parent.name] == evidence.c[element.column.name]
                    for element in elements
                ]
                guards.append(
                    exists(select(1).select_from(child).where(and_(*bindings)))
                )
    except RetentionPreviewError:
        raise
    except SQLAlchemyError, KeyError, ValueError, TypeError, AttributeError:
        raise RetentionPreviewError("EVIDENCE_RETENTION_SCHEMA_UNAVAILABLE") from None
    return guards


def preview_retention(
    session: Session,
    *,
    organisation_id: str,
    at: datetime | None = None,
    limit: int = 100,
    after_id: str | None = None,
) -> RetentionPreview:
    """Inspect one stable ID page, including protected and not-yet-due records.

    Counts describe only this page. Keep ``at`` fixed when following its cursor.
    An explicit retention date can extend, but never shorten, the 90-day floor.
    No object is read, written or deleted and no database metadata is modified.
    """
    organisation_id = _canonical_uuid(organisation_id)
    if after_id is not None:
        after_id = _canonical_uuid(after_id)
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_PAGE_SIZE
    ):
        raise ValueError("limit must be between 1 and 1000")
    assessed_at = datetime.now(UTC) if at is None else _utc(at)
    guards = _reference_guards()
    try:
        with session.no_autoflush:
            if (
                session.scalar(
                    select(Organisation.id).where(Organisation.id == organisation_id)
                )
                is None
            ):
                raise RetentionPreviewError("ORGANISATION_NOT_FOUND")
            statement = select(
                EvidenceObject.id,
                EvidenceObject.organisation_id,
                EvidenceObject.created_at,
                EvidenceObject.retention_until,
                EvidenceObject.immutable,
                EvidenceObject.sha256,
                EvidenceObject.size_bytes,
                EvidenceObject.object_key,
                *(guard.label(f"referenced_{i}") for i, guard in enumerate(guards)),
            ).where(
                EvidenceObject.organisation_id == organisation_id,
                EvidenceObject.evidence_class == "raw_scan_report",
            )
            if after_id is not None:
                statement = statement.where(EvidenceObject.id > after_id)
            rows = session.execute(
                statement.order_by(EvidenceObject.id).limit(limit + 1)
            ).all()
    except RetentionPreviewError:
        raise
    except SQLAlchemyError, ValueError, TypeError, OverflowError:
        raise RetentionPreviewError("EVIDENCE_RETENTION_PREVIEW_UNAVAILABLE") from None

    candidates: list[RetentionCandidate] = []
    protected = invalid = not_expired = 0
    for row in rows[:limit]:
        try:
            evidence_id = _canonical_uuid(row.id)
            created_at = _utc(row.created_at)
            expires_at = created_at + RAW_REPORT_RETENTION
            if row.retention_until is not None:
                expires_at = max(expires_at, _utc(row.retention_until))
            if (
                row.organisation_id != organisation_id
                or row.immutable is not True
                or not isinstance(row.sha256, str)
                or _SHA256.fullmatch(row.sha256) is None
                or type(row.size_bytes) is not int
                or not 0 <= row.size_bytes <= MAX_EVIDENCE_BYTES
                or row.object_key != f"{organisation_id}/{row.sha256[:2]}/{row.sha256}"
            ):
                raise ValueError
        except ValueError, TypeError, OverflowError:
            invalid += 1
            continue
        if expires_at > assessed_at:
            not_expired += 1
        elif any(row[8:]):
            protected += 1
        else:
            candidates.append(
                RetentionCandidate(evidence_id, row.sha256, row.size_bytes, expires_at)
            )

    truncated = len(rows) > limit
    # A malformed final ID cannot be used as an unvalidated continuation token.
    next_after_id = None
    if truncated:
        try:
            next_after_id = _canonical_uuid(rows[limit - 1].id)
        except ValueError:
            raise RetentionPreviewError(
                "EVIDENCE_RETENTION_PREVIEW_UNAVAILABLE"
            ) from None
    return RetentionPreview(
        organisation_id,
        assessed_at,
        min(len(rows), limit),
        protected,
        invalid,
        not_expired,
        tuple(candidates),
        truncated,
        next_after_id,
    )


def _emit(payload: dict[str, object], stream: TextIO | None = None) -> None:
    print(
        json.dumps(payload, sort_keys=True, separators=(",", ":")),
        file=stream or sys.stdout,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only preview of orphan raw-report retention"
    )
    parser.add_argument("--organisation-id", required=True, type=_canonical_uuid)
    parser.add_argument("--limit", default=100, type=int)
    parser.add_argument("--after-id", type=_canonical_uuid)
    arguments = parser.parse_args(argv)
    engine: Engine | None = None
    try:
        if not 1 <= arguments.limit <= MAX_PAGE_SIZE:
            raise RetentionPreviewError("EVIDENCE_RETENTION_INVALID_LIMIT")
        settings = Settings.from_env()
        if settings.environment != "production":
            raise RetentionPreviewError("EVIDENCE_RETENTION_REQUIRES_PRODUCTION")
        database_url = make_url(settings.database_url)
        if database_url.drivername != "postgresql+psycopg":
            raise RetentionPreviewError("EVIDENCE_RETENTION_REQUIRES_POSTGRESQL")
        timeout = database_url.query.get("connect_timeout") or "5"
        if (
            not isinstance(timeout, str)
            or not timeout.isascii()
            or not timeout.isdecimal()
            or not 1 <= int(timeout) <= 30
        ):
            raise RetentionPreviewError("EVIDENCE_RETENTION_INVALID_TIMEOUT")
        database_url = database_url.set(
            query={**database_url.query, "connect_timeout": timeout}
        )
        engine = build_engine(database_url.render_as_string(hide_password=False))
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            result = preview_retention(
                session,
                organisation_id=arguments.organisation_id,
                limit=arguments.limit,
                after_id=arguments.after_id,
            )
        _emit(result.to_payload())
        return 0
    except RetentionPreviewError as exc:
        _emit({"status": "error", "code": exc.code}, sys.stderr)
        return 2
    except Exception:
        _emit(
            {"status": "error", "code": "EVIDENCE_RETENTION_PREVIEW_UNAVAILABLE"},
            sys.stderr,
        )
        return 2
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
