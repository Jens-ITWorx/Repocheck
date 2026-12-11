from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Literal, Protocol, TextIO
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence import MAX_EVIDENCE_BYTES, EvidenceError, EvidenceStoreError
from repocheck_api.evidence.blob_retention import raw_state
from repocheck_api.evidence.storage import EvidenceReader, S3EvidenceStore
from repocheck_api.models import EvidenceBlobRetirement, EvidenceObject, Organisation
from repocheck_api.settings import Settings

_PAGE_SIZE_MAX = 1000
_DIGEST_CHARACTERS = frozenset("0123456789abcdef")


@dataclass(frozen=True, slots=True)
class ReconcileIssue:
    evidence_id: str
    code: Literal[
        "EVIDENCE_METADATA_INTEGRITY",
        "EVIDENCE_OBJECT_INTEGRITY",
        "EVIDENCE_OBJECT_UNAVAILABLE",
        "EVIDENCE_RETIREMENT_PROOF_INVALID",
        "EVIDENCE_RETIREMENT_INCOMPLETE",
        "EVIDENCE_RETIRED_OBJECT_PRESENT",
    ]


@dataclass(frozen=True, slots=True)
class ReconcileSummary:
    organisation_id: str
    checked: int
    verified: int
    failed: int
    status: Literal["verified", "failed", "empty"]
    retired: int = 0


class AbsenceCheck(Protocol):
    def __call__(self, key: str, *, sha256: str) -> bool: ...


class PresenceCheck(Protocol):
    def __call__(self, key: str, *, sha256: str, size_bytes: int) -> None: ...


class OrganisationNotFoundError(LookupError):
    """The requested organisation does not exist in the database."""


def reconcile_evidence(
    session: Session,
    reader: EvidenceReader,
    *,
    organisation_id: str,
    page_size: int = 100,
    on_issue: Callable[[ReconcileIssue], None] | None = None,
    verify_absence: AbsenceCheck | None = None,
) -> ReconcileSummary:
    """Verify every retained evidence object for one organisation, without writes.

    A read-only, frozen database/object-store snapshot is required for a
    meaningful restore reconciliation. Issues are delivered as they are found
    so callers can stream them without retaining an unbounded result list.
    """

    def verify_present(key: str, *, sha256: str, size_bytes: int) -> None:
        with reader.get_verified(
            key, sha256=sha256, size_bytes=size_bytes, max_bytes=MAX_EVIDENCE_BYTES
        ):
            pass

    return _reconcile(
        session,
        verify_present,
        organisation_id=organisation_id,
        page_size=page_size,
        on_issue=on_issue,
        verify_absence=verify_absence,
    )


def _reconcile(
    session: Session,
    verify_present: PresenceCheck,
    *,
    organisation_id: str,
    page_size: int = 100,
    on_issue: Callable[[ReconcileIssue], None] | None = None,
    verify_absence: AbsenceCheck | None = None,
) -> ReconcileSummary:
    organisation_id = _canonical_uuid(organisation_id)
    if (
        isinstance(page_size, bool)
        or not isinstance(page_size, int)
        or not 1 <= page_size <= _PAGE_SIZE_MAX
    ):
        raise ValueError(f"page_size must be between 1 and {_PAGE_SIZE_MAX}")

    if (
        session.scalar(
            select(Organisation.id).where(Organisation.id == organisation_id)
        )
        is None
    ):
        raise OrganisationNotFoundError

    checked = 0
    verified = 0
    retired = 0
    failed = 0
    last_id: str | None = None

    while True:
        statement = select(
            EvidenceObject.id,
            EvidenceObject.organisation_id,
            EvidenceObject.sha256,
            EvidenceObject.object_key,
            EvidenceObject.size_bytes,
            EvidenceObject.immutable,
        ).where(EvidenceObject.organisation_id == organisation_id)
        if last_id is not None:
            statement = statement.where(EvidenceObject.id > last_id)
        rows = session.execute(
            statement.order_by(EvidenceObject.id).limit(page_size)
        ).all()
        if not rows:
            break
        retirement_ids: set[str] = set()
        if verify_absence is not None:
            evidence_ids = [row.id for row in rows]
            retirement_ids = set(
                session.scalars(
                    select(EvidenceBlobRetirement.evidence_id)
                    .where(
                        EvidenceBlobRetirement.organisation_id == organisation_id,
                        EvidenceBlobRetirement.evidence_id.in_(evidence_ids),
                    )
                    .distinct()
                )
            )

        for row in rows:
            (
                evidence_id,
                row_organisation_id,
                digest,
                object_key,
                size_bytes,
                immutable,
            ) = row
            last_id = evidence_id if isinstance(evidence_id, str) else str(evidence_id)
            checked += 1
            safe_evidence_id = _canonical_uuid_or_none(evidence_id)

            if safe_evidence_id is None:
                failed += 1
                _report_issue(
                    on_issue,
                    ReconcileIssue(
                        evidence_id="invalid-id",
                        code="EVIDENCE_METADATA_INTEGRITY",
                    ),
                )
                continue

            if not _valid_metadata(
                evidence_id=safe_evidence_id,
                organisation_id=row_organisation_id,
                expected_organisation_id=organisation_id,
                digest=digest,
                object_key=object_key,
                size_bytes=size_bytes,
                immutable=immutable,
            ):
                failed += 1
                _report_issue(
                    on_issue,
                    ReconcileIssue(
                        evidence_id=safe_evidence_id or "invalid-id",
                        code="EVIDENCE_METADATA_INTEGRITY",
                    ),
                )
                continue

            if verify_absence is not None and safe_evidence_id in retirement_ids:
                retirement = _reconcile_retirement(
                    session,
                    organisation_id,
                    safe_evidence_id,
                    object_key,
                    digest,
                    verify_absence,
                )
                if retirement == "retired":
                    retired += 1
                    continue
                if retirement is not None:
                    failed += 1
                    _report_issue(on_issue, retirement)
                    continue

            try:
                verify_present(object_key, sha256=digest, size_bytes=size_bytes)
            except EvidenceStoreError as exc:
                failed += 1
                code: Literal[
                    "EVIDENCE_OBJECT_INTEGRITY", "EVIDENCE_OBJECT_UNAVAILABLE"
                ] = (
                    "EVIDENCE_OBJECT_INTEGRITY"
                    if exc.code == "EVIDENCE_STORAGE_INTEGRITY"
                    else "EVIDENCE_OBJECT_UNAVAILABLE"
                )
                _report_issue(
                    on_issue,
                    ReconcileIssue(evidence_id=safe_evidence_id, code=code),
                )
            except Exception:
                failed += 1
                _report_issue(
                    on_issue,
                    ReconcileIssue(
                        evidence_id=safe_evidence_id,
                        code="EVIDENCE_OBJECT_UNAVAILABLE",
                    ),
                )
            else:
                verified += 1

    status: Literal["verified", "failed", "empty"]
    if checked == 0:
        status = "empty"
    elif failed:
        status = "failed"
    else:
        status = "verified"

    return ReconcileSummary(
        organisation_id=organisation_id,
        checked=checked,
        verified=verified,
        failed=failed,
        status=status,
        retired=retired,
    )


def _reconcile_retirement(
    session: Session,
    organisation_id: str,
    evidence_id: str,
    object_key: str,
    digest: str,
    verify_absence: AbsenceCheck,
) -> ReconcileIssue | Literal["retired"] | None:
    try:
        state = raw_state(session, organisation_id, evidence_id)["rawAvailability"]
    except EvidenceError:
        return ReconcileIssue(evidence_id, "EVIDENCE_RETIREMENT_PROOF_INVALID")
    if state == "not_checked":
        return None
    if state != "retired":
        return ReconcileIssue(evidence_id, "EVIDENCE_RETIREMENT_INCOMPLETE")
    try:
        absent = verify_absence(object_key, sha256=digest)
    except Exception:
        return ReconcileIssue(evidence_id, "EVIDENCE_OBJECT_UNAVAILABLE")
    if absent is True:
        return "retired"
    return ReconcileIssue(evidence_id, "EVIDENCE_RETIRED_OBJECT_PRESENT")


def _valid_metadata(
    *,
    evidence_id: str | None,
    organisation_id: object,
    expected_organisation_id: str,
    digest: object,
    object_key: object,
    size_bytes: object,
    immutable: object,
) -> bool:
    return (
        evidence_id is not None
        and organisation_id == expected_organisation_id
        and isinstance(digest, str)
        and len(digest) == 64
        and all(character in _DIGEST_CHARACTERS for character in digest)
        and isinstance(size_bytes, int)
        and not isinstance(size_bytes, bool)
        and 0 <= size_bytes <= MAX_EVIDENCE_BYTES
        and immutable is True
        and object_key == f"{expected_organisation_id}/{digest[:2]}/{digest}"
    )


def _report_issue(
    on_issue: Callable[[ReconcileIssue], None] | None,
    issue: ReconcileIssue,
) -> None:
    if on_issue is not None:
        on_issue(issue)


def _canonical_uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("organisation_id must be a canonical UUID")
    canonical = _canonical_uuid_or_none(value)
    if canonical is None:
        raise ValueError("organisation_id must be a canonical UUID")
    return canonical


def _canonical_uuid_or_none(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        canonical = str(UUID(value))
    except ValueError:
        return None
    return canonical if canonical == value else None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only post-restore evidence integrity verification"
    )
    parser.add_argument(
        "--organisation-id",
        required=True,
        type=_canonical_uuid,
        help="canonical organisation UUID to reconcile",
    )
    parser.add_argument(
        "--page-size",
        type=_parse_page_size,
        default=100,
        help=f"database rows per page (1..{_PAGE_SIZE_MAX}; default: 100)",
    )
    parser.add_argument(
        "--verify-retirements",
        action="store_true",
        help="verify completed raw retirement receipts and confirm exact restored object absence",
    )
    return parser


def _parse_page_size(value: str) -> int:
    try:
        page_size = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("page size must be an integer") from None
    if not 1 <= page_size <= _PAGE_SIZE_MAX:
        raise argparse.ArgumentTypeError(
            f"page size must be between 1 and {_PAGE_SIZE_MAX}"
        )
    return page_size


def _emit(payload: dict[str, object], *, stream: TextIO | None = None) -> None:
    print(
        json.dumps(payload, separators=(",", ":"), sort_keys=True),
        file=stream or sys.stdout,
    )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    engine: Engine | None = None
    try:
        settings = Settings.from_env()
        if settings.environment != "production":
            _emit(
                {"status": "error", "code": "RECONCILIATION_REQUIRES_PRODUCTION"},
                stream=sys.stderr,
            )
            return 2
        database_url = make_url(settings.database_url)
        if database_url.drivername != "postgresql+psycopg":
            _emit(
                {"status": "error", "code": "RECONCILIATION_REQUIRES_POSTGRESQL"},
                stream=sys.stderr,
            )
            return 2
        connection_timeout = database_url.query.get("connect_timeout") or "5"
        if (
            not isinstance(connection_timeout, str)
            or not connection_timeout.isascii()
            or not connection_timeout.isdecimal()
            or not 1 <= int(connection_timeout) <= 30
        ):
            _emit(
                {
                    "status": "error",
                    "code": "RECONCILIATION_CONNECTION_TIMEOUT_INVALID",
                },
                stream=sys.stderr,
            )
            return 2
        database_url = database_url.set(
            query={**database_url.query, "connect_timeout": connection_timeout}
        )
        engine = build_engine(database_url.render_as_string(hide_password=False))

        reader = S3EvidenceStore.from_settings(settings)
        sessions = build_session_factory(engine)

        def emit_issue(issue: ReconcileIssue) -> None:
            _emit(
                {
                    "evidenceId": issue.evidence_id,
                    "code": issue.code,
                }
            )

        with sessions() as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            summary = reconcile_evidence(
                session,
                reader,
                organisation_id=arguments.organisation_id,
                page_size=arguments.page_size,
                on_issue=emit_issue,
                verify_absence=reader.is_absent
                if arguments.verify_retirements
                else None,
            )
        _emit(
            {
                "organisationId": summary.organisation_id,
                "status": summary.status,
                "checked": summary.checked,
                "verified": summary.verified,
                "failed": summary.failed,
                **(
                    {"retired": summary.retired} if arguments.verify_retirements else {}
                ),
            }
        )
        if summary.status == "empty":
            return 2
        return 1 if summary.failed else 0
    except OrganisationNotFoundError:
        _emit(
            {"status": "error", "code": "ORGANISATION_NOT_FOUND"},
            stream=sys.stderr,
        )
        return 2
    except Exception:
        _emit(
            {"status": "error", "code": "RECONCILIATION_STARTUP_FAILED"},
            stream=sys.stderr,
        )
        return 2
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
