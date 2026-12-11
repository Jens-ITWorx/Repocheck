from __future__ import annotations

import io
from collections.abc import Callable, Generator
from hashlib import sha256
from pathlib import Path
from typing import IO

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import MAX_EVIDENCE_BYTES, EvidenceStoreError
from repocheck_api.models import EvidenceObject, Organisation
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session


class TrackedBytesIO(io.BytesIO):
    def __init__(self, value: bytes) -> None:
        super().__init__(value)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


class FakeEvidenceReader:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []
        self.contents: dict[str, bytes | Exception] = {}
        self.streams: list[TrackedBytesIO] = []

    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = MAX_EVIDENCE_BYTES,
    ) -> IO[bytes]:
        self.calls.append(
            {
                "key": key,
                "sha256": sha256,
                "size_bytes": size_bytes,
                "max_bytes": max_bytes,
            }
        )
        content = self.contents.get(key, b"verified evidence")
        if isinstance(content, Exception):
            raise content
        stream = TrackedBytesIO(content)
        self.streams.append(stream)
        return stream


@pytest.fixture
def evidence_db(
    tmp_path: Path,
) -> Generator[tuple[Engine, Callable[[], Session]]]:
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'restore.db'}")
    Base.metadata.create_all(engine)
    try:
        yield engine, build_session_factory(engine)
    finally:
        engine.dispose()


def _add_organisation(session: Session, org_id: str, slug: str) -> None:
    session.add(Organisation(id=org_id, slug=slug, name=slug, mode="real"))


def _add_evidence(
    session: Session,
    *,
    evidence_id: str,
    organisation_id: str,
    payload: bytes,
    object_key: str | None = None,
    size_bytes: int | None = None,
) -> str:
    digest = sha256(payload).hexdigest()
    session.add(
        EvidenceObject(
            id=evidence_id,
            organisation_id=organisation_id,
            sha256=digest,
            object_key=(
                object_key
                if object_key is not None
                else f"{organisation_id}/{digest[:2]}/{digest}"
            ),
            content_type="application/json",
            size_bytes=len(payload) if size_bytes is None else size_bytes,
            evidence_class="raw_scan_report",
            source_identity="must-not-be-reported",
            immutable=True,
        )
    )
    return digest


def test_reconcile_pages_one_organisation_and_never_writes(evidence_db) -> None:
    from repocheck_api.evidence.reconcile import reconcile_evidence

    engine, sessions = evidence_db
    organisation_id = "00000000-0000-4000-8000-000000000001"
    other_organisation_id = "00000000-0000-4000-8000-000000000002"
    payloads = (b"first restored report", b"second restored report")
    expected: list[dict[str, object]] = []
    with sessions() as session, session.begin():
        _add_organisation(session, organisation_id, "restore-primary")
        _add_organisation(session, other_organisation_id, "restore-other")
        for index, payload in enumerate(payloads, start=1):
            digest = _add_evidence(
                session,
                evidence_id=f"10000000-0000-4000-8000-{index:012d}",
                organisation_id=organisation_id,
                payload=payload,
            )
            expected.append(
                {
                    "key": f"{organisation_id}/{digest[:2]}/{digest}",
                    "sha256": digest,
                    "size_bytes": len(payload),
                    "max_bytes": MAX_EVIDENCE_BYTES,
                }
            )
        _add_evidence(
            session,
            evidence_id="20000000-0000-4000-8000-000000000001",
            organisation_id=other_organisation_id,
            payload=b"other tenant report",
        )

    writes: list[str] = []

    def record_statement(
        _connection, _cursor, statement: str, _parameters, _context, _executemany
    ) -> None:
        if statement.lstrip().split(maxsplit=1)[0].upper() in {
            "INSERT",
            "UPDATE",
            "DELETE",
            "REPLACE",
            "TRUNCATE",
            "ALTER",
            "DROP",
            "CREATE",
        }:
            writes.append(statement)

    event.listen(engine, "before_cursor_execute", record_statement)
    reader = FakeEvidenceReader()
    try:
        with sessions() as session:
            result = reconcile_evidence(
                session,
                reader,
                organisation_id=organisation_id,
                page_size=1,
            )
    finally:
        event.remove(engine, "before_cursor_execute", record_statement)

    assert (result.organisation_id, result.checked, result.verified, result.failed) == (
        organisation_id,
        2,
        2,
        0,
    )
    assert result.status == "verified"
    assert reader.calls == expected
    assert all(stream.was_closed for stream in reader.streams)
    assert writes == []


def test_reconcile_streams_fixed_failures_and_rejects_corrupt_metadata_before_s3(
    evidence_db,
) -> None:
    from repocheck_api.evidence.reconcile import ReconcileIssue, reconcile_evidence

    _engine, sessions = evidence_db
    organisation_id = "00000000-0000-4000-8000-000000000001"
    foreign_organisation_id = "00000000-0000-4000-8000-000000000002"
    with sessions() as session, session.begin():
        _add_organisation(session, organisation_id, "restore-primary")
        _add_organisation(session, foreign_organisation_id, "restore-foreign")
        _add_evidence(
            session,
            evidence_id="10000000-0000-4000-8000-000000000001",
            organisation_id=organisation_id,
            payload=b"foreign key mismatch",
            object_key=(
                f"{foreign_organisation_id}/"
                f"{sha256(b'foreign key mismatch').hexdigest()[:2]}/"
                f"{sha256(b'foreign key mismatch').hexdigest()}"
            ),
        )
        _add_evidence(
            session,
            evidence_id="10000000-0000-4000-8000-000000000002",
            organisation_id=organisation_id,
            payload=b"unavailable report",
        )
        _add_evidence(
            session,
            evidence_id="10000000-0000-4000-8000-000000000003",
            organisation_id=organisation_id,
            payload=b"corrupt report",
        )
        _add_evidence(
            session,
            evidence_id="10000000-0000-4000-8000-000000000004",
            organisation_id=organisation_id,
            payload=b"oversized metadata",
            size_bytes=MAX_EVIDENCE_BYTES + 1,
        )
        _add_evidence(
            session,
            evidence_id="sensitive-row-value-do-not-print",
            organisation_id=organisation_id,
            payload=b"malformed id metadata",
        )

    reader = FakeEvidenceReader()
    with sessions() as session:
        rows = list(
            session.scalars(
                select(EvidenceObject)
                .where(EvidenceObject.organisation_id == organisation_id)
                .order_by(EvidenceObject.id)
            )
        )
    reader.contents[rows[1].object_key] = EvidenceStoreError(
        "EVIDENCE_STORAGE_UNAVAILABLE", "private details", 503
    )
    reader.contents[rows[2].object_key] = EvidenceStoreError(
        "EVIDENCE_STORAGE_INTEGRITY", "private details", 503
    )
    issues: list[ReconcileIssue] = []
    with sessions() as session:
        result = reconcile_evidence(
            session,
            reader,
            organisation_id=organisation_id,
            page_size=2,
            on_issue=issues.append,
        )

    assert (result.checked, result.verified, result.failed, result.status) == (
        5,
        0,
        5,
        "failed",
    )
    assert [(issue.evidence_id, issue.code) for issue in issues] == [
        ("10000000-0000-4000-8000-000000000001", "EVIDENCE_METADATA_INTEGRITY"),
        ("10000000-0000-4000-8000-000000000002", "EVIDENCE_OBJECT_UNAVAILABLE"),
        ("10000000-0000-4000-8000-000000000003", "EVIDENCE_OBJECT_INTEGRITY"),
        ("10000000-0000-4000-8000-000000000004", "EVIDENCE_METADATA_INTEGRITY"),
        ("invalid-id", "EVIDENCE_METADATA_INTEGRITY"),
    ]
    assert [call["key"] for call in reader.calls] == [
        rows[1].object_key,
        rows[2].object_key,
    ]
    assert all(
        "private details" not in repr(issue)
        and "must-not-be-reported" not in repr(issue)
        and "sensitive-row-value" not in repr(issue)
        for issue in issues
    )


def test_cli_redacts_configuration_failures(monkeypatch, capsys) -> None:
    from repocheck_api.evidence import reconcile

    monkeypatch.setattr(
        reconcile.Settings,
        "from_env",
        classmethod(
            lambda _settings: (_ for _ in ()).throw(
                RuntimeError("private database credential")
            )
        ),
    )

    result = reconcile.main(
        ["--organisation-id", "00000000-0000-4000-8000-000000000001"]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "private database credential" not in captured.out + captured.err
    assert '"code":"RECONCILIATION_STARTUP_FAILED"' in captured.err


def test_reconcile_distinguishes_empty_organisation_from_unknown_organisation(
    evidence_db,
) -> None:
    from repocheck_api.evidence.reconcile import (
        OrganisationNotFoundError,
        reconcile_evidence,
    )

    _engine, sessions = evidence_db
    organisation_id = "00000000-0000-4000-8000-000000000001"
    with sessions() as session, session.begin():
        _add_organisation(session, organisation_id, "restore-empty")

    reader = FakeEvidenceReader()
    with sessions() as session:
        empty = reconcile_evidence(session, reader, organisation_id=organisation_id)
    assert (empty.checked, empty.verified, empty.failed, empty.status) == (
        0,
        0,
        0,
        "empty",
    )

    with sessions() as session, pytest.raises(OrganisationNotFoundError):
        reconcile_evidence(
            session,
            reader,
            organisation_id="00000000-0000-4000-8000-000000000099",
        )
    assert reader.calls == []


def test_reconcile_rejects_noncanonical_organisation_and_unbounded_page_size(
    evidence_db,
) -> None:
    from repocheck_api.evidence.reconcile import reconcile_evidence

    _engine, sessions = evidence_db
    reader = FakeEvidenceReader()
    with sessions() as session, pytest.raises(ValueError):
        reconcile_evidence(
            session,
            reader,
            organisation_id="00000000000040008000000000000001",
        )
    with sessions() as session, pytest.raises(ValueError):
        reconcile_evidence(
            session,
            reader,
            organisation_id="00000000-0000-4000-8000-000000000001",
            page_size=1001,
        )
    assert reader.calls == []


def test_reconcile_does_not_skip_a_corrupt_empty_id(evidence_db) -> None:
    from repocheck_api.evidence.reconcile import ReconcileIssue, reconcile_evidence

    _engine, sessions = evidence_db
    organisation_id = "00000000-0000-4000-8000-000000000001"
    with sessions() as session, session.begin():
        _add_organisation(session, organisation_id, "corrupt-empty-id")
        _add_evidence(
            session,
            evidence_id="",
            organisation_id=organisation_id,
            payload=b"restored row with corrupt identifier",
        )
    issues: list[ReconcileIssue] = []
    reader = FakeEvidenceReader()
    with sessions() as session:
        summary = reconcile_evidence(
            session,
            reader,
            organisation_id=organisation_id,
            page_size=1,
            on_issue=issues.append,
        )
    assert (summary.checked, summary.verified, summary.failed, summary.status) == (
        1,
        0,
        1,
        "failed",
    )
    assert [(issue.evidence_id, issue.code) for issue in issues] == [
        ("invalid-id", "EVIDENCE_METADATA_INTEGRITY")
    ]
    assert reader.calls == []


@pytest.mark.parametrize("existing_timeout", [None, "", "1", "9", "30"])
def test_cli_preserves_database_credentials_without_reporting_them(
    monkeypatch,
    capsys,
    existing_timeout: str | None,
) -> None:
    from repocheck_api.evidence import reconcile
    from repocheck_api.settings import Settings
    from sqlalchemy.engine import make_url

    url = "postgresql+psycopg://restore:disposable%40test@localhost/restore_test"
    if existing_timeout is not None:
        url += f"?connect_timeout={existing_timeout}"
    monkeypatch.setattr(
        reconcile.Settings,
        "from_env",
        classmethod(lambda _cls: Settings(environment="production", database_url=url)),
    )
    captured_urls: list[str] = []

    def unavailable_database(database_url: str):
        captured_urls.append(database_url)
        raise RuntimeError("do not expose connection credentials")

    monkeypatch.setattr(reconcile, "build_engine", unavailable_database)
    assert (
        reconcile.main(["--organisation-id", "00000000-0000-4000-8000-000000000001"])
        == 2
    )
    assert len(captured_urls) == 1
    passed_url = make_url(captured_urls[0])
    assert passed_url.password == "disposable@test"
    assert passed_url.query["connect_timeout"] == (existing_timeout or "5")
    output = capsys.readouterr()
    assert "disposable" not in output.out + output.err
    assert "connection credentials" not in output.out + output.err


@pytest.mark.parametrize(
    "timeout", ["0", "-1", "31", "not-a-timeout", "1.5", "9&connect_timeout=0"]
)
def test_cli_rejects_unbounded_connection_timeout_before_creating_clients(
    monkeypatch, capsys, timeout: str
) -> None:
    from unittest.mock import Mock

    from repocheck_api.evidence import reconcile
    from repocheck_api.settings import Settings

    url = f"postgresql+psycopg://restore:disposable@localhost/restore?connect_timeout={timeout}"
    monkeypatch.setattr(
        reconcile.Settings,
        "from_env",
        classmethod(lambda _cls: Settings(environment="production", database_url=url)),
    )
    build = Mock(side_effect=RuntimeError("must not create a database client"))
    storage = Mock()
    monkeypatch.setattr(reconcile, "build_engine", build)
    monkeypatch.setattr(reconcile.S3EvidenceStore, "from_settings", storage)
    assert (
        reconcile.main(["--organisation-id", "00000000-0000-4000-8000-000000000001"])
        == 2
    )
    output = capsys.readouterr()
    assert '"code":"RECONCILIATION_CONNECTION_TIMEOUT_INVALID"' in output.err
    assert "disposable" not in output.out + output.err
    build.assert_not_called()
    storage.assert_not_called()


def test_cli_requires_production_mode_before_creating_clients(
    monkeypatch, capsys
) -> None:
    from unittest.mock import Mock

    from repocheck_api.evidence import reconcile
    from repocheck_api.settings import Settings

    monkeypatch.setattr(
        reconcile.Settings, "from_env", classmethod(lambda _cls: Settings())
    )
    build = Mock()
    monkeypatch.setattr(reconcile, "build_engine", build)
    assert (
        reconcile.main(["--organisation-id", "00000000-0000-4000-8000-000000000001"])
        == 2
    )
    output = capsys.readouterr()
    assert '"code":"RECONCILIATION_REQUIRES_PRODUCTION"' in output.err
    build.assert_not_called()
