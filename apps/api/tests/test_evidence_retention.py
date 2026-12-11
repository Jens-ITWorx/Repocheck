from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence.retention import (
    RetentionPreviewError,
    main,
    preview_retention,
)
from repocheck_api.models import EvidenceObject, Organisation
from repocheck_api.settings import Settings
from sqlalchemy import (
    Column,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    Table,
    event,
    insert,
    text,
)

ORG = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
AT = datetime(2026, 11, 16, 12, tzinfo=UTC)


@pytest.fixture
def retention_db(tmp_path):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'retention.db'}")
    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    with sessions() as session, session.begin():
        session.add_all(
            [
                Organisation(id=ORG, slug="retention-main", name="Main", mode="real"),
                Organisation(
                    id=OTHER, slug="retention-other", name="Other", mode="real"
                ),
            ]
        )
    try:
        yield engine, sessions
    finally:
        engine.dispose()


def add_report(
    session,
    number,
    *,
    age=91,
    retention=None,
    organisation_id=ORG,
    evidence_class="raw_scan_report",
):
    digest = sha256(str(number).encode()).hexdigest()
    row = EvidenceObject(
        id=str(UUID(int=number)),
        organisation_id=organisation_id,
        sha256=digest,
        object_key=f"{organisation_id}/{digest[:2]}/{digest}",
        size_bytes=number,
        content_type="application/json",
        evidence_class=evidence_class,
        source_identity="private-source-identity-must-not-leak",
        created_at=AT - timedelta(days=age),
        retention_until=retention,
        immutable=True,
    )
    session.add(row)
    return row


def test_floor_extension_boundary_tenant_and_metadata_only_read(retention_db):
    engine, sessions = retention_db
    with sessions() as session, session.begin():
        first = add_report(session, 1, age=90)
        second = add_report(session, 2, age=91, retention=AT + timedelta(days=1))
        add_report(session, 3, age=89, retention=AT - timedelta(days=1))
        add_report(session, 4, age=400, evidence_class="sbom")
        add_report(session, 5, age=400, organisation_id=OTHER)
        first_id, first_digest = first.id, first.sha256
        second_id = second.id
    writes = []

    def track(_conn, _cursor, statement, _parameters, _context, _many):
        if statement.lstrip().split(maxsplit=1)[0].upper() in {
            "INSERT",
            "UPDATE",
            "DELETE",
            "CREATE",
            "DROP",
            "ALTER",
        }:
            writes.append(statement)

    event.listen(engine, "before_cursor_execute", track)
    try:
        with sessions() as session:
            # A pending caller mutation must not be flushed by the preview.
            session.add(
                Organisation(
                    id=str(UUID(int=500)), slug="pending", name="Pending", mode="real"
                )
            )
            result = preview_retention(session, organisation_id=ORG, at=AT)
            assert len(session.new) == 1
    finally:
        event.remove(engine, "before_cursor_execute", track)
    assert not writes
    assert (
        result.checked_count,
        result.protected_count,
        result.invalid_count,
        result.not_expired_count,
    ) == (3, 0, 0, 2)
    assert [
        (r.evidence_id, r.sha256, r.size_bytes, r.expires_at) for r in result.candidates
    ] == [(first_id, first_digest, 1, AT)]
    exported = json.dumps(result.to_payload())
    assert (
        "private-source" not in exported
        and "objectKey" not in exported
        and f"{ORG}/" not in exported
    )
    assert second_id not in exported
    assert result.to_payload()["physicalBytesDeleted"] is False


def test_new_typed_foreign_key_and_existing_passport_pin_both_protect(retention_db):
    engine, sessions = retention_db
    consumer = Table(
        "future_retention_consumer",
        Base.metadata,
        Column("id", String(36), primary_key=True),
        Column("organisation_id", String(36), nullable=False),
        Column("evidence_id", String(36), nullable=False),
        ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
        ),
    )
    try:
        consumer.create(engine)
        with sessions() as session, session.begin():
            future = add_report(session, 11)
            passport = add_report(session, 12)
            orphan = add_report(session, 13)
            session.flush()
            session.execute(
                insert(consumer).values(
                    id=str(UUID(int=99)), organisation_id=ORG, evidence_id=future.id
                )
            )
            # No passport payload is read: this typed reference itself protects.
            session.execute(
                insert(Base.metadata.tables["security_passport_evidence_pins"]).values(
                    organisation_id=ORG,
                    passport_id=str(UUID(int=100)),
                    evidence_id=passport.id,
                )
            )
            orphan_id = orphan.id
        with sessions() as session:
            result = preview_retention(session, organisation_id=ORG, at=AT)
        assert result.protected_count == 2
        assert [r.evidence_id for r in result.candidates] == [orphan_id]
    finally:
        consumer.drop(engine)
        Base.metadata.remove(consumer)


def test_page_counts_and_cursor_do_not_hide_protected_rows(retention_db):
    _, sessions = retention_db
    with sessions() as session, session.begin():
        one = add_report(session, 21, retention=AT + timedelta(days=1))
        two = add_report(session, 22)
        one_id, two_id = one.id, two.id
    with sessions() as session:
        page = preview_retention(session, organisation_id=ORG, at=AT, limit=1)
        assert page.candidates == () and page.not_expired_count == 1
        assert page.truncated and page.next_after_id == one_id
        next_page = preview_retention(
            session, organisation_id=ORG, at=AT, limit=1, after_id=page.next_after_id
        )
    assert not next_page.truncated and next_page.next_after_id is None
    assert [r.evidence_id for r in next_page.candidates] == [two_id]


def test_pending_identity_map_changes_cannot_turn_retained_metadata_into_candidate(
    retention_db,
):
    _, sessions = retention_db
    with sessions() as session, session.begin():
        row = add_report(session, 25, age=1)
        row_id = row.id
    with sessions() as session:
        changed = session.get(EvidenceObject, row_id)
        changed.created_at = AT - timedelta(days=400)
        changed.source_identity = "changed-private-source"
        result = preview_retention(session, organisation_id=ORG, at=AT)
        assert not result.candidates and result.not_expired_count == 1
        assert session.is_modified(changed)


def test_invalid_digest_and_key_are_not_candidates(retention_db):
    _, sessions = retention_db
    with sessions() as session, session.begin():
        bad_hash = add_report(session, 31)
        bad_key = add_report(session, 32)
        session.flush()
        session.execute(text("PRAGMA ignore_check_constraints = ON"))
        session.execute(
            text("UPDATE evidence_objects SET sha256=:digest WHERE id=:id"),
            {"digest": "not-a-digest", "id": bad_hash.id},
        )
        session.execute(
            text("UPDATE evidence_objects SET object_key=:key WHERE id=:id"),
            {"key": "another-tenant/private-key", "id": bad_key.id},
        )
    with sessions() as session:
        result = preview_retention(session, organisation_id=ORG, at=AT)
    assert not result.candidates and result.invalid_count == 2


def test_malformed_database_date_and_unresolved_reference_fail_closed(retention_db):
    _, sessions = retention_db
    with sessions() as session, session.begin():
        row = add_report(session, 41)
        session.flush()
        session.execute(
            text("UPDATE evidence_objects SET created_at=:date WHERE id=:id"),
            {"date": "invalid-private-date", "id": row.id},
        )
    with sessions() as session:
        with pytest.raises(
            RetentionPreviewError, match="^EVIDENCE_RETENTION_PREVIEW_UNAVAILABLE$"
        ):
            preview_retention(session, organisation_id=ORG, at=AT)
    unknown = Table(
        "unresolved_retention_consumer",
        Base.metadata,
        Column("id", String(36), primary_key=True),
        Column(
            "evidence_id", String(36), ForeignKey("nonexistent_retention_evidence.id")
        ),
    )
    try:
        with sessions() as session:
            with pytest.raises(
                RetentionPreviewError, match="^EVIDENCE_RETENTION_SCHEMA_UNAVAILABLE$"
            ):
                preview_retention(session, organisation_id=ORG, at=AT)
    finally:
        Base.metadata.remove(unknown)


def test_cli_refuses_nonproduction_without_creating_database(monkeypatch, capsys):
    from repocheck_api.evidence import retention

    monkeypatch.setattr(
        retention.Settings,
        "from_env",
        lambda: Settings(database_url="sqlite+pysqlite:///must-not-create.db"),
    )
    monkeypatch.setattr(
        retention,
        "build_engine",
        lambda *_: pytest.fail("CLI must refuse before opening a database"),
    )
    assert main(["--organisation-id", ORG]) == 2
    assert (
        capsys.readouterr().err.strip()
        == '{"code":"EVIDENCE_RETENTION_REQUIRES_PRODUCTION","status":"error"}'
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {"limit": True},
        {"limit": 1001},
        {"organisation_id": "not-a-uuid"},
        {"after_id": "not-a-uuid"},
    ],
)
def test_invalid_selector_is_refused_before_query(retention_db, arguments):
    _, sessions = retention_db
    with sessions() as session:
        with pytest.raises(ValueError):
            preview_retention(
                session, **{"organisation_id": ORG, "at": AT, **arguments}
            )
