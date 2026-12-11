from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import TYPE_CHECKING, cast
from uuid import UUID

import pytest
from botocore.exceptions import ClientError
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.evidence import EvidenceError, EvidenceStoreError, disposal
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.evidence.storage import S3EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceDisposal,
    EvidenceObject,
    Organisation,
    OrganisationMembership,
    User,
)
from sqlalchemy import event, select, text

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

ORG = "00000000-0000-4000-8000-000000000001"
USER = "00000000-0000-4000-8000-000000000002"
EVIDENCE = "00000000-0000-4000-8000-000000000003"
REQUEST = "00000000-0000-4000-8000-000000000004"
ACTOR = Actor("user", USER, ORG, "administrator")
AT = datetime(2026, 11, 16, 12, tzinfo=UTC)
BODY = b'{"SchemaVersion":2,"Results":[]}'
DIGEST = sha256(BODY).hexdigest()
KEY = f"{ORG}/{DIGEST[:2]}/{DIGEST}"


class MemoryStore:
    def __init__(self):
        self.objects = {KEY: BODY}
        self.retire_calls = []
        self.put_calls = []
        self.crash_after_delete = False
        self.fail = False
        self.before_retire = None

    def retire_exact(self, key, *, sha256: str, size_bytes: int):
        self.retire_calls.append((key, sha256, size_bytes))
        if self.before_retire:
            self.before_retire()
        if self.fail:
            raise EvidenceStoreError(
                "EVIDENCE_RETIREMENT_UNAVAILABLE", "private failure", 503
            )
        body = self.objects.pop(key, None)
        if self.crash_after_delete:
            self.crash_after_delete = False
            raise EvidenceStoreError(
                "EVIDENCE_RETIREMENT_UNAVAILABLE", "lost acknowledgement", 503
            )
        return body is not None

    def put_if_absent(self, key, payload, *, sha256, size_bytes, content_type):
        self.put_calls.append(key)
        body = payload.read()
        if key in self.objects and self.objects[key] != body:
            raise AssertionError("unexpected collision")
        self.objects.setdefault(key, body)


@pytest.fixture
def disposal_db(tmp_path, monkeypatch):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'disposal.db'}")

    @event.listens_for(engine, "connect")
    def enable_fks(connection, _record):
        autocommit = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = autocommit

    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    monkeypatch.setattr(disposal, "now", lambda: AT)
    with sessions() as session, session.begin():
        session.add(Organisation(id=ORG, slug="disposal", name="Disposal", mode="real"))
        session.add(
            User(id=USER, external_subject="disposal-user", display_name="Operator")
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=ORG, user_id=USER, role="administrator"
            )
        )
        session.add(
            EvidenceObject(
                id=EVIDENCE,
                organisation_id=ORG,
                sha256=DIGEST,
                object_key=KEY,
                size_bytes=len(BODY),
                content_type="application/json",
                evidence_class="raw_scan_report",
                source_identity="private-retained-producer",
                immutable=True,
                created_at=AT - timedelta(days=91),
            )
        )
    try:
        yield engine, sessions, MemoryStore()
    finally:
        engine.dispose()


def prepare(sessions):
    return disposal.prepare_disposal(
        sessions, ACTOR, EVIDENCE, REQUEST, DIGEST, len(BODY)
    )


def test_intent_commits_before_storage_then_final_replay_and_historic_metadata(
    disposal_db,
):
    _, sessions, store = disposal_db
    intent = prepare(sessions)

    def before_retire():
        with sessions() as other:
            row = other.scalar(select(EvidenceDisposal))
            assert row.status == "pending"
            assert row.apply_started_at is not None and row.started_by_user_id == USER
            assert (
                other.scalar(
                    select(AuditEvent).where(
                        AuditEvent.action == "evidence.disposal_prepared"
                    )
                )
                is not None
            )
        # The separate committed start protects even when another SQL session
        # can see the intent while this storage call is still in flight.
        with pytest.raises(EvidenceError) as fenced:
            _upload(sessions, store, BODY)
        assert fenced.value.status_code == 410 and not store.put_calls
        with pytest.raises(disposal.DisposalError, match="ALREADY_STARTED"):
            disposal.cancel_disposal(sessions, ACTOR, REQUEST)
            assert other.get(EvidenceObject, EVIDENCE) is None
            assert (
                other.scalar(
                    select(AuditEvent).where(
                        AuditEvent.action == "evidence.disposal_started"
                    )
                )
                is not None
            )

    store.before_retire = before_retire
    completed = disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert completed["status"] == "deleted" and completed["physicalBytesDeleted"]
    assert intent["metadataDigest"] == completed["metadataDigest"]
    with sessions() as session:
        ledger = session.scalar(select(EvidenceDisposal))
        assert session.get(EvidenceObject, EVIDENCE) is None
        metadata = json.loads(ledger.metadata_json)
        assert metadata["source_identity"] == "private-retained-producer"
        assert metadata["object_key"] == KEY and metadata["id"] == EVIDENCE
        assert (
            disposal.retired_metadata(
                session, organisation_id=ORG, evidence_id=EVIDENCE
            )
            == metadata
        )
        assert len(session.scalars(select(AuditEvent)).all()) == 3
    assert KEY not in json.dumps(completed) and "private-retained" not in json.dumps(
        completed
    )
    assert prepare(sessions) == completed
    assert disposal.execute_disposal(sessions, store, ACTOR, REQUEST) == completed
    assert len(store.retire_calls) == 1
    with pytest.raises(disposal.DisposalError, match="CONFLICT"):
        disposal.prepare_disposal(
            sessions, ACTOR, EVIDENCE, REQUEST, DIGEST, len(BODY) + 1
        )


def test_crash_after_storage_remains_pending_and_resume_records_already_missing(
    disposal_db,
):
    _, sessions, store = disposal_db
    prepare(sessions)
    store.crash_after_delete = True
    with pytest.raises(EvidenceStoreError):
        disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    with sessions() as session:
        assert session.get(EvidenceObject, EVIDENCE) is None
        assert (
            disposal.retired_metadata(
                session, organisation_id=ORG, evidence_id=EVIDENCE
            )
            is None
        )
        assert session.scalar(select(EvidenceDisposal)).status == "pending"
        assert len(session.scalars(select(AuditEvent)).all()) == 2
    resumed = disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert resumed["status"] == "already_missing"
    assert (
        resumed["physicalBytesDeleted"] is None and resumed["metadataRetired"] is True
    )


def test_protected_request_stays_immutable_but_new_request_can_retry_after_reference_removal(
    disposal_db,
):
    engine, sessions, store = disposal_db
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE temporary_protector (id TEXT PRIMARY KEY, evidence_id TEXT REFERENCES evidence_objects(id))"
            )
        )
        connection.execute(
            text("INSERT INTO temporary_protector VALUES ('protect', :evidence)"),
            {"evidence": EVIDENCE},
        )
    prepare(sessions)
    protected = disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert protected["status"] == "protected" and not store.retire_calls
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM temporary_protector"))
    second_request = str(UUID(int=105))
    disposal.prepare_disposal(
        sessions, ACTOR, EVIDENCE, second_request, DIGEST, len(BODY)
    )
    completed = disposal.execute_disposal(sessions, store, ACTOR, second_request)
    assert completed["status"] == "deleted"
    assert prepare(sessions) == protected
    assert disposal.execute_disposal(sessions, store, ACTOR, REQUEST) == protected
    with sessions() as session:
        assert len(session.scalars(select(EvidenceDisposal)).all()) == 2
        retired = disposal.retired_metadata(
            session, organisation_id=ORG, evidence_id=EVIDENCE
        )
        assert retired is not None and retired["id"] == EVIDENCE


def test_actual_unmapped_foreign_key_protects_at_preparation(disposal_db):
    engine, sessions, store = disposal_db
    # The source relation is absent from SQLAlchemy metadata: catalog checks
    # must still discover it, and quote unusual database identifiers safely.
    with engine.begin() as connection:
        connection.execute(
            text(
                'CREATE TABLE "future;consumer" (id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence_objects(id))'
            )
        )
        connection.execute(
            text('INSERT INTO "future;consumer" VALUES (:id, :evidence)'),
            {"id": "future", "evidence": EVIDENCE},
        )
    prepare(sessions)
    protected = disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert protected["status"] == "protected" and not protected["metadataRetired"]
    assert not store.retire_calls and KEY in store.objects
    with sessions() as session:
        assert session.get(EvidenceObject, EVIDENCE) is not None


def test_committed_withdrawal_rejects_future_reference_before_any_storage_io(
    disposal_db,
):
    engine, sessions, store = disposal_db
    prepare(sessions)
    with sessions() as session:
        assert session.get(EvidenceObject, EVIDENCE) is None
        assert session.scalar(select(EvidenceDisposal)).apply_started_at is None
    assert KEY in store.objects and not store.retire_calls
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE future_evidence_reference (id TEXT PRIMARY KEY, evidence_id TEXT REFERENCES evidence_objects(id))"
            )
        )
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO future_evidence_reference VALUES (:id, :evidence)"),
            {"id": "late", "evidence": EVIDENCE},
        )
    disposal.execute_disposal(sessions, store, ACTOR, REQUEST)


def test_other_current_admin_can_cancel_revoked_owner_intent_without_storage(
    disposal_db,
):
    _, sessions, store = disposal_db
    prepared = prepare(sessions)
    other_user = str(UUID(int=201))
    other_actor = Actor("user", other_user, ORG, "administrator")
    with sessions() as session, session.begin():
        session.get(OrganisationMembership, (ORG, USER)).role = "viewer"
        session.add(
            User(
                id=other_user,
                external_subject="second-admin",
                display_name="Recovery operator",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=ORG, user_id=other_user, role="administrator"
            )
        )
    with pytest.raises(disposal.DisposalError, match="CONFLICT"):
        disposal.cancel_disposal(
            sessions, other_actor, REQUEST, expected=(EVIDENCE, DIGEST, len(BODY) + 1)
        )
    cancelled = disposal.cancel_disposal(
        sessions, other_actor, REQUEST, expected=(EVIDENCE, DIGEST, len(BODY))
    )
    assert (
        cancelled["status"] == "cancelled"
        and cancelled["metadataDigest"] == prepared["metadataDigest"]
    )
    assert cancelled["completedByUserId"] == other_user
    assert not cancelled["metadataRetired"] and not cancelled["physicalBytesDeleted"]
    assert not store.retire_calls and KEY in store.objects
    with sessions() as session:
        ledger = session.scalar(select(EvidenceDisposal))
        assert ledger.actor_id == USER and ledger.completed_by_user_id == other_user
        assert session.get(EvidenceObject, EVIDENCE) is not None
    assert disposal.cancel_disposal(sessions, other_actor, REQUEST) == cancelled
    new_request = str(UUID(int=202))
    new = disposal.prepare_disposal(
        sessions, other_actor, EVIDENCE, new_request, DIGEST, len(BODY)
    )
    assert new["status"] == "pending"
    assert disposal.cancel_disposal(sessions, other_actor, REQUEST) == cancelled


def test_started_apply_refuses_cancellation_and_permanently_fences_content(
    disposal_db,
):
    _, sessions, store = disposal_db
    prepare(sessions)
    store.crash_after_delete = True
    with pytest.raises(EvidenceStoreError):
        disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert KEY not in store.objects
    with pytest.raises(disposal.DisposalError, match="ALREADY_STARTED"):
        disposal.cancel_disposal(sessions, ACTOR, REQUEST)
    assert KEY not in store.objects
    with pytest.raises(EvidenceError) as caught:
        _upload(sessions, store, BODY)
    assert caught.value.status_code == 410 and not store.put_calls
    with sessions() as session:
        row = session.scalar(select(EvidenceDisposal))
        assert row.status == "pending" and row.apply_started_at is not None
        assert disposal._dto(row)["physicalBytesDeleted"] is None


def test_current_admin_resumes_started_intent_after_original_owner_is_disabled(
    disposal_db,
):
    _, sessions, store = disposal_db
    prepare(sessions)
    store.fail = True
    with pytest.raises(EvidenceStoreError):
        disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    other_id = str(UUID(int=301))
    other_actor = Actor("user", other_id, ORG, "administrator")
    with sessions() as session, session.begin():
        session.get(User, USER).disabled_at = AT
        session.add(
            User(
                id=other_id,
                external_subject="resume-admin",
                display_name="Recovery admin",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=ORG, user_id=other_id, role="administrator"
            )
        )
    resumed = disposal.prepare_disposal(
        sessions, other_actor, EVIDENCE, REQUEST, DIGEST, len(BODY)
    )
    assert resumed["status"] == "pending" and resumed["physicalBytesDeleted"] is None
    store.fail = False
    completed = disposal.execute_disposal(sessions, store, other_actor, REQUEST)
    assert completed["status"] == "deleted" and completed["startedByUserId"] == USER
    assert completed["completedByUserId"] == other_id
    with sessions() as session:
        ledger = session.scalar(select(EvidenceDisposal))
        assert ledger.actor_id == USER and ledger.started_by_user_id == USER
        assert ledger.completed_by_user_id == other_id
        assert len(session.scalars(select(AuditEvent)).all()) == 3


def _upload(sessions, store, body):
    with sessions() as session, session.begin():
        return ingest_evidence(
            session,
            store,
            ACTOR,
            io.BytesIO(body),
            sha256=sha256(body).hexdigest(),
            content_type="application/json",
            evidence_class="raw_scan_report",
        )


def test_pending_digest_fence_prevents_put_other_digest_works_and_retired_content_stays_fenced(
    disposal_db,
):
    _, sessions, store = disposal_db
    prepared = prepare(sessions)
    with pytest.raises(EvidenceError, match="retirement|disposal|pending"):
        _upload(sessions, store, BODY)
    assert not store.put_calls
    other = b'{"SchemaVersion":2,"Results":[],"ArtifactName":"another"}'
    _upload(sessions, store, other)
    assert len(store.put_calls) == 1
    completed = disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    with pytest.raises(EvidenceError) as caught:
        _upload(sessions, store, BODY)
    assert caught.value.status_code == 410
    assert len(store.put_calls) == 1
    assert disposal.execute_disposal(sessions, store, ACTOR, REQUEST) == completed
    assert completed["metadataDigest"] == prepared["metadataDigest"]


@pytest.mark.parametrize("change", ["role", "disabled", "metadata", "audit"])
def test_current_membership_and_immutable_intent_guards_run_before_storage(
    disposal_db, change
):
    _, sessions, store = disposal_db
    prepare(sessions)
    with sessions() as session, session.begin():
        if change == "role":
            session.get(OrganisationMembership, (ORG, USER)).role = "viewer"
        elif change == "disabled":
            session.get(User, USER).disabled_at = AT
        elif change == "metadata":
            session.scalar(select(EvidenceDisposal)).metadata_json = "{}"
        else:
            session.scalar(select(AuditEvent)).payload = {"forged": True}
    with pytest.raises(disposal.DisposalError):
        disposal.execute_disposal(sessions, store, ACTOR, REQUEST)
    assert not store.retire_calls


def test_disposal_requires_expiry_and_explicit_cli_apply(disposal_db, capsys):
    _, sessions, store = disposal_db
    with sessions() as session, session.begin():
        session.get(EvidenceObject, EVIDENCE).retention_until = AT + timedelta(days=1)
    with pytest.raises(disposal.DisposalError, match="NOT_DUE"):
        prepare(sessions)
    assert not store.retire_calls
    assert (
        disposal.main(
            [
                "--organisation-id",
                ORG,
                "--actor-id",
                USER,
                "--evidence-id",
                EVIDENCE,
                "--request-id",
                REQUEST,
                "--sha256",
                DIGEST,
                "--size-bytes",
                str(len(BODY)),
            ]
        )
        == 2
    )
    assert "APPLY_REQUIRED" in capsys.readouterr().err


class RetirementS3:
    def __init__(
        self,
        *,
        body=BODY,
        versioning=None,
        etag='"exact-etag"',
        corrupt=False,
        remain=False,
        deny=False,
    ):
        self.body = body
        self.versioning = versioning
        self.etag = etag
        self.corrupt, self.remain, self.deny = corrupt, remain, deny
        self.deleted = []
        self.stream = None

    def get_bucket_versioning(self, **kwargs):
        return {} if self.versioning is None else {"Status": self.versioning}

    def get_object(self, **kwargs):
        if self.body is None:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": "private"}}, "GetObject"
            )
        self.stream = io.BytesIO(b"corrupt" if self.corrupt else self.body)
        return {"Body": self.stream, "ETag": self.etag}

    def delete_object(self, **kwargs):
        self.deleted.append(kwargs)
        if self.deny:
            raise ClientError(
                {"Error": {"Code": "PreconditionFailed", "Message": "private"}},
                "DeleteObject",
            )
        if not self.remain:
            self.body = None
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}

    def head_object(self, **kwargs):
        if self.body is None:
            raise ClientError(
                {"Error": {"Code": "404", "Message": "private"}}, "HeadObject"
            )
        return {"ContentLength": len(self.body)}


def test_exact_storage_deletion_verifies_bytes_conditions_and_absence():
    client = RetirementS3()
    store = S3EvidenceStore(cast("S3Client", client), "isolated-bucket")
    assert store.retire_exact(KEY, sha256=DIGEST, size_bytes=len(BODY)) is True
    assert client.deleted == [
        {"Bucket": "isolated-bucket", "Key": KEY, "IfMatch": '"exact-etag"'}
    ]
    assert client.stream is not None and client.stream.closed
    assert store.retire_exact(KEY, sha256=DIGEST, size_bytes=len(BODY)) is False


@pytest.mark.parametrize(
    "arguments,code",
    [
        ({"versioning": "Enabled"}, "VERSIONING_UNSUPPORTED"),
        ({"versioning": "Suspended"}, "VERSIONING_UNSUPPORTED"),
        ({"etag": '"*"'}, "IDENTITY_UNAVAILABLE"),
        ({"corrupt": True}, "STORAGE_INTEGRITY"),
        ({"remain": True}, "NOT_ABSENT"),
        ({"deny": True}, "RETIREMENT_UNAVAILABLE"),
    ],
)
def test_storage_failures_never_produce_verified_retirement(arguments, code):
    client = RetirementS3(**arguments)
    store = S3EvidenceStore(cast("S3Client", client), "isolated-bucket")
    with pytest.raises(EvidenceStoreError, match="Evidence retirement") as caught:
        store.retire_exact(KEY, sha256=DIGEST, size_bytes=len(BODY))
    assert code in caught.value.code
    assert "private" not in str(caught.value)
    if arguments.get("versioning") or arguments.get("corrupt") or arguments.get("etag"):
        assert not client.deleted
