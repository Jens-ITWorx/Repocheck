"""0047 structural migration checks; fixture rows make no execution claim."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    EvidenceObject,
    LabCandidatePlan,
    LabCandidatePlanSlot,
    LabChallengeVersion,
    LabExecutionProfile,
    Organisation,
    OrganisationMembership,
    User,
)
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    Table,
    UniqueConstraint,
    event,
    inspect,
    select,
)
from sqlalchemy.exc import IntegrityError

TABLES = ("lab_candidate_plans", "lab_candidate_plan_slots")
NOW = datetime(2026, 11, 16, tzinfo=UTC)


def database(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'candidate-plans.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261116_0046")
    engine = build_engine(url)
    org = str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            cast(Table, Organisation.__table__).insert(),
            {
                "id": org,
                "slug": "preserved-" + uuid4().hex,
                "name": "Before0047",
                "mode": "real",
            },
        )
        before = dict(
            connection.execute(
                select(Organisation.__table__).where(Organisation.id == org)
            )
            .mappings()
            .one()
        )
    engine.dispose()
    return config, url, org, before


def parents(connection, org):
    user, source, challenge, profile = [str(uuid4()) for _ in range(4)]
    connection.execute(
        cast(Table, User.__table__).insert(),
        {"id": user, "external_subject": user, "display_name": "Migration fixture"},
    )
    connection.execute(
        cast(Table, OrganisationMembership.__table__).insert(),
        {"organisation_id": org, "user_id": user, "role": "administrator"},
    )
    connection.execute(
        cast(Table, EvidenceObject.__table__).insert(),
        {
            "id": source,
            "organisation_id": org,
            "sha256": "a" * 64,
            "object_key": f"{org}/aa/{'a' * 64}",
            "content_type": "application/json",
            "size_bytes": 2,
            "evidence_class": "export",
            "source_identity": "migration-fixture",
        },
    )
    connection.execute(
        cast(Table, LabChallengeVersion.__table__).insert(),
        {
            "id": challenge,
            "organisation_id": org,
            "challenge_key": "python-http-upload-v1",
            "version": 1,
            "manifest": {},
            "manifest_digest": "b" * 64,
            "request_digest": "c" * 64,
            "starting_tree_digest": "d" * 64,
            "source_evidence_id": source,
            "registered_at": NOW,
            "registered_by_user_id": user,
        },
    )
    connection.execute(
        cast(Table, LabExecutionProfile.__table__).insert(),
        {
            "id": profile,
            "organisation_id": org,
            "manifest": {},
            "manifest_digest": "e" * 64,
            "created_at": NOW,
            "created_by_user_id": user,
        },
    )
    return {
        "id": str(uuid4()),
        "organisation_id": org,
        "request_id": str(uuid4()),
        "request_digest": "f" * 64,
        "challenge_version_id": challenge,
        "profile_id": profile,
        "manifest": {},
        "manifest_digest": "a" * 64,
        "created_at": NOW,
        "created_by_user_id": user,
    }


def test_0047_preserves_populated0046_parity_tenant_keys_and_retained_history(
    tmp_path, monkeypatch
):
    config, url, org, before = database(tmp_path, monkeypatch)
    command.upgrade(config, "20261116_0047")
    engine = build_engine(url)

    @event.listens_for(engine, "connect")
    def enforce_keys(connection, _):
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = False

    inspector = inspect(engine)
    for name in TABLES:
        table = Base.metadata.tables[name]
        assert {c["name"]: c["nullable"] for c in inspector.get_columns(name)} == {
            c.name: c.nullable for c in table.columns
        }
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            (c["name"], tuple(c["column_names"]))
            for c in inspector.get_unique_constraints(name)
        } == {
            (c.name, tuple(x.name for x in c.columns))
            for c in table.constraints
            if isinstance(c, UniqueConstraint)
        }
        assert {
            (
                c["name"],
                tuple(c["constrained_columns"]),
                c["referred_table"],
                tuple(c["referred_columns"]),
                c["options"].get("ondelete"),
            )
            for c in inspector.get_foreign_keys(name)
        } == {
            (
                c.name,
                tuple(x.name for x in c.columns),
                c.referred_table.name,
                tuple(e.column.name for e in c.elements),
                c.ondelete,
            )
            for c in table.constraints
            if isinstance(c, ForeignKeyConstraint)
        }
        assert {
            (i["name"], tuple(i["column_names"])) for i in inspector.get_indexes(name)
        } == {(i.name, tuple(c.name for c in i.columns)) for i in table.indexes}
    with engine.begin() as connection:
        assert (
            dict(
                connection.execute(
                    select(Organisation.__table__).where(Organisation.id == org)
                )
                .mappings()
                .one()
            )
            == before
        )
        record = parents(connection, org)
        connection.execute(cast(Table, LabCandidatePlan.__table__).insert(), record)
        slot = {
            "id": str(uuid4()),
            "organisation_id": org,
            "plan_id": record["id"],
            "request_id": str(uuid4()),
            "ordinal": 1,
            "variant_key": "baseline",
            "replication": 1,
        }
        connection.execute(cast(Table, LabCandidatePlanSlot.__table__).insert(), slot)
        foreign = str(uuid4())
        connection.execute(
            cast(Table, Organisation.__table__).insert(),
            {"id": foreign, "slug": foreign, "name": "Foreign", "mode": "real"},
        )
        slot_changes: list[dict[str, object]] = [
            {"ordinal": 0},
            {"replication": 3},
            {"variant_key": "agent"},
            {"request_id": slot["request_id"], "ordinal": 2, "variant_key": "variant"},
            {"organisation_id": foreign},
            {},
        ]
        for change in slot_changes:
            with pytest.raises(IntegrityError), connection.begin_nested():
                connection.execute(
                    cast(Table, LabCandidatePlanSlot.__table__).insert(),
                    {**slot, "id": str(uuid4()), "request_id": str(uuid4()), **change},
                )
        other = parents(connection, foreign)
        for change in [
            {"challenge_version_id": record["challenge_version_id"]},
            {"profile_id": record["profile_id"]},
            {"created_by_user_id": record["created_by_user_id"]},
            {"manifest_digest": "g" * 64},
        ]:
            with pytest.raises(IntegrityError), connection.begin_nested():
                connection.execute(
                    cast(Table, LabCandidatePlan.__table__).insert(),
                    {**other, "id": str(uuid4()), "request_id": str(uuid4()), **change},
                )
    engine.dispose()
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261116_0046")
    engine = build_engine(url)
    assert set(TABLES) <= set(inspect(engine).get_table_names())
    with engine.connect() as connection:
        assert connection.scalar(select(LabCandidatePlan.id)) == record["id"]
    engine.dispose()


def test_0047_empty_downgrade_preserves_preexisting_tenant(tmp_path, monkeypatch):
    config, url, org, before = database(tmp_path, monkeypatch)
    command.upgrade(config, "20261116_0047")
    command.downgrade(config, "20261116_0046")
    engine = build_engine(url)
    assert not set(TABLES) & set(inspect(engine).get_table_names())
    with engine.connect() as connection:
        assert (
            dict(
                connection.execute(
                    select(Organisation.__table__).where(Organisation.id == org)
                )
                .mappings()
                .one()
            )
            == before
        )
    engine.dispose()
