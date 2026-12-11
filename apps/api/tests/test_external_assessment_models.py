"""Schema and migrated-storage boundaries for external assessment lineage."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from repocheck_api.db import Base, build_engine
from repocheck_api.external_assessment.schemas import Manifest, RequestBody, Tree
from repocheck_api.governance.policy_core import digest
from sqlalchemy import CheckConstraint, inspect, text
from test_external_assessments import manifest


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b",
        "https://user:secret@github.com/a/b",
        "https://github.com:443/a/b",
        "https://github.com/a/b?token=x",
        "https://127.0.0.1/a/b",
        "https://github.com/a/../b",
        "https://github.com/a/b/tree/main",
    ],
)
def test_only_bounded_public_repository_inputs(url):
    with pytest.raises(ValidationError):
        RequestBody.model_validate(
            {
                "schemaVersion": "external-assessment-request-v1",
                "repositoryUrl": url,
                "requestedRef": None,
                "profileId": str(uuid4()),
            }
        )


def test_profile_requires_exact_isolation_environment_and_tree_digest():
    value = manifest()
    value.pop("isolationEnvironmentDigest")
    with pytest.raises(ValidationError):
        Manifest.model_validate(value)
    value = {
        "schemaVersion": "assessment-tree-v1",
        "files": [],
        "fileCount": 0,
        "totalBytes": 0,
    }
    value["treeDigest"] = "sha256:" + digest(value)
    assert Tree.model_validate(value).fileCount == 0
    value["treeDigest"] = "sha256:" + "0" * 64
    with pytest.raises(ValidationError):
        Tree.model_validate(value)


def test_0034_migration_preserves_prior_bytes_parity_and_history(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'assessments.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261107_0033")
    engine = build_engine(url)
    original = '{"subjectType":"runtime_image","legacy":"retain exact canonical bytes"}'
    org, profile = str(uuid4()), str(uuid4())
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations(id,name,slug,mode) VALUES(:id,'legacy','legacy','real')"
            ),
            {"id": org},
        )
        connection.execute(
            text(
                "INSERT INTO scan_profiles(id,organisation_id,profile_key,profile_version,profile_digest,profile_snapshot,created_by_actor_type,created_by_actor_id) VALUES(:id,:org,'legacy',1,:digest,:snapshot,'service',:actor)"
            ),
            {
                "id": profile,
                "org": org,
                "digest": "a" * 64,
                "snapshot": original,
                "actor": str(uuid4()),
            },
        )
    engine.dispose()
    command.upgrade(config, "20261107_0034")
    engine = build_engine(url)
    inspector = inspect(engine)
    names = (
        "assessment_profiles",
        "assessment_qualifications",
        "assessment_qualification_evidence_pins",
        "external_assessment_jobs",
        "external_assessment_attempts",
        "scan_profile_trust",
        "issued_scan_runs",
        "immutable_target_run_counters",
        "immutable_target_digest_run_counters",
    )
    for name in names:
        table = Base.metadata.tables[name]
        assert {c["name"] for c in inspector.get_columns(name)} == set(
            table.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            (
                fk["name"],
                tuple(fk["constrained_columns"]),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk["options"].get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(name)
        } == {
            (
                fk.name,
                tuple(e.parent.name for e in fk.elements),
                fk.elements[0].column.table.name,
                tuple(e.column.name for e in fk.elements),
                fk.ondelete,
            )
            for fk in table.foreign_key_constraints
        }
    with engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT profile_snapshot FROM scan_profiles WHERE id=:id"),
                {"id": profile},
            )
            == original
        )
    engine.dispose()
    command.downgrade(config, "20261107_0033")
    command.upgrade(config, "20261107_0034")
    engine = build_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE scan_profiles SET profile_snapshot=:snapshot WHERE id=:id"),
            {"id": profile, "snapshot": '{"subjectType":"assessment_source"}'},
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261107_0033")


@pytest.mark.parametrize(
    "ref",
    [
        "branch:feature/a+b",
        "branch:release@candidate",
        "tag:v1+build",
        "branch:" + "a" * 200,
        "a" * 40,
        None,
    ],
)
def test_provider_compatible_refs_are_accepted(ref):
    parsed = RequestBody.model_validate(
        {
            "schemaVersion": "external-assessment-request-v1",
            "repositoryUrl": "https://github.com/example/project",
            "requestedRef": ref,
            "profileId": str(uuid4()),
        }
    )
    assert parsed.requestedRef == ref


@pytest.mark.parametrize(
    "ref",
    [
        "branch:" + "a" * 201,
        "branch:foo.lock",
        "branch:foo/.hidden",
        "branch:foo..bar",
        "branch:foo//bar",
        "branch:foo@{bar}",
        "branch:foo~1",
        "branch:foo bar",
        "branch:\u00e9",
        "branch:/foo",
        "branch:foo/",
        "branch:foo.",
        "branch:foo\\bar",
        "branch:",
    ],
)
def test_invalid_provider_refs_cannot_create_unreadable_history(ref):
    with pytest.raises(ValidationError):
        RequestBody.model_validate(
            {
                "schemaVersion": "external-assessment-request-v1",
                "repositoryUrl": "https://github.com/example/project",
                "requestedRef": ref,
                "profileId": str(uuid4()),
            }
        )


@pytest.mark.parametrize(
    "image", ["example.invalid//scanner", "example.invalid/../scanner"]
)
def test_api_manifest_rejects_product_incompatible_image_paths(image):
    value = manifest()
    value["imageReference"] = image + "@sha256:" + "a" * 64
    with pytest.raises(ValidationError):
        Manifest.model_validate(value)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner-/project",
        "https://github.com/owner/project.",
        "https://github.com/owner/project.git.git",
        "https://github.com/owner/project.git.GIT",
        "https://github.com/owner/project.GIT.git",
    ],
)
def test_noncanonical_provider_url_cannot_create_unreadable_history(url):
    with pytest.raises(ValidationError):
        RequestBody.model_validate(
            {
                "schemaVersion": "external-assessment-request-v1",
                "repositoryUrl": url,
                "requestedRef": None,
                "profileId": str(uuid4()),
            }
        )


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/Owner/Project",
        "https://github.com/Owner/Project/",
        "https://github.com/Owner/Project.git",
        "https://github.com/Owner/Project.GIT",
    ],
)
def test_canonical_repository_normalization_is_idempotent(url):
    from repocheck_api.external_assessment.schemas import canonical_repository

    value = canonical_repository(url)
    assert value == "https://github.com/owner/project"
    assert canonical_repository(value) == value
