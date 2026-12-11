"""Describe the exact local Git migration path between two release commits."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = "apps/api/migrations/versions/"
SHA1 = re.compile(r"[0-9a-f]{40}")
REVISION = re.compile(r"[0-9]{8}_[0-9]{4}")
FILENAME = re.compile(r"([0-9]{8}_[0-9]{4})_[a-z0-9_]+\.py")
MAX_MIGRATIONS = 256
MAX_MIGRATION_BYTES = 256 * 1024
MAX_GIT_OUTPUT = 8 * 1024 * 1024


class UpgradePathError(ValueError):
    """The supplied release pair could not establish a linear upgrade path."""


@dataclass(frozen=True)
class Migration:
    path: str
    parent: str | None
    sha256: str


def _git(*args: str, input_bytes: bytes | None = None) -> bytes:
    git = shutil.which("git")
    if git is None:
        raise UpgradePathError
    result = subprocess.run(  # noqa: S603 -- command and arguments are scoped to local Git objects.
        [git, "--no-replace-objects", *args],
        cwd=ROOT,
        input=input_bytes,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode or len(result.stdout) > MAX_GIT_OUTPUT:
        raise UpgradePathError
    return result.stdout


def _tree(revision: str) -> dict[str, str]:
    entries = _git("ls-tree", "-r", "-z", revision, "--", VERSIONS).split(b"\0")
    result = {}
    for entry in filter(None, entries):
        meta, path = entry.decode("ascii").split("\t", 1)
        mode, kind, blob = meta.split(" ")
        if (
            mode != "100644"
            or kind != "blob"
            or not SHA1.fullmatch(blob)
            or not path.startswith(VERSIONS)
            or not FILENAME.fullmatch(path[len(VERSIONS) :])
        ):
            raise UpgradePathError
        result[path] = blob
    if not 0 < len(result) <= MAX_MIGRATIONS:
        raise UpgradePathError
    return result


def _migration(path: str, content: bytes) -> tuple[str, Migration]:
    fields = {"revision", "down_revision", "branch_labels", "depends_on"}
    values: dict[str, object] = {}
    for node in ast.parse(content, filename=path).body:
        match node:
            case ast.Assign(targets=[ast.Name(id=name)], value=value):
                pass
            case ast.AnnAssign(target=ast.Name(id=name), value=value) if (
                value is not None
            ):
                pass
            case _:
                continue
        if name in fields:
            if name in values:
                raise UpgradePathError
            values[name] = ast.literal_eval(value)
    revision = values.get("revision")
    parent = values.get("down_revision")
    if (
        set(values) != fields
        or not isinstance(revision, str)
        or not REVISION.fullmatch(revision)
        or not path[len(VERSIONS) :].startswith(f"{revision}_")
        or (
            parent is not None
            and (not isinstance(parent, str) or not REVISION.fullmatch(parent))
        )
        or values["branch_labels"] is not None
        or values["depends_on"] is not None
    ):
        raise UpgradePathError
    return revision, Migration(path, parent, hashlib.sha256(content).hexdigest())


def _read_migrations(files: dict[str, str]) -> dict[str, Migration]:
    request = ("\n".join(files.values()) + "\n").encode("ascii")
    stream = _git("cat-file", "--batch", input_bytes=request)
    result: dict[str, Migration] = {}
    offset = 0
    for path, blob in files.items():
        header_end = stream.find(b"\n", offset)
        if header_end < offset:
            raise UpgradePathError
        returned, kind, raw_size = stream[offset:header_end].decode("ascii").split()
        size = int(raw_size)
        content_end = header_end + 1 + size
        if (
            returned != blob
            or kind != "blob"
            or not 0 < size <= MAX_MIGRATION_BYTES
            or stream[content_end : content_end + 1] != b"\n"
        ):
            raise UpgradePathError
        revision, migration = _migration(path, stream[header_end + 1 : content_end])
        if revision in result:
            raise UpgradePathError
        result[revision] = migration
        offset = content_end + 1
    if offset != len(stream):
        raise UpgradePathError
    return result


def _linear_order(migrations: dict[str, Migration]) -> list[str]:
    by_parent: dict[str | None, str] = {}
    for revision, entry in migrations.items():
        if entry.parent in by_parent:
            raise UpgradePathError
        by_parent[entry.parent] = revision
    ordered: list[str] = []
    parent = None
    while (revision := by_parent.get(parent)) is not None:
        ordered.append(revision)
        parent = revision
    if len(ordered) != len(migrations):
        raise UpgradePathError
    return ordered


def describe_upgrade(previous: str, proposed: str) -> dict:
    for revision in (previous, proposed):
        if (
            not SHA1.fullmatch(revision)
            or _git("cat-file", "-t", revision).strip() != b"commit"
        ):
            raise UpgradePathError
    _git("merge-base", "--is-ancestor", previous, proposed)
    former = _tree(previous)
    candidate = _tree(proposed)
    if any(candidate.get(path) != blob for path, blob in former.items()):
        raise UpgradePathError
    migrations = _read_migrations(candidate)
    ordered = _linear_order(migrations)
    old_count = len(former)
    if {migrations[item].path for item in ordered[:old_count]} != set(former):
        raise UpgradePathError
    return {
        "schemaVersion": "vulnweave-upgrade-path-v1",
        "status": "source-path-verified",
        "previousCommit": previous,
        "candidateCommit": proposed,
        "previousMigration": ordered[old_count - 1],
        "candidateMigration": ordered[-1],
        "upgradeSteps": [
            {
                "revision": item,
                "path": migrations[item].path,
                "sha256": migrations[item].sha256,
            }
            for item in ordered[old_count:]
        ],
    }


def _observe_postgres_revision() -> str:
    """Read the active schema's sole version using a bounded read-only session."""
    from sqlalchemy import column, create_engine, select, table, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.pool import NullPool
    from sqlalchemy.sql.elements import quoted_name

    url = make_url(os.environ["REPOCHECK_DATABASE_URL"])
    if (
        url.drivername != "postgresql+psycopg"
        or not url.host
        or "," in url.host
        or not url.database
        or set(url.query) - {"connect_timeout"}
    ):
        raise UpgradePathError
    timeout = url.query.get("connect_timeout", "5")
    if (
        not isinstance(timeout, str)
        or not re.fullmatch(r"[0-9]{1,2}", timeout)
        or not 1 <= int(timeout) <= 5
    ):
        raise UpgradePathError
    engine = create_engine(
        url.set(query={**url.query, "connect_timeout": timeout}),
        poolclass=NullPool,
    )
    try:
        with engine.begin() as connection:
            connection.execute(text("SET TRANSACTION READ ONLY"))
            connection.execute(text("SET LOCAL statement_timeout = '5s'"))
            connection.execute(text("SET LOCAL lock_timeout = '2s'"))
            schema = connection.scalar(text("SELECT pg_catalog.current_schema()"))
            if not isinstance(schema, str) or not schema:
                raise UpgradePathError
            relation = connection.scalar(
                text(
                    "SELECT c.relkind FROM pg_catalog.pg_class c "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = :schema AND c.relname = 'alembic_version'"
                ),
                {"schema": schema},
            )
            if relation != "r":
                raise UpgradePathError
            versions = table(
                "alembic_version",
                column("version_num"),
                schema=quoted_name(schema, True),
            )
            revisions = connection.scalars(
                select(versions.c.version_num).limit(2)
            ).all()
    finally:
        engine.dispose()
    if (
        len(revisions) != 1
        or not isinstance(revisions[0], str)
        or not REVISION.fullmatch(revisions[0])
    ):
        raise UpgradePathError
    return revisions[0]


def describe_image_rollback(path: dict, observed: str) -> dict:
    target = path["previousMigration"]
    if observed == target:
        status = "rollback-target-schema-match"
    elif any(step["revision"] == observed for step in path["upgradeSteps"]):
        status = "database-ahead-of-rollback-target"
    else:
        status = "database-schema-outside-verified-path"
    return {
        "schemaVersion": "vulnweave-image-rollback-check-v1",
        "status": status,
        "rollbackTargetCommit": path["previousCommit"],
        "rollbackTargetMigration": target,
        "candidateCommit": path["candidateCommit"],
        "observedMigration": observed,
    }


def describe_database_upgrade(path: dict, observed: str) -> dict:
    baseline = path["previousMigration"]
    candidate = path["candidateMigration"]
    if observed == baseline:
        status = (
            "no-schema-upgrade-required"
            if baseline == candidate
            else "upgrade-baseline-schema-match"
        )
    elif observed == candidate:
        status = "database-already-at-candidate-head"
    elif any(step["revision"] == observed for step in path["upgradeSteps"]):
        status = "database-partway-through-upgrade"
    else:
        status = "database-schema-outside-verified-path"
    return {
        "schemaVersion": "vulnweave-database-upgrade-check-v1",
        "status": status,
        "previousCommit": path["previousCommit"],
        "previousMigration": baseline,
        "candidateCommit": path["candidateCommit"],
        "candidateMigration": candidate,
        "observedMigration": observed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous")
    parser.add_argument("proposed")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument(
        "--check-image-rollback",
        action="store_true",
        help="compare the rollback target head with the read-only PostgreSQL revision",
    )
    checks.add_argument(
        "--check-database-upgrade",
        action="store_true",
        help="compare the upgrade baseline head with the read-only PostgreSQL revision",
    )
    args = parser.parse_args()
    try:
        result = describe_upgrade(args.previous, args.proposed)
    except (
        OSError,
        ValueError,
        TypeError,
        SyntaxError,
        subprocess.TimeoutExpired,
    ) as _exc:
        print(json.dumps({"status": "upgrade-path-unverified"}))
        return 1
    if args.check_image_rollback or args.check_database_upgrade:
        try:
            observed = _observe_postgres_revision()
        except Exception:
            print(json.dumps({"status": "database-schema-unverified"}))
            return 2
        if args.check_image_rollback:
            report = describe_image_rollback(result, observed)
            success = report["status"] == "rollback-target-schema-match"
        else:
            report = describe_database_upgrade(result, observed)
            success = report["status"] in {
                "upgrade-baseline-schema-match",
                "no-schema-upgrade-required",
            }
        print(json.dumps(report, separators=(",", ":")))
        return 0 if success else 1
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
