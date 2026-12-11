from __future__ import annotations

import json
import runpy
import sys
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock

import pytest
import sqlalchemy

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/check_upgrade_path.py"


def test_candidate_rewriting_a_baseline_migration_is_refused(monkeypatch):
    tool = runpy.run_path(str(SCRIPT))
    describe = tool["describe_upgrade"]
    previous, candidate = "1" * 40, "2" * 40
    path = tool["VERSIONS"] + "20260930_0001_identity.py"

    def git(*args):
        if args[0] == "cat-file":
            return b"commit\n"
        assert args == ("merge-base", "--is-ancestor", previous, candidate)
        return b""

    def tree(commit):
        return {path: ("a" if commit == previous else "b") * 40}

    monkeypatch.setitem(describe.__globals__, "_git", git)
    monkeypatch.setitem(describe.__globals__, "_tree", tree)
    with pytest.raises(tool["UpgradePathError"]):
        describe(previous, candidate)


def test_migration_graph_refuses_branches_and_disconnected_revisions():
    tool = runpy.run_path(str(SCRIPT))
    migration = tool["Migration"]
    linear_order = tool["_linear_order"]
    first, second, third = "20260930_0001", "20260930_0002", "20260930_0003"
    baseline = migration("first", None, "a" * 64)
    assert linear_order(
        {second: migration("second", first, "b" * 64), first: baseline}
    ) == [
        first,
        second,
    ]
    for parent in (first, "20260930_0004"):
        with pytest.raises(tool["UpgradePathError"]):
            linear_order(
                {
                    first: baseline,
                    second: migration("second", first, "b" * 64),
                    third: migration("third", parent, "c" * 64),
                }
            )


def test_rollback_checks_the_exact_baseline_and_fails_closed(monkeypatch, capsys):
    tool = runpy.run_path(str(SCRIPT))
    main = tool["main"]
    path = {
        "previousCommit": "1" * 40,
        "candidateCommit": "2" * 40,
        "previousMigration": "20261009_0009",
        "upgradeSteps": [{"revision": "20261014_0010"}, {"revision": "20261116_0049"}],
    }
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            path["previousCommit"],
            path["candidateCommit"],
            "--check-image-rollback",
        ],
    )
    monkeypatch.setitem(main.__globals__, "describe_upgrade", Mock(return_value=path))
    observe = Mock(
        side_effect=[
            "20261009_0009",
            "20261014_0010",
            "20261117_1000",
            RuntimeError("sensitive"),
        ]
    )
    monkeypatch.setitem(main.__globals__, "_observe_postgres_revision", observe)
    for exit_code, status in (
        (0, "rollback-target-schema-match"),
        (1, "database-ahead-of-rollback-target"),
        (1, "database-schema-outside-verified-path"),
        (2, "database-schema-unverified"),
    ):
        assert main() == exit_code
        output = capsys.readouterr().out
        assert f'"{status}"' in output
        assert "sensitive" not in output


def test_schema_observation_is_read_only_and_refuses_multiple_heads(monkeypatch):
    tool = runpy.run_path(str(SCRIPT))
    observe = tool["_observe_postgres_revision"]
    monkeypatch.setenv(
        "REPOCHECK_DATABASE_URL", "postgresql+psycopg://reader@127.0.0.1/rehearsal"
    )
    connection = Mock()
    connection.scalar.side_effect = ["fixture_schema", "r", "fixture_schema", "r"]
    connection.scalars.return_value.all.side_effect = [
        ["20261009_0009"],
        ["20261009_0009", "20261116_0049"],
    ]
    engine = Mock()
    engine.begin.side_effect = lambda: nullcontext(connection)
    create_engine = Mock(return_value=engine)
    monkeypatch.setattr(sqlalchemy, "create_engine", create_engine)
    assert observe() == "20261009_0009"
    statement = connection.scalars.call_args.args[0]
    assert '"fixture_schema".alembic_version' in str(statement)
    assert list(statement.compile().params.values()) == [2]
    assert [str(call.args[0]) for call in connection.execute.call_args_list] == [
        "SET TRANSACTION READ ONLY",
        "SET LOCAL statement_timeout = '5s'",
        "SET LOCAL lock_timeout = '2s'",
    ]
    assert create_engine.call_args.args[0].query == {"connect_timeout": "5"}

    with pytest.raises(tool["UpgradePathError"]):
        observe()
    assert engine.dispose.call_count == 2


def test_upgrade_probe_distinguishes_exact_baseline_from_partial_or_unknown_schema(
    monkeypatch, capsys
):
    tool = runpy.run_path(str(SCRIPT))
    main = tool["main"]
    path = {
        "previousCommit": "1" * 40,
        "candidateCommit": "2" * 40,
        "previousMigration": "20261009_0009",
        "candidateMigration": "20261116_0049",
        "upgradeSteps": [{"revision": "20261014_0010"}, {"revision": "20261116_0049"}],
    }
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            path["previousCommit"],
            path["candidateCommit"],
            "--check-database-upgrade",
        ],
    )
    describe = Mock(return_value=path)
    observe = Mock(
        side_effect=[
            "20261009_0009",
            "20261014_0010",
            "20261116_0049",
            "20260930_0001",
            RuntimeError("sensitive"),
            "20261009_0009",
        ]
    )
    monkeypatch.setitem(main.__globals__, "describe_upgrade", describe)
    monkeypatch.setitem(main.__globals__, "_observe_postgres_revision", observe)
    for expected_exit, expected_status in (
        (0, "upgrade-baseline-schema-match"),
        (1, "database-partway-through-upgrade"),
        (1, "database-already-at-candidate-head"),
        (1, "database-schema-outside-verified-path"),
        (2, "database-schema-unverified"),
    ):
        assert main() == expected_exit
        output = capsys.readouterr().out
        assert json.loads(output)["status"] == expected_status
        assert "sensitive" not in output
    describe.return_value = {
        **path,
        "candidateMigration": path["previousMigration"],
        "upgradeSteps": [],
    }
    assert main() == 0
    assert json.loads(capsys.readouterr().out) == {
        "schemaVersion": "vulnweave-database-upgrade-check-v1",
        "status": "no-schema-upgrade-required",
        "previousCommit": path["previousCommit"],
        "previousMigration": path["previousMigration"],
        "candidateCommit": path["candidateCommit"],
        "candidateMigration": path["previousMigration"],
        "observedMigration": path["previousMigration"],
    }
