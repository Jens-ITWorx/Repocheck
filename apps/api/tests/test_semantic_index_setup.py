from __future__ import annotations

import copy
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from repocheck_api.db import build_engine
from repocheck_api.learning import vector_index


class Result:
    def __init__(self, value=None, rows=()):
        self.value, self.rows = value, rows

    def scalar(self):
        return self.value

    def __iter__(self):
        return iter(self.rows)


class LocalPostgres:
    dialect = SimpleNamespace(name="postgresql")

    def __init__(self, rows=2):
        self.state: dict[str, Any] = {
            "available": True,
            "installed": False,
            "privileged": True,
            "table": True,
            "column": False,
            "index": False,
            "index_valid": True,
            "rows": [
                ("org", str(i), "model", [1.0] + [0.0] * 383, False)
                for i in range(rows)
            ],
        }
        self.sql = []
        self.parameters = []
        self.rollbacks = 0
        self.disposed = False

    @contextmanager
    def begin(self):
        before = copy.deepcopy(self.state)
        try:
            yield self
        except Exception:
            self.state = before
            self.rollbacks += 1
            raise

    def dispose(self):
        self.disposed = True

    def execute(self, statement, parameters=None):
        sql = str(statement)
        self.sql.append(sql)
        if parameters is not None:
            self.parameters.append(parameters)
        if "pg_available_extensions" in sql:
            return Result(self.state["available"])
        if "FROM pg_extension" in sql:
            return Result("public" if self.state["installed"] else None)
        if "SELECT rolsuper" in sql:
            return Result(self.state["privileged"])
        if sql == "SELECT to_regclass('public.lesson_embeddings')":
            return Result("lesson_embeddings" if self.state["table"] else None)
        if "SELECT format_type" in sql:
            return Result("vector(384)" if self.state["column"] else None)
        if sql == "SELECT to_regclass('public.ix_lesson_embeddings_hnsw')":
            return Result("ix_lesson_embeddings_hnsw" if self.state["index"] else None)
        if "SELECT i.indisvalid" in sql:
            return Result(self.state["index_valid"])
        if "SELECT count(*)" in sql:
            if "dimensions <> 384" in sql:
                return Result(3)
            if "embedding_v IS NOT NULL" in sql:
                return Result(sum(row[4] for row in self.state["rows"]))
            return Result(len(self.state["rows"]))
        if "pg_try_advisory_xact_lock" in sql:
            return Result(True)
        if sql.startswith("CREATE EXTENSION"):
            self.state["installed"] = True
        elif sql.startswith("ALTER TABLE"):
            self.state["column"] = True
        elif sql.startswith("CREATE INDEX"):
            self.state["index"] = True
        elif sql.startswith("SELECT organisation_id"):
            return Result(
                rows=[row[:4] for row in self.state["rows"] if not row[4]][:1000]
            )
        elif sql.startswith("UPDATE"):
            assert parameters is not None
            self.state["rows"] = [
                (*row[:4], True)
                if row[:3]
                == (
                    parameters["organisation"],
                    parameters["version"],
                    parameters["model"],
                )
                else row
                for row in self.state["rows"]
            ]
        return Result()


def test_default_is_read_only_metadata_probe_with_no_ddl_or_vector_payload_reads():
    engine: Any = LocalPostgres()
    result = vector_index.setup_vector_index(engine)
    assert result["mode"] == "check" and result["pendingRows"] == 2
    assert not result["vectorColumnReady"] and result["unsupportedDimensionRows"] == 3
    assert engine.sql[0] == "SET TRANSACTION READ ONLY"
    assert not any(
        sql.startswith(("CREATE", "ALTER", "UPDATE", "LOCK", "SELECT organisation_id"))
        for sql in engine.sql
    )
    assert not engine.state["installed"]


def test_apply_is_atomic_bounded_idempotent_and_preserves_portable_json():
    engine: Any = LocalPostgres(rows=1001)
    original = [row[3] for row in engine.state["rows"]]
    first = vector_index.setup_vector_index(engine, apply=True)
    assert first["backfilledRows"] == 1000 and first["pendingRows"] == 1
    assert first["vectorColumnReady"] and first["indexReady"]
    assert (
        engine.sql.count("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
        == 1
    )
    assert all("embedding =" not in sql for sql in engine.sql)
    assert all(
        sql.count(":vector") == 1 for sql in engine.sql if sql.startswith("UPDATE")
    )
    assert any("lock_timeout" in sql for sql in engine.sql) and any(
        "statement_timeout" in sql for sql in engine.sql
    )
    engine.sql.clear()
    second = vector_index.setup_vector_index(engine, apply=True)
    assert second["backfilledRows"] == 1 and second["pendingRows"] == 0
    assert not any(
        sql.startswith(("ALTER TABLE", "CREATE INDEX")) for sql in engine.sql
    )
    assert [row[3] for row in engine.state["rows"]] == original
    assert vector_index.setup_vector_index(engine, apply=True)["backfilledRows"] == 0


@pytest.mark.parametrize(
    "value",
    [
        [0.0] * 384,
        [float("nan")] * 384,
        [True] * 384,
        [1e100] * 384,
        [1.0] * 383,
        [1e-100] * 384,
        "[1,2]",
    ],
)
def test_invalid_384_source_rolls_back_schema_and_all_updates(value):
    engine: Any = LocalPostgres()
    engine.state["rows"][1] = ("org", "1", "model", value, False)
    with pytest.raises(
        vector_index.VectorIndexError, match="SEMANTIC_INDEX_INVALID_EMBEDDING"
    ):
        vector_index.setup_vector_index(engine, apply=True)
    assert engine.rollbacks == 1
    assert not engine.state["column"] and not engine.state["installed"]
    assert not any(row[4] for row in engine.state["rows"])


@pytest.mark.parametrize(
    ("flag", "code"),
    [
        ("privileged", "PRIVILEGED_ROLE_REQUIRED"),
        ("available", "EXTENSION_UNAVAILABLE"),
        ("table", "TABLE_MISSING"),
    ],
)
def test_apply_prerequisites_refuse_before_any_ddl(flag, code):
    engine: Any = LocalPostgres()
    engine.state[flag] = False
    with pytest.raises(vector_index.VectorIndexError, match="SEMANTIC_INDEX_" + code):
        vector_index.setup_vector_index(engine, apply=True)
    assert not any(sql.startswith(("CREATE", "ALTER", "UPDATE")) for sql in engine.sql)


def test_wrong_existing_index_is_not_silently_reused():
    engine: Any = LocalPostgres()
    engine.state.update(installed=True, column=True, index=True, index_valid=False)
    with pytest.raises(
        vector_index.VectorIndexError, match="SEMANTIC_INDEX_INDEX_CONFLICT"
    ):
        vector_index.setup_vector_index(engine, apply=True)
    assert not any(sql.startswith(("CREATE", "ALTER", "UPDATE")) for sql in engine.sql)


def test_sqlite_denied_without_creating_any_schema():
    engine = build_engine("sqlite+pysqlite:///:memory:")
    try:
        with pytest.raises(
            vector_index.VectorIndexError, match="SEMANTIC_INDEX_POSTGRESQL_REQUIRED"
        ):
            vector_index.setup_vector_index(engine, apply=True)
    finally:
        engine.dispose()


def test_cli_default_remains_check_and_failure_never_prints_connection_details(
    monkeypatch, capsys
):
    engine: Any = LocalPostgres()
    monkeypatch.setattr(
        vector_index.Settings,
        "from_env",
        lambda: SimpleNamespace(
            database_url="postgresql+psycopg://owner:do-not-log@localhost/private"
        ),
    )
    monkeypatch.setattr(vector_index, "build_engine", lambda _url: engine)
    assert vector_index.main([]) == 0 and engine.disposed
    output = capsys.readouterr().out
    assert (
        '"mode":"check"' in output
        and "do-not-log" not in output
        and "private" not in output
    )
    engine.state["privileged"] = False
    assert vector_index.main(["--apply"]) == 2
    assert "do-not-log" not in capsys.readouterr().out
