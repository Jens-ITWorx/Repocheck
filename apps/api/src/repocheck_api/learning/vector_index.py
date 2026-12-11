"""Explicit, repeatable local pgvector activation; checks are read-only by default."""

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
import time
from collections.abc import Sequence

from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url

from repocheck_api.db import build_engine
from repocheck_api.settings import Settings

BATCH_SIZE = 1000
APPLY_BUDGET_SECONDS = 120
TABLE = "public.lesson_embeddings"
INDEX = "public.ix_lesson_embeddings_hnsw"


class VectorIndexError(Exception):
    """Fixed safe error; never contains SQL, stored data, or connection details."""


def _scalar(connection, sql):
    return connection.execute(text(sql)).scalar()


def _inspect(connection):
    available = bool(
        _scalar(
            connection,
            "SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector')",
        )
    )
    extension_schema = _scalar(
        connection,
        "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'vector'",
    )
    privileged = bool(
        _scalar(
            connection, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user"
        )
    )
    table = (
        _scalar(connection, "SELECT to_regclass('public.lesson_embeddings')")
        is not None
    )
    report = {
        "schemaVersion": "semantic-index-status-v1",
        "extensionAvailable": available,
        "extensionInstalled": extension_schema is not None,
        "tablePresent": table,
        "applyAllowed": privileged,
        "vectorColumnReady": False,
        "indexReady": False,
        "pendingRows": 0,
        "indexedRows": 0,
        "unsupportedDimensionRows": 0,
    }
    if extension_schema not in (None, "public"):
        raise VectorIndexError("SEMANTIC_INDEX_EXTENSION_SCHEMA_UNSUPPORTED")
    if not table:
        return report
    column = _scalar(
        connection,
        "SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a WHERE a.attrelid = to_regclass('public.lesson_embeddings') AND a.attname = 'embedding_v' AND NOT a.attisdropped",
    )
    if column not in (None, "vector(384)", "public.vector(384)"):
        raise VectorIndexError("SEMANTIC_INDEX_COLUMN_CONFLICT")
    report["vectorColumnReady"] = column is not None
    index_exists = (
        _scalar(connection, "SELECT to_regclass('public.ix_lesson_embeddings_hnsw')")
        is not None
    )
    if index_exists:
        valid = _scalar(
            connection,
            "SELECT i.indisvalid AND i.indisready AND am.amname = 'hnsw' AND i.indnkeyatts = 1 AND a.attname = 'embedding_v' AND opc.opcname = 'vector_cosine_ops' FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_am am ON am.oid = c.relam JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] JOIN pg_opclass opc ON opc.oid = i.indclass[0] WHERE i.indexrelid = to_regclass('public.ix_lesson_embeddings_hnsw') AND i.indrelid = to_regclass('public.lesson_embeddings')",
        )
        if valid is not True:
            raise VectorIndexError("SEMANTIC_INDEX_INDEX_CONFLICT")
        report["indexReady"] = True
    eligible = int(
        _scalar(
            connection,
            "SELECT count(*) FROM public.lesson_embeddings WHERE dimensions = 384",
        )
    )
    indexed = (
        int(
            _scalar(
                connection,
                "SELECT count(*) FROM public.lesson_embeddings WHERE dimensions = 384 AND embedding_v IS NOT NULL",
            )
        )
        if column is not None
        else 0
    )
    report["pendingRows"], report["indexedRows"] = eligible - indexed, indexed
    report["unsupportedDimensionRows"] = int(
        _scalar(
            connection,
            "SELECT count(*) FROM public.lesson_embeddings WHERE dimensions <> 384",
        )
    )
    return report


def _vector(value):
    if (
        type(value) is not list
        or len(value) != 384
        or not all(type(item) in (int, float) for item in value)
    ):
        raise VectorIndexError("SEMANTIC_INDEX_INVALID_EMBEDDING")
    try:
        # pgvector stores float4. Reject overflow before sending bound values.
        if not all(
            math.isfinite(item) and abs(item) <= 3.4028234663852886e38 for item in value
        ):
            raise ValueError
        if not any(
            struct.unpack("f", struct.pack("f", item))[0] != 0 for item in value
        ):
            raise ValueError
        return json.dumps(value, separators=(",", ":"), allow_nan=False)
    except ValueError, OverflowError:
        raise VectorIndexError("SEMANTIC_INDEX_INVALID_EMBEDDING") from None


def setup_vector_index(engine: Engine, *, apply: bool = False):
    """One atomic bounded batch. Invalid data or SQL errors roll it all back."""
    if engine.dialect.name != "postgresql":
        raise VectorIndexError("SEMANTIC_INDEX_POSTGRESQL_REQUIRED")
    started = time.monotonic()
    try:
        with engine.begin() as connection:
            if not apply:
                connection.execute(text("SET TRANSACTION READ ONLY"))
            connection.execute(text("SET LOCAL lock_timeout = '3000ms'"))
            connection.execute(
                text(
                    "SET LOCAL statement_timeout = '120000ms'"
                    if apply
                    else "SET LOCAL statement_timeout = '30000ms'"
                )
            )
            connection.execute(text("SET LOCAL search_path = pg_catalog, public"))
            report = _inspect(connection)
            if not apply:
                return {**report, "mode": "check", "backfilledRows": 0}
            if not report["applyAllowed"]:
                raise VectorIndexError("SEMANTIC_INDEX_PRIVILEGED_ROLE_REQUIRED")
            if not report["extensionAvailable"]:
                raise VectorIndexError("SEMANTIC_INDEX_EXTENSION_UNAVAILABLE")
            if not report["tablePresent"]:
                raise VectorIndexError("SEMANTIC_INDEX_TABLE_MISSING")
            if (
                _scalar(connection, "SELECT pg_try_advisory_xact_lock(744511430)")
                is not True
            ):
                raise VectorIndexError("SEMANTIC_INDEX_BUSY")
            connection.execute(
                text("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
            )
            if not report["vectorColumnReady"]:
                connection.execute(
                    text(
                        "ALTER TABLE public.lesson_embeddings ADD COLUMN IF NOT EXISTS embedding_v public.vector(384)"
                    )
                )
            # Serialize only this short activation batch with the normal writer;
            # concurrent inserts/refreshes wait for the same bounded table lock.
            connection.execute(
                text("LOCK TABLE public.lesson_embeddings IN SHARE ROW EXCLUSIVE MODE")
            )
            rows = list(
                connection.execute(
                    text(
                        "SELECT organisation_id, lesson_version_id, model, embedding FROM public.lesson_embeddings WHERE dimensions = 384 AND embedding_v IS NULL ORDER BY organisation_id, lesson_version_id, model LIMIT 1000"
                    )
                )
            )
            vectors = [(row, _vector(row[3])) for row in rows]
            for row, vector in vectors:
                if time.monotonic() - started > APPLY_BUDGET_SECONDS:
                    raise VectorIndexError("SEMANTIC_INDEX_TIME_BUDGET_EXCEEDED")
                connection.execute(
                    text(
                        "UPDATE public.lesson_embeddings SET embedding_v = CAST(:vector AS public.vector) WHERE organisation_id = :organisation AND lesson_version_id = :version AND model = :model AND embedding_v IS NULL"
                    ),
                    {
                        "vector": vector,
                        "organisation": row[0],
                        "version": row[1],
                        "model": row[2],
                    },
                )
            if not report["indexReady"]:
                connection.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_lesson_embeddings_hnsw ON public.lesson_embeddings USING hnsw (embedding_v public.vector_cosine_ops)"
                    )
                )
            return {
                **_inspect(connection),
                "mode": "apply",
                "backfilledRows": len(vectors),
            }
    except VectorIndexError:
        raise
    except Exception:
        raise VectorIndexError("SEMANTIC_INDEX_DATABASE_UNAVAILABLE") from None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect local lesson vector-index readiness; --apply explicitly activates/backfills one bounded batch."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply an atomic activation/backfill batch to the configured local PostgreSQL database.",
    )
    args = parser.parse_args(argv)
    engine = None
    try:
        url = make_url(Settings.from_env().database_url)
        if url.get_backend_name() != "postgresql":
            raise VectorIndexError("SEMANTIC_INDEX_POSTGRESQL_REQUIRED")
        engine = build_engine(
            url.update_query_dict({"connect_timeout": "5"}).render_as_string(
                hide_password=False
            )
        )
        report = setup_vector_index(engine, apply=args.apply)
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return 0
    except VectorIndexError as exc:
        print(
            json.dumps(
                {
                    "schemaVersion": "semantic-index-status-v1",
                    "status": "refused",
                    "code": str(exc),
                },
                separators=(",", ":"),
            )
        )
        return 2
    except Exception:
        print(
            '{"schemaVersion":"semantic-index-status-v1","status":"refused","code":"SEMANTIC_INDEX_CONFIGURATION_UNAVAILABLE"}'
        )
        return 2
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
