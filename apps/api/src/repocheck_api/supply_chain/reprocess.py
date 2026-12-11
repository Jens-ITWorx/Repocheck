"""Operator job: reprocess an organisation's SBOMs with the current adapter versions.

    python -m repocheck_api.supply_chain.reprocess --organisation <uuid> \\
        [--limit 100] [--dry-run]

Each SBOM is reprocessed in its own transaction, so a failure never undoes
another. The job is idempotent and resumable: it recomputes which current
projections are stale on every run, and a projection that is already current
or already superseded is skipped. Previous projections are never changed.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections import Counter

from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.supply_chain.service import (
    SupplyChainError,
    VerifiedReader,
    reprocess_sbom,
    stale_sbom_ids,
)

JOB_ACTOR_TYPE = "operator"
JOB_ACTOR_ID = "sbom-reprocess-job"
MAX_LIMIT = 1000


def run_reprocess(
    sessions: sessionmaker[Session],
    reader: VerifiedReader,
    *,
    organisation_id: str,
    enabled_adapters: tuple[str, ...],
    limit: int,
    dry_run: bool = False,
) -> dict[str, object]:
    if not 1 <= limit <= MAX_LIMIT:
        raise ValueError("limit out of range")
    with sessions() as session:
        candidates = stale_sbom_ids(
            session,
            organisation_id=organisation_id,
            enabled_adapters=enabled_adapters,
            limit=limit,
        )
    outcome: Counter[str] = Counter()
    if dry_run:
        return {"candidates": len(candidates), "dryRun": True}
    request_id = str(uuid.uuid7())
    for sbom_id in candidates:
        try:
            with sessions() as session, session.begin():
                reprocess_sbom(
                    session,
                    organisation_id=organisation_id,
                    sbom_id=sbom_id,
                    actor_type=JOB_ACTOR_TYPE,
                    actor_id=JOB_ACTOR_ID,
                    reader=reader,
                    request_id=request_id,
                    enabled_adapters=enabled_adapters,
                )
            outcome["reprocessed"] += 1
        except SupplyChainError as exc:
            # Already current/superseded means another run got there first.
            key = (
                "skipped"
                if exc.code in {"SBOM_ALREADY_CURRENT", "SBOM_SUPERSEDED"}
                else exc.code
            )
            outcome[key] += 1
    return {"candidates": len(candidates), "dryRun": False, **dict(outcome)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="repocheck_api.supply_chain.reprocess")
    parser.add_argument("--organisation", required=True)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        organisation_id = str(uuid.UUID(args.organisation))
    except ValueError:
        print("Invalid organisation id.", file=sys.stderr)
        return 2
    from repocheck_api.db import build_engine, build_session_factory
    from repocheck_api.evidence.storage import from_settings
    from repocheck_api.settings import Settings

    try:
        settings = Settings.from_env()
        engine = build_engine(settings.database_url)
        reader = from_settings(settings)
        result = run_reprocess(
            build_session_factory(engine),
            reader,
            organisation_id=organisation_id,
            enabled_adapters=settings.sbom_adapters,
            limit=args.limit,
            dry_run=args.dry_run,
        )
    except Exception:
        # Configuration and driver errors can include URLs or credentials.
        print("SBOM reprocessing failed; diagnostics were redacted.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
