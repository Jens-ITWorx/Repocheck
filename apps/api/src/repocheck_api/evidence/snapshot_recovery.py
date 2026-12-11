"""Check a single-drive MinIO snapshot against an isolated restored database."""

from __future__ import annotations

import argparse
import re
import stat
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.evidence.reconcile import _reconcile
from repocheck_api.evidence.storage import _validate_key
from repocheck_api.models import Organisation


def _exists_directory(path: Path) -> bool:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(mode):
        raise ValueError("Snapshot entry is not a directory.")
    return True


class SnapshotObjects:
    def __init__(self, root: Path, bucket: str) -> None:
        if (
            not root.is_absolute()
            or re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) is None
            or not _exists_directory(root)
        ):
            raise ValueError("Invalid snapshot root or bucket.")
        self.bucket = root / bucket
        if not _exists_directory(self.bucket):
            raise ValueError("Snapshot bucket is missing.")

    def is_absent(self, key: str, *, sha256: str) -> bool:
        _validate_key(key, sha256)
        path = self.bucket
        for segment in key.split("/"):
            path = path / segment
            if not _exists_directory(path):
                return True
        metadata = (path / "xl.meta").lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0:
            raise ValueError("Snapshot object metadata is invalid.")
        return False

    def require_present(self, key: str, *, sha256: str, size_bytes: int) -> None:
        if self.is_absent(key, sha256=sha256):
            raise ValueError("Snapshot object is missing.")


def inspect_snapshot(
    session: Session, snapshot: SnapshotObjects
) -> tuple[int, int, int]:
    """Count stored and retired entries separately, leaving blob integrity to S3 reconciliation."""
    checked = 0
    present = 0
    retired = 0
    organisations = session.scalars(
        select(Organisation.id)
        .order_by(Organisation.id)
        .execution_options(yield_per=100)
    )
    for organisation_id in organisations:
        result = _reconcile(
            session,
            snapshot.require_present,
            organisation_id=organisation_id,
            verify_absence=snapshot.is_absent,
        )
        if result.failed:
            raise ValueError("Snapshot reconciliation failed.")
        checked += result.checked
        present += result.verified
        retired += result.retired
    return checked, present, retired


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-root", required=True, type=Path)
    parser.add_argument("--bucket", required=True)
    args = parser.parse_args()
    engine = None
    try:
        snapshot = SnapshotObjects(args.snapshot_root, args.bucket)
        # The rehearsal uses an unexposed PostgreSQL container on the same loopback.
        engine = build_engine(
            "postgresql+psycopg://postgres:restore-test@127.0.0.1:5432/restored?connect_timeout=5"
        )
        sessions = build_session_factory(engine)
        with sessions() as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            checked, present, retired = inspect_snapshot(session, snapshot)
        print(f"{checked} {present} {retired}")
        return 0
    except Exception:
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
