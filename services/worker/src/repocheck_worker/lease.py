"""Keep a claimed scan job's PostgreSQL lease alive while it is processed."""

from __future__ import annotations

import math
import sys
import threading
import time
from collections.abc import Callable
from contextlib import suppress

from repocheck_api.models import ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, renew_job_lease
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

_STOP_JOIN_SECONDS = 10.0


class LeaseRenewer:
    """Renew one lease every lease/3 seconds until stopped, lost or out of time.

    Renewal is conditional in SQL on the exact lease token and attempt and on
    the lease not having expired yet, so it can never revive a lease that
    another worker has taken over. The extension is capped by the remaining
    processing budget: once ``max_processing_seconds`` have passed since the
    claim, renewal stops, the lease expires and PostgreSQL fences any later
    result commit (``finish_job``). Nothing here commits scan results.
    """

    def __init__(
        self,
        sessions: sessionmaker[Session],
        lease: JobLease,
        *,
        lease_seconds: int,
        max_processing_seconds: int,
        on_renewed: Callable[[], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            type(lease_seconds) is not int
            or type(max_processing_seconds) is not int
            or not 1 <= lease_seconds <= 3600
            or max_processing_seconds < 1
        ):
            raise ValueError("Invalid lease renewal configuration")
        self._sessions = sessions
        self._lease = lease
        self._lease_seconds = lease_seconds
        self._interval = lease_seconds / 3
        self._clock = clock
        # The claim granted the first lease period at (about) this moment.
        self._deadline = clock() + max(max_processing_seconds, lease_seconds)
        self._on_renewed = on_renewed
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="repocheck-lease-renewer", daemon=True
        )
        self.renewals = 0
        self.lost = False
        self.exhausted = False

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=_STOP_JOIN_SECONDS)

    def __enter__(self) -> LeaseRenewer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            remaining = self._deadline - self._clock()
            if remaining <= 0:
                # Abandon the attempt: the lease runs out and another worker
                # (or this one) reclaims the job as a new, counted attempt.
                self.exhausted = True
                print(
                    "vulnweave-worker: scan processing exceeded its maximum; "
                    "lease will expire",
                    file=sys.stderr,
                    flush=True,
                )
                return
            extension = max(1, min(self._lease_seconds, math.ceil(remaining)))
            try:
                with self._sessions() as session, session.begin():
                    renewed = renew_job_lease(
                        session, self._lease, lease_seconds=extension
                    )
            except Exception:
                # Driver errors are not stringified (they can carry URLs). A
                # transient failure is retried; the lease may still be live.
                print(
                    "vulnweave-worker: lease renewal unavailable",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            if self._stop.is_set():
                return
            if not renewed:
                # Expired, reclaimed or already finished. The finish path
                # re-checks the lease under a row lock, so an attempt that
                # lost its lease cannot commit its result.
                self.lost = self._still_leased()
                return
            self.renewals += 1
            if self._on_renewed is not None:
                # Health reporting must never stop lease renewal.
                with suppress(Exception):
                    self._on_renewed()

    def _still_leased(self) -> bool:
        """Distinguish a lost lease from a job this attempt already finished.

        Finishing clears the token; a lost lease leaves this token expired or
        another worker's token in place. Only used for reporting.
        """
        try:
            with self._sessions() as session:
                token = session.scalar(
                    select(ScanProcessingJob.lease_token).where(
                        ScanProcessingJob.id == self._lease.job_id
                    )
                )
        except Exception:
            return True
        return token is not None
