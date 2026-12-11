from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError
from threading import BoundedSemaphore

from sqlalchemy import text
from sqlalchemy.engine import Engine


class ReadinessProbe:
    """Run at most one database readiness check outside the ASGI event loop."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="vulnweave-readiness",
        )
        self._slot = BoundedSemaphore(1)

    async def check(self, *, timeout_seconds: float) -> bool:
        if not self._slot.acquire(blocking=False):
            return False

        try:
            future = self._executor.submit(self._check_database)
        except RuntimeError:
            self._slot.release()
            return False

        future.add_done_callback(self._release_slot)
        try:
            return await asyncio.wait_for(
                asyncio.shield(asyncio.wrap_future(future)), timeout=timeout_seconds
            )
        except TimeoutError:
            return False
        except Exception:
            return False

    def close(self) -> None:
        # A running DB operation cannot safely be cancelled. Keep its engine alive;
        # prevent new submissions and discard any work that has not started.
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _check_database(self) -> bool:
        try:
            with self._engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception:
            return False
        return True

    def _release_slot(self, _future: Future[bool]) -> None:
        self._slot.release()
