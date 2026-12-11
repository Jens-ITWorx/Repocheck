from __future__ import annotations

import re
from contextlib import suppress
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID

from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.models import ScanProcessingJob
from repocheck_api.scans.jobs import pending_job_is_due

_QUEUE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{1,160}$")
_REDIS_CONNECT_TIMEOUT_SECONDS = 1
_REDIS_PUBLISH_TIMEOUT_SECONDS = 2
_REDIS_CONSUMER_TIMEOUT_SECONDS = 32
MAX_QUEUE_WAKEUPS = 1024
_PUBLISH_BOUNDED_SCRIPT = """
redis.call('LPUSH', KEYS[1], ARGV[1])
redis.call('LTRIM', KEYS[1], 0, tonumber(ARGV[2]) - 1)
return 1
"""


class ScanQueuePublisher(Protocol):
    def publish(self, job_id: str) -> None: ...


class RedisScanQueue:
    """A bounded Redis wake-up queue; PostgreSQL remains authoritative."""

    def __init__(
        self,
        url: str,
        *,
        queue_name: str = "vulnweave:scan-jobs:v1",
    ) -> None:
        if not isinstance(url, str) or not url:
            raise ValueError("Redis URL is required")
        if not isinstance(queue_name, str) or not _QUEUE_NAME_PATTERN.fullmatch(
            queue_name
        ):
            raise ValueError("queue_name is invalid")

        # redis-py permits URL query options to override socket timeouts,
        # protocol, and retry behavior. Keep those settings under this class's
        # control so a configured URL cannot make worker calls unbounded.
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        if parts.scheme not in {"redis", "rediss"} or not parts.hostname:
            raise ValueError("Redis URL is invalid")
        if parts.query or parts.fragment:
            raise ValueError("Redis URL options are not supported")

        publisher: Redis | None = None
        try:
            retry = Retry(NoBackoff(), 0)
            publisher = Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=_REDIS_CONNECT_TIMEOUT_SECONDS,
                socket_timeout=_REDIS_PUBLISH_TIMEOUT_SECONDS,
                max_connections=4,
                retry=retry,
                retry_on_timeout=False,
            )
            consumer: Redis = Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=_REDIS_CONNECT_TIMEOUT_SECONDS,
                socket_timeout=_REDIS_CONSUMER_TIMEOUT_SECONDS,
                max_connections=4,
                retry=Retry(NoBackoff(), 0),
                retry_on_timeout=False,
            )
        except Exception:
            if publisher is not None:
                publisher.close()
            raise ValueError("Redis client could not be configured") from None
        if publisher is None:
            raise ValueError("Redis client could not be configured")
        self._publisher: Redis = publisher
        self._consumer = consumer
        self.queue_name = queue_name

    def publish(self, job_id: str) -> None:
        canonical = _canonical_job_id(job_id)
        try:
            # Wakeups are disposable and at-least-once. Atomically cap the
            # single Redis list; SQL leases and relay remain authoritative if
            # older hints are trimmed under load.
            self._publisher.eval(
                _PUBLISH_BOUNDED_SCRIPT,
                1,
                self.queue_name,
                canonical,
                MAX_QUEUE_WAKEUPS,
            )
        except RedisError:
            raise

    def consume(self, *, timeout_seconds: int = 1) -> str | None:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= 30
        ):
            raise ValueError("timeout_seconds must be between 1 and 30")
        try:
            item = self._consumer.brpop(self.queue_name, timeout=timeout_seconds)
        except RedisError:
            raise
        if item is None:
            return None
        _key, value = item
        try:
            if isinstance(value, bytes):
                value = value.decode("ascii")
            return _canonical_job_id(value)
        except UnicodeDecodeError, ValueError:
            # Malformed wakeups are discarded. They never become SQL filters
            # or adapter input.
            return None

    def close(self) -> None:
        with suppress(Exception):
            self._publisher.close()
        with suppress(Exception):
            self._consumer.close()


def publish_due_jobs(
    sessions: sessionmaker[Session],
    queue: ScanQueuePublisher,
    *,
    limit: int = 25,
    publish_interval_seconds: int = 15,
) -> int:
    """Publish a bounded batch of due durable rows as disposable wakeups.

    The batch is reserved and committed before anything reaches Redis, so a
    worker that receives a wakeup never finds the row still locked by the
    relay. A reservation whose push fails is handed back, which keeps the row
    eligible for the next relay pass; workers can also claim due work directly
    from PostgreSQL in the meantime.
    """
    _validate_batch_settings(limit, publish_interval_seconds)
    with sessions() as session, session.begin():
        reserved = _reserve_due_jobs(session, limit, publish_interval_seconds)

    published = 0
    for index, (job_id, _previous, _marker) in enumerate(reserved):
        try:
            queue.publish(job_id)
        except Exception:
            # Do not log exception text: client-library errors can contain
            # configured Redis endpoints.
            _release_reservations(sessions, reserved[index:])
            break
        published += 1
    return published


_Reservation = tuple[str, datetime | None, datetime]


def _reserve_due_jobs(
    session: Session, limit: int, publish_interval_seconds: int
) -> list[_Reservation]:
    server_now = func.clock_timestamp()
    due_pending = and_(
        ScanProcessingJob.status == "pending",
        pending_job_is_due(server_now),
    )
    due_expired = and_(
        ScanProcessingJob.status == "processing",
        ScanProcessingJob.lease_expires_at <= server_now,
    )
    republish_interval_elapsed = or_(
        ScanProcessingJob.last_published_at.is_(None),
        ScanProcessingJob.last_published_at
        <= server_now - timedelta(seconds=publish_interval_seconds),
    )
    rows = session.scalars(
        select(ScanProcessingJob)
        .where(
            or_(due_pending, due_expired),
            republish_interval_elapsed,
        )
        .order_by(
            ScanProcessingJob.available_at.asc(),
            ScanProcessingJob.created_at.asc(),
            ScanProcessingJob.id.asc(),
        )
        .limit(limit)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()
    if not rows:
        return []
    marker = session.scalar(select(func.clock_timestamp()))
    if not isinstance(marker, datetime):
        return []
    reserved: list[_Reservation] = []
    for job in rows:
        reserved.append((job.id, job.last_published_at, marker))
        job.last_published_at = marker
    return reserved


def _release_reservations(
    sessions: sessionmaker[Session], reservations: list[_Reservation]
) -> None:
    with suppress(Exception), sessions() as session, session.begin():
        for job_id, previous, marker in reservations:
            session.execute(
                update(ScanProcessingJob)
                .where(
                    ScanProcessingJob.id == job_id,
                    ScanProcessingJob.last_published_at == marker,
                )
                .values(last_published_at=previous)
            )


def _canonical_job_id(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("job id is invalid")
    try:
        parsed = UUID(value)
    except ValueError, AttributeError:
        raise ValueError("job id is invalid") from None
    canonical = str(parsed)
    if value != canonical:
        raise ValueError("job id is invalid")
    return canonical


def _validate_batch_settings(limit: int, interval: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if (
        isinstance(interval, bool)
        or not isinstance(interval, int)
        or not 1 <= interval <= 3600
    ):
        raise ValueError("publish_interval_seconds must be between 1 and 3600")


__all__ = [
    "MAX_QUEUE_WAKEUPS",
    "RedisScanQueue",
    "ScanQueuePublisher",
    "publish_due_jobs",
]
