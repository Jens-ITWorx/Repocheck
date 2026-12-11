"""Bounded own-pin release and eligibility ledger, never physical deletion."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from contextlib import suppress
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.engine import make_url

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.governance.policy import _audit
from repocheck_api.identity.auth import Actor
from repocheck_api.identity.project_access import current_membership, lock_organisation
from repocheck_api.models import (
    NexusCapture,
    NexusCapturePruneEvent,
    NexusCaptureSourcePin,
    Organisation,
    new_id,
)
from repocheck_api.settings import Settings

from .captures import now, scope
from .history_core import CaptureError, canonical


def _admit(session, actor, limit, *, apply):
    scope(actor, create=True)
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    if actor.role != "administrator":
        raise CaptureError(403, "NEXUS_CAPTURE_ACCESS_DENIED")
    organisation = session.get(Organisation, actor.organisation_id)
    if organisation is not None and apply:
        organisation = lock_organisation(session, actor.organisation_id)
    if (
        organisation is None
        or organisation.mode != "real"
        or current_membership(session, actor) is None
    ):
        raise CaptureError(403, "NEXUS_CAPTURE_ACCESS_DENIED")


def _due(session, organisation_id, at, limit):
    pins = list(
        session.scalars(
            select(NexusCaptureSourcePin)
            .where(
                NexusCaptureSourcePin.organisation_id == organisation_id,
                NexusCaptureSourcePin.pin_until <= at,
            )
            .order_by(NexusCaptureSourcePin.pin_until, NexusCaptureSourcePin.id)
            .limit(limit + 1)
        )
    )
    prior = select(NexusCapturePruneEvent.capture_id).where(
        NexusCapturePruneEvent.organisation_id == organisation_id,
        NexusCapturePruneEvent.kind == "history_eligible",
    )
    expired = list(
        session.scalars(
            select(NexusCapture)
            .where(
                NexusCapture.organisation_id == organisation_id,
                NexusCapture.expires_at <= at,
                NexusCapture.id.not_in(prior),
            )
            .order_by(NexusCapture.expires_at, NexusCapture.id)
            .limit(limit + 1)
        )
    )
    return pins, expired


def preview_due_pins(session, actor, *, at=None, limit=256):
    _admit(session, actor, limit, apply=False)
    pins, expired = _due(
        session, actor.organisation_id, now() if at is None else at, limit
    )
    return {
        "duePinCount": min(len(pins), limit),
        "morePins": len(pins) > limit,
        "historyDueCount": min(len(expired), limit),
        "moreHistory": len(expired) > limit,
        "physicalBytesDeleted": False,
    }


def release_due_pins(session, actor, request_id, *, at=None, limit=256):
    _admit(session, actor, limit, apply=True)
    at = now() if at is None else at
    pins, expired = _due(session, actor.organisation_id, at, limit)
    counts: dict[str, int] = {}
    for pin in pins[:limit]:
        counts[pin.capture_id] = counts.get(pin.capture_id, 0) + 1
        session.delete(pin)
    for capture_id, count in sorted(counts.items()):
        payload: dict[str, object] = {
            "releasedPinCount": count,
            "physicalBytesDeleted": False,
        }
        session.add(
            NexusCapturePruneEvent(
                id=new_id(),
                organisation_id=actor.organisation_id,
                capture_id=capture_id,
                kind="pins_released",
                occurred_at=at,
                payload=payload,
            )
        )
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="nexus.capture_pins_released",
            target_type="nexus_capture",
            target_id=capture_id,
            request_id=request_id,
            payload=payload,
            now=at,
        )
    # A bounded batch records eligibility once; neither evidence nor history is
    # deleted. Other release pins and legal/privacy policy remain authoritative.
    for row in expired[:limit]:
        session.add(
            NexusCapturePruneEvent(
                id=new_id(),
                organisation_id=actor.organisation_id,
                capture_id=row.id,
                kind="history_eligible",
                occurred_at=at,
                payload={"physicalBytesDeleted": False},
            )
        )
        _audit(
            session,
            organisation_id=actor.organisation_id,
            actor_type="user",
            actor_id=actor.actor_id,
            action="nexus.capture_history_eligible",
            target_type="nexus_capture",
            target_id=row.id,
            request_id=request_id,
            payload={"physicalBytesDeleted": False},
            now=at,
        )
    session.flush()
    return {
        "releasedPinCount": sum(counts.values()),
        "morePins": len(pins) > limit,
        "historyEligibleCount": min(len(expired), limit),
        "moreHistory": len(expired) > limit,
        "physicalBytesDeleted": False,
    }


def _uuid(value: str) -> str:
    try:
        if str(UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a canonical UUID")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organisation-id", required=True, type=_uuid)
    parser.add_argument("--actor-id", required=True, type=_uuid)
    parser.add_argument("--limit", type=int, default=256, metavar="1-1000")
    parser.add_argument(
        "--apply", action="store_true", help="release one batch of due pins"
    )
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= 1000:
        parser.error("--limit must be between 1 and 1000")
    engine = None
    try:
        settings = Settings.from_env()
        url = make_url(settings.database_url)
        timeout = url.query.get("connect_timeout", "5")
        if (
            settings.environment != "production"
            or url.drivername != "postgresql+psycopg"
            or not isinstance(timeout, str)
            or not timeout.isascii()
            or not timeout.isdecimal()
            or not 1 <= int(timeout) <= 30
        ):
            raise CaptureError(400, "NEXUS_RETENTION_CLI_CONFIGURATION")
        url = url.update_query_dict({"connect_timeout": timeout})
        engine = build_engine(url.render_as_string(hide_password=False))
        actor = Actor("user", args.actor_id, args.organisation_id, "administrator")
        request_id = new_id() if args.apply else None
        with build_session_factory(engine).begin() as session:
            session.execute(
                text(
                    "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
                    if args.apply
                    else "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
                )
            )
            session.execute(text("SET LOCAL statement_timeout = '30s'"))
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            version = session.scalar(
                text("SELECT current_setting('server_version_num')::integer")
            )
            if not 180000 <= version < 190000:
                raise CaptureError(400, "NEXUS_RETENTION_CLI_CONFIGURATION")
            result = (
                release_due_pins(session, actor, request_id, limit=args.limit)
                if args.apply
                else preview_due_pins(session, actor, limit=args.limit)
            )
        print(
            canonical(
                {
                    "schemaVersion": "nexus-retention-operation-v1",
                    "organisationId": actor.organisation_id,
                    "mode": "apply" if args.apply else "preview",
                    "requestId": request_id,
                    **result,
                }
            ).decode("utf-8")
        )
        return 0
    except CaptureError as error:
        code = error.code
    except Exception:
        code = "NEXUS_RETENTION_UNAVAILABLE"
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.dispose()
    print(canonical({"status": "error", "code": code}).decode("utf-8"), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
