"""Bounded retained-intelligence consumer; no provider I/O or new risk formula."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy import and_, select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.governance.policy import _audit
from repocheck_api.models import (
    Finding,
    FindingRiskCursor,
    IntelligenceRiskCursor,
    Organisation,
    ThreatIntelProviderConfiguration,
    ThreatIntelProviderState,
    new_id,
)
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from repocheck_api.settings import Settings


@dataclass(frozen=True, slots=True)
class IntelligenceRiskRefreshResult:
    status: Literal["disabled", "not_due", "completed", "failed"]
    considered: int = 0
    updated: int = 0
    unchanged: int = 0
    failed: int = 0
    wrapped: bool = False


def _now() -> datetime:
    return datetime.now(UTC)


def _batch(session: Session, *, batch_size: int) -> IntelligenceRiskRefreshResult:
    enabled_snapshot = (
        select(ThreatIntelProviderConfiguration.organisation_id)
        .join(
            ThreatIntelProviderState,
            and_(
                ThreatIntelProviderState.organisation_id
                == ThreatIntelProviderConfiguration.organisation_id,
                ThreatIntelProviderState.provider
                == ThreatIntelProviderConfiguration.provider,
            ),
        )
        .where(
            ThreatIntelProviderConfiguration.organisation_id == Organisation.id,
            ThreatIntelProviderConfiguration.enabled.is_(True),
            ThreatIntelProviderState.snapshot_id.is_not(None),
        )
        .exists()
    )
    # Lock only the non-null organisation side of the outer join. The tenant
    # mutex precedes cursor/Finding locks, matching the canonical risk services.
    organisation = session.scalar(
        select(Organisation)
        .outerjoin(
            IntelligenceRiskCursor,
            IntelligenceRiskCursor.organisation_id == Organisation.id,
        )
        .where(Organisation.mode == "real", enabled_snapshot)
        .order_by(
            IntelligenceRiskCursor.last_pass_at.asc().nulls_first(), Organisation.id
        )
        .limit(1)
        .with_for_update(of=Organisation, skip_locked=True, key_share=True)
        .execution_options(populate_existing=True)
    )
    if organisation is None:
        return IntelligenceRiskRefreshResult("not_due")
    cursor = session.scalar(
        select(IntelligenceRiskCursor)
        .where(IntelligenceRiskCursor.organisation_id == organisation.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if cursor is None:
        cursor = IntelligenceRiskCursor(
            organisation_id=organisation.id, after_finding_id=None, last_pass_at=_now()
        )
        session.add(cursor)
        session.flush()
    query = select(Finding.id).where(
        Finding.organisation_id == organisation.id,
        Finding.finding_type == "vulnerability",
        Finding.identity_snapshot["ruleId"].as_string().like("CVE-%"),
    )
    if cursor.after_finding_id is not None:
        query = query.where(Finding.id > cursor.after_finding_id)
    # The extra ID detects the end without locking a 26th Finding.
    selected = list(session.scalars(query.order_by(Finding.id).limit(batch_size + 1)))
    identifiers = selected[:batch_size]
    updated = unchanged = failed = 0
    for identifier in identifiers:
        try:
            with session.begin_nested():
                finding = session.scalar(
                    select(Finding)
                    .where(
                        Finding.organisation_id == organisation.id,
                        Finding.id == identifier,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if finding is None:
                    raise ValueError("Finding unavailable during intelligence refresh.")
                before = session.scalar(
                    select(FindingRiskCursor.evaluation_id).where(
                        FindingRiskCursor.organisation_id == organisation.id,
                        FindingRiskCursor.finding_id == identifier,
                    )
                )
                evaluation = apply_finding_intelligence_context(
                    session,
                    organisation_id=organisation.id,
                    finding_id=identifier,
                    clock=_now,
                )
                after = session.scalar(
                    select(FindingRiskCursor.evaluation_id).where(
                        FindingRiskCursor.organisation_id == organisation.id,
                        FindingRiskCursor.finding_id == identifier,
                    )
                )
                if evaluation is not None and (
                    evaluation.organisation_id != organisation.id
                    or evaluation.finding_id != identifier
                    or after != evaluation.id
                ):
                    raise ValueError("Risk evaluation binding unavailable.")
                changed = evaluation is not None and before != after
            if changed:
                updated += 1
            else:
                unchanged += 1
        except Exception:
            # The SAVEPOINT rolls back all context/evaluation mutations for this
            # Finding. It is retried on the next bounded cursor cycle.
            failed += 1
    wrapped = len(selected) <= batch_size
    cursor.after_finding_id = None if wrapped else identifiers[-1]
    completed_at = _now()
    cursor.last_pass_at = completed_at
    result = IntelligenceRiskRefreshResult(
        "completed", len(identifiers), updated, unchanged, failed, wrapped
    )
    # A no-op cursor pass changes no security decision. Avoid appending the
    # same audit every fifteen seconds for empty or already-current tenants.
    if updated or failed:
        _audit(
            session,
            organisation_id=organisation.id,
            actor_type="system",
            actor_id=None,
            action="risk.intelligence_refreshed",
            target_type="organisation",
            target_id=organisation.id,
            request_id=new_id(),
            payload={
                "schemaVersion": "intelligence-risk-refresh-v1",
                "considered": result.considered,
                "updated": updated,
                "unchanged": unchanged,
                "failed": failed,
                "wrapped": wrapped,
            },
            now=completed_at,
        )
    return result


def refresh_intelligence_risk(
    sessions: sessionmaker[Session], settings: Settings, *, batch_size: int = 25
) -> IntelligenceRiskRefreshResult:
    """Commit at most one real-tenant batch, returning only fixed safe metadata."""
    if type(batch_size) is not int or not 1 <= batch_size <= 25:
        raise ValueError("Intelligence risk batch size must be between 1 and 25.")
    if not settings.intelligence_refresh_enabled:
        return IntelligenceRiskRefreshResult("disabled")
    try:
        with sessions() as session, session.begin():
            result = _batch(session, batch_size=batch_size)
        return result
    except Exception:
        # No partial ACK or private database/provider diagnostics escapes a
        # failed transaction, including failure during COMMIT.
        return IntelligenceRiskRefreshResult("failed")
