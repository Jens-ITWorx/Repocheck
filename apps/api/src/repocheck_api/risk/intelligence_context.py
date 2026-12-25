"""Explicit trusted intelligence selection, immutable capture and verification.

No network or scheduling occurs here. The caller owns the transaction. Historic
proof uses only retained context and feed records, never current provider state.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from decimal import Decimal
from typing import cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.intelligence.core import (
    IntelFeed,
    IntelligenceError,
    canonical_cve,
)
from repocheck_api.intelligence.service import (
    MAX_CHECK_AGE,
    MAX_SOURCE_AGE,
    PROVIDERS,
    _bind_record,
    _bound_feed,
    _iso,
    _record,
    _time,
    _verified,
    lookup_intelligence,
    utc_now,
)
from repocheck_api.models import (
    Finding,
    Organisation,
    RiskContextIntelSource,
    RiskContextVersion,
    RiskEvaluation,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
    new_id,
)
from repocheck_api.risk.core import (
    RiskContextV1,
    RiskContextV2,
    RiskIntegrityError,
    _canonical_uuid,
    _decimal_text,
    _digest,
    _exact_keys,
    _sha256,
)

_PROVIDER_KEYS = frozenset(
    {
        "provider",
        "snapshotId",
        "contentDigest",
        "sourceTime",
        "fetchedAt",
        "lastSuccessfulRefreshAt",
        "statusAtSelection",
        "knownExploited",
        "epss",
        "percentile",
    }
)
_FACTOR_KEYS = frozenset(
    {"knownExploited", "epss", "runtimeContexts", "assetCriticality"}
)
_PAYLOAD_KEYS = frozenset(
    {
        "schemaVersion",
        "organisationId",
        "findingId",
        "cveId",
        "riskFactors",
        "baseSourceDigest",
        "providers",
    }
)


def _cve(finding: Finding) -> str | None:
    if finding.finding_type != "vulnerability":
        return None
    identity = finding.identity_snapshot
    if type(identity) is not dict or type(identity.get("ruleId")) is not str:
        raise RiskIntegrityError()
    try:
        return canonical_cve(identity["ruleId"])
    except IntelligenceError:
        return None


def _factors(context: RiskContextV1) -> dict[str, object]:
    data = context.as_dict()
    return {key: data[key] for key in sorted(_FACTOR_KEYS)}


def _facts(providers: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """Provider descriptors without the time of the check that confirmed them."""
    return [
        {key: value for key, value in item.items() if key != "lastSuccessfulRefreshAt"}
        for item in providers
    ]


def _timestamp(value: object) -> datetime:
    if type(value) is not str or len(value) > 32:
        raise RiskIntegrityError()
    try:
        instant = _time(datetime.fromisoformat(value))
    except ValueError, IntelligenceError:
        raise RiskIntegrityError() from None
    if _iso(instant) != value:
        raise RiskIntegrityError()
    return instant


class ContextSourceReads:
    """The exact row reads behind V2 provenance verification, one query each.

    Verification logic never changes with the reader; a batch reader only
    answers the same questions from rows it prefetched in one query per table.
    """

    def finding(
        self, session: Session, organisation_id: str, finding_id: str
    ) -> Finding | None:
        return session.scalar(
            select(Finding).where(
                Finding.organisation_id == organisation_id,
                Finding.id == finding_id,
            )
        )

    def version(
        self,
        session: Session,
        organisation_id: str,
        finding_id: str,
        context_id: str | None,
    ) -> RiskContextVersion | None:
        return session.scalar(
            select(RiskContextVersion)
            .where(
                RiskContextVersion.organisation_id == organisation_id,
                RiskContextVersion.finding_id == finding_id,
                RiskContextVersion.id == context_id,
            )
            .execution_options(populate_existing=True)
        )

    def sources(
        self, session: Session, context_id: str
    ) -> Sequence[RiskContextIntelSource]:
        return session.scalars(
            select(RiskContextIntelSource)
            .where(
                RiskContextIntelSource.context_id == context_id,
            )
            .execution_options(populate_existing=True)
        ).all()

    def record(
        self,
        session: Session,
        organisation_id: str,
        provider: str,
        cve_id: str,
        source_at: datetime,
    ) -> ThreatIntelRecord | None:
        return session.scalar(
            select(ThreatIntelRecord)
            .where(
                ThreatIntelRecord.organisation_id == organisation_id,
                ThreatIntelRecord.provider == provider,
                ThreatIntelRecord.cve_id == cve_id,
                ThreatIntelRecord.source_at == source_at,
            )
            .execution_options(populate_existing=True)
        )

    def bound_feed(
        self, session: Session, record: ThreatIntelRecord
    ) -> tuple[ThreatIntelSnapshot, IntelFeed]:
        return _bound_feed(session, record)


class BatchContextSourceReads(ContextSourceReads):
    """Prefetch the provenance rows of many V2 contexts of one tenant.

    Four queries cover any number of contexts and a feed snapshot is verified
    once per batch instead of once per Finding. A read the batch cannot answer
    falls back to the single-row query, so results never depend on the prefetch.
    """

    def __init__(
        self,
        session: Session,
        *,
        organisation_id: str,
        findings: Iterable[Finding],
        contexts: Iterable[RiskContextV2],
    ) -> None:
        self._organisation_id = organisation_id
        self._findings = {
            finding.id: finding
            for finding in findings
            if finding.organisation_id == organisation_id
        }
        wanted = sorted(
            {
                context.intelligence_context_id
                for context in contexts
                if type(context.intelligence_context_id) is str
            }
        )
        self._versions: dict[tuple[str, str], RiskContextVersion] = {}
        self._sources: dict[str, list[RiskContextIntelSource]] = {}
        self._records: dict[tuple[str, str, datetime], ThreatIntelRecord] = {}
        self._snapshots: dict[str, ThreatIntelSnapshot] = {}
        self._feeds: dict[str, IntelFeed | None] = {}
        if not wanted:
            return
        for version in session.scalars(
            select(RiskContextVersion)
            .where(
                RiskContextVersion.organisation_id == organisation_id,
                RiskContextVersion.id.in_(wanted),
            )
            .execution_options(populate_existing=True)
        ):
            self._versions[(version.finding_id, version.id)] = version
        context_ids = sorted({version.id for version in self._versions.values()})
        if not context_ids:
            return
        self._sources = {context_id: [] for context_id in context_ids}
        for source in session.scalars(
            select(RiskContextIntelSource)
            .where(RiskContextIntelSource.context_id.in_(context_ids))
            .execution_options(populate_existing=True)
        ):
            self._sources[source.context_id].append(source)
        sources = [source for rows in self._sources.values() for source in rows]
        if not sources:
            return
        for record in session.scalars(
            select(ThreatIntelRecord)
            .where(
                ThreatIntelRecord.organisation_id == organisation_id,
                ThreatIntelRecord.provider.in_(sorted({s.provider for s in sources})),
                ThreatIntelRecord.cve_id.in_(sorted({s.cve_id for s in sources})),
                ThreatIntelRecord.source_at.in_(sorted({s.source_at for s in sources})),
            )
            .execution_options(populate_existing=True)
        ):
            self._records[(record.provider, record.cve_id, record.source_at)] = record
        snapshot_ids = sorted({record.snapshot_id for record in self._records.values()})
        if not snapshot_ids:
            return
        for snapshot in session.scalars(
            select(ThreatIntelSnapshot)
            .where(
                ThreatIntelSnapshot.organisation_id == organisation_id,
                ThreatIntelSnapshot.id.in_(snapshot_ids),
            )
            .execution_options(populate_existing=True)
        ):
            self._snapshots[snapshot.id] = snapshot

    def finding(
        self, session: Session, organisation_id: str, finding_id: str
    ) -> Finding | None:
        if organisation_id == self._organisation_id and finding_id in self._findings:
            return self._findings[finding_id]
        return super().finding(session, organisation_id, finding_id)

    def version(
        self,
        session: Session,
        organisation_id: str,
        finding_id: str,
        context_id: str | None,
    ) -> RiskContextVersion | None:
        if organisation_id == self._organisation_id and context_id is not None:
            row = self._versions.get((finding_id, context_id))
            if row is not None:
                return row
        return super().version(session, organisation_id, finding_id, context_id)

    def sources(
        self, session: Session, context_id: str
    ) -> Sequence[RiskContextIntelSource]:
        if context_id in self._sources:
            return tuple(self._sources[context_id])
        return super().sources(session, context_id)

    def record(
        self,
        session: Session,
        organisation_id: str,
        provider: str,
        cve_id: str,
        source_at: datetime,
    ) -> ThreatIntelRecord | None:
        if organisation_id == self._organisation_id:
            row = self._records.get((provider, cve_id, source_at))
            if row is not None:
                return row
        return super().record(session, organisation_id, provider, cve_id, source_at)

    def bound_feed(
        self, session: Session, record: ThreatIntelRecord
    ) -> tuple[ThreatIntelSnapshot, IntelFeed]:
        snapshot = self._snapshots.get(record.snapshot_id)
        if (
            snapshot is None
            or record.organisation_id != self._organisation_id
            or snapshot.organisation_id != record.organisation_id
            or snapshot.provider != record.provider
        ):
            return super().bound_feed(session, record)
        if snapshot.id not in self._feeds:
            try:
                self._feeds[snapshot.id] = _verified(snapshot)
            except Exception:
                # Remember the failure: every record bound to it fails the same way.
                self._feeds[snapshot.id] = None
        feed = self._feeds[snapshot.id]
        if feed is None:
            raise IntelligenceError()
        return snapshot, _bind_record(record, feed)


_SINGLE_READS = ContextSourceReads()


def _verify_version(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    context: RiskContextV2,
    reads: ContextSourceReads = _SINGLE_READS,
) -> RiskContextVersion:
    _canonical_uuid(organisation_id)
    _canonical_uuid(finding_id)
    context.__post_init__()
    organisation = session.get(Organisation, organisation_id)
    finding = reads.finding(session, organisation_id, finding_id)
    row = reads.version(
        session, organisation_id, finding_id, context.intelligence_context_id
    )
    if (
        organisation is None
        or organisation.mode != "real"
        or finding is None
        or row is None
    ):
        raise RiskIntegrityError()
    _canonical_uuid(row.id)
    payload = _exact_keys(row.payload, _PAYLOAD_KEYS)
    if (
        payload["schemaVersion"] != "risk-intelligence-context-v1"
        or payload["organisationId"] != organisation_id
        or payload["findingId"] != finding_id
        or payload["cveId"] != row.cve_id
        or canonical_cve(row.cve_id) != _cve(finding)
        or _sha256(row.content_digest) != context.source_digest
        or _digest(payload) != row.content_digest
        or _exact_keys(payload["riskFactors"], _FACTOR_KEYS) != _factors(context)
    ):
        raise RiskIntegrityError()
    base_digest = payload["baseSourceDigest"]
    if base_digest is not None:
        _sha256(base_digest)
    created = _time(row.created_at, stored=True)
    providers = payload["providers"]
    if type(providers) is not list or not 1 <= len(providers) <= len(PROVIDERS):
        raise RiskIntegrityError()
    sources = reads.sources(session, row.id)
    if len(sources) != len(providers):
        raise RiskIntegrityError()
    source_map = {source.provider: source for source in sources}
    seen: list[str] = []
    for item in providers:
        descriptor = _exact_keys(item, _PROVIDER_KEYS)
        provider = descriptor["provider"]
        if type(provider) is not str or provider not in PROVIDERS or provider in seen:
            raise RiskIntegrityError()
        seen.append(provider)
        source = source_map.get(provider)
        if source is None or (
            source.organisation_id != organisation_id
            or source.finding_id != finding_id
            or source.cve_id != row.cve_id
            or source.snapshot_id != descriptor["snapshotId"]
        ):
            raise RiskIntegrityError()
        _canonical_uuid(source.snapshot_id)
        record = reads.record(
            session, organisation_id, provider, row.cve_id, source.source_at
        )
        if record is None or record.snapshot_id != source.snapshot_id:
            raise RiskIntegrityError()
        snapshot, feed = reads.bound_feed(session, record)
        fact = _record(feed, row.cve_id)
        if fact is None or (
            descriptor["contentDigest"] != "sha256:" + snapshot.content_digest
            or descriptor["sourceTime"] != _iso(snapshot.source_at)
            or descriptor["fetchedAt"] != _iso(snapshot.fetched_at)
            or descriptor["knownExploited"] != fact.known_exploited
            or descriptor["epss"] != fact.epss
            or descriptor["percentile"] != fact.percentile
            or (
                descriptor["knownExploited"] is not None
                and type(descriptor["knownExploited"]) is not bool
            )
        ):
            raise RiskIntegrityError()
        success = _timestamp(descriptor["lastSuccessfulRefreshAt"])
        source_time = _timestamp(descriptor["sourceTime"])
        fetched = _timestamp(descriptor["fetchedAt"])
        if success < fetched or success > created or fetched > created:
            raise RiskIntegrityError()
        status = descriptor["statusAtSelection"]
        if status not in ("fresh", "stale_retained"):
            raise RiskIntegrityError()
        if status == "fresh" and (
            created - source_time > MAX_SOURCE_AGE[provider]
            or created - success > MAX_CHECK_AGE
        ):
            raise RiskIntegrityError()
        if (
            provider == "cisa-kev"
            and context.known_exploited is not fact.known_exploited
        ):
            raise RiskIntegrityError()
        if provider == "first-epss" and (
            context.epss is None or _decimal_text(context.epss) != fact.epss
        ):
            raise RiskIntegrityError()
    if seen != [provider for provider in PROVIDERS if provider in seen]:
        raise RiskIntegrityError()
    return row


def get_context_sources(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    context: RiskContextV1,
    reads: ContextSourceReads = _SINGLE_READS,
) -> dict[str, object] | None:
    """Verify exact provenance before exposing any V2 factors or references."""
    if type(context) is RiskContextV1:
        return None
    if type(context) is not RiskContextV2:
        raise RiskIntegrityError()
    try:
        row = _verify_version(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            context=context,
            reads=reads,
        )
        return {
            "schemaVersion": "risk-context-sources-v1",
            "contextId": row.id,
            "contentDigest": "sha256:" + row.content_digest,
            "createdAt": _iso(row.created_at),
            "cveId": row.cve_id,
            "providers": row.payload["providers"],
            "baseSourceDigest": "sha256:" + cast(str, row.payload["baseSourceDigest"])
            if row.payload["baseSourceDigest"] is not None
            else None,
        }
    except RiskIntegrityError:
        raise
    except Exception:
        raise RiskIntegrityError() from None


def apply_finding_intelligence_context(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    clock: Callable[[], datetime] = utc_now,
) -> RiskEvaluation | None:
    """Pin fresh applicable facts and atomically evaluate inside caller's transaction.

    Stale/missing sources retain previous factors. With no fresh applicable fact,
    neither context nor evaluation changes. Demo mixing fails before selection.
    """
    from repocheck_api.risk.service import (
        _load_context,
        _lock_organisation,
        set_finding_risk_context,
    )

    try:
        org_id = _canonical_uuid(organisation_id)
        selected_id = _canonical_uuid(finding_id)
        organisation = _lock_organisation(session, org_id)
        finding = session.scalar(
            select(Finding)
            .where(
                Finding.organisation_id == org_id,
                Finding.id == selected_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if finding is None or organisation.mode != "real":
            raise RiskIntegrityError()
        now = _time(clock())  # Sample only after both tenant and Finding locks.
        cve = _cve(finding)
        if cve is None:
            return None
        prior = _load_context(
            session, organisation=organisation, finding_id=selected_id
        )
        if prior.data_mode == "synthetic":
            raise RiskIntegrityError()
        prior_sources = get_context_sources(
            session, organisation_id=org_id, finding_id=selected_id, context=prior
        )
        prior_descriptors = (
            {}
            if prior_sources is None
            else {
                item["provider"]: item
                for item in cast(list[dict[str, object]], prior_sources["providers"])
            }
        )
        lookup = lookup_intelligence(
            session, organisation_id=org_id, cve_id=cve, now=now
        )
        providers: list[dict[str, object]] = []
        known = prior.known_exploited
        epss = prior.epss
        any_fresh = False
        for current in cast(list[dict[str, object]], lookup["providers"]):
            provider = cast(str, current["provider"])
            if current["status"] == "fresh":
                descriptor = {
                    key: current[key]
                    for key in _PROVIDER_KEYS
                    if key != "statusAtSelection"
                }
                descriptor["statusAtSelection"] = "fresh"
                providers.append(descriptor)
                any_fresh = True
                if provider == "cisa-kev":
                    known = cast(bool, current["knownExploited"])
                else:
                    epss = Decimal(cast(str, current["epss"]))
            elif provider in prior_descriptors:
                descriptor = dict(prior_descriptors[provider])
                descriptor["statusAtSelection"] = "stale_retained"
                providers.append(descriptor)
        if not any_fresh:
            return None
        retained = list(prior_descriptors.values())
        if _facts(providers) == _facts(retained):
            # A later check that confirms the same snapshots is no new risk input.
            providers = retained
        base = (
            prior.source_digest
            if prior_sources is None
            else prior_sources["baseSourceDigest"]
        )
        if prior_sources is not None and base is not None:
            base = cast(str, base).removeprefix("sha256:")
        provisional = RiskContextV1(
            known_exploited=known,
            epss=epss,
            runtime_contexts=prior.runtime_contexts,
            asset_criticality=prior.asset_criticality,
            data_mode="verified",
            source_digest="0" * 64,
        )
        payload: dict[str, object] = {
            "schemaVersion": "risk-intelligence-context-v1",
            "organisationId": org_id,
            "findingId": selected_id,
            "cveId": cve,
            "riskFactors": _factors(provisional),
            "baseSourceDigest": base,
            "providers": providers,
        }
        digest = _digest(payload)
        with session.begin_nested():
            version = session.scalar(
                select(RiskContextVersion)
                .where(
                    RiskContextVersion.organisation_id == org_id,
                    RiskContextVersion.finding_id == selected_id,
                    RiskContextVersion.content_digest == digest,
                )
                .execution_options(populate_existing=True)
            )
            if version is None:
                version = RiskContextVersion(
                    id=new_id(),
                    organisation_id=org_id,
                    finding_id=selected_id,
                    cve_id=cve,
                    content_digest=digest,
                    payload=payload,
                    created_at=now,
                )
                session.add(version)
                session.flush()
                for descriptor in providers:
                    session.add(
                        RiskContextIntelSource(
                            organisation_id=org_id,
                            finding_id=selected_id,
                            context_id=version.id,
                            cve_id=cve,
                            provider=cast(str, descriptor["provider"]),
                            snapshot_id=cast(str, descriptor["snapshotId"]),
                            source_at=_timestamp(descriptor["sourceTime"]),
                        )
                    )
                session.flush()
            context = RiskContextV2(
                known_exploited=known,
                epss=epss,
                runtime_contexts=prior.runtime_contexts,
                asset_criticality=prior.asset_criticality,
                data_mode="verified",
                source_digest=digest,
                intelligence_context_id=version.id,
            )
            get_context_sources(
                session, organisation_id=org_id, finding_id=selected_id, context=context
            )
            return set_finding_risk_context(
                session, organisation_id=org_id, finding_id=selected_id, context=context
            )
    except RiskIntegrityError:
        raise
    except Exception:
        raise RiskIntegrityError() from None
