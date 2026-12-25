"""Batched Finding reads stay identical to the per-row reads they replaced.

The frozen per-row implementation in ``legacy_finding_reads`` is the oracle:
on a tenant mixing ingested and synthetic Findings, every work, exception,
severity, lifecycle, lineage and Risk (V1 and verified V2 intelligence)
variant, list pages, cursors, exports, details and project summaries must
match it exactly while costing a bounded number of queries.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, cast

import legacy_finding_reads as legacy
import pytest
import test_findings_processing as processing_support
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import findings as current
from repocheck_api.browse.common import BrowseError, PageRequest, utc_text
from repocheck_api.db import Base, build_engine
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import store_feed
from repocheck_api.main import create_app
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingException,
    FindingRiskContext,
    FindingRiskCursor,
    FindingWorkItem,
    Organisation,
    RiskContextVersion,
    RiskEvaluation,
    Scan,
    new_id,
)
from repocheck_api.risk.core import RiskContextV2
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from repocheck_api.risk.service import evaluate_findings
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import event, inspect, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from test_browse_findings import _seed_findings
from test_finding_work import _member
from test_risk_service import _canonical_digest

_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_TYPES = ("vulnerability", "misconfiguration", "secret", "license")
_SYNTHETIC = 84
_INTEL_INDEXES = (0, 4, 8, 12, 16, 20)
_EXPORTED_AT = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


@dataclass(frozen=True)
class MixedTenant:
    organisation_id: str
    foreign_organisation_id: str
    project_id: str
    repository_id: str
    scan_id: str
    users: tuple[str, ...]
    finding_ids: tuple[str, ...]
    intelligence_finding_ids: tuple[str, ...]
    transition: str


def _rule_id(index: int, finding_type: str) -> str:
    if finding_type == "vulnerability":
        return f"CVE-2026-{41000 + index}"
    return f"RC-SYN-{index:04d}"


def _synthetic_finding(
    session: Session,
    organisation_id: str,
    *,
    index: int,
    repository_id: str | None,
    first_seen: datetime,
) -> Finding:
    finding_type = _TYPES[index % len(_TYPES)]
    metadata: dict[str, object] = {
        "schemaVersion": "finding-metadata-v1",
        "scannerSeverity": _SEVERITIES[index % len(_SEVERITIES)],
        "title": f"Synthetic batching finding {index}",
        "description": "Safe synthetic batching metadata",
        "fixedVersions": ["2.0.0"] if index % 2 else [],
        "references": ["https://security.example.invalid/advisory"],
        "location": {
            "path": f"services/app-{index % 5}/package.json",
            "resource": None if finding_type == "secret" else "pkg:npm/example",
            "startLine": 3 if finding_type == "secret" else None,
            "endLine": 4 if finding_type == "secret" else None,
        },
    }
    if index % 13 == 0:
        state, operational, resolved = "resolved", "resolved", first_seen
    elif index % 17 == 0:
        state, operational, resolved = "historical", "historical", None
    elif index % 11 == 0:
        state, operational, resolved = "active", "untracked", None
    else:
        state, operational, resolved = "active", "active", None
    finding_id = new_id()
    row = Finding(
        id=finding_id,
        organisation_id=organisation_id,
        finding_type=finding_type,
        fingerprint_version="finding-v1",
        fingerprint=hashlib.sha256(finding_id.encode()).hexdigest(),
        identity_snapshot={
            "schemaVersion": "finding-identity-v1",
            "ruleId": _rule_id(index, finding_type),
            "componentIdentity": None
            if finding_type == "secret"
            else f"pkg:npm/example-{index}",
            "installedVersion": None if finding_type == "secret" else "1.0.0",
            "secretCategory": "aws-access-key" if finding_type == "secret" else None,
        },
        lineage_kind="repository" if repository_id is not None else "immutable",
        repository_id=repository_id,
        subject_type=None if repository_id is not None else "image",
        subject_identity=None if repository_id is not None else "sha256:" + "b" * 64,
        state=state,
        operational_state=operational,
        metadata_snapshot=metadata,
        metadata_digest=_canonical_digest(metadata),
        first_seen_at=first_seen,
        last_seen_at=first_seen + timedelta(hours=1),
        resolved_at=resolved,
        last_event_sequence=1,
    )
    session.add(row)
    return row


def _work_item(
    organisation_id: str,
    finding_id: str,
    index: int,
    users: tuple[str, ...],
    today: date,
) -> FindingWorkItem | None:
    variant = index % 6
    if variant == 0:
        return None
    status, assignee, due = {
        1: ("triaged", users[0], today - timedelta(days=3)),
        2: ("fix_planned", users[1], today + timedelta(days=9)),
        3: ("closed", users[0], today - timedelta(days=5)),
        4: ("remediating", None, today - timedelta(days=1)),
        5: ("verifying", users[2], None),
    }[variant]
    return FindingWorkItem(
        organisation_id=organisation_id,
        finding_id=finding_id,
        status=status,
        assignee_user_id=assignee,
        due_on=due,
        version=variant,
        updated_at=datetime.now(UTC),
    )


def _exception(
    organisation_id: str,
    finding_id: str,
    index: int,
    users: tuple[str, ...],
    now: datetime,
) -> list[FindingException]:
    variant = index % 7
    if variant in (0, 5, 6):
        return []

    def row(status: str, requested: datetime, expires: datetime) -> FindingException:
        decided = status in ("active", "rejected")
        revoked = status == "revoked"
        return FindingException(
            organisation_id=organisation_id,
            finding_id=finding_id,
            kind="false_positive",
            status=status,
            justification="Synthetic batching exception",
            evidence_ids=[],
            owner_user_id=users[0],
            requested_by_user_id=users[1],
            requested_at=requested,
            expires_at=expires,
            decided_by_user_id=users[2] if decided or revoked else None,
            decided_at=requested + timedelta(hours=1) if decided or revoked else None,
            revoked_by_user_id=users[0] if revoked else None,
            revoked_at=requested + timedelta(hours=2) if revoked else None,
            version=1,
        )

    if variant == 1:  # Effective.
        return [row("active", now - timedelta(days=2), now + timedelta(days=30))]
    if variant == 2:  # Active in storage but expired at read time.
        return [row("active", now - timedelta(days=20), now - timedelta(days=1))]
    if variant == 3:  # Superseded renewal: the revoked row is never effective.
        return [
            row("revoked", now - timedelta(days=9), now + timedelta(days=5)),
            row("active", now - timedelta(days=1), now + timedelta(days=60)),
        ]
    return [row("requested" if variant == 4 else "rejected", now, now + timedelta(10))]


def _intelligence_feeds(
    session: Session, organisation_id: str, cves: list[str], source: datetime
) -> None:
    cves = sorted(cves)
    store_feed(
        session,
        organisation_id=organisation_id,
        feed=IntelFeed(
            "cisa-kev",
            source,
            "v1",
            "c" * 64,
            tuple(IntelRecord(cve, True) for cve in cves),
        ),
        fetched_at=source,
    )
    store_feed(
        session,
        organisation_id=organisation_id,
        feed=IntelFeed(
            "first-epss",
            source,
            "v1",
            "d" * 64,
            tuple(IntelRecord(cve, None, "0.4", "0.9") for cve in cves),
            tuple(cves),
        ),
        fetched_at=source,
    )


def build_mixed_tenant(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> MixedTenant:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    sessions = cast(sessionmaker[Session], client.app.state.session_factory)
    now = datetime.now(UTC).replace(microsecond=0)
    today = now.date()
    with sessions() as session, session.begin():
        users = tuple(
            _member(session, organisation_id, "security_analyst") for _ in range(3)
        )
        rows: list[Finding] = []
        for index in range(_SYNTHETIC):
            rows.append(
                _synthetic_finding(
                    session,
                    organisation_id,
                    index=index,
                    repository_id=None if index % 5 == 3 else fixture.repository_id,
                    # Groups of three share an instant, so ``findingId`` breaks ties.
                    first_seen=now - timedelta(minutes=index // 3, microseconds=7),
                )
            )
        session.flush()
        evaluated = [row.id for index, row in enumerate(rows) if index % 9 != 4]
        evaluate_findings(
            session, organisation_id=organisation_id, finding_ids=evaluated
        )
        for index, row in enumerate(rows):
            work = _work_item(organisation_id, row.id, index, users, today)
            if work is not None:
                session.add(work)
            session.add_all(_exception(organisation_id, row.id, index, users, now))
        # Ingested Findings get work and exceptions too, so every filter mixes both.
        ingested = session.scalars(
            select(Finding)
            .where(
                Finding.organisation_id == organisation_id,
                Finding.id.not_in([row.id for row in rows]),
            )
            .order_by(Finding.id)
        ).all()
        for index, row in enumerate(ingested, start=1):
            work = _work_item(organisation_id, row.id, index, users, today)
            if work is not None:
                session.add(work)
            session.add_all(_exception(organisation_id, row.id, index, users, now))
        session.flush()

        intel = [rows[index] for index in _INTEL_INDEXES]
        source = now - timedelta(hours=2)
        _intelligence_feeds(
            session,
            organisation_id,
            [cast(str, row.identity_snapshot["ruleId"]) for row in intel],
            source,
        )
        for row in intel:
            assert (
                apply_finding_intelligence_context(
                    session,
                    organisation_id=organisation_id,
                    finding_id=row.id,
                    clock=lambda: source + timedelta(hours=1),
                )
                is not None
            )

        foreign_org = new_id()
        session.add(
            Organisation(
                id=foreign_org,
                slug=f"batch-{foreign_org[:8]}",
                name="Foreign",
                mode="real",
            )
        )
        session.flush()
        foreign_rows = [
            _synthetic_finding(
                session,
                foreign_org,
                index=index,
                repository_id=None,
                first_seen=now - timedelta(minutes=index),
            )
            for index in range(6)
        ]
        session.flush()
        evaluate_findings(
            session,
            organisation_id=foreign_org,
            finding_ids=[row.id for row in foreign_rows],
        )

        new_event = session.scalars(
            select(FindingEvent)
            .where(
                FindingEvent.organisation_id == organisation_id,
                FindingEvent.event_kind == "new",
            )
            .order_by(FindingEvent.created_at)
        ).first()
        assert new_event is not None
        transition = (
            f"{new_event.created_at.date().isoformat()}/new/"
            f"{utc_text(datetime.now(UTC) + timedelta(minutes=5))}"
        )
        scan_id = session.scalars(
            select(Scan.id).where(Scan.organisation_id == organisation_id)
        ).first()
        assert scan_id is not None
        finding_ids = tuple(
            session.scalars(
                select(Finding.id).where(Finding.organisation_id == organisation_id)
            )
        )
    return MixedTenant(
        organisation_id=organisation_id,
        foreign_organisation_id=foreign_org,
        project_id=fixture.project_id,
        repository_id=fixture.repository_id,
        scan_id=scan_id,
        users=users,
        finding_ids=finding_ids,
        intelligence_finding_ids=tuple(row.id for row in intel),
        transition=transition,
    )


def _filter_cases(tenant: MixedTenant) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = [{}]
    cases += [{"state": value} for value in ("active", "resolved", "historical")]
    cases += [{"severity": value.lower()} for value in _SEVERITIES]
    cases += [{"finding_type": value} for value in _TYPES]
    cases += [
        {"project_id": tenant.project_id},
        {"repository_id": tenant.repository_id},
        {"scan_id": tenant.scan_id},
        {"change": "new"},
        {"change": "regressed"},
        {"transition": tenant.transition},
    ]
    cases += [
        {"risk_band": value}
        for value in ("low", "moderate", "high", "severe", "immediate", "not_evaluated")
    ]
    cases += [
        {"work_status": value}
        for value in (
            "untriaged",
            "triaged",
            "fix_planned",
            "remediating",
            "verifying",
            "closed",
        )
    ]
    cases += [{"assignee": user} for user in tenant.users]
    cases += [
        {"assignee": "unassigned"},
        {"overdue": True},
        {"exception": "effective"},
        {"exception": "none"},
        {"severity": "high", "work_status": "untriaged"},
        {"state": "active", "overdue": True, "assignee": tenant.users[0]},
        {"risk_band": "not_evaluated", "exception": "none"},
        {"risk_band": "high", "finding_type": "vulnerability", "overdue": True},
        {"project_id": tenant.project_id, "exception": "effective", "state": "active"},
        {"change": "new", "work_status": "closed", "severity": "medium"},
    ]
    return cases


def _all_pages(
    read: Callable[..., dict[str, object]],
    session: Session,
    organisation_id: str,
    limit: int,
    filters: dict[str, Any],
) -> list[dict[str, object]]:
    pages: list[dict[str, object]] = []
    cursor: str | None = None
    while True:
        page = read(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=limit, cursor=cursor),
            **filters,
        )
        pages.append(page)
        cursor = cast(str | None, page["nextCursor"])
        if cursor is None:
            return pages


def _legacy_view(
    pages: list[dict[str, object]], *, counted: bool
) -> list[dict[str, object]]:
    """The legacy page envelope; the added total must count every page's items."""

    total = sum(len(cast(list[object], page["items"])) for page in pages)
    for page in pages:
        assert page["total"] == (total if counted else None)
    assert pages[0]["previousCursor"] is None
    return [
        {"items": page["items"], "nextCursor": page["nextCursor"]} for page in pages
    ]


def _current_as_legacy(
    session: Session, organisation_id: str, limit: int, filters: dict[str, Any]
) -> list[dict[str, object]]:
    pages = _all_pages(current.list_findings, session, organisation_id, limit, filters)
    return _legacy_view(pages, counted="risk_band" not in filters)


def _items(pages: list[dict[str, object]]) -> list[dict[str, Any]]:
    return [
        cast(dict[str, Any], item)
        for page in pages
        for item in cast(list[object], page["items"])
    ]


def assert_reads_match_legacy(sessions: sessionmaker[Session], tenant: MixedTenant):
    org = tenant.organisation_id
    with sessions() as session:
        unfiltered = _items(_all_pages(current.list_findings, session, org, 250, {}))
        assert len(unfiltered) == len(tenant.finding_ids)
        non_empty = 0
        for filters in _filter_cases(tenant):
            for limit in (9, 50):
                expected = _all_pages(
                    legacy.list_findings, session, org, limit, filters
                )
                actual = _all_pages(current.list_findings, session, org, limit, filters)
                assert (
                    _legacy_view(actual, counted="risk_band" not in filters) == expected
                ), (filters, limit)
            non_empty += bool(_items(actual))
            assert current.export_findings(
                session, organisation_id=org, now=_EXPORTED_AT, **filters
            ) == legacy.export_findings(
                session, organisation_id=org, now=_EXPORTED_AT, **filters
            ), filters
        # The fixture exercises the filters: almost every case selects rows.
        assert non_empty >= len(_filter_cases(tenant)) - 4

        single_rows: list[dict[str, Any]] = [
            {},
            {"risk_band": "moderate"},
            {"exception": "none"},
        ]
        for filters in single_rows:
            assert _legacy_view(
                _all_pages(current.list_findings, session, org, 1, filters),
                counted="risk_band" not in filters,
            ) == _all_pages(legacy.list_findings, session, org, 1, filters)

        # Statuses, bands and transitions are really mixed, not a single value.
        assert len({item["work"]["status"] for item in unfiltered}) == 6
        assert {item["currentRisk"]["status"] for item in unfiltered} == {
            "evaluated",
            "not_evaluated",
        }
        assert len({item["currentRisk"]["band"] for item in unfiltered}) >= 3
        assert any(item["exception"] for item in unfiltered)
        assert any(item["work"]["overdue"] for item in unfiltered)
        assert any(item["latestTransition"] for item in unfiltered)
        assert any(item["latestTransition"] is None for item in unfiltered)

        for finding_id in (*tenant.finding_ids, new_id(), "not-a-uuid"):
            assert current.get_finding(
                session, organisation_id=org, finding_id=finding_id
            ) == legacy.get_finding(session, organisation_id=org, finding_id=finding_id)
        for include_actionable in (True, False):
            assert current.get_project_summary(
                session,
                organisation_id=org,
                project_id=tenant.project_id,
                include_actionable=include_actionable,
            ) == legacy.get_project_summary(
                session,
                organisation_id=org,
                project_id=tenant.project_id,
                include_actionable=include_actionable,
            )

        # Tenant isolation: neither tenant sees the other's rows.
        foreign = _items(
            _all_pages(
                current.list_findings,
                session,
                tenant.foreign_organisation_id,
                250,
                {},
            )
        )
        assert len(foreign) == 6
        assert {item["findingId"] for item in foreign}.isdisjoint(tenant.finding_ids)
        assert {item["organisationId"] for item in foreign} == {
            tenant.foreign_organisation_id
        }
        assert (
            current.get_finding(
                session,
                organisation_id=tenant.foreign_organisation_id,
                finding_id=tenant.finding_ids[0],
            )
            is None
        )


def _assert_export_truncation_matches(
    sessions: sessionmaker[Session],
    tenant: MixedTenant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with sessions() as session:
        for row_limit, byte_budget in ((5, 1536 * 1024), (1000, 4096)):
            monkeypatch.setattr(current, "EXPORT_ROW_LIMIT", row_limit)
            monkeypatch.setattr(current, "EXPORT_BYTE_BUDGET", byte_budget)
            cases: list[dict[str, Any]] = [
                {},
                {"risk_band": "moderate"},
                {"severity": "low"},
            ]
            for filters in cases:
                exported = current.export_findings(
                    session,
                    organisation_id=tenant.organisation_id,
                    now=_EXPORTED_AT,
                    **filters,
                )
                assert exported["truncated"] is True
                assert exported == legacy.export_findings(
                    session,
                    organisation_id=tenant.organisation_id,
                    now=_EXPORTED_AT,
                    **filters,
                )
    monkeypatch.undo()


@contextmanager
def count_statements(engine: Engine) -> Iterator[list[str]]:
    statements: list[str] = []

    def record(
        _connection: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", record)


def _page_cost(
    engine: Engine,
    sessions: sessionmaker[Session],
    read: Callable[..., dict[str, object]],
    organisation_id: str,
    limit: int,
    **filters: object,
) -> tuple[int, list[dict[str, Any]]]:
    with sessions() as session, count_statements(engine) as statements:
        page = read(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=limit),
            **filters,
        )
    return len(statements), _items([page])


def assert_query_cost_is_bounded(
    engine: Engine, sessions: sessionmaker[Session], tenant: MixedTenant
) -> dict[str, int]:
    org = tenant.organisation_id
    costs: dict[str, int] = {}
    with_intelligence: dict[int, bool] = {}
    for limit in (5, 10, 50, 80):
        count, items = _page_cost(engine, sessions, current.list_findings, org, limit)
        assert len(items) == limit
        costs[f"list:{limit}"] = count
        with_intelligence[limit] = not set(tenant.intelligence_finding_ids).isdisjoint(
            item["findingId"] for item in items
        )
    count, items = _page_cost(engine, sessions, current.list_findings, org, 50)
    # The 50-row page includes Findings with verified V2 intelligence context.
    assert set(tenant.intelligence_finding_ids) <= {item["findingId"] for item in items}
    assert {item["currentRisk"]["status"] for item in items} == {
        "evaluated",
        "not_evaluated",
    }
    # Page size does not change the number of statements. Only whether a page
    # holds any V2 intelligence context does: its four provenance tables are
    # then read once for the whole batch.
    assert costs["list:50"] == costs["list:80"] <= 16
    for limit in (5, 10):
        expected = costs["list:50"] - (0 if with_intelligence[limit] else 4)
        assert costs[f"list:{limit}"] == expected, (limit, costs)

    for filters in (
        {"work_status": "triaged", "exception": "none", "severity": "medium"},
        {"risk_band": "moderate"},
    ):
        small, _ = _page_cost(
            engine, sessions, current.list_findings, org, 5, **filters
        )
        large, _ = _page_cost(
            engine, sessions, current.list_findings, org, 50, **filters
        )
        assert small == large <= 16, filters

    legacy_count, legacy_items = _page_cost(
        engine, sessions, legacy.list_findings, org, 50
    )
    assert legacy_items == items
    costs["legacy:list:50"] = legacy_count
    assert legacy_count > 5 * 50

    with sessions() as session, count_statements(engine) as statements:
        assert current.get_finding(
            session, organisation_id=org, finding_id=tenant.intelligence_finding_ids[0]
        )
    costs["detail"] = len(statements)
    assert costs["detail"] <= 16
    with sessions() as session, count_statements(engine) as statements:
        current.export_findings(session, organisation_id=org, now=_EXPORTED_AT)
    costs["export"] = len(statements)
    with sessions() as session, count_statements(engine) as statements:
        current.get_project_summary(
            session, organisation_id=org, project_id=tenant.project_id
        )
    costs["summary"] = len(statements)
    # The tenant fits one batch: export and summary cost a page, not a row each.
    assert costs["export"] <= 16
    assert costs["summary"] <= 24
    return costs


def _corrupt_cases(tenant: MixedTenant) -> list[dict[str, Any]]:
    return [
        {},
        {"risk_band": "not_evaluated"},
        {"risk_band": "moderate"},
        {"state": "active"},
        {"project_id": tenant.project_id},
    ]


def _outcome(call: Callable[[], object]) -> object:
    try:
        return call()
    except BrowseError as error:
        return ("error", error.status_code, error.code)


def assert_integrity_failures_match_legacy(
    sessions: sessionmaker[Session], tenant: MixedTenant
) -> None:
    """A corrupt or stale proof fails exactly the reads it failed before."""

    org = tenant.organisation_id
    with sessions() as session, session.begin():
        page = _items(
            _all_pages(current.list_findings, session, org, 250, {"state": "active"})
        )
        evaluated = [
            item["findingId"]
            for item in page
            if item["currentRisk"]["status"] == "evaluated"
        ]
        corrupt_id = evaluated[len(evaluated) // 2]
        cursor = session.scalar(
            select(FindingRiskCursor).where(
                FindingRiskCursor.organisation_id == org,
                FindingRiskCursor.finding_id == corrupt_id,
            )
        )
        assert cursor is not None
        evaluation = session.get(RiskEvaluation, cursor.evaluation_id)
        assert evaluation is not None
        evaluation.evaluation_digest = "0" * 64
    for filters in _corrupt_cases(tenant):
        for limit in (3, 20, 250):
            with sessions() as session:
                expected = _outcome(
                    partial(
                        _all_pages, legacy.list_findings, session, org, limit, filters
                    )
                )
                actual = _outcome(
                    partial(_current_as_legacy, session, org, limit, filters)
                )
            assert actual == expected, (filters, limit)
    with sessions() as session:
        assert _outcome(
            lambda: current.get_finding(
                session, organisation_id=org, finding_id=corrupt_id
            )
        ) == ("error", 500, "BROWSE_INTEGRITY_ERROR")
        assert _outcome(
            lambda: current.get_project_summary(
                session, organisation_id=org, project_id=tenant.project_id
            )
        ) == ("error", 500, "BROWSE_INTEGRITY_ERROR")


def assert_v2_provenance_tamper_fails_closed(
    sessions: sessionmaker[Session], tenant: MixedTenant
) -> None:
    """The batched V2 provenance reads still refuse a tampered feed snapshot."""

    org = tenant.organisation_id
    target = tenant.intelligence_finding_ids[0]
    with sessions() as session, session.begin():
        context_row = session.scalar(
            select(FindingRiskContext).where(
                FindingRiskContext.organisation_id == org,
                FindingRiskContext.finding_id == target,
            )
        )
        assert context_row is not None
        context = RiskContextV2.from_dict(dict(context_row.snapshot))
        assert context.intelligence_context_id is not None
        version = session.get(RiskContextVersion, context.intelligence_context_id)
        assert version is not None
        payload = dict(version.payload)
        payload["cveId"] = "CVE-2026-99999"
        version.payload = payload
    with sessions() as session:
        for read in (current.get_finding, legacy.get_finding):
            assert _outcome(
                partial(read, session, organisation_id=org, finding_id=target)
            ) == ("error", 500, "BROWSE_INTEGRITY_ERROR")
        assert _outcome(
            lambda: current.list_findings(
                session, organisation_id=org, page=PageRequest(limit=250)
            )
        ) == ("error", 500, "BROWSE_INTEGRITY_ERROR")


def test_batched_reads_match_the_per_row_reads_on_a_mixed_tenant(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    tenant = build_mixed_tenant(client, monkeypatch)
    sessions = client.app.state.session_factory
    assert_reads_match_legacy(sessions, tenant)
    _assert_export_truncation_matches(sessions, tenant, monkeypatch)


def test_a_finding_page_costs_a_bounded_number_of_queries(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    tenant = build_mixed_tenant(client, monkeypatch)
    costs = assert_query_cost_is_bounded(
        cast(Engine, client.app.state.engine), client.app.state.session_factory, tenant
    )
    print("finding read statement counts (sqlite):", costs)


def test_integrity_failures_surface_exactly_as_before(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    tenant = build_mixed_tenant(client, monkeypatch)
    sessions = client.app.state.session_factory
    assert_integrity_failures_match_legacy(sessions, tenant)
    assert_v2_provenance_tamper_fails_closed(sessions, tenant)


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_batched_reads_match_and_stay_bounded_on_postgres(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(
            processing_support, "_evidence_store", lambda: services.store
        )
        monkeypatch.setattr(
            processing_support,
            "_process_fixture",
            partial(processing_support._process_fixture, queue=services.queue),
        )
        with TestClient(app) as client:
            tenant = build_mixed_tenant(client, monkeypatch)
            assert_reads_match_legacy(services.sessions, tenant)
            costs = assert_query_cost_is_bounded(
                services.engine, services.sessions, tenant
            )
            print("finding read statement counts (postgresql):", costs)
            assert_integrity_failures_match_legacy(services.sessions, tenant)
            assert_v2_provenance_tamper_fails_closed(services.sessions, tenant)


_READ_INDEXES = {
    "findings": {
        "ix_findings_org_first_seen": ["organisation_id", "first_seen_at", "id"],
        "ix_findings_org_repository": ["organisation_id", "repository_id"],
    },
    "audit_events": {
        "ix_audit_events_org_target": ["organisation_id", "target_id", "target_type"],
    },
}


def _indexes(engine: Engine, table: str) -> dict[str, list[str]]:
    return {
        cast(str, index["name"]): cast(list[str], index["column_names"])
        for index in inspect(engine).get_indexes(table)
    }


def test_0055_migration_adds_the_read_indexes_of_the_model_and_downgrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'read-indexes.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261210_0055")
    engine = build_engine(url)
    try:
        for table, expected in _READ_INDEXES.items():
            migrated = _indexes(engine, table)
            for name, columns in expected.items():
                assert migrated[name] == columns
                model = next(
                    index
                    for index in Base.metadata.tables[table].indexes
                    if index.name == name
                )
                assert [column.name for column in model.columns] == columns
        command.downgrade(config, "20261209_0054")
        for table, expected in _READ_INDEXES.items():
            assert set(expected).isdisjoint(_indexes(engine, table))
        command.upgrade(config, "head")
        for table, expected in _READ_INDEXES.items():
            assert set(expected) <= set(_indexes(engine, table))
    finally:
        engine.dispose()
