"""Findings Explorer search, fix/KEV/age filters, sorting, totals and paging back.

Every expectation is derived from the unfiltered, safely projected list, so
the SQL predicates and orders are checked against the fields a reader sees.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, cast

import pytest
import test_findings_processing as processing_support
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    decode_cursor_position,
    encode_cursor,
)
from repocheck_api.browse.findings import export_findings, list_findings
from repocheck_api.db import Base, build_engine
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import store_feed
from repocheck_api.main import create_app
from repocheck_api.models import Finding, new_id
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from test_browse_findings import _seed_findings
from test_risk_service import _canonical_digest

_SEVERITIES = ("unknown", "low", "medium", "high", "critical")
_RANK = {name: rank for rank, name in enumerate(_SEVERITIES)}
_KEV_CVES = ("CVE-2026-51002", "CVE-2026-51005", "CVE-2026-51011")
_SORTS = ("firstSeenAt", "lastSeenAt", "severity")


def _synthetic(
    session: Session,
    organisation_id: str,
    repository_id: str,
    *,
    index: int,
    now: datetime,
    title: str | None = None,
) -> Finding:
    finding_type = ("vulnerability", "misconfiguration", "license")[index % 3]
    if index % 3 == 0 or index in (2, 5, 11):
        finding_type = "vulnerability"
    rule_id = (
        f"CVE-2026-{51000 + index}"
        if finding_type == "vulnerability"
        else f"RC-SEARCH-{index:03d}"
    )
    metadata: dict[str, object] = {
        "schemaVersion": "finding-metadata-v1",
        "scannerSeverity": _SEVERITIES[index % 5].upper(),
        "title": title or f"Search fixture finding {index}",
        "description": None,
        "fixedVersions": ["2.0.1", "3.0.0"][: index % 3],
        "references": [],
        "location": {
            "path": "package.json",
            "resource": None,
            "startLine": None,
            "endLine": None,
        },
    }
    # Groups of three share a first-seen instant and groups of four a last-seen
    # instant, so every order needs its later keys and the id tiebreak.
    first_seen = now - timedelta(days=5 * (index // 3), microseconds=11)
    last_seen = now - timedelta(hours=index // 4)
    finding_id = new_id()
    row = Finding(
        id=finding_id,
        organisation_id=organisation_id,
        finding_type=finding_type,
        fingerprint_version="finding-v1",
        fingerprint=hashlib.sha256(finding_id.encode()).hexdigest(),
        identity_snapshot={
            "schemaVersion": "finding-identity-v1",
            "ruleId": rule_id,
            "componentIdentity": f"pkg:npm/search-lib-{index % 4}",
            "installedVersion": "1.0.0",
            "secretCategory": None,
        },
        lineage_kind="repository",
        repository_id=repository_id,
        state="active",
        operational_state="active",
        metadata_snapshot=metadata,
        metadata_digest=_canonical_digest(metadata),
        first_seen_at=first_seen,
        last_seen_at=max(first_seen, last_seen),
        resolved_at=None,
        last_event_sequence=1,
    )
    session.add(row)
    return row


def _tenant(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> tuple[sessionmaker[Session], str]:
    assert isinstance(client.app, FastAPI)
    fixture, organisation_id = _seed_findings(client, monkeypatch)
    sessions = cast(sessionmaker[Session], client.app.state.session_factory)
    now = datetime.now(UTC).replace(microsecond=0)
    with sessions() as session, session.begin():
        for index in range(26):
            _synthetic(
                session,
                organisation_id,
                cast(str, fixture.repository_id),
                index=index,
                now=now,
            )
        # LIKE wildcards in the search text must match literally.
        _synthetic(
            session,
            organisation_id,
            cast(str, fixture.repository_id),
            index=26,
            now=now,
            title="Literal 100%_match",
        )
        _synthetic(
            session,
            organisation_id,
            cast(str, fixture.repository_id),
            index=27,
            now=now,
            title="Literal 100ab match",
        )
        source = now - timedelta(days=1)
        store_feed(
            session,
            organisation_id=organisation_id,
            feed=IntelFeed(
                "cisa-kev",
                source,
                "v1",
                "e" * 64,
                tuple(IntelRecord(cve, True) for cve in _KEV_CVES),
            ),
            fetched_at=source,
        )
    return sessions, organisation_id


def _all(session: Session, organisation_id: str) -> list[dict[str, Any]]:
    page = list_findings(
        session, organisation_id=organisation_id, page=PageRequest(limit=250)
    )
    assert page["nextCursor"] is None
    items = cast(list[dict[str, Any]], page["items"])
    assert page["total"] == len(items)
    return items


def _search_text(item: dict[str, Any]) -> list[str]:
    return [
        value.lower()
        for value in (item["ruleId"], item["componentIdentity"], item["title"])
        if value is not None
    ]


def test_search_and_new_filters_match_the_projection_and_count(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert_search_and_filters(*_tenant(client, monkeypatch))


def assert_search_and_filters(
    sessions: sessionmaker[Session], organisation_id: str
) -> None:
    with sessions() as session:
        everything = _all(session, organisation_id)
        assert len(everything) >= 28
        now = datetime.now(UTC)

        def first_seen(item: dict[str, Any]) -> datetime:
            return datetime.fromisoformat(item["firstSeenAt"].replace("Z", "+00:00"))

        def contains(text: str) -> Callable[[dict[str, Any]], bool]:
            return lambda item: any(
                text.lower() in value for value in _search_text(item)
            )

        cases: list[tuple[dict[str, Any], Callable[[dict[str, Any]], bool]]] = [
            ({"q": "cve-2026-5100"}, contains("cve-2026-5100")),
            ({"q": "SEARCH-LIB-2"}, contains("search-lib-2")),
            ({"q": "fixture finding 1"}, contains("fixture finding 1")),
            ({"q": "100%_"}, contains("100%_")),
            ({"q": "_"}, contains("_")),
            ({"fix_available": True}, lambda item: bool(item["fixedVersions"])),
            ({"fix_available": False}, lambda item: not item["fixedVersions"]),
            (
                {"kev": True},
                lambda item: (
                    item["type"] == "vulnerability" and item["ruleId"] in _KEV_CVES
                ),
            ),
            (
                {"kev": False},
                lambda item: (
                    not (
                        item["type"] == "vulnerability" and item["ruleId"] in _KEV_CVES
                    )
                ),
            ),
            (
                {"min_age_days": 30},
                lambda item: first_seen(item) <= now - timedelta(days=30),
            ),
            (
                {"q": "CVE-2026-510", "fix_available": True, "severity": "high"},
                lambda item: (
                    contains("cve-2026-510")(item)
                    and bool(item["fixedVersions"])
                    and item["scannerSeverity"] == "high"
                ),
            ),
        ]
        for filters, predicate in cases:
            expected = [item["findingId"] for item in everything if predicate(item)]
            page = list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=250),
                **filters,
            )
            assert [item["findingId"] for item in _items(page)] == expected, filters
            assert page["total"] == len(expected), filters
            assert page["previousCursor"] is None

        literal = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=250),
            q="100%_",
        )
        assert [item["title"] for item in _items(literal)] == ["Literal 100%_match"]
        kev = _items(
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=250),
                kev=True,
            )
        )
        assert sorted(item["ruleId"] for item in kev) == sorted(_KEV_CVES)
        # Every filter partitions the tenant with its complement.
        for name in ("fix_available", "kev"):
            complements: list[dict[str, Any]] = [{name: True}, {name: False}]
            counts = [
                list_findings(
                    session,
                    organisation_id=organisation_id,
                    page=PageRequest(limit=1),
                    **complement,
                )["total"]
                for complement in complements
            ]
            assert sum(cast(list[int], counts)) == len(everything)

        # The total counts the whole filter, not the page.
        small = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=2),
            fix_available=True,
        )
        assert len(_items(small)) == 2
        assert small["total"] == sum(1 for item in everything if item["fixedVersions"])
        # A risk band is decided by verifying each candidate: no SQL total.
        banded = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=2),
            risk_band="not_evaluated",
        )
        assert banded["total"] is None

        exported = export_findings(
            session, organisation_id=organisation_id, q="search-lib-3", kev=False
        )
        filters = cast(dict[str, object], exported["filters"])
        assert (filters["q"], filters["kev"]) == ("search-lib-3", False)
        assert "fixAvailable" not in filters and "minAgeDays" not in filters
        assert [item["findingId"] for item in _items(exported)] == [
            item["findingId"]
            for item in everything
            if contains("search-lib-3")(item)
            and not (item["type"] == "vulnerability" and item["ruleId"] in _KEV_CVES)
        ]
        plain = export_findings(session, organisation_id=organisation_id)
        assert {"q", "fixAvailable", "kev", "minAgeDays"}.isdisjoint(
            cast(dict[str, object], plain["filters"])
        )


def _items(page: dict[str, object]) -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], page["items"])


def _expected_order(
    items: list[dict[str, Any]], sort: str, descending: bool
) -> list[str]:
    def key(item: dict[str, Any]) -> tuple[object, ...]:
        if sort == "severity":
            return (
                _RANK[item["scannerSeverity"]],
                item["firstSeenAt"],
                item["findingId"],
            )
        return (item[sort], item["findingId"])

    return [item["findingId"] for item in sorted(items, key=key, reverse=descending)]


@pytest.mark.parametrize("sort", _SORTS)
@pytest.mark.parametrize("order", ("asc", "desc"))
def test_each_sort_pages_forward_and_back_with_stable_cursors(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, sort: str, order: str
) -> None:
    assert_sort_paging(*_tenant(client, monkeypatch), sort, order)


def assert_sort_paging(
    sessions: sessionmaker[Session], organisation_id: str, sort: str, order: str
) -> None:
    with sessions() as session:
        everything = _all(session, organisation_id)
        expected = _expected_order(everything, sort, order == "desc")
        # Ties exist on every leading key, so the later keys really matter.
        leading = [
            item["lastSeenAt" if sort == "lastSeenAt" else "firstSeenAt"]
            for item in everything
        ]
        assert len(set(leading)) < len(leading)

        def read(cursor: str | None, limit: int = 4, **filters: Any) -> dict[str, Any]:
            return list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=limit, cursor=cursor),
                sort=sort,
                order=order,
                **filters,
            )

        pages: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            page = read(cursor)
            pages.append(page)
            assert page["total"] == len(everything)
            cursor = page["nextCursor"]
            if cursor is None:
                break
        assert len(pages) >= 5
        forward = [[item["findingId"] for item in _items(page)] for page in pages]
        assert [finding for ids in forward for finding in ids] == expected
        assert pages[0]["previousCursor"] is None
        assert all(page["previousCursor"] for page in pages[1:])

        # Walk back from the last page: each previous page is the forward page.
        page = pages[-1]
        for index in range(len(pages) - 2, -1, -1):
            page = read(cast(str, page["previousCursor"]))
            assert [item["findingId"] for item in _items(page)] == forward[index]
            assert page["total"] == len(everything)
            # A backward page links forward to the page it came from.
            following = read(cast(str, page["nextCursor"]))
            assert [item["findingId"] for item in _items(following)] == forward[
                index + 1
            ]
        assert page["previousCursor"] is None

        # Cursors bind the order: another sort or direction rejects them.
        other_order = "asc" if order == "desc" else "desc"
        for cursor_value in (pages[1]["previousCursor"], pages[0]["nextCursor"]):
            with pytest.raises(BrowseError) as changed_order:
                list_findings(
                    session,
                    organisation_id=organisation_id,
                    page=PageRequest(limit=4, cursor=cast(str, cursor_value)),
                    sort=sort,
                    order=other_order,
                )
            assert changed_order.value.status_code == 400
            other_sort = next(value for value in _SORTS if value != sort)
            with pytest.raises(BrowseError) as changed_sort:
                list_findings(
                    session,
                    organisation_id=organisation_id,
                    page=PageRequest(limit=4, cursor=cast(str, cursor_value)),
                    sort=other_sort,
                    order=order,
                )
            assert changed_sort.value.status_code == 400

        # Sorting composes with filters and a forward/back round trip.
        filtered = [item for item in everything if item["fixedVersions"]]
        first = read(None, limit=3, fix_available=True)
        second = read(cast(str, first["nextCursor"]), limit=3, fix_available=True)
        back = read(cast(str, second["previousCursor"]), limit=3, fix_available=True)
        assert _items(back) == _items(first)
        assert [item["findingId"] for item in _items(first) + _items(second)] == (
            _expected_order(filtered, sort, order == "desc")[:6]
        )


def test_default_order_keeps_the_original_cursor_and_export_contract(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, organisation_id = _tenant(client, monkeypatch)
    with sessions() as session:
        implicit = list_findings(
            session, organisation_id=organisation_id, page=PageRequest(limit=3)
        )
        explicit = list_findings(
            session,
            organisation_id=organisation_id,
            page=PageRequest(limit=3),
            sort="firstSeenAt",
            order="desc",
        )
        assert implicit == explicit
        cursor = cast(str, implicit["nextCursor"])
        # The default forward cursor is the pre-sorting form: still decodable
        # by the forward-only reader with the original filter binding.
        filters = {
            "state": None,
            "severity": None,
            "findingType": None,
            "projectId": None,
            "repositoryId": None,
            "scanId": None,
            "change": None,
            "riskBand": None,
            "workStatus": None,
            "assignee": None,
            "overdue": False,
            "exception": None,
        }
        position = decode_cursor(
            PageRequest(limit=3, cursor=cursor),
            organisation_id=organisation_id,
            resource="findings",
            filters=filters,
        )
        last = _items(implicit)[-1]
        assert position == (last["firstSeenAt"], last["findingId"])
        backward = cast(
            str,
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(limit=3, cursor=cursor),
            )["previousCursor"],
        )
        # Forward-only readers (other resources) refuse a backward cursor.
        with pytest.raises(BrowseError):
            decode_cursor(
                PageRequest(limit=3, cursor=backward),
                organisation_id=organisation_id,
                resource="findings",
                filters=filters,
            )
        decoded = decode_cursor_position(
            PageRequest(limit=3, cursor=backward),
            organisation_id=organisation_id,
            resource="findings",
            filters=filters,
        )
        assert decoded is not None and decoded.backward


@pytest.mark.parametrize(
    "arguments",
    [
        {"sort": "risk"},
        {"sort": "FirstSeenAt"},
        {"order": "up"},
        {"q": ""},
        {"q": " padded"},
        {"q": "tab\there"},
        {"q": "zero​width"},
        {"q": "x" * 129},
        {"q": 7},
        {"fix_available": "true"},
        {"kev": 1},
        {"min_age_days": 0},
        {"min_age_days": 3651},
        {"min_age_days": True},
        {"min_age_days": "30"},
    ],
)
def test_invalid_search_sort_and_filter_values_are_rejected(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
) -> None:
    assert isinstance(client.app, FastAPI)
    organisation_id = new_id()
    with client.app.state.session_factory() as session:
        with pytest.raises(BrowseError) as invalid:
            list_findings(
                session,
                organisation_id=organisation_id,
                page=PageRequest(),
                **arguments,
            )
        assert invalid.value.status_code == 400
        assert invalid.value.code == "BROWSE_INVALID_QUERY"
        if "sort" not in arguments and "order" not in arguments:
            with pytest.raises(BrowseError) as export_invalid:
                export_findings(session, organisation_id=organisation_id, **arguments)
            assert export_invalid.value.status_code == 400


def test_tampered_severity_positions_are_rejected() -> None:
    organisation_id = new_id()
    page = PageRequest(limit=2)
    filters = {"sort": "severity desc"}
    valid = encode_cursor(
        page,
        organisation_id=organisation_id,
        resource="findings.severity",
        filters=filters,
        sort_value="4|2026-12-01T09:00:00.000000Z",
        item_id=new_id(),
    )
    assert decode_cursor(
        PageRequest(limit=2, cursor=valid),
        organisation_id=organisation_id,
        resource="findings.severity",
        filters=filters,
    )
    for sort_value in (
        "5|2026-12-01T09:00:00.000000Z",
        "2026-12-01T09:00:00.000000Z",
        "4|",
        "04|2026-12-01T09:00:00.000000Z",
    ):
        with pytest.raises(BrowseError):
            encode_cursor(
                page,
                organisation_id=organisation_id,
                resource="findings.severity",
                filters=filters,
                sort_value=sort_value,
                item_id=new_id(),
            )
    # A timestamp resource does not accept a ranked position.
    with pytest.raises(BrowseError):
        encode_cursor(
            page,
            organisation_id=organisation_id,
            resource="findings",
            filters=filters,
            sort_value="4|2026-12-01T09:00:00.000000Z",
            item_id=new_id(),
        )


def _indexes(engine: Engine) -> dict[str, list[str]]:
    return {
        cast(str, index["name"]): cast(list[str], index["column_names"])
        for index in inspect(engine).get_indexes("findings")
    }


def test_0056_migration_adds_the_last_seen_index_of_the_model_and_downgrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'last-seen-index.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    columns = ["organisation_id", "last_seen_at", "id"]
    command.upgrade(config, "20261211_0056")
    engine = build_engine(url)
    try:
        assert _indexes(engine)["ix_findings_org_last_seen"] == columns
        model = next(
            index
            for index in Base.metadata.tables["findings"].indexes
            if index.name == "ix_findings_org_last_seen"
        )
        assert [column.name for column in model.columns] == columns
        command.downgrade(config, "20261210_0055")
        assert "ix_findings_org_last_seen" not in _indexes(engine)
        assert "ix_findings_org_first_seen" in _indexes(engine)
        command.upgrade(config, "head")
        assert _indexes(engine)["ix_findings_org_last_seen"] == columns
    finally:
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_search_filters_sorts_and_paging_on_postgres(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The JSON paths, ILIKE escapes, KEV lookup, age bound and keyset orders on PostgreSQL."""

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
            sessions, organisation_id = _tenant(client, monkeypatch)
            assert_search_and_filters(sessions, organisation_id)
            for sort in _SORTS:
                for order in ("asc", "desc"):
                    assert_sort_paging(sessions, organisation_id, sort, order)
            # Case-insensitivity is ILIKE's on PostgreSQL, not SQLite's LIKE.
            with sessions() as session:
                upper = list_findings(
                    session,
                    organisation_id=organisation_id,
                    page=PageRequest(limit=250),
                    q="LITERAL 100%_MATCH",
                )
                assert [item["title"] for item in _items(upper)] == [
                    "Literal 100%_match"
                ]
                assert upper["total"] == 1
