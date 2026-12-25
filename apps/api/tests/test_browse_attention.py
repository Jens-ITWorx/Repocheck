"""Overview attention counts (D04): zero, unknown, stale, populated and tenant scope."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse import attention
from repocheck_api.browse.common import BrowseError
from repocheck_api.browse.schemas import OverviewAttentionResponse
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.models import (
    Finding,
    FindingException,
    FindingRemediation,
    GiteaPullRequest,
    GiteaRepositoryBinding,
    Organisation,
    PolicyCheck,
    Project,
    ProjectArchive,
    Repository,
    new_id,
)
from scan_test_support import isolated_scan_services
from sqlalchemy.orm import Session
from test_browse_inventory import _repository_run, _scan
from test_risk_service import _create_finding
from test_scan_v2_ingest import _create_service

NOW = datetime(2026, 12, 11, 12, tzinfo=UTC)
SECTIONS = ("expiredExceptions", "failedGates", "failedScans", "verifiedFixes")


@pytest.fixture(params=["sqlite", "postgresql"])
def session(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Session]:
    """Rows are inserted without their unrelated parents (users, audit, evidence).

    SQLite leaves foreign keys off; PostgreSQL skips FK triggers for this
    session only. Check and unique constraints still apply on both.
    """
    if request.param == "sqlite":
        engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'attention.db'}")
        Base.metadata.create_all(engine)
        with build_session_factory(engine)() as db_session:
            yield db_session
        engine.dispose()
        return
    if os.environ.get("REPOCHECK_TEST_SERVICES") != "1":
        pytest.skip("set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL tests")
    with isolated_scan_services() as services, services.sessions() as db_session:
        db_session.connection().exec_driver_sql(
            "SET session_replication_role = replica"
        )
        yield db_session
        db_session.rollback()


def _org(session: Session) -> str:
    org = new_id()
    session.add(Organisation(id=org, slug=uuid4().hex, name="Attention test"))
    session.flush()
    return org


def _repository(session: Session, org: str, *, archived: bool = False) -> str:
    project_id, repo_id = new_id(), new_id()
    session.add(
        Project(
            id=project_id,
            organisation_id=org,
            slug=uuid4().hex,
            name="Attention",
            created_by_actor_type="user",
            created_by_actor_id=new_id(),
        )
    )
    session.flush()
    session.add(
        Repository(
            id=repo_id,
            organisation_id=org,
            project_id=project_id,
            canonical_key=uuid4().hex,
            created_by_actor_type="user",
            created_by_actor_id=new_id(),
        )
    )
    if archived:
        session.add(
            ProjectArchive(organisation_id=org, project_id=project_id, archived_at=NOW)
        )
    session.flush()
    return repo_id


def _finding(session: Session, org: str, repo_id: str, *, state="active") -> str:
    _, finding_id = _create_finding(session, organisation_id=org)
    finding = session.get(Finding, finding_id)
    assert finding is not None
    finding.lineage_kind = "repository"
    finding.repository_id = repo_id
    finding.subject_type = None
    finding.subject_identity = None
    if state == "resolved":
        finding.state = "resolved"
        finding.operational_state = "resolved"
        finding.resolved_at = NOW - timedelta(days=1)
    session.flush()
    return finding_id


def _exception(
    session: Session,
    org: str,
    finding_id: str,
    *,
    expires_at: datetime,
    status: str = "active",
) -> str:
    requester, decider = new_id(), new_id()
    row = FindingException(
        id=new_id(),
        organisation_id=org,
        finding_id=finding_id,
        kind="false_positive",
        status=status,
        justification="Synthetic test justification",
        evidence_ids=[],
        owner_user_id=requester,
        requested_by_user_id=requester,
        requested_at=expires_at - timedelta(days=60),
        expires_at=expires_at,
        decided_by_user_id=None if status == "requested" else decider,
        decided_at=None if status == "requested" else expires_at - timedelta(days=59),
        version=2,
    )
    session.add(row)
    session.flush()
    return row.id


def _scan_row(
    session: Session,
    org: str,
    repo_id: str | None,
    *,
    status: str,
    created_at: datetime,
) -> str:
    run_id = None
    if repo_id is not None:
        run = _repository_run(org, repo_id, issued_at=created_at)
        session.add(run)
        session.flush()
        run_id = run.id
    scan = _scan(
        org,
        new_id(),
        target_identity=f"target-{uuid4().hex}",
        created_at=created_at,
        issued_run_id=run_id,
    )
    scan.status = status
    if status != "completed":
        scan.completed_at = None
        scan.error_stage = "normalization" if status == "failed" else None
    session.add(scan)
    session.flush()
    return scan.id


def _remediation(
    session: Session, org: str, finding_id: str, *, closed_at: datetime | None
) -> str:
    row = FindingRemediation(
        id=new_id(),
        organisation_id=org,
        finding_id=finding_id,
        status="verified" if closed_at is not None else "verification_pending",
        strategy="Upgrade the dependency",
        fix_versions=["2.0.0"],
        baseline_assessment_id=new_id(),
        baseline_observed_at=NOW - timedelta(days=60),
        baseline_scan_profile_id=new_id(),
        fix_revision_id=new_id(),
        fix_revision="a" * 40,
        created_by_user_id=new_id(),
        created_at=NOW - timedelta(days=50),
        closed_at=closed_at,
        version=3,
    )
    session.add(row)
    session.flush()
    return row.id


def _binding(session: Session, org: str, repo_id: str, *, disabled=False) -> str:
    row = GiteaRepositoryBinding(
        id=new_id(),
        organisation_id=org,
        repository_id=repo_id,
        gitea_repository_id=int(uuid4().int % 1_000_000_000) + 1,
        full_name=f"team/{uuid4().hex[:8]}",
        created_by_user_id=new_id(),
        created_at=NOW - timedelta(days=90),
        disabled_at=NOW - timedelta(days=1) if disabled else None,
    )
    session.add(row)
    session.flush()
    return row.id


def _pull(
    session: Session,
    org: str,
    binding_id: str,
    *,
    updated_at: datetime,
    state: str = "open",
    decision: str | None = "block",
    current: bool = True,
) -> str:
    head, baseline = uuid4().hex + "0" * 8, uuid4().hex + "1" * 8
    pull = GiteaPullRequest(
        id=new_id(),
        organisation_id=org,
        binding_id=binding_id,
        number=int(uuid4().int % 100_000) + 1,
        state=state,
        head_sha=head,
        baseline_sha=baseline,
        base_ref="main",
        from_fork=False,
        provider_updated_at=updated_at,
        updated_at=updated_at,
    )
    session.add(pull)
    session.flush()
    if decision is not None:
        check_head = head if current else uuid4().hex + "2" * 8
        evaluated = decision != "block"
        session.add(
            PolicyCheck(
                id=new_id(),
                organisation_id=org,
                pull_request_id=pull.id,
                head_sha=check_head,
                baseline_sha=baseline,
                status="evaluated" if evaluated else "evidence_missing",
                decision=decision,
                reason=None if evaluated else "target_scan_missing",
                policy_evaluation_id=new_id() if evaluated else None,
                policy_version_id=new_id(),
                definition_digest="d" * 64,
                created_at=updated_at,
                wait_until=updated_at,
                decided_at=updated_at,
            )
        )
        session.flush()
    return pull.id


def overview(session: Session, org: str, *, window_days=30, now=NOW) -> dict[str, Any]:
    result = attention.get_overview_attention(
        session, organisation_id=org, window_days=window_days, now=now
    )
    OverviewAttentionResponse.model_validate(result)
    return cast(dict[str, Any], result)


def test_empty_organisation_reports_unknown_sources_and_a_true_zero(session):
    result = overview(session, _org(session))

    assert result["schemaVersion"] == "overview-attention-v1"
    assert result["windowStart"] == "2026-11-12T00:00:00.000000Z"
    assert result["staleAfterDays"] == 7
    for name in ("failedGates", "failedScans", "verifiedFixes"):
        assert result[name] == {
            "count": None,
            "freshness": "unknown",
            "sourceAt": None,
            "items": [],
        }
    # Expiry is computed from canonical rows on every read: a known zero.
    assert result["expiredExceptions"] == {
        "count": 0,
        "freshness": "current",
        "sourceAt": result["assessedAt"],
        "items": [],
    }


def test_expired_exceptions_count_active_findings_without_a_later_approval(session):
    org = _org(session)
    repo = _repository(session, org)
    lapsed = _finding(session, org, repo)
    old = _exception(session, org, lapsed, expires_at=NOW - timedelta(days=40))
    newest = _exception(session, org, lapsed, expires_at=NOW - timedelta(days=2))
    renewed = _finding(session, org, repo)
    _exception(session, org, renewed, expires_at=NOW - timedelta(days=3))
    _exception(session, org, renewed, expires_at=NOW + timedelta(days=30))
    effective = _finding(session, org, repo)
    _exception(session, org, effective, expires_at=NOW + timedelta(days=1))
    resolved = _finding(session, org, repo, state="resolved")
    _exception(session, org, resolved, expires_at=NOW - timedelta(days=1))
    never_approved = _finding(session, org, repo)
    _exception(
        session,
        org,
        never_approved,
        expires_at=NOW - timedelta(days=1),
        status="requested",
    )
    archived = _finding(session, org, _repository(session, org, archived=True))
    _exception(session, org, archived, expires_at=NOW - timedelta(days=1))

    section = overview(session, org)["expiredExceptions"]
    assert section["count"] == 1
    assert section["freshness"] == "current"
    assert [item["exceptionId"] for item in section["items"]] == [newest]
    assert section["items"][0] == {
        "exceptionId": newest,
        "findingId": lapsed,
        "kind": "false_positive",
        "expiresAt": "2026-12-09T12:00:00.000000Z",
    }
    assert old not in str(section)
    # Exactly at expiry the exception is no longer effective.
    exact = _finding(session, org, repo)
    _exception(session, org, exact, expires_at=NOW)
    assert overview(session, org)["expiredExceptions"]["count"] == 2


def test_failed_scans_count_the_window_and_go_stale_without_new_scans(session):
    org = _org(session)
    repo = _repository(session, org)
    recent = _scan_row(
        session, org, repo, status="failed", created_at=NOW - timedelta(days=1)
    )
    unbound = _scan_row(
        session, org, None, status="failed", created_at=NOW - timedelta(days=3)
    )
    _scan_row(session, org, repo, status="failed", created_at=NOW - timedelta(days=45))
    _scan_row(
        session, org, repo, status="completed", created_at=NOW - timedelta(hours=2)
    )
    _scan_row(
        session,
        org,
        _repository(session, org, archived=True),
        status="failed",
        created_at=NOW - timedelta(hours=1),
    )

    section = overview(session, org)["failedScans"]
    assert section["count"] == 2
    assert section["freshness"] == "current"
    assert section["sourceAt"] == "2026-12-11T10:00:00.000000Z"
    assert [item["scanId"] for item in section["items"]] == [recent, unbound]
    assert section["items"][0]["repositoryId"] == repo
    assert section["items"][0]["stage"] == "normalization"
    assert section["items"][1]["projectId"] is None
    assert overview(session, org, window_days=90)["failedScans"]["count"] == 3
    assert overview(session, org, window_days=7)["failedScans"]["count"] == 2

    later = overview(session, org, now=NOW + timedelta(days=8))["failedScans"]
    assert later["freshness"] == "stale"
    assert later["count"] == 2
    assert later["sourceAt"] == section["sourceAt"]


def test_failed_scans_zero_is_known_once_any_scan_exists(session):
    org = _org(session)
    _scan_row(
        session,
        org,
        _repository(session, org),
        status="completed",
        created_at=NOW - timedelta(days=1),
    )
    section = overview(session, org)["failedScans"]
    assert section["count"] == 0 and section["freshness"] == "current"
    assert section["items"] == []


def test_failed_gates_count_open_pull_requests_blocked_at_their_current_head(session):
    org = _org(session)
    repo = _repository(session, org)
    binding = _binding(session, org, repo)
    blocked = _pull(session, org, binding, updated_at=NOW - timedelta(hours=1))
    older = _pull(session, org, binding, updated_at=NOW - timedelta(days=2))
    _pull(session, org, binding, updated_at=NOW - timedelta(hours=3), decision="pass")
    _pull(session, org, binding, updated_at=NOW - timedelta(hours=4), decision="warn")
    _pull(session, org, binding, updated_at=NOW - timedelta(hours=5), state="closed")
    _pull(session, org, binding, updated_at=NOW - timedelta(hours=6), current=False)
    _pull(session, org, binding, updated_at=NOW - timedelta(hours=7), decision=None)
    disabled = _binding(session, org, repo, disabled=True)
    _pull(session, org, disabled, updated_at=NOW)
    archived = _binding(session, org, _repository(session, org, archived=True))
    _pull(session, org, archived, updated_at=NOW)

    section = overview(session, org)["failedGates"]
    assert section["count"] == 2
    assert section["freshness"] == "current"
    assert section["sourceAt"] == "2026-12-11T11:00:00.000000Z"
    assert [item["pullRequestId"] for item in section["items"]] == [blocked, older]
    assert section["items"][0]["status"] == "evidence_missing"
    assert section["items"][0]["decidedAt"] == "2026-12-11T11:00:00.000000Z"

    stale = overview(session, org, now=NOW + timedelta(days=7, hours=2))["failedGates"]
    assert stale["freshness"] == "stale" and stale["count"] == 2


def test_failed_gates_are_unknown_without_pull_requests_and_zero_when_all_pass(
    session,
):
    org = _org(session)
    binding = _binding(session, org, _repository(session, org))
    assert overview(session, org)["failedGates"]["freshness"] == "unknown"
    _pull(session, org, binding, updated_at=NOW - timedelta(days=1), decision="pass")
    section = overview(session, org)["failedGates"]
    assert section["count"] == 0 and section["freshness"] == "current"


def test_verified_fixes_need_a_completed_scan_and_count_each_verification(session):
    org = _org(session)
    repo = _repository(session, org)
    fixed = _finding(session, org, repo, state="resolved")
    first = _remediation(session, org, fixed, closed_at=NOW - timedelta(days=20))
    again = _remediation(session, org, fixed, closed_at=NOW - timedelta(days=2))
    other = _finding(session, org, repo, state="resolved")
    _remediation(session, org, other, closed_at=NOW - timedelta(days=60))
    pending = _finding(session, org, repo)
    _remediation(session, org, pending, closed_at=None)
    archived = _finding(session, org, _repository(session, org, archived=True))
    _remediation(session, org, archived, closed_at=NOW - timedelta(days=1))

    # No completed repository scan means no fix could have been verified.
    assert overview(session, org)["verifiedFixes"]["freshness"] == "unknown"

    _scan_row(
        session, org, repo, status="completed", created_at=NOW - timedelta(days=1)
    )
    section = overview(session, org)["verifiedFixes"]
    assert section["count"] == 2
    assert section["freshness"] == "current"
    assert section["sourceAt"] == "2026-12-10T12:00:01.000000Z"
    assert [item["remediationId"] for item in section["items"]] == [again, first]
    assert section["items"][0] == {
        "remediationId": again,
        "findingId": fixed,
        "verifiedAt": "2026-12-09T12:00:00.000000Z",
    }
    assert overview(session, org, window_days=90)["verifiedFixes"]["count"] == 3
    assert overview(session, org, window_days=7)["verifiedFixes"]["count"] == 1

    stale = overview(session, org, now=NOW + timedelta(days=9))["verifiedFixes"]
    assert stale["freshness"] == "stale"
    assert stale["count"] == 2


def test_another_organisations_rows_never_count(session):
    org, foreign = _org(session), _org(session)
    repo = _repository(session, foreign)
    finding = _finding(session, foreign, repo)
    _exception(session, foreign, finding, expires_at=NOW - timedelta(days=1))
    _scan_row(
        session, foreign, repo, status="failed", created_at=NOW - timedelta(days=1)
    )
    _scan_row(
        session, foreign, repo, status="completed", created_at=NOW - timedelta(days=1)
    )
    resolved = _finding(session, foreign, repo, state="resolved")
    _remediation(session, foreign, resolved, closed_at=NOW - timedelta(days=1))
    _pull(
        session,
        foreign,
        _binding(session, foreign, repo),
        updated_at=NOW - timedelta(hours=1),
    )

    mine = overview(session, org)
    assert mine["expiredExceptions"]["count"] == 0
    for name in ("failedGates", "failedScans", "verifiedFixes"):
        assert mine[name]["freshness"] == "unknown"
    theirs = overview(session, foreign)
    assert {name: theirs[name]["count"] for name in SECTIONS} == dict.fromkeys(
        SECTIONS, 1
    )


def test_items_are_bounded_while_the_count_stays_exact(session):
    org = _org(session)
    repo = _repository(session, org)
    for hours in range(7):
        _scan_row(
            session,
            org,
            repo,
            status="failed",
            created_at=NOW - timedelta(hours=hours + 1),
        )
    section = overview(session, org)["failedScans"]
    assert section["count"] == 7 and len(section["items"]) == attention.MAX_ITEMS


@pytest.mark.parametrize("window_days", [0, 1, 14, 365, True, "30"])
def test_only_fixed_windows_are_accepted(session, window_days):
    with pytest.raises(BrowseError) as error:
        attention.get_overview_attention(
            session, organisation_id=_org(session), window_days=window_days, now=NOW
        )
    assert error.value.code == "BROWSE_INVALID_QUERY"


def test_unknown_sections_must_not_carry_a_count():
    result = {
        "schemaVersion": "overview-attention-v1",
        "organisationId": new_id(),
        "assessedAt": "2026-12-11T12:00:00.000000Z",
        "windowDays": 30,
        "windowStart": "2026-11-12T00:00:00.000000Z",
        "staleAfterDays": 7,
    } | {
        name: {"count": None, "freshness": "unknown", "sourceAt": None, "items": []}
        for name in SECTIONS
    }
    OverviewAttentionResponse.model_validate(result)
    result["failedScans"] = {
        "count": 0,
        "freshness": "unknown",
        "sourceAt": None,
        "items": [],
    }
    with pytest.raises(ValueError):
        OverviewAttentionResponse.model_validate(result)


def test_attention_api_requires_every_read_scope_and_validates_queries(
    client: TestClient,
):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as db_session, db_session.begin():
        org = _org(db_session)
        foreign = _org(db_session)
        repo = _repository(db_session, foreign)
        _scan_row(
            db_session,
            foreign,
            repo,
            status="failed",
            created_at=datetime.now(UTC) - timedelta(hours=1),
        )
        tokens = {
            name: _create_service(
                db_session, organisation_id=org, name=name, scopes=scopes
            )[1]
            for name, scopes in {
                "complete": ("findings:read", "policy:read", "scans:read"),
                "evidence": ("findings:read", "policy:read", "evidence:read"),
                "no-policy": ("findings:read", "scans:read"),
                "no-scans": ("findings:read", "policy:read"),
                "no-findings": ("policy:read", "scans:read"),
            }.items()
        }

    def get(path: str, token: str | None) -> Any:
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        return client.get(path, headers=headers)

    assert get("/api/v1/posture/attention", None).status_code == 401
    for name in ("no-policy", "no-scans", "no-findings"):
        denied = get("/api/v1/posture/attention", tokens[name])
        assert denied.status_code == 403
        assert denied.json()["error"]["code"] == "BROWSE_ACCESS_DENIED"
    for name in ("complete", "evidence"):
        response = get("/api/v1/posture/attention?windowDays=7", tokens[name])
        assert response.status_code == 200, response.text
        assert response.headers["x-request-id"]
        body = response.json()
        OverviewAttentionResponse.model_validate(body)
        assert body["organisationId"] == org and body["windowDays"] == 7
        assert body["failedScans"]["freshness"] == "unknown"
    for query in ("windowDays=14", "windowDays=30&windowDays=7", "limit=5"):
        invalid = get(f"/api/v1/posture/attention?{query}", tokens["complete"])
        assert invalid.status_code == 400
        assert invalid.json()["error"]["code"] == "BROWSE_INVALID_QUERY"
    assert get("/api/v1/posture/attention/x", tokens["complete"]).status_code == 404
