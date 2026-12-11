from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.inventory import (
    get_project,
    get_repository,
    list_projects,
    list_repositories,
    list_scans,
)
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.models import (
    EvidenceObject,
    Finding,
    FindingObservation,
    FindingScanAssessment,
    FindingScope,
    IssuedScanRun,
    Observation,
    Organisation,
    Project,
    Repository,
    Scan,
    new_id,
)
from sqlalchemy import String, select
from sqlalchemy import cast as sql_cast
from sqlalchemy.orm import Session


@pytest.fixture
def inventory_session(tmp_path: Path) -> Iterator[Session]:
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'browse-inventory.db'}")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    with factory() as session:
        yield session
    engine.dispose()


def _project(organisation_id: str, slug: str) -> Project:
    return Project(
        id=new_id(),
        organisation_id=organisation_id,
        slug=slug,
        name=slug.title(),
        created_by_actor_type="service",
        created_by_actor_id=new_id(),
        created_at=datetime(2026, 10, 1, 12, tzinfo=UTC),
    )


def _repository(
    organisation_id: str,
    project_id: str,
    *,
    canonical_key: str,
    display_uri: str | None,
) -> Repository:
    return Repository(
        id=new_id(),
        organisation_id=organisation_id,
        project_id=project_id,
        canonical_key=canonical_key,
        display_uri=display_uri,
        created_by_actor_type="service",
        created_by_actor_id=new_id(),
        created_at=datetime(2026, 10, 1, 12, tzinfo=UTC),
    )


def _scan(
    organisation_id: str,
    evidence_id: str,
    *,
    target_identity: str,
    created_at: datetime,
    issued_run_id: str | None = None,
) -> Scan:
    provenance_fields: dict[str, object] = {}
    if issued_run_id is not None:
        provenance_fields = {
            "issued_run_id": issued_run_id,
            "receipt_id": new_id(),
            "provenance_snapshot": {"schemaVersion": 1},
            "provenance_digest": "e" * 64,
        }
    return Scan(
        id=new_id(),
        organisation_id=organisation_id,
        evidence_id=evidence_id,
        source_identity="test-scanner",
        source_kind="trivy",
        scanner_version="0.58.1",
        report_format="trivy-json",
        report_digest=f"sha256:{'a' * 64}",
        report_size_bytes=1,
        retained_report_digest=f"sha256:{'a' * 64}",
        retained_report_size_bytes=1,
        target_type="repository",
        target_identity=target_identity,
        scope_fingerprint="b" * 64,
        scope_fingerprint_version="scan-scope-v1",
        request_digest="c" * 64,
        request_digest_version="scan-request-v1",
        status="completed",
        started_at=created_at,
        completed_at=created_at + timedelta(seconds=1),
        created_at=created_at,
        **provenance_fields,
    )


def _repository_run(
    organisation_id: str, repository_id: str, *, issued_at: datetime
) -> IssuedScanRun:
    return IssuedScanRun(
        id=new_id(),
        organisation_id=organisation_id,
        scan_profile_id=new_id(),
        profile_digest="a" * 64,
        profile_snapshot={},
        trust_id=new_id(),
        trust_subject_type="repository",
        trust_subject_identity=None,
        immutable_target_counter_id=None,
        immutable_target_digest_counter_id=None,
        issuer_service_identity_id=new_id(),
        report_uploader_service_identity_id=new_id(),
        receipt_producer_service_identity_id=new_id(),
        subject_type="repository",
        subject_identity="fixture-repository-subject",
        repository_id=repository_id,
        repository_revision_id=new_id(),
        branch_id=new_id(),
        branch_head_event_id=new_id(),
        branch_generation=1,
        assessment_sequence=1,
        run_digest="b" * 64,
        run_snapshot={},
        issued_at=issued_at,
        expires_at=issued_at + timedelta(minutes=15),
    )


def _evidence(organisation_id: str, suffix: str) -> EvidenceObject:
    return EvidenceObject(
        id=new_id(),
        organisation_id=organisation_id,
        sha256=suffix * 64,
        object_key=f"evidence/{new_id()}",
        content_type="application/json",
        size_bytes=1,
        evidence_class="scan-report",
        source_identity="test-scanner",
        immutable=True,
    )


def _finding(
    organisation_id: str,
    *,
    repository_id: str | None = None,
    seed: str,
) -> Finding:
    now = datetime(2026, 10, 1, 12, tzinfo=UTC)
    return Finding(
        id=new_id(),
        organisation_id=organisation_id,
        finding_type="vulnerability",
        fingerprint_version="finding-identity-v1",
        fingerprint=seed * 64,
        identity_snapshot={"ruleId": "CVE-2026-0001"},
        lineage_kind="repository" if repository_id else "immutable",
        repository_id=repository_id,
        subject_type=None if repository_id else "image",
        subject_identity=None if repository_id else "sha256:fixture",
        state="active",
        operational_state="active",
        metadata_snapshot={},
        metadata_digest="d" * 64,
        first_seen_at=now,
        last_seen_at=now,
    )


def _link_finding_to_scan(
    session: Session,
    *,
    organisation_id: str,
    finding: Finding,
    scan: Scan,
    evidence_id: str,
) -> None:
    scope = FindingScope(
        id=new_id(),
        organisation_id=organisation_id,
        fingerprint_version="finding-scope-v1",
        fingerprint="e" * 64,
        lineage_kind="immutable",
        repository_id=None,
        branch_id=None,
        subject_type="image",
        subject_identity="sha256:fixture",
        scan_profile_id=None,
        profile_digest=None,
        provenance_kind="v1",
    )
    assessment = FindingScanAssessment(
        id=new_id(),
        organisation_id=organisation_id,
        scope_id=scope.id,
        scan_id=scan.id,
        issued_run_id=None,
        branch_generation=None,
        assessment_sequence=None,
        provenance_digest=None,
        proof_digest=None,
        coverage_snapshot={},
        current_head_matched=False,
        observed_at=scan.created_at,
    )
    session.add_all([scope, assessment])
    for suffix in ("f", "1"):
        observation = Observation(
            id=new_id(),
            organisation_id=organisation_id,
            scan_id=scan.id,
            evidence_id=evidence_id,
            finding_type="vulnerability",
            rule_id="CVE-2026-0001",
            component_identity="pkg:generic/example@1.0",
            installed_version="1.0",
            subject_type="image",
            subject_identity="sha256:fixture",
            scanner_severity="HIGH",
            fingerprint_version="observation-v1",
            fingerprint=suffix * 64,
            adapter_id="test-adapter",
            adapter_version="1.0",
            evidence_locator="results[0]",
            secret_key_id=None,
            location={"path": "package.json"},
            normalized_payload={},
            created_at=scan.created_at,
        )
        session.add(observation)
        session.add(
            FindingObservation(
                id=new_id(),
                organisation_id=organisation_id,
                finding_id=finding.id,
                observation_id=observation.id,
                scan_id=scan.id,
                assessment_id=assessment.id,
                created_at=scan.created_at,
            )
        )


def test_inventory_reads_are_tenant_scoped_paged_and_project_only_safe_uris(
    inventory_session: Session,
) -> None:
    session = inventory_session
    organisation_a = Organisation(id=new_id(), slug="browse-a", name="A", mode="real")
    organisation_b = Organisation(id=new_id(), slug="browse-b", name="B", mode="real")
    project_a1 = _project(organisation_a.id, "a-one")
    project_a2 = _project(organisation_a.id, "a-two")
    project_b = _project(organisation_b.id, "b-one")
    repo_a1 = _repository(
        organisation_a.id,
        project_a1.id,
        canonical_key="private-canonical-key-canary",
        display_uri="https://user:password@example.test/a?access_token=secret#code",
    )
    repo_a2 = _repository(
        organisation_a.id,
        project_a2.id,
        canonical_key="another-private-key",
        display_uri="javascript:alert(1)",
    )
    repo_b = _repository(
        organisation_b.id,
        project_b.id,
        canonical_key="tenant-b-key",
        display_uri="https://tenant-b.example/repo",
    )
    session.add_all(
        [
            organisation_a,
            organisation_b,
            project_a1,
            project_a2,
            project_b,
            repo_a1,
            repo_a2,
            repo_b,
        ]
    )
    session.flush()

    first = list_projects(
        session, organisation_id=organisation_a.id, page=PageRequest(limit=1)
    )
    first_items = _items(first)
    next_cursor = first["nextCursor"]
    assert len(first_items) == 1
    assert isinstance(next_cursor, str)
    second = list_projects(
        session,
        organisation_id=organisation_a.id,
        page=PageRequest(limit=1, cursor=next_cursor),
    )
    second_items = _items(second)
    assert len(second_items) == 1
    assert second["nextCursor"] is None
    assert {item["projectId"] for item in [*first_items, *second_items]} == {
        project_a1.id,
        project_a2.id,
    }

    repository_page = list_repositories(
        session,
        organisation_id=organisation_a.id,
        page=PageRequest(),
        project_id=project_a1.id,
    )
    assert _items(repository_page) == [
        {
            "repositoryId": repo_a1.id,
            "organisationId": organisation_a.id,
            "projectId": project_a1.id,
            "displayUri": "https://example.test/a",
            "createdAt": "2026-10-01T12:00:00.000000Z",
        }
    ]
    assert "canonicalKey" not in _items(repository_page)[0]
    assert "private-canonical-key-canary" not in repr(repository_page)
    assert (
        get_project(session, organisation_id=organisation_a.id, project_id=project_b.id)
        is None
    )
    assert (
        get_repository(
            session, organisation_id=organisation_a.id, repository_id=repo_b.id
        )
        is None
    )
    assert (
        _items(
            list_repositories(
                session,
                organisation_id=organisation_a.id,
                page=PageRequest(),
                project_id=project_a2.id,
            )
        )[0]["displayUri"]
        is None
    )
    with pytest.raises(BrowseError) as cross_tenant_filter:
        list_repositories(
            session,
            organisation_id=organisation_a.id,
            page=PageRequest(),
            project_id=project_b.id,
        )
    assert cross_tenant_filter.value.status_code == 404


def test_project_paging_normalizes_server_default_timestamps_without_losing_precision(
    inventory_session: Session,
) -> None:
    session = inventory_session
    organisation = Organisation(
        id=new_id(), slug="timestamp-org", name="Org", mode="real"
    )
    server_default_project = Project(
        id="00000000-0000-4000-8000-000000000002",
        organisation_id=organisation.id,
        slug="server-default",
        name="Server default",
        created_by_actor_type="service",
        created_by_actor_id=new_id(),
    )
    session.add_all([organisation, server_default_project])
    session.flush()

    stored_timestamp = session.scalar(
        select(sql_cast(Project.created_at, String)).where(
            Project.id == server_default_project.id
        )
    )
    assert isinstance(stored_timestamp, str)
    assert len(stored_timestamp) == 19
    base_time = datetime.fromisoformat(stored_timestamp).replace(tzinfo=UTC)

    explicit_project = _project(organisation.id, "explicit")
    explicit_project.id = "00000000-0000-4000-8000-000000000001"
    explicit_project.created_at = base_time
    microsecond_project = _project(organisation.id, "microsecond")
    microsecond_project.id = "00000000-0000-4000-8000-000000000003"
    microsecond_project.created_at = base_time + timedelta(microseconds=1)
    session.add_all([explicit_project, microsecond_project])
    session.flush()

    page = list_projects(
        session,
        organisation_id=organisation.id,
        page=PageRequest(limit=1),
    )
    pages = [page]
    while pages[-1]["nextCursor"] is not None:
        assert len(pages) < 4, "timestamp pagination failed to make progress"
        cursor = pages[-1]["nextCursor"]
        assert isinstance(cursor, str)
        pages.append(
            list_projects(
                session,
                organisation_id=organisation.id,
                page=PageRequest(limit=1, cursor=cursor),
            )
        )

    assert [
        item["projectId"] for current_page in pages for item in _items(current_page)
    ] == [microsecond_project.id, server_default_project.id, explicit_project.id]


def test_scan_history_uses_tenant_linkage_and_never_infers_v1_target_from_strings(
    inventory_session: Session,
) -> None:
    session = inventory_session
    organisation_a = Organisation(id=new_id(), slug="scan-a", name="A", mode="real")
    organisation_b = Organisation(id=new_id(), slug="scan-b", name="B", mode="real")
    project_a = _project(organisation_a.id, "scan-project")
    project_b = _project(organisation_b.id, "other-scan-project")
    repo_a = _repository(
        organisation_a.id,
        project_a.id,
        canonical_key="repo-a",
        display_uri="https://example.test/repo-a",
    )
    evidence_a = _evidence(organisation_a.id, "a")
    evidence_a_second = _evidence(organisation_a.id, "d")
    evidence_b = _evidence(organisation_b.id, "b")
    now = datetime(2026, 10, 1, 12, tzinfo=UTC)
    scan_a = _scan(
        organisation_a.id,
        evidence_a.id,
        target_identity=repo_a.id,
        created_at=now,
    )
    scan_b = _scan(
        organisation_b.id,
        evidence_b.id,
        target_identity="the-other-tenant-repository",
        created_at=now + timedelta(minutes=1),
    )
    scan_a_second = _scan(
        organisation_a.id,
        evidence_a_second.id,
        target_identity=repo_a.id,
        created_at=now,
    )
    finding_a = _finding(organisation_a.id, seed="a")
    finding_b = _finding(organisation_b.id, seed="b")
    session.add_all(
        [
            organisation_a,
            organisation_b,
            project_a,
            project_b,
            repo_a,
            evidence_a,
            evidence_a_second,
            evidence_b,
            scan_a,
            scan_a_second,
            scan_b,
            finding_a,
            finding_b,
        ]
    )
    session.flush()
    _link_finding_to_scan(
        session,
        organisation_id=organisation_a.id,
        finding=finding_a,
        scan=scan_a,
        evidence_id=evidence_a.id,
    )
    _link_finding_to_scan(
        session,
        organisation_id=organisation_b.id,
        finding=finding_b,
        scan=scan_b,
        evidence_id=evidence_b.id,
    )
    session.flush()

    first_scan_page = list_scans(
        session,
        organisation_id=organisation_a.id,
        page=PageRequest(limit=1),
    )
    first_scan_items = _items(first_scan_page)
    next_scan_cursor = first_scan_page["nextCursor"]
    assert len(first_scan_items) == 1
    assert isinstance(next_scan_cursor, str)
    second_scan_page = list_scans(
        session,
        organisation_id=organisation_a.id,
        page=PageRequest(limit=1, cursor=next_scan_cursor),
    )
    second_scan_items = _items(second_scan_page)
    assert len(second_scan_items) == 1
    assert second_scan_page["nextCursor"] is None
    all_a_items = [*first_scan_items, *second_scan_items]
    assert {item["scanId"] for item in all_a_items} == {scan_a.id, scan_a_second.id}
    assert all(item["repositoryId"] is None for item in all_a_items)
    assert all(item["projectId"] is None for item in all_a_items)
    assert {item["evidenceId"] for item in all_a_items} == {
        evidence_a.id,
        evidence_a_second.id,
    }
    assert all("normalizationMetadata" not in item for item in all_a_items)
    assert (
        list_scans(
            session,
            organisation_id=organisation_a.id,
            page=PageRequest(),
            project_id=project_a.id,
        )["items"]
        == []
    )
    assert (
        list_scans(
            session,
            organisation_id=organisation_a.id,
            page=PageRequest(),
            repository_id=repo_a.id,
        )["items"]
        == []
    )
    linked = list_scans(
        session,
        organisation_id=organisation_a.id,
        page=PageRequest(),
        finding_id=finding_a.id,
    )
    assert [item["scanId"] for item in _items(linked)] == [scan_a.id]
    with pytest.raises(BrowseError) as missing_finding:
        list_scans(
            session,
            organisation_id=organisation_b.id,
            page=PageRequest(),
            finding_id=finding_a.id,
        )
    assert missing_finding.value.status_code == 404


def test_scan_history_resolves_repository_only_through_tenant_issued_run(
    inventory_session: Session,
) -> None:
    session = inventory_session
    organisation = Organisation(
        id=new_id(), slug="lineage-org", name="Org", mode="real"
    )
    project = _project(organisation.id, "lineage-project")
    repository = _repository(
        organisation.id,
        project.id,
        canonical_key="lineage-private-key",
        display_uri="https://example.test/lineage",
    )
    evidence = _evidence(organisation.id, "c")
    now = datetime(2026, 10, 1, 12, tzinfo=UTC)
    run = _repository_run(organisation.id, repository.id, issued_at=now)
    scan = _scan(
        organisation.id,
        evidence.id,
        target_identity="untrusted-target-string",
        created_at=now,
        issued_run_id=run.id,
    )
    session.add_all([organisation, project, repository, evidence, run, scan])
    session.flush()

    page = list_scans(
        session,
        organisation_id=organisation.id,
        page=PageRequest(),
    )
    assert _items(page) == [
        {
            "scanId": scan.id,
            "organisationId": organisation.id,
            "projectId": project.id,
            "repositoryId": repository.id,
            "state": "completed",
            "stage": None,
            "createdAt": "2026-10-01T12:00:00.000000Z",
            "startedAt": "2026-10-01T12:00:00.000000Z",
            "completedAt": "2026-10-01T12:00:01.000000Z",
            "sourceKind": "trivy",
            "scannerVersion": "0.58.1",
            "reportDigest": f"sha256:{'a' * 64}",
            "evidenceId": evidence.id,
        }
    ]
    assert "untrusted-target-string" not in repr(page)
    assert "lineage-private-key" not in repr(page)
    assert [
        item["scanId"]
        for item in _items(
            list_scans(
                session,
                organisation_id=organisation.id,
                page=PageRequest(),
                project_id=project.id,
            )
        )
    ] == [scan.id]
    assert [
        item["scanId"]
        for item in _items(
            list_scans(
                session,
                organisation_id=organisation.id,
                page=PageRequest(),
                repository_id=repository.id,
            )
        )
    ] == [scan.id]


def _items(page: dict[str, object]) -> list[dict[str, object]]:
    items = page["items"]
    assert isinstance(items, list)
    return cast(list[dict[str, object]], items)
