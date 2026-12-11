from __future__ import annotations

import hashlib
import json
from typing import cast

import pytest
import test_findings_processing as acceptance
import test_scan_v2_ingest as ingest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.comparison import compare_scans
from repocheck_api.browse.findings import list_finding_events
from repocheck_api.browse.schemas import FindingEventPageResponse
from repocheck_api.findings.profile_reconciliation import (
    ProfileReconciliationError,
    reconcile_repository_profile,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingEvent,
    IssuedScanRun,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import ScanProfileV1
from repocheck_api.scan_provenance.service import (
    create_scan_profile,
    create_scan_profile_trust,
)
from sqlalchemy import select


@pytest.fixture
def history(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    store = acceptance._evidence_store()
    with monkeypatch.context() as scoped:
        scoped.setattr(ingest, "_ANALYZERS", ("vulnerability_library",))
        original = ingest.build_v2_ingest_fixture(sessions)
    acceptance._set_tracking(sessions, original, tracked=True)
    baseline = acceptance._process_fixture(sessions, original, store, monkeypatch)
    head = acceptance._advance_head(sessions, original)
    clean = acceptance._clean_report(original.report)

    def process(report=clean, **kwargs):
        run = acceptance._repeat_run(
            sessions, original, report, branch_head_event_id=head, **kwargs
        )
        return acceptance._process_fixture(sessions, run, store, monkeypatch)

    anchor = process()

    def verify(*, added_scanner_changed=False, clean_report=True):
        with sessions() as session, session.begin():
            provisioner = session.scalar(
                select(ServiceIdentity).where(
                    ServiceIdentity.organisation_id == original.organisation_id,
                    ServiceIdentity.name == "provisioner",
                )
            )
            assert provisioner is not None
            actor = Actor(
                actor_type="service",
                actor_id=provisioner.id,
                organisation_id=original.organisation_id,
                scopes=("inventory:write", "scan-profiles:write"),
            )
            prior = session.get(IssuedScanRun, original.run_id)
            assert prior is not None
            expanded = {
                **prior.profile_snapshot,
                "enabledAnalyzers": ["vulnerability_library", "vulnerability_os"],
            }
            if added_scanner_changed:
                expanded["scannerArtifactDigest"] = f"sha256:{'b' * 64}"
            profile = create_scan_profile(
                session,
                actor,
                profile_key="repository-expanded",
                profile_version=1,
                profile=ScanProfileV1.model_validate(expanded),
            )
            trust = create_scan_profile_trust(
                session,
                actor,
                scan_profile_id=profile.id,
                repository_id=original.repository_id,
                scope_subject_type="repository",
                scope_subject_identity=None,
                issuer_service_identity_id=original.issuer_id,
                report_uploader_service_identity_id=original.uploader_id,
                receipt_producer_service_identity_id=original.producer_id,
            )
            trust_id = trust.id
        payload = json.loads(clean if clean_report else original.report)
        payload["ArtifactName"] = "retained-independent-proof"
        report = json.dumps(payload).encode()
        verification = process(report, trust_id=trust_id)
        return {
            "organisation_id": original.organisation_id,
            "baseline_scan_id": baseline,
            "anchor_scan_id": anchor,
            "verification_scan_id": verification,
            "revision": "f" * 40,
            "report_sha256": hashlib.sha256(report).hexdigest(),
        }

    return original, sessions, store, process, verify


def test_reconciliation_links_stronger_proof_without_rewriting_weak_scan(history):
    original, sessions, store, process, verify = history
    args = verify()
    with sessions() as session, session.begin():
        counts = acceptance._domain_counts(session)
        plan = reconcile_repository_profile(session, store, **args)
        assert plan["status"] == "preview"
        finding_ids = cast(list[str], plan["findingIds"])
        plan_digest = cast(str, plan["planSha256"])
        assert plan["count"] == len(finding_ids) > 0
        assert acceptance._domain_counts(session) == counts
    with sessions() as session, session.begin():
        result = reconcile_repository_profile(
            session, store, **args, apply_plan_sha256=plan_digest
        )
        assert result["status"] == "applied"
    with sessions() as session, session.begin():
        assert reconcile_repository_profile(session, store, **args)["count"] == 0
        audit = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "finding.profile_reconciled")
        )
        assert audit.payload["planSha256"] == plan_digest
        resolved = session.scalars(
            select(Finding).where(Finding.id.in_(finding_ids))
        ).all()
        assert all(
            item.state == item.operational_state == "resolved" for item in resolved
        )
        finding = resolved[0]
        history_items = list_finding_events(
            session,
            organisation_id=original.organisation_id,
            finding_id=finding.id,
            page=PageRequest(),
        )
        dto = FindingEventPageResponse.model_validate(history_items)
        assert dto.items[0].kind == "resolved"
        assert str(dto.items[0].scan_id) == args["anchor_scan_id"]
        assert dto.items[0].resolution_proof is not None
        assert (
            str(dto.items[0].resolution_proof.scan_id) == args["verification_scan_id"]
        )
        assert (
            dto.items[0].resolution_proof.report_digest
            == f"sha256:{args['report_sha256']}"
        )
        compared = compare_scans(
            session,
            organisation_id=original.organisation_id,
            baseline_scan_id=args["baseline_scan_id"],
            target_scan_id=args["anchor_scan_id"],
            page=PageRequest(),
        )
        items = cast(list[dict[str, object]], compared["items"])
        assert {item["classification"] for item in items} == {"observed_only"}
    process(original.report)
    with sessions() as session:
        assert all(
            session.get(Finding, value).state == "active" for value in finding_ids
        )


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        ("bad-digest", "RECONCILIATION_COVERAGE_MISMATCH"),
        ("scanner-changed", "RECONCILIATION_COVERAGE_MISMATCH"),
        ("positive-proof", "RECONCILIATION_SCAN_NOT_CLEAN"),
        ("newer-run", "RECONCILIATION_ORDER_CHANGED"),
        ("untracked", "RECONCILIATION_HEAD_MISMATCH"),
        ("plan-changed", "RECONCILIATION_PLAN_CHANGED"),
    ],
)
def test_reconciliation_rejects_non_equivalent_or_stale_proof(history, failure, code):
    original, sessions, store, process, verify = history
    args = verify(
        added_scanner_changed=failure == "scanner-changed",
        clean_report=failure != "positive-proof",
    )
    if failure == "bad-digest":
        args["report_sha256"] = "a" * 64
    elif failure == "newer-run":
        process()
    elif failure == "untracked":
        acceptance._set_tracking(sessions, original, tracked=False)
    elif failure == "plan-changed":
        args["apply_plan_sha256"] = "a" * 64
    with sessions() as session, session.begin():
        with pytest.raises(ProfileReconciliationError, match=code):
            reconcile_repository_profile(session, store, **args)
        assert not session.new and not session.dirty and not session.deleted


def test_invalid_resolution_proof_fails_closed_in_history_and_comparison(history):
    original, sessions, store, _, verify = history
    args = verify()
    with sessions() as session, session.begin():
        plan = reconcile_repository_profile(session, store, **args)
        reconcile_repository_profile(
            session, store, **args, apply_plan_sha256=cast(str, plan["planSha256"])
        )
    with sessions() as session, session.begin():
        event = session.scalar(
            select(FindingEvent).where(FindingEvent.event_kind == "resolved")
        )
        event.payload = {
            **event.payload,
            "resolutionProof": {
                **event.payload["resolutionProof"],
                "evidenceId": new_id(),
            },
        }
        finding_id = event.finding_id
    with sessions() as session:
        with pytest.raises(BrowseError, match="could not be verified"):
            list_finding_events(
                session,
                organisation_id=original.organisation_id,
                finding_id=finding_id,
                page=PageRequest(),
            )
        with pytest.raises(BrowseError, match="could not be verified"):
            compare_scans(
                session,
                organisation_id=original.organisation_id,
                baseline_scan_id=args["baseline_scan_id"],
                target_scan_id=args["anchor_scan_id"],
                page=PageRequest(),
            )
