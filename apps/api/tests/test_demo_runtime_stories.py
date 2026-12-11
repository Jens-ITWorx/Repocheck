"""Synthetic canonical inventory flows, not Docker/native execution qualification."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from repocheck_api.demo.dataset import (
    DEMO_ESTATE_PROFILE,
    DEMO_ORGANISATION_ID,
    DEMO_STORY_PROFILE,
    estate_story_definition_digest,
    story_definition_digest,
)
from repocheck_api.demo.runtime_stories import seed_runtime_stories
from repocheck_api.demo.story_index import DemoEstateStoryIndex
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Collector,
    CollectorCredential,
    CollectorEnrollment,
    EvidenceObject,
    NexusCaptureSourcePin,
    Organisation,
    RuntimeInventoryEvent,
    RuntimeInventorySnapshot,
    RuntimeScanGrant,
    Scan,
)
from repocheck_api.nexus import captures
from repocheck_api.nexus.history_core import canonical, diff
from repocheck_api.nexus.service import facts
from repocheck_api.runtime import inventory
from sqlalchemy import func, select
from test_demo_domain_stories import run_seed
from test_demo_domain_stories import story_database as story_database


def test_estate_profile_feeds_canonical_inventory_drift_and_runtime_nexus_without_scan_claims(
    story_database,
):
    result = run_seed(story_database, DEMO_ESTATE_PROFILE)
    index = DemoEstateStoryIndex.model_validate(
        result.semantic_summary["domainStories"]
    )
    assert index.definitionDigest == "sha256:" + estate_story_definition_digest()
    assert (
        index.runtime.assessmentScope == "inventory_only"
        and index.runtime.overallClean is None
    )
    sessions, _store = story_database
    actor = Actor(
        "user", index.actors.reviewerUserId, DEMO_ORGANISATION_ID, "administrator"
    )
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(Collector)) == 2
        assert (
            session.scalar(select(func.count()).select_from(RuntimeInventorySnapshot))
            == 3
        )
        assert session.scalar(select(func.count()).select_from(RuntimeScanGrant)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(Scan)
                .where(Scan.target_type == "runtime_image")
            )
            == 0
        )
        hosts = {host.hostIdentity: host for host in index.runtime.hosts}
        assert set(hosts) == {"nova-01", "nova-02"}
        first, second = hosts["nova-01"], hosts["nova-02"]
        assert first.previousSnapshotId is not None
        assert second.previousSnapshotId is None
        assert (first.workloadCount, first.configCount) == (2, 2)
        assert (second.workloadCount, second.configCount) == (2, 1)
        drift = list(
            session.scalars(
                select(RuntimeInventoryEvent).where(
                    RuntimeInventoryEvent.snapshot_id == first.snapshotId
                )
            )
        )
        assert {event.kind for event in drift} >= {
            "workload_appeared",
            "workload_changed",
            "workload_disappeared",
        }
        assert all(
            event.previous_snapshot_id == first.previousSnapshotId for event in drift
        )
        snapshot = inventory.detail(
            session, actor, second.collectorId, second.snapshotId
        )
        assert snapshot["manifest"]["complete"] is True
        assert (
            len(
                {
                    item["imageConfigDigest"]
                    for item in snapshot["manifest"]["workloads"]
                }
            )
            == 1
        )
        current = facts(
            session, actor, [first.collectorId, second.collectorId], None, {}
        )
        assert {host["collectorId"] for host in current["hosts"]} == {
            first.collectorId,
            second.collectorId,
        }
        assert sum(len(host["workloads"]) for host in current["hosts"]) == 4
        assert all(
            config["scan"] is None and not config["findingsComplete"]
            for host in current["hosts"]
            for config in host["configs"]
        )
        assert (
            inventory.status(session, actor, first.collectorId)["freshness"] == "fresh"
        )
        assert (
            inventory.status(
                session,
                actor,
                first.collectorId,
                now=datetime.now(UTC) + timedelta(hours=1),
            )["freshness"]
            == "stale"
        )
        audit = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.estate.seeded")
        )
        assert audit.actor_id == actor.actor_id
        assert audit.payload == index.model_dump(mode="json")
        history = index.history
        assert history.beforeCaptureId != history.afterCaptureId
        before = captures.detail(
            session, actor, history.beforeCaptureId, lambda: _store
        )
        after = captures.detail(session, actor, history.afterCaptureId, lambda: _store)
        assert before["scopeDigest"] == after["scopeDigest"] == history.scopeDigest
        assert before["sceneType"] == after["sceneType"] == "runtime_constellation"
        assert before["capturedAt"] <= after["captureStartedAt"]
        for retained, snapshot_id in [
            (before, first.previousSnapshotId),
            (after, first.snapshotId),
        ]:
            row, manifest = captures.verified(
                session, actor.organisation_id, retained["captureId"], lambda: _store
            )
            export = canonical(manifest)
            assert (
                "sha256:" + hashlib.sha256(export).hexdigest()
                == retained["manifestDigest"]
            )
            evidence = session.get(EvidenceObject, row.payload_evidence_id)
            assert _store.objects[evidence.object_key] == export
            pins = list(
                session.scalars(
                    select(NexusCaptureSourcePin).where(
                        NexusCaptureSourcePin.capture_id == row.id
                    )
                )
            )
            assert [(p.source_kind, p.source_id) for p in pins] == [
                ("inventory_snapshot", snapshot_id)
            ]
            assert manifest["sourceReferences"][0]["id"] == snapshot_id
        old_workloads = before["manifest"]["facts"]["hosts"][0]["workloads"]
        new_workloads = after["manifest"]["facts"]["hosts"][0]["workloads"]
        assert {w["name"] for w in old_workloads} == {"atlas-api", "telemetry-agent"}
        assert {w["name"] for w in new_workloads} == {"atlas-api", "beacon-gateway"}
        comparison = diff(before["manifest"], after["manifest"])
        assert comparison["entitiesAdded"]
        assert comparison["completeness"]["absenceComparable"] is False
        assert comparison["entitiesAbsent"] == []
        assert comparison["relationsAbsent"] == []
        assert comparison["unknownReasons"] == ["partial_projection_absence_unknown"]
        for model in (CollectorCredential, CollectorEnrollment, AuditEvent):
            values = [
                dict(row) for row in session.execute(select(model.__table__)).mappings()
            ]
            assert (
                re.search(
                    r"vwc[cie]_[A-Za-z0-9_-]{43}", json.dumps(values, default=str)
                )
                is None
            )


def test_workflow_profile_remains_inventory_free_and_runtime_seed_rejects_real_mode(
    story_database,
):
    before = story_definition_digest()
    result = run_seed(story_database, DEMO_STORY_PROFILE)
    index = cast(dict[str, Any], result.semantic_summary["domainStories"])
    assert index["schemaVersion"] == "demo-story-index-v1"
    assert (
        index["definitionDigest"]
        == "sha256:" + before
        == "sha256:" + story_definition_digest()
    )
    sessions, _store = story_database
    with sessions() as session, session.begin():
        assert session.scalar(select(func.count()).select_from(Collector)) == 0
        session.get(Organisation, DEMO_ORGANISATION_ID).mode = "real"
    with sessions() as session, session.begin():
        with pytest.raises(ValueError, match="isolated demo reviewer"):
            seed_runtime_stories(session, index, store=_store)
        assert session.scalar(select(func.count()).select_from(Collector)) == 0
