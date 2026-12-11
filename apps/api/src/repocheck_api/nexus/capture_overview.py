"""Versioned structural capture adapter; never expand detailed runtime facts."""

from __future__ import annotations

from sqlalchemy import select

from repocheck_api.models import RuntimeScanJob

from .history_core import CaptureError
from .overview import overview


def assemble(session, actor, selector, now, *, source, entity, edge):
    snapshots = {pin["collectorId"]: pin["snapshotId"] for pin in selector["snapshots"]}
    facts = overview(session, actor, selector["collectorIds"], snapshots, now=now)
    partial = {"overview_" + reason for reason in facts["bounds"]["reasons"]}

    def scan_source(identifier, *, evidence_id=None, inventory_id=None):
        scan = source("scan", identifier)
        if evidence_id is not None and scan.evidence_id != evidence_id:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
        source("evidence", scan.evidence_id)
        if inventory_id is not None:
            source("inventory_snapshot", inventory_id)

    for host in facts["hosts"]:
        host_ref = entity(
            "runtime_host" if host["runtimeHostId"] else "collector",
            host["runtimeHostId"] or host["collectorId"],
            host["hostIdentity"],
            host["collectorStatus"],
        )
        for field in ("selectedSnapshot", "lastAttempt", "lastComplete"):
            if host[field] is not None:
                source("inventory_snapshot", host[field]["snapshotId"])
        if host["inventoryFreshness"] != "fresh":
            partial.add("runtime_inventory_unassessed_or_stale")
        if host["collectorStatus"] in {"revoked", "incompatible", "offline"}:
            partial.add("runtime_collector_unavailable")
        for config in host["configs"]:
            image = entity(
                "runtime_image",
                host["collectorId"] + "/" + config["configDigest"],
                config["configDigest"],
                config["assessmentState"],
            )
            edge(host_ref, image, "contains")
            if config["scan"] is not None:
                selected = config["scan"]
                scan_source(
                    selected["scanId"],
                    evidence_id=selected["evidenceId"],
                    inventory_id=selected["inventorySnapshotId"],
                )
            attempt = config["latestAttempt"]
            if attempt is not None:
                job = session.scalar(
                    select(RuntimeScanJob).where(
                        RuntimeScanJob.organisation_id == actor.organisation_id,
                        RuntimeScanJob.id == attempt["jobId"],
                        RuntimeScanJob.collector_id == host["collectorId"],
                        RuntimeScanJob.host_id == host["runtimeHostId"],
                        RuntimeScanJob.config_digest == config["configDigest"],
                    )
                )
                if job is None:
                    raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
                source("inventory_snapshot", job.snapshot_id)
                if attempt["scanId"] is not None:
                    scan_source(attempt["scanId"])
    return facts, sorted(partial)
