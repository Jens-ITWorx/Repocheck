"""Tenant/host-scoped canonical facts for both graphics and structured views."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from repocheck_api.governance.policy_core import canonical_json, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.runtime import inventory, read_model
from repocheck_api.runtime.service import (
    CollectorError,
    _collector,
    _dto,
    require_human,
)

from . import schemas


class NexusError(CollectorError):
    pass


def facts(
    session: Session,
    actor: Actor,
    collector_ids: list[str],
    finding_id: str | None,
    snapshots: dict[str, str],
    *,
    now: datetime | None = None,
):
    require_human(actor)
    instant = datetime.now(UTC) if now is None else now
    hosts = []
    workload_count = image_count = finding_count = 0
    matched = finding_id is None
    for identifier in sorted(collector_ids):
        collector = _collector(session, actor.organisation_id, identifier)
        host = inventory._host(session, collector)
        assessed = inventory.status(session, actor, identifier, now=instant)
        historical = identifier in snapshots
        if historical:
            selected = inventory.detail(
                session, actor, identifier, snapshots[identifier]
            )
            summary, data = selected["snapshot"], selected["manifest"]
            if not summary["complete"]:
                raise NexusError(400, "NEXUS_INVALID_REQUEST")
        else:
            row = (
                None
                if host is None
                else inventory._latest(session, host, complete=True)
            )
            summary = None if row is None else inventory._summary(session, row)
            data = None if row is None else inventory._verified(session, row)
        workloads = [] if data is None else data["workloads"]
        images = [] if data is None else data["images"]
        running: dict[str, list[str]] = {}
        all_workloads: dict[str, list[str]] = {}
        for workload in workloads:
            digest = workload["imageConfigDigest"]
            all_workloads.setdefault(digest, []).append(workload["containerId"])
            if workload["state"] == "running":
                running.setdefault(digest, []).append(workload["containerId"])
        configs = []
        generation = None if host is None else host.credential_generation
        latest = (
            {}
            if historical
            else read_model.ranked(
                session,
                actor.organisation_id,
                identifier,
                sorted(running),
                generation,
                completed=False,
            )
        )
        completed = (
            {}
            if historical
            else read_model.ranked(
                session,
                actor.organisation_id,
                identifier,
                sorted(running),
                generation,
                completed=True,
            )
        )
        for image in images:
            config = image["configDigest"]
            attempt = scan = None
            findings = []
            if host is not None and config in latest:
                attempt = read_model.latest_attempt(session, latest[config], host)
            if host is not None and config in completed:
                scan, retained = read_model.completed_scan(
                    session, completed[config], host
                )
                findings = read_model.positive_findings(
                    session, actor.organisation_id, retained
                )
            finding_count += len(findings)
            if finding_id is not None and any(
                f["findingId"] == finding_id for f in findings
            ):
                matched = True
            if finding_count > schemas.MAX_FINDINGS:
                raise NexusError(409, "NEXUS_BUDGET_EXCEEDED")
            configs.append(
                {
                    "configDigest": config,
                    "digestKind": "docker_image_config",
                    "workloadIds": sorted(all_workloads.get(config, [])),
                    "runningWorkloadIds": sorted(running.get(config, [])),
                    "latestAttempt": attempt,
                    "scan": scan,
                    "findings": findings,
                    "findingsComplete": scan is not None
                    and scan["vulnerabilityCoverage"] == "complete",
                }
            )
        hosts.append(
            {
                "collectorId": identifier,
                "runtimeHostId": None if host is None else host.id,
                "hostIdentity": collector.stable_identity,
                "credentialGeneration": generation,
                "collectorStatus": _dto(collector, instant)["status"],
                "inventoryFreshness": "stale" if historical else assessed["freshness"],
                "lastAttempt": assessed["lastAttempt"],
                "lastComplete": assessed["lastComplete"],
                "selectedSnapshot": summary,
                "historical": historical,
                "findingState": "unassessed" if historical else "current",
                "workloads": workloads,
                "images": images,
                "configs": configs,
            }
        )
        workload_count += len(workloads)
        image_count += len(images)
    if not matched:
        raise NexusError(404, "NEXUS_NOT_FOUND")
    # Conservative pre-deduplication counts: each host's config/positive relation
    # has its own provenance even when renderers converge identical config nodes.
    nodes = len(hosts) + image_count + workload_count + finding_count
    edges = image_count + 2 * workload_count + finding_count
    if nodes > schemas.MAX_NODES or edges > schemas.MAX_EDGES:
        raise NexusError(409, "NEXUS_BUDGET_EXCEEDED")
    value = {
        "schemaVersion": "nexus-runtime-facts-v1",
        "organisationId": actor.organisation_id,
        "assessedAt": instant_text(instant),
        "scope": {
            "collectorIds": sorted(collector_ids),
            "findingId": finding_id,
            "snapshots": [
                {"collectorId": k, "snapshotId": v}
                for k, v in sorted(snapshots.items())
            ],
        },
        "hosts": hosts,
        "bounds": {
            "partial": False,
            "reasons": [],
            "loadedHostCount": len(hosts),
            "loadedWorkloadCount": workload_count,
            "loadedImageCount": image_count,
            "loadedFindingCount": finding_count,
            "projectedNodeCount": nodes,
            "projectedEdgeCount": edges,
        },
        "semantics": {
            "assessmentScope": "vulnerability_only",
            "overallClean": None,
            "riskBand": None,
            "reachability": "not_assessed",
            "exposure": "observed_bindings_only",
            "artifactBinding": "unavailable",
        },
    }
    result = schemas.RuntimeFacts.model_validate(value).model_dump(mode="json")
    if len(canonical_json(result).encode("utf-8")) > schemas.MAX_BYTES:
        raise NexusError(409, "NEXUS_BUDGET_EXCEEDED")
    return result
