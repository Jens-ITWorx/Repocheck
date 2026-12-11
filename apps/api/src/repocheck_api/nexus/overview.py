"""Bounded structural aggregation without constructing a detailed scene first."""

from __future__ import annotations

from collections import Counter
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

from . import overview_schemas as schemas
from .service import NexusError

SEVERITIES = ("unknown", "info", "low", "medium", "high", "critical")


def _inventory(session, actor, identifier, snapshots, instant):
    collector = _collector(session, actor.organisation_id, identifier)
    host = inventory._host(session, collector)
    assessed = inventory.status(session, actor, identifier, now=instant)
    historical = identifier in snapshots
    if historical:
        selected = inventory.detail(session, actor, identifier, snapshots[identifier])
        summary, manifest = selected["snapshot"], selected["manifest"]
        if not summary["complete"]:
            raise NexusError(400, "NEXUS_INVALID_REQUEST")
    else:
        row = None if host is None else inventory._latest(session, host, complete=True)
        summary = None if row is None else inventory._summary(session, row)
        manifest = None if row is None else inventory._verified(session, row)
    # Retain only counts and image identities after verifying each bounded manifest.
    workloads = [] if manifest is None else manifest["workloads"]
    counts = Counter(w["imageConfigDigest"] for w in workloads)
    running = Counter(
        w["imageConfigDigest"] for w in workloads if w["state"] == "running"
    )
    configs = (
        []
        if manifest is None
        else sorted(image["configDigest"] for image in manifest["images"])
    )
    return (
        host,
        counts,
        running,
        configs,
        {
            "collectorId": identifier,
            "runtimeHostId": None if host is None else host.id,
            "hostIdentity": collector.stable_identity,
            "credentialGeneration": None
            if host is None
            else host.credential_generation,
            "collectorStatus": _dto(collector, instant)["status"],
            "inventoryFreshness": "stale" if historical else assessed["freshness"],
            "lastAttempt": assessed["lastAttempt"],
            "lastComplete": assessed["lastComplete"],
            "selectedSnapshot": summary,
            "historical": historical,
            "workloadCount": None if manifest is None else len(workloads),
            "runningWorkloadCount": None if manifest is None else sum(running.values()),
            "imageCount": None if manifest is None else len(configs),
            "assessmentReason": None,
            "observedPositiveFindingRelationCount": 0,
            "retainedConfigCount": 0,
            "unassessedConfigCount": 0,
            "limitedConfigCount": 0,
            "configs": [],
        },
    )


def overview(
    session: Session,
    actor: Actor,
    collector_ids: list[str],
    snapshots: dict[str, str],
    *,
    now: datetime | None = None,
):
    require_human(actor)
    instant = datetime.now(UTC) if now is None else now
    selected = [
        _inventory(session, actor, identifier, snapshots, instant)
        for identifier in sorted(collector_ids)
    ]
    host_only = (
        len(selected) + sum(len(item[3]) for item in selected) > schemas.MAX_NODES
    )
    reasons: set[str] = set()
    source_relations = 0
    for host, counts, running, configs, value in selected:
        if host_only:
            value["assessmentReason"] = "detail_budget"
            value["limitedConfigCount"] = len(configs)
            reasons.add("detail_budget")
            continue
        if value["selectedSnapshot"] is None:
            reasons.add("unassessed")
        latest = (
            {}
            if value["historical"]
            else read_model.ranked(
                session,
                actor.organisation_id,
                value["collectorId"],
                sorted(running),
                value["credentialGeneration"],
                completed=False,
            )
        )
        completed = (
            {}
            if value["historical"]
            else read_model.ranked(
                session,
                actor.organisation_id,
                value["collectorId"],
                sorted(running),
                value["credentialGeneration"],
                completed=True,
            )
        )
        for config in configs:
            attempt = (
                None
                if host is None or config not in latest
                else read_model.latest_attempt(session, latest[config], host)
            )
            scan = severity = positive = None
            state = "unassessed"
            reason: str | None = (
                "historical_inventory"
                if value["historical"]
                else "not_running"
                if not running[config]
                else "no_verified_scan"
            )
            if host is not None and config in completed:
                if source_relations >= schemas.MAX_SOURCE_RELATIONS:
                    state, reason = "limited", "source_budget"
                else:
                    try:
                        scan_fact, retained = read_model.completed_scan(
                            session, completed[config], host
                        )
                    except CollectorError as exc:
                        if exc.code != "RUNTIME_FINDINGS_TOO_LARGE":
                            raise
                        state, reason = "limited", "source_budget"
                    else:
                        size = len(retained["findings"])
                        if source_relations + size > schemas.MAX_SOURCE_RELATIONS:
                            state, reason = "limited", "source_budget"
                            source_relations = schemas.MAX_SOURCE_RELATIONS
                        else:
                            source_relations += size
                            severity = dict.fromkeys(SEVERITIES, 0)
                            for finding in retained["findings"]:
                                if finding["type"] == "vulnerability":
                                    if finding["severity"] not in severity:
                                        raise NexusError(503, "NEXUS_INTEGRITY_ERROR")
                                    severity[finding["severity"]] += 1
                            positive, scan = sum(severity.values()), scan_fact
                            state, reason = "retained", None
                            if scan["vulnerabilityCoverage"] != "complete":
                                reasons.add("incomplete_coverage")
            if state != "retained":
                reasons.add("source_budget" if state == "limited" else "unassessed")
            value[
                state + "ConfigCount" if state != "limited" else "limitedConfigCount"
            ] += 1
            value["observedPositiveFindingRelationCount"] += positive or 0
            value["configs"].append(
                {
                    "configDigest": config,
                    "digestKind": "docker_image_config",
                    "workloadCount": counts[config],
                    "runningWorkloadCount": running[config],
                    "latestAttempt": attempt,
                    "scan": scan,
                    "assessmentState": state,
                    "assessmentReason": reason,
                    "positiveFindingRelationCount": positive,
                    "severityCounts": severity,
                }
            )
    hosts = [item[4] for item in selected]
    loaded = sum(len(host["configs"]) for host in hosts)
    result = schemas.RuntimeOverview.model_validate(
        {
            "schemaVersion": "nexus-runtime-overview-v1",
            "organisationId": actor.organisation_id,
            "assessedAt": instant_text(instant),
            "scope": {
                "collectorIds": sorted(collector_ids),
                "snapshots": [
                    {"collectorId": key, "snapshotId": value}
                    for key, value in sorted(snapshots.items())
                ],
            },
            "aggregationLevel": "host" if host_only else "host_config",
            "hosts": hosts,
            "bounds": {
                "loadedHostCount": len(hosts),
                "loadedConfigCount": loaded,
                "knownWorkloadCount": sum(host["workloadCount"] or 0 for host in hosts),
                "knownImageCount": sum(host["imageCount"] or 0 for host in hosts),
                "unknownInventoryHostCount": sum(
                    host["selectedSnapshot"] is None for host in hosts
                ),
                "observedPositiveFindingRelationCount": sum(
                    host["observedPositiveFindingRelationCount"] for host in hosts
                ),
                "projectedNodeCount": len(hosts) + loaded,
                "projectedEdgeCount": loaded,
                "partialAssessment": bool(reasons),
                "reasons": sorted(reasons),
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
    ).model_dump(mode="json")
    if len(canonical_json(result).encode("utf-8")) > schemas.MAX_BYTES:
        raise NexusError(409, "NEXUS_BUDGET_EXCEEDED")
    return result
