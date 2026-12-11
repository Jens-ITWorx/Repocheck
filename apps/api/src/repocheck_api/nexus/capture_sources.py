"""Bounded canonical read adapters. No scene, timestamps or facts come from clients."""

from __future__ import annotations

import copy
import unicodedata
from datetime import timedelta
from typing import Any, cast

from sqlalchemy import func, select

from repocheck_api.browse import findings as browse_findings
from repocheck_api.browse import inventory as browse_inventory
from repocheck_api.browse.common import PageRequest
from repocheck_api.browse.visibility import project_is_visible
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.learning import outcomes as learning
from repocheck_api.models import (
    AgentTaskOutcome,
    ComponentOccurrence,
    EvidenceObject,
    Finding,
    FindingRemediation,
    FindingRemediationEvent,
    FindingRemediationVerification,
    LessonTaskRetrieval,
    LessonUse,
    LessonVersion,
    Organisation,
    Project,
    RiskEvaluation,
    RiskModelVersion,
    RuntimeInventorySnapshot,
    Sbom,
    Scan,
)
from repocheck_api.remediation import service as remediation
from repocheck_api.risk.service import RiskNotEvaluatedError, get_finding_risk
from repocheck_api.supply_chain import graph
from repocheck_api.supply_chain.service import SupplyChainError

from . import service as runtime
from .capture_schemas import MAX_REFS
from .history_core import CaptureError, bounded, canonical, digest, instant, projection

SOURCE_MODELS: dict[str, Any] = {
    "inventory_snapshot": RuntimeInventorySnapshot,
    "scan": Scan,
    "risk_evaluation": RiskEvaluation,
    "lesson_version": LessonVersion,
    "remediation_verification": FindingRemediationVerification,
    "sbom": Sbom,
    "evidence": EvidenceObject,
    "agent_outcome": AgentTaskOutcome,
}


def source_digest(session, kind, row):
    # Verify immutable source content, without re-reading today's decision or
    # requiring currently active credentials/model selections.
    if kind == "scan":
        from repocheck_api.scan_provenance.verification import verify_scan_provenance

        verify_scan_provenance(session, row)
    elif kind == "lesson_version":
        from repocheck_api.learning.service import _verify

        _verify(row)
    elif kind == "agent_outcome":
        if digest(row.delta)[7:] != row.delta_digest:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
    elif kind == "risk_evaluation":
        from repocheck_api.risk.core import RiskInputV1, evaluate_risk
        from repocheck_api.risk.service import _verify_model_row

        model = session.get(RiskModelVersion, row.model_version_id)
        if model is None:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
        definition = _verify_model_row(
            model
        )  # Historical retirement is not re-evaluation.
        inputs = RiskInputV1.from_dict(row.input_snapshot)
        expected = evaluate_risk(inputs, model=definition)
        if (
            inputs.organisation_id != row.organisation_id
            or inputs.finding_id != row.finding_id
            or row.model_definition_digest != definition.definition_digest
            or row.input_digest != expected.input_digest
            or row.evaluation_digest != expected.evaluation_digest
            or row.score != expected.score
            or row.band != expected.band
            or canonical(row.contributions)
            != canonical(expected.as_dict()["contributions"])
        ):
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
    field = {
        "inventory_snapshot": "manifest_digest",
        "scan": "provenance_digest",
        "risk_evaluation": "evaluation_digest",
        "lesson_version": "content_digest",
        "evidence": "sha256",
        "agent_outcome": "delta_digest",
    }.get(kind)
    if field:
        value = getattr(row, field)
        return None if value is None else "sha256:" + value
    if kind == "sbom":
        return digest(
            {
                name: getattr(row, name)
                for name in (
                    "id",
                    "evidence_id",
                    "subject_kind",
                    "subject_identity",
                    "adapter_version",
                )
            }
        )
    return digest(
        {
            name: getattr(row, name)
            for name in (
                "id",
                "remediation_id",
                "sequence",
                "result",
                "reason",
                "fix_revision",
                "assessment_id",
                "scan_id",
                "evidence",
            )
        }
    )


def _budget():
    raise CaptureError(409, "NEXUS_CAPTURE_BUDGET_EXCEEDED")


def pin_deadline(kind, row, history_expiry):
    until = history_expiry
    if kind == "inventory_snapshot":
        until = min(until, instant(row.received_at) + timedelta(days=30))
    elif kind == "evidence":
        if row.evidence_class == "raw_scan_report":
            until = min(until, instant(row.created_at) + timedelta(days=90))
        if row.retention_until is not None:
            until = min(until, instant(row.retention_until))
    return until


def _not_found():
    raise CaptureError(404, "NEXUS_CAPTURE_NOT_FOUND")


def assemble(session, actor, selector, now):
    org = actor.organisation_id
    facts: dict[str, Any]
    projects: dict[str, Any]
    repositories: dict[str, Any]
    findings: dict[str, Any]
    kind = selector["kind"]
    entities, relations, refs, partial = [], [], {}, []
    expires = now + timedelta(days=365)

    def source(source_kind, identifier):
        model = SOURCE_MODELS[source_kind]
        row = session.scalar(
            select(model).where(model.organisation_id == org, model.id == identifier)
        )
        if row is None:
            raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
        observed = (
            getattr(row, "observed_at", None)
            or getattr(row, "evaluated_at", None)
            or getattr(row, "completed_at", None)
        )
        received = getattr(row, "received_at", None)
        until = pin_deadline(source_kind, row, expires)
        refs[(source_kind, identifier)] = {
            "kind": source_kind,
            "id": identifier,
            "digest": source_digest(session, source_kind, row),
            "observedAt": None if observed is None else instant_text(observed),
            "receivedAt": None if received is None else instant_text(received),
            "pinUntil": instant_text(until),
        }
        if len(refs) > MAX_REFS:
            _budget()
        return row

    def entity(entity_type, identifier, label, state="normal", risk=None):
        ref = {"type": entity_type, "id": identifier}
        label = (
            "".join(
                c for c in str(label) if not unicodedata.category(c).startswith("C")
            ).strip()[:160]
            or entity_type
        )
        entities.append(
            {
                "ref": ref,
                "label": label,
                "state": state,
                "riskBand": risk["band"]
                if risk and risk["isCurrentAtCapture"]
                else None,
                "risk": risk,
            }
        )
        return ref

    def edge(source_ref, target, relation):
        relations.append({"source": source_ref, "target": target, "kind": relation})

    if kind == "runtime_overview":
        from .capture_overview import assemble as assemble_overview

        facts, partial = assemble_overview(
            session, actor, selector, now, source=source, entity=entity, edge=edge
        )
    elif kind in {"runtime", "runtime_blast"}:
        facts = runtime.facts(
            session,
            actor,
            selector["collectorIds"],
            selector.get("findingId"),
            {},
            now=now,
        )
        for host in facts["hosts"]:
            host_id = host["runtimeHostId"] or host["collectorId"]
            h = entity(
                "runtime_host" if host["runtimeHostId"] else "collector",
                host_id,
                host["hostIdentity"],
                host["collectorStatus"],
            )
            if host["selectedSnapshot"]:
                source("inventory_snapshot", host["selectedSnapshot"]["snapshotId"])
            # Preserve incomplete-attempt metadata without inventing its workloads.
            if host["lastAttempt"]:
                source("inventory_snapshot", host["lastAttempt"]["snapshotId"])
            if host["inventoryFreshness"] != "fresh":
                partial.append("runtime_inventory_unassessed_or_stale")
            if host["collectorStatus"] in {"revoked", "incompatible"}:
                partial.append("runtime_collector_unavailable")
            if any(
                c["runningWorkloadIds"] and not c["findingsComplete"]
                for c in host["configs"]
            ):
                partial.append("runtime_vulnerability_coverage_incomplete")
            configs = {c["configDigest"]: c for c in host["configs"]}
            shown = set(configs)
            if kind == "runtime_blast":
                shown = {
                    c
                    for c, v in configs.items()
                    if any(
                        f["findingId"] == selector["findingId"] for f in v["findings"]
                    )
                }
            workload_refs = {}
            for item in host["workloads"]:
                if item["imageConfigDigest"] not in shown:
                    continue
                w = entity(
                    "runtime_workload",
                    host["collectorId"] + "/" + item["containerId"],
                    item["name"],
                    item["state"],
                )
                workload_refs[item["containerId"]] = w
                edge(h, w, "contains")
            for config in host["configs"]:
                if config["configDigest"] not in shown:
                    continue
                image = entity(
                    "runtime_image",
                    host["collectorId"] + "/" + config["configDigest"],
                    config["configDigest"],
                    config["scan"]["vulnerabilityCoverage"]
                    if config["scan"]
                    else "unassessed",
                )
                edge(h, image, "contains")
                for container in config["workloadIds"]:
                    if container in workload_refs:
                        edge(workload_refs[container], image, "depends_on")
                if config["scan"]:
                    source("scan", config["scan"]["scanId"])
                    source("evidence", config["scan"]["evidenceId"])
                for finding in config["findings"]:
                    if (
                        kind == "runtime_blast"
                        and finding["findingId"] != selector["findingId"]
                    ):
                        continue
                    f = entity(
                        "finding",
                        finding["findingId"],
                        finding["type"],
                        finding["operationalState"],
                    )
                    edge(image, f, "affected_by")
    elif kind == "universe":
        organisation = session.get(Organisation, org)
        if organisation is None:
            _not_found()
        project_id = selector["projectId"]
        if project_id:
            project = browse_inventory.get_project(
                session, organisation_id=org, project_id=project_id
            )
            if project is None:
                _not_found()
            projects = {"items": [project], "nextCursor": None}
        else:
            projects = cast(
                Any,
                browse_inventory.list_projects(
                    session, organisation_id=org, page=PageRequest(limit=250)
                ),
            )
        repositories = cast(
            Any,
            browse_inventory.list_repositories(
                session,
                organisation_id=org,
                page=PageRequest(limit=250),
                project_id=project_id,
            ),
        )
        findings = cast(
            Any,
            browse_findings.list_findings(
                session,
                organisation_id=org,
                page=PageRequest(limit=250),
                project_id=project_id,
            ),
        )
        more = {
            "projects": projects["nextCursor"] is not None,
            "repositories": repositories["nextCursor"] is not None,
            "findings": findings["nextCursor"] is not None,
        }
        partial.extend(k + "_page_bound" for k, value in more.items() if value)
        risks = []
        anchor = entity("organisation", org, organisation.name)
        project_refs, repo_refs = {}, {}
        for row in projects["items"]:
            p = entity("project", row["projectId"], row["name"])
            project_refs[row["projectId"]] = p
            edge(anchor, p, "owns")
        for row in repositories["items"]:
            r = entity(
                "repository",
                row["repositoryId"],
                row.get("displayUri") or row.get("canonicalKey") or row["repositoryId"],
            )
            repo_refs[row["repositoryId"]] = r
            if row["projectId"] in project_refs:
                edge(project_refs[row["projectId"]], r, "contains")
        for row in findings["items"]:
            try:
                retained = get_finding_risk(
                    session, organisation_id=org, finding_id=row["findingId"]
                )
            except RiskNotEvaluatedError:
                retained = None
            risk = None
            if retained:
                risk = {
                    name: retained[name]
                    for name in (
                        "evaluationId",
                        "modelVersion",
                        "modelDefinitionDigest",
                        "inputDigest",
                        "evaluationDigest",
                        "score",
                        "band",
                        "evaluatedAt",
                    )
                }
                risk["isCurrentAtCapture"] = retained["isCurrent"]
                risks.append(risk)
                source("risk_evaluation", risk["evaluationId"])
            if risk is None or not risk["isCurrentAtCapture"]:
                row["currentRisk"] = {
                    "status": "not_evaluated",
                    "evaluationId": None,
                    "modelVersion": None,
                    "score": None,
                    "band": None,
                }
            f = entity(
                "finding",
                row["findingId"],
                row.get("title") or row["type"],
                row["state"],
                risk,
            )
            if row.get("repositoryId") in repo_refs:
                edge(repo_refs[row["repositoryId"]], f, "affected_by")
            elif row.get("projectId") in project_refs:
                edge(project_refs[row["projectId"]], f, "affected_by")
        facts = {
            "schemaVersion": "nexus-universe-facts-v1",
            "organisation": {"id": org, "name": organisation.name},
            "projects": {"items": projects["items"], "nextCursor": None},
            "repositories": {"items": repositories["items"], "nextCursor": None},
            "findings": {"items": findings["items"], "nextCursor": None},
            "more": more,
            "risks": risks,
        }
    elif kind == "component_blast":
        if (
            selector["projectId"]
            and session.scalar(
                select(Project.id).where(
                    Project.organisation_id == org,
                    Project.id == selector["projectId"],
                    project_is_visible(),
                )
            )
            is None
        ):
            _not_found()
        try:
            impact = cast(
                Any,
                graph.component_impact(
                    session,
                    organisation_id=org,
                    component_id=selector["componentId"],
                    project_id=selector["projectId"],
                    sbom_id=selector["sbomId"],
                ),
            )
        except SupplyChainError as exc:
            if exc.status_code == 404:
                _not_found()
            raise
        visible = impact["subjects"]
        if selector["sbomId"] and not visible:
            _not_found()
        paths = None
        if selector["bomRef"] is not None:
            occurrence = session.scalar(
                select(ComponentOccurrence.id).where(
                    ComponentOccurrence.organisation_id == org,
                    ComponentOccurrence.sbom_id == selector["sbomId"],
                    ComponentOccurrence.component_id == selector["componentId"],
                    ComponentOccurrence.bom_ref == selector["bomRef"],
                )
            )
            if occurrence is None:
                _not_found()
            paths = graph.dependency_paths(
                session,
                organisation_id=org,
                sbom_id=selector["sbomId"],
                bom_ref=selector["bomRef"],
                max_depth=16,
                limit=10,
            )
        facts = {
            "schemaVersion": "nexus-component-facts-v1",
            "impact": impact,
            "paths": paths,
        }
        if impact["truncated"]:
            partial.append("component_impact_bound")
        if paths and paths["truncated"]:
            partial.append("component_path_bound")
        c = entity("component", selector["componentId"], impact["component"]["name"])
        for row in visible:
            s = entity("sbom", row["sbomId"], row["subjectIdentity"])
            edge(s, c, "contains")
            source("sbom", row["sbomId"])
            if row["repositoryId"]:
                r = entity(
                    "repository",
                    row["repositoryId"],
                    row["repositoryName"] or row["repositoryId"],
                )
                edge(r, s, "contains")
                if row["projectId"]:
                    p = entity(
                        "project",
                        row["projectId"],
                        row["projectName"] or row["projectId"],
                    )
                    edge(p, r, "owns")
    elif kind in {"remediation", "remediation_baseline"}:
        ids = list(
            session.scalars(
                select(FindingRemediation.id)
                .where(
                    FindingRemediation.organisation_id == org,
                    FindingRemediation.finding_id == selector["findingId"],
                )
                .order_by(
                    FindingRemediation.created_at.desc(), FindingRemediation.id.desc()
                )
                .limit(20)
            )
        )
        for model, maximum in (
            (FindingRemediationVerification, 500),
            (FindingRemediationEvent, 1000),
        ):
            count = session.scalar(
                select(func.count())
                .select_from(model)
                .where(model.organisation_id == org, model.remediation_id.in_(ids))
            )
            if count > maximum:
                _budget()
        data = cast(
            Any,
            remediation.list_finding_remediations(
                session, organisation_id=org, finding_id=selector["findingId"]
            ),
        )
        include_baseline = kind == "remediation_baseline"
        facts = {
            "schemaVersion": "nexus-remediation-baseline-facts-v1"
            if include_baseline
            else "nexus-remediation-facts-v1",
            **copy.deepcopy(data),
        }
        if data["truncated"]:
            partial.append("remediation_attempt_bound")
        f = entity("finding", selector["findingId"], "Finding", data["findingState"])
        allowed = {
            "schemaVersion",
            "baselineAssessmentId",
            "baselineObservedAt",
            "scanProfileId",
            "repositoryId",
            "fixRevision",
            "findingType",
            "findingEventSequence",
            "candidateAssessments",
            "assessmentId",
            "scanId",
            "observedAt",
            "provenanceDigest",
            "proofDigest",
            "coverage",
        }
        for row in facts["items"]:
            r = entity(
                "remediation", row["remediationId"], row["strategy"], row["status"]
            )
            edge(r, f, "attempt_for")
            if not include_baseline:
                row.pop("baselineScanId", None)
            elif row["baselineScanId"]:
                identifier = row["baselineScanId"]
                source("scan", identifier)
                scan = entity(
                    "scan", identifier, "Retained scan", "referenced_scan_evidence"
                )
                edge(r, scan, "uses_baseline")
            for v in row["verifications"]:
                v["evidence"] = {
                    k: value for k, value in v["evidence"].items() if k in allowed
                }
                verification = session.scalar(
                    select(FindingRemediationVerification).where(
                        FindingRemediationVerification.organisation_id == org,
                        FindingRemediationVerification.remediation_id
                        == row["remediationId"],
                        FindingRemediationVerification.sequence == v["sequence"],
                    )
                )
                if verification is None:
                    raise CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")
                source("remediation_verification", verification.id)
                if v["scanId"]:
                    source("scan", v["scanId"])
                    scan = entity(
                        "scan",
                        v["scanId"],
                        "Retained scan" if include_baseline else "Independent scan",
                        "referenced_scan_evidence"
                        if include_baseline
                        else "referenced_verification_evidence",
                    )
                    edge(r, scan, "assessed_by")
    elif kind == "learning":
        versions = list(
            session.scalars(
                select(LessonVersion.id)
                .where(
                    LessonVersion.organisation_id == org,
                    LessonVersion.lesson_id == selector["lessonId"],
                )
                .limit(65)
            )
        )
        if len(versions) > 64:
            _budget()
        uses = session.scalar(
            select(func.count())
            .select_from(LessonUse)
            .where(
                LessonUse.organisation_id == org,
                LessonUse.lesson_version_id.in_(versions),
            )
        )
        if uses > 500:
            _budget()
        retrievals = select(LessonUse.retrieval_id).where(
            LessonUse.organisation_id == org, LessonUse.lesson_version_id.in_(versions)
        )
        tasks = select(LessonTaskRetrieval.task_id).where(
            LessonTaskRetrieval.organisation_id == org,
            LessonTaskRetrieval.retrieval_id.in_(retrievals),
        )
        outcomes = session.scalar(
            select(func.count())
            .select_from(AgentTaskOutcome)
            .where(
                AgentTaskOutcome.organisation_id == org,
                AgentTaskOutcome.task_id.in_(tasks),
            )
        )
        if outcomes > 2000:
            _budget()
        facts = cast(
            Any,
            learning.convergence_scene(
                session, organisation_id=org, lesson_id=selector["lessonId"], now=now
            ),
        )
        if len(facts["nodes"]) > 200 or len(facts["edges"]) > 1000:
            _budget()
        partial.extend(facts["summary"]["truncatedDomains"])
        if (
            session.scalar(
                select(func.count())
                .select_from(Finding)
                .where(Finding.organisation_id == org)
            )
            >= learning.MAX_FINDINGS_SCANNED
        ):
            partial.append("learning_population_bound")
        mapped = {}
        for node in facts["nodes"]:
            ref = node["entityRef"]
            if ref["type"] == "lesson":
                ref = {"type": "lesson_version", "id": node["id"].rsplit(":", 1)[1]}
                source("lesson_version", ref["id"])
            mapped[node["id"]] = entity(
                ref["type"], ref["id"], node["label"], node["semanticState"]
            )
            if ref["type"] == "agent_task":
                outcome = session.scalar(
                    select(AgentTaskOutcome)
                    .where(
                        AgentTaskOutcome.organisation_id == org,
                        AgentTaskOutcome.task_id == ref["id"],
                    )
                    .order_by(AgentTaskOutcome.sequence.desc())
                    .limit(1)
                )
                if outcome:
                    source("agent_outcome", outcome.id)
        for relation in facts["edges"]:
            if relation["source"] in mapped and relation["target"] in mapped:
                relation_kind = {
                    "remediates": "targets",
                    "verifies": "assessed_by",
                }.get(relation["kind"], relation["kind"])
                edge(
                    mapped[relation["source"]],
                    mapped[relation["target"]],
                    relation_kind,
                )
    else:
        raise CaptureError(400, "NEXUS_CAPTURE_INVALID_REQUEST")
    result = projection(entities, relations)
    bounded(facts)
    return facts, result, [refs[k] for k in sorted(refs)], sorted(set(partial))
