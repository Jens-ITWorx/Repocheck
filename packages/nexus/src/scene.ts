import type {
  NexusCluster,
  NexusEdge,
  NexusEntityRef,
  NexusRiskBand,
  NexusScene,
  NexusSceneInput,
} from "./types.ts";
import { nexusFocus, nexusNodeId } from "./selection.ts";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RISK_BANDS: readonly NexusRiskBand[] = [
  "low",
  "moderate",
  "high",
  "severe",
  "immediate",
];
const FINDING_STATES = new Set(["active", "resolved", "historical"]);
const MAX_LABEL_LENGTH = 160;
const OWNED_SOURCE_CLUSTER_ID = "cluster:structural:owned-source";
const FINDINGS_CLUSTER_ID = "cluster:structural:findings";
const UNAVAILABLE_DOMAINS = [
  "components",
  "external_estate",
  "lessons",
  "policy",
  "remediation",
  "runtime",
  "time_machine",
] as const;

type ProjectInput = NexusSceneInput["projects"][number];
type RepositoryInput = NexusSceneInput["repositories"][number];
type FindingInput = NexusSceneInput["findings"][number];

interface SafeLabel {
  readonly value: string;
  readonly truncated: boolean;
}

interface ProjectRecord {
  readonly id: string;
  readonly label: SafeLabel;
}

interface RepositoryRecord {
  readonly id: string;
  readonly projectId: string;
  readonly label: SafeLabel;
}

interface RiskProjection {
  readonly status: "evaluated" | "not_evaluated" | "unknown";
  readonly band: NexusRiskBand | null;
  readonly score: number | null;
}

interface FindingRecord {
  readonly id: string;
  readonly projectId: string | null;
  readonly repositoryId: string | null;
  readonly label: SafeLabel;
  readonly state: string;
  readonly type: string | null;
  readonly scannerSeverity: string | null;
  readonly risk: RiskProjection;
}

function requireUuid(value: unknown, field: string): string {
  if (typeof value !== "string" || !UUID_PATTERN.test(value)) {
    throw new TypeError(`Nexus ${field} must be a canonical UUID.`);
  }
  return value;
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new TypeError(`Nexus ${field} must be text.`);
  }
  return value;
}

function requireArray<T>(value: unknown, field: string): readonly T[] {
  if (!Array.isArray(value)) {
    throw new TypeError(`Nexus ${field} must be an array.`);
  }
  return value as readonly T[];
}

function safeLabel(value: unknown, fallback: string): SafeLabel {
  const original = requireString(value, "label");
  const inert = original.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, " ").trim();
  const source = inert || fallback;
  return {
    value: source.slice(0, MAX_LABEL_LENGTH),
    truncated: source.length > MAX_LABEL_LENGTH,
  };
}

function safeMetricText(value: unknown, limit: number): string | null {
  if (typeof value !== "string") return null;
  return value.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, " ").slice(0, limit);
}

function entityKey(type: NexusEntityRef["type"], id: string): string {
  return `${type}:${id}`;
}

function addUnique<T>(
  records: Map<string, { readonly value: T; readonly signature: string }>,
  key: string,
  value: T,
  signature: string,
): void {
  const previous = records.get(key);
  if (previous === undefined) {
    records.set(key, { value, signature });
    return;
  }
  if (previous.signature !== signature) {
    throw new TypeError("Nexus received conflicting projections for one canonical identity.");
  }
}

function projectClusterId(projectId: string): string {
  return `cluster:project:${projectId}`;
}

function nodeRef(type: NexusEntityRef["type"], id: string): NexusEntityRef {
  return { type, id };
}

function detailHref(ref: NexusEntityRef): string {
  switch (ref.type) {
    case "project":
      return `/projects/${ref.id}`;
    case "finding":
      return `/findings/${ref.id}`;
    case "organisation":
    case "repository":
      return `/nexus?focus=${encodeURIComponent(nexusFocus(ref))}`;
    default:
      throw new TypeError("Security Universe cannot create runtime detail routes.");
  }
}

function riskProjection(value: unknown): RiskProjection {
  if (typeof value !== "object" || value === null) {
    return { status: "unknown", band: null, score: null };
  }
  const risk = value as { readonly status?: unknown; readonly band?: unknown; readonly score?: unknown };
  if (risk.status === "not_evaluated") {
    return { status: "not_evaluated", band: null, score: null };
  }
  if (
    risk.status !== "evaluated" ||
    typeof risk.band !== "string" ||
    !RISK_BANDS.includes(risk.band as NexusRiskBand)
  ) {
    return { status: "unknown", band: null, score: null };
  }

  const validScore =
    typeof risk.score === "number" &&
    Number.isInteger(risk.score) &&
    risk.score >= 0 &&
    risk.score <= 100;
  return {
    status: "evaluated",
    band: risk.band as NexusRiskBand,
    score: validScore ? risk.score as number : null,
  };
}

function validateCoverage(input: NexusSceneInput["coverage"]): void {
  if (
    typeof input !== "object" ||
    input === null ||
    typeof input.projectsHasMore !== "boolean" ||
    typeof input.repositoriesHasMore !== "boolean" ||
    typeof input.findingsHasMore !== "boolean"
  ) {
    throw new TypeError("Nexus coverage must contain boolean cursor indicators.");
  }
}

/** Select a bounded, tenant-checked Security Universe projection from canonical browse DTOs. */
export function createSecurityUniverse(input: NexusSceneInput): NexusScene {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("Nexus scene input is required.");
  }
  const organisationId = requireUuid(input.organisation?.id, "organisation ID");
  const organisationLabel = safeLabel(
    input.organisation.name,
    `Organisation ${organisationId.slice(0, 8)}`,
  );
  const generatedAt = requireString(input.generatedAt, "generatedAt");
  validateCoverage(input.coverage);

  const projectRecords = new Map<string, { readonly value: ProjectRecord; readonly signature: string }>();
  for (const project of requireArray<ProjectInput>(input.projects, "projects")) {
    if (requireUuid(project.organisationId, "project organisation ID") !== organisationId) {
      throw new TypeError("Nexus project is outside the active organisation.");
    }
    const id = requireUuid(project.projectId, "project ID");
    const label = safeLabel(project.name, `Project ${id.slice(0, 8)}`);
    const record = { id, label } satisfies ProjectRecord;
    addUnique(projectRecords, entityKey("project", id), record, JSON.stringify(record));
  }

  const repositoryRecords = new Map<string, { readonly value: RepositoryRecord; readonly signature: string }>();
  for (const repository of requireArray<RepositoryInput>(input.repositories, "repositories")) {
    if (requireUuid(repository.organisationId, "repository organisation ID") !== organisationId) {
      throw new TypeError("Nexus repository is outside the active organisation.");
    }
    const id = requireUuid(repository.repositoryId, "repository ID");
    const projectId = requireUuid(repository.projectId, "repository project ID");
    const fallback = `Repository ${id.slice(0, 8)}`;
    const label =
      repository.displayUri === null
        ? safeLabel(fallback, fallback)
        : safeLabel(repository.displayUri, fallback);
    const record = { id, projectId, label } satisfies RepositoryRecord;
    addUnique(repositoryRecords, entityKey("repository", id), record, JSON.stringify(record));
  }

  const findingRecords = new Map<string, { readonly value: FindingRecord; readonly signature: string }>();
  for (const finding of requireArray<FindingInput>(input.findings, "findings")) {
    if (requireUuid(finding.organisationId, "finding organisation ID") !== organisationId) {
      throw new TypeError("Nexus finding is outside the active organisation.");
    }
    const id = requireUuid(finding.findingId, "finding ID");
    const projectId =
      finding.projectId === null ? null : requireUuid(finding.projectId, "finding project ID");
    const repositoryId =
      finding.repositoryId === null
        ? null
        : requireUuid(finding.repositoryId, "finding repository ID");
    if (typeof finding.state !== "string" || !FINDING_STATES.has(finding.state)) {
      throw new TypeError("Nexus finding state is unsupported.");
    }
    const label = safeLabel(finding.title, `Finding ${id.slice(0, 8)}`);
    const risk = riskProjection(finding.currentRisk);
    const record = {
      id,
      projectId,
      repositoryId,
      label,
      state: finding.state,
      type: safeMetricText(finding.type, 64),
      scannerSeverity: safeMetricText(finding.scannerSeverity, 32),
      risk,
    } satisfies FindingRecord;
    addUnique(findingRecords, entityKey("finding", id), record, JSON.stringify(record));
  }

  const projects = [...projectRecords.values()].map(({ value }) => value);
  const repositories = [...repositoryRecords.values()].map(({ value }) => value);
  const findings = [...findingRecords.values()].map(({ value }) => value);
  const projectById = new Map(projects.map((project) => [project.id, project]));
  const repositoryById = new Map(repositories.map((repository) => [repository.id, repository]));

  const clusters: NexusCluster[] = [
    {
      id: OWNED_SOURCE_CLUSTER_ID,
      kind: "aggregate",
      label: "Owned source estate",
      entityRef: null,
    },
    {
      id: FINDINGS_CLUSTER_ID,
      kind: "aggregate",
      label: "Security findings",
      entityRef: null,
    },
    ...projects.map((project): NexusCluster => ({
      id: projectClusterId(project.id),
      kind: "project",
      label: project.label.value,
      entityRef: nodeRef("project", project.id),
    })),
  ];

  const nodes = [
    {
      id: nexusNodeId(nodeRef("organisation", organisationId)),
      entityRef: nodeRef("organisation", organisationId),
      kind: "organisation" as const,
      label: organisationLabel.value,
      clusterId: null,
      semanticState: "normal",
      riskBand: null,
      detailHref: detailHref(nodeRef("organisation", organisationId)),
      metrics: {},
      flags: organisationLabel.truncated ? ["label_truncated"] : [],
    },
    ...projects.map((project) => {
      const ref = nodeRef("project", project.id);
      return {
        id: nexusNodeId(ref),
        entityRef: ref,
        kind: "project" as const,
        label: project.label.value,
        clusterId: OWNED_SOURCE_CLUSTER_ID,
        semanticState: "normal",
        riskBand: null,
        detailHref: detailHref(ref),
        metrics: {},
        flags: project.label.truncated ? ["label_truncated"] : [],
      };
    }),
    ...repositories.map((repository) => {
      const ref = nodeRef("repository", repository.id);
      const clusterId = projectById.has(repository.projectId)
        ? projectClusterId(repository.projectId)
        : OWNED_SOURCE_CLUSTER_ID;
      return {
        id: nexusNodeId(ref),
        entityRef: ref,
        kind: "repository" as const,
        label: repository.label.value,
        clusterId,
        semanticState: "normal",
        riskBand: null,
        detailHref: detailHref(ref),
        metrics: { projectId: repository.projectId },
        flags: repository.label.truncated ? ["label_truncated"] : [],
      };
    }),
    ...findings.map((finding) => {
      const ref = nodeRef("finding", finding.id);
      const repository = finding.repositoryId
        ? repositoryById.get(finding.repositoryId)
        : undefined;
      const project = finding.projectId ? projectById.get(finding.projectId) : undefined;
      const hasCanonicalPath =
        repository !== undefined &&
        project !== undefined &&
        repository.projectId === finding.projectId;
      const flags = [...(finding.label.truncated ? ["label_truncated"] : [])];
      if (finding.risk.status !== "evaluated") flags.push("risk_not_evaluated");
      return {
        id: nexusNodeId(ref),
        entityRef: ref,
        kind: "finding" as const,
        label: finding.label.value,
        clusterId: hasCanonicalPath
          ? projectClusterId(project.id)
          : FINDINGS_CLUSTER_ID,
        semanticState: finding.state,
        riskBand: finding.risk.band,
        detailHref: detailHref(ref),
        metrics: {
          score: finding.risk.status === "evaluated" ? finding.risk.score : null,
          findingType: finding.type,
          scannerSeverity: finding.scannerSeverity,
          projectId: finding.projectId,
          repositoryId: finding.repositoryId,
        },
        flags,
      };
    }),
  ].sort((left, right) => left.id.localeCompare(right.id));

  const nodeIds = new Set(nodes.map((node) => node.id));
  const edges: NexusEdge[] = [];
  const addEdge = (kind: NexusEdge["kind"], source: string, target: string): void => {
    if (!nodeIds.has(source) || !nodeIds.has(target)) return;
    edges.push({ id: `edge:${kind}:${source}:${target}`, kind, source, target });
  };

  const organisationNodeId = nexusNodeId(nodeRef("organisation", organisationId));
  for (const project of projects) {
    addEdge("owns", organisationNodeId, nexusNodeId(nodeRef("project", project.id)));
  }
  for (const repository of repositories) {
    if (projectById.has(repository.projectId)) {
      addEdge(
        "contains",
        nexusNodeId(nodeRef("project", repository.projectId)),
        nexusNodeId(nodeRef("repository", repository.id)),
      );
    }
  }
  for (const finding of findings) {
    if (finding.repositoryId === null || finding.projectId === null) continue;
    const repository = repositoryById.get(finding.repositoryId);
    const project = projectById.get(finding.projectId);
    if (repository === undefined || project === undefined || repository.projectId !== project.id) {
      continue;
    }
    addEdge(
      "affected_by",
      nexusNodeId(nodeRef("repository", repository.id)),
      nexusNodeId(nodeRef("finding", finding.id)),
    );
  }
  edges.sort((left, right) => left.id.localeCompare(right.id));
  clusters.sort((left, right) => left.id.localeCompare(right.id));

  return {
    schemaVersion: "1",
    sceneType: "security_universe",
    sceneId: `security-universe:${organisationId}`,
    generatedAt,
    source: "canonical",
    scope: { organisationId },
    nodes,
    edges,
    clusters,
    summary: {
      loadedNodeCount: nodes.length,
      loadedEdgeCount: edges.length,
      partial:
        input.coverage.projectsHasMore ||
        input.coverage.repositoriesHasMore ||
        input.coverage.findingsHasMore,
      unavailableDomains: UNAVAILABLE_DOMAINS,
    },
  };
}
