import type {
  NexusCluster,
  NexusEdge,
  NexusEntityRef,
  NexusNode,
  NexusRiskBand,
  NexusScene,
} from "./types.ts";

const UNAVAILABLE_DOMAINS = [
  "components",
  "external_estate",
  "lessons",
  "policy",
  "remediation",
  "runtime",
  "time_machine",
] as const;
const RISK_BANDS: readonly NexusRiskBand[] = [
  "low",
  "moderate",
  "high",
  "severe",
  "immediate",
];
const SEVERITIES = ["low", "medium", "high", "critical"] as const;

function fixtureUuid(sequence: number): string {
  return `00000000-0000-4000-8000-${sequence.toString(16).padStart(12, "0")}`;
}

function ref(type: NexusEntityRef["type"], id: string): NexusEntityRef {
  return { type, id };
}

function node(
  entityRef: NexusEntityRef,
  label: string,
  clusterId: string | null,
  semanticState: string,
  riskBand: NexusRiskBand | null,
  metrics: Readonly<Record<string, string | number | boolean | null>> = {},
): NexusNode {
  return {
    id: `node:${entityRef.type}:${entityRef.id}`,
    entityRef,
    kind: entityRef.type,
    label,
    clusterId,
    semanticState,
    riskBand,
    detailHref: null,
    metrics: { ...metrics, synthetic: true },
    flags: ["synthetic_benchmark"],
  };
}

function edge(kind: NexusEdge["kind"], source: NexusNode, target: NexusNode): NexusEdge {
  return {
    id: `edge:${kind}:${source.id}:${target.id}`,
    source: source.id,
    target: target.id,
    kind,
  };
}

/** Build an isolated, deterministic performance fixture; these relations are never API facts. */
const BENCHMARK_SIZES = {
  small: { nodeCount: 250, edgeCount: 500, clusterCount: 5 },
  medium: { nodeCount: 2_000, edgeCount: 5_000, clusterCount: 25 },
  large: { nodeCount: 10_000, edgeCount: 25_000, clusterCount: 100 },
} as const;

export function createNexusBenchmark(size: keyof typeof BENCHMARK_SIZES): NexusScene {
  if (!Object.hasOwn(BENCHMARK_SIZES, size)) throw new RangeError("Unknown Nexus benchmark size.");
  const benchmark = BENCHMARK_SIZES[size];

  let sequence = 0;
  const nextId = (): string => fixtureUuid(++sequence);
  const organisationId = nextId();
  const projectCount = benchmark.clusterCount - 1;
  const remainingNodes = benchmark.nodeCount - 1 - projectCount;
  const repositoryCount = Math.ceil(remainingNodes / 2);
  const findingCount = remainingNodes - repositoryCount;

  const structuralCluster: NexusCluster = {
    id: "cluster:structural:benchmark-source",
    kind: "aggregate",
    label: "Synthetic benchmark source estate",
    entityRef: null,
  };
  const clusters: NexusCluster[] = [structuralCluster];
  const nodes: NexusNode[] = [];
  const edges: NexusEdge[] = [];
  const projectNodes: NexusNode[] = [];

  const organisation = node(
    ref("organisation", organisationId),
    "Synthetic benchmark organisation",
    null,
    "normal",
    null,
  );
  nodes.push(organisation);

  for (let index = 0; index < projectCount; index += 1) {
    const projectId = nextId();
    const projectRef = ref("project", projectId);
    const projectClusterId = `cluster:project:${projectId}`;
    const project = node(
      projectRef,
      `Benchmark project ${String(index + 1).padStart(2, "0")}`,
      structuralCluster.id,
      "normal",
      null,
      { syntheticIndex: index },
    );
    projectNodes.push(project);
    nodes.push(project);
    clusters.push({
      id: projectClusterId,
      kind: "project",
      label: project.label,
      entityRef: projectRef,
    });
    edges.push(edge("owns", organisation, project));
  }

  const repositoryNodes: NexusNode[] = [];
  const repositoryProjectIds: string[] = [];
  for (let index = 0; index < repositoryCount; index += 1) {
    const projectIndex = index % projectCount;
    const project = projectNodes[projectIndex]!;
    const projectId = project.entityRef.id;
    const repository = node(
      ref("repository", nextId()),
      `benchmark/repository-${String(index + 1).padStart(4, "0")}`,
      `cluster:project:${projectId}`,
      "normal",
      null,
      { syntheticIndex: index },
    );
    repositoryNodes.push(repository);
    repositoryProjectIds.push(projectId);
    nodes.push(repository);
    edges.push(edge("contains", project, repository));
  }

  for (let index = 0; index < findingCount; index += 1) {
    const repositoryIndex = index % repositoryNodes.length;
    const repository = repositoryNodes[repositoryIndex]!;
    const projectId = repositoryProjectIds[repositoryIndex]!;
    const band = RISK_BANDS[index % RISK_BANDS.length]!;
    const severity = SEVERITIES[index % SEVERITIES.length]!;
    const finding = node(
      ref("finding", nextId()),
      `Synthetic benchmark finding ${String(index + 1).padStart(4, "0")}`,
      `cluster:project:${projectId}`,
      index % 7 === 0 ? "resolved" : "active",
      band,
      {
        syntheticIndex: index,
        findingType: "vulnerability",
        scannerSeverity: severity,
        currentRiskStatus: "evaluated",
        currentRiskScore: 10 + (index % 91),
      },
    );
    nodes.push(finding);
    edges.push(edge("affected_by", repository, finding));
  }

  const syntheticDependencyCount = benchmark.edgeCount - edges.length;
  if (syntheticDependencyCount < 0) {
    throw new RangeError("Nexus benchmark dimensions cannot satisfy the edge budget.");
  }
  let dependenciesAdded = 0;
  for (
    let offset = 1;
    dependenciesAdded < syntheticDependencyCount && offset < repositoryNodes.length;
    offset += 1
  ) {
    for (
      let sourceIndex = 0;
      sourceIndex < repositoryNodes.length && dependenciesAdded < syntheticDependencyCount;
      sourceIndex += 1
    ) {
      const targetIndex = (sourceIndex + offset) % repositoryNodes.length;
      edges.push(
        edge("depends_on", repositoryNodes[sourceIndex]!, repositoryNodes[targetIndex]!),
      );
      dependenciesAdded += 1;
    }
  }
  if (dependenciesAdded !== syntheticDependencyCount) {
    throw new RangeError("Nexus benchmark edge budget exceeds unique synthetic relationships.");
  }

  nodes.sort((left, right) => left.id.localeCompare(right.id));
  edges.sort((left, right) => left.id.localeCompare(right.id));
  clusters.sort((left, right) => left.id.localeCompare(right.id));

  return {
    schemaVersion: "1",
    sceneType: "security_universe",
    sceneId: `security-universe:synthetic:${size}`,
    generatedAt: "2026-10-09T00:00:00.000Z",
    source: "synthetic_benchmark",
    scope: { organisationId },
    nodes,
    edges,
    clusters,
    summary: {
      loadedNodeCount: nodes.length,
      loadedEdgeCount: edges.length,
      partial: false,
      unavailableDomains: UNAVAILABLE_DOMAINS,
    },
  };
}
