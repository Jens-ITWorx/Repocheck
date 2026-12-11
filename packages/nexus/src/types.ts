/** Nexus projects canonical data. Renderer state never grants security authority. */
export type NexusEntityType = "organisation" | "project" | "repository" | "finding" | "collector" | "runtime_host" | "runtime_image" | "runtime_workload" | "artifact" | "component" | "sbom" | "remediation" | "scan" | "lesson_version" | "lesson_candidate" | "agent_task";
export type NexusRiskBand = "low" | "moderate" | "high" | "severe" | "immediate";
export type NexusVec3 = readonly [number, number, number];

export interface NexusEntityRef {
  readonly type: NexusEntityType;
  readonly id: string;
}

export interface NexusNode {
  readonly id: string;
  readonly entityRef: NexusEntityRef;
  readonly kind: NexusEntityType;
  readonly label: string;
  readonly clusterId: string | null;
  readonly semanticState: string;
  readonly riskBand: NexusRiskBand | null;
  readonly detailHref: string | null;
  readonly metrics: Readonly<Record<string, string | number | boolean | null>>;
  readonly flags: readonly string[];
}

export interface NexusEdge {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  readonly kind: "owns" | "contains" | "affected_by" | "depends_on" | "attempt_for" | "uses_baseline" | "assessed_by" | "derived_from" | "supersedes" | "supplied_to" | "targets" | "content_ref" | "describes" | "declared_in";
}

export interface NexusCluster {
  readonly id: string;
  readonly kind: "project" | "aggregate";
  readonly label: string;
  /** Null identifies an explicitly structural anchor, never a security entity. */
  readonly entityRef: NexusEntityRef | null;
}

export interface NexusScene {
  readonly schemaVersion: "1";
  readonly sceneType: "security_universe" | "runtime_constellation" | "blast_radius" | "remediation_flow" | "learning_convergence";
  readonly sceneId: string;
  readonly generatedAt: string;
  readonly source: "canonical" | "synthetic_benchmark";
  readonly scope: { readonly organisationId: string };
  readonly nodes: readonly NexusNode[];
  readonly edges: readonly NexusEdge[];
  readonly clusters: readonly NexusCluster[];
  readonly summary: {
    readonly loadedNodeCount: number;
    readonly loadedEdgeCount: number;
    readonly partial: boolean;
    readonly unavailableDomains: readonly string[];
  };
}

/** Minimal input shapes accept the existing web browse DTOs without coupling packages to web. */
export interface NexusSceneInput {
  readonly organisation: { readonly id: string; readonly name: string };
  readonly generatedAt: string;
  readonly projects: readonly {
    readonly projectId: string;
    readonly organisationId: string;
    readonly name: string;
  }[];
  readonly repositories: readonly {
    readonly repositoryId: string;
    readonly organisationId: string;
    readonly projectId: string;
    readonly displayUri: string | null;
  }[];
  readonly findings: readonly {
    readonly findingId: string;
    readonly organisationId: string;
    readonly projectId: string | null;
    readonly repositoryId: string | null;
    readonly title: string;
    readonly state: string;
    readonly type: string;
    readonly scannerSeverity: string;
    readonly currentRisk: {
      readonly status: "evaluated" | "not_evaluated";
      readonly score: number | null;
      readonly band: NexusRiskBand | null;
    };
  }[];
  /** A cursor means there is more data; loaded counts must not become estate totals. */
  readonly coverage: {
    readonly projectsHasMore: boolean;
    readonly repositoriesHasMore: boolean;
    readonly findingsHasMore: boolean;
  };
}

export interface NexusFocus {
  readonly requested: NexusEntityRef | null;
  readonly invalid: boolean;
}

export interface NexusLayout {
  readonly sceneId: string;
  readonly positions: Readonly<Record<string, NexusVec3>>;
}

export interface NexusRenderMetrics {
  readonly drawCalls: number;
  readonly triangles: number;
  readonly instances: number;
  readonly frameMilliseconds: number;
}
