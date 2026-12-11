import assert from "node:assert/strict";
import test from "node:test";

import { createNexusBenchmark } from "../../../packages/nexus/src/fixtures.ts";
import { layoutSecurityUniverse } from "../../../packages/nexus/src/layout.ts";
import {
  findFocusedNode,
  nexusFocus,
  nexusNodeId,
  parseNexusFocus,
} from "../../../packages/nexus/src/selection.ts";
import { createSecurityUniverse } from "../../../packages/nexus/src/scene.ts";
import type { NexusSceneInput } from "../../../packages/nexus/src/types.ts";

const organisationId = uuid(1);
const projectId = uuid(2);
const repositoryId = uuid(3);
const findingId = uuid(4);

function uuid(value: number): string {
  return `00000000-0000-4000-8000-${value.toString(16).padStart(12, "0")}`;
}

function baseInput(overrides: Partial<NexusSceneInput> = {}): NexusSceneInput {
  return {
    organisation: { id: organisationId, name: "Example organisation" },
    generatedAt: "2026-10-09T12:00:00.000Z",
    projects: [
      { projectId, organisationId, name: "Repocheck" },
    ],
    repositories: [
      {
        repositoryId,
        organisationId,
        projectId,
        displayUri: "https://code.example/vulnweave",
      },
    ],
    findings: [
      {
        findingId,
        organisationId,
        projectId,
        repositoryId,
        title: "Outdated dependency",
        state: "active",
        type: "vulnerability",
        scannerSeverity: "high",
        currentRisk: { status: "not_evaluated", score: null, band: null },
      },
    ],
    coverage: {
      projectsHasMore: false,
      repositoriesHasMore: false,
      findingsHasMore: false,
    },
    ...overrides,
  };
}

function nodeFor(
  scene: ReturnType<typeof createSecurityUniverse>,
  type: "organisation" | "project" | "repository" | "finding",
  id: string,
) {
  const node = scene.nodes.find(
    (candidate) => candidate.entityRef.type === type && candidate.entityRef.id === id,
  );
  assert.ok(node, `missing ${type} node ${id}`);
  return node;
}

test("scene selector projects typed canonical nodes and only explicit tenant-local edges", () => {
  const scene = createSecurityUniverse(baseInput());

  assert.equal(scene.source, "canonical");
  assert.equal(scene.sceneType, "security_universe");
  assert.equal(scene.nodes.length, 4);
  assert.deepEqual(
    scene.edges.map(({ kind, source, target }) => ({ kind, source, target })),
    [
      {
        kind: "affected_by",
        source: `node:repository:${repositoryId}`,
        target: `node:finding:${findingId}`,
      },
      {
        kind: "contains",
        source: `node:project:${projectId}`,
        target: `node:repository:${repositoryId}`,
      },
      {
        kind: "owns",
        source: `node:organisation:${organisationId}`,
        target: `node:project:${projectId}`,
      },
    ],
  );
  assert.equal(scene.summary.loadedNodeCount, 4);
  assert.equal(scene.summary.loadedEdgeCount, 3);
  assert.equal(scene.summary.partial, false);
  assert.ok(scene.clusters.some((cluster) => cluster.entityRef === null));
});

test("scene selector rejects malformed identifiers and cross-tenant rows", () => {
  const foreignOrganisationId = uuid(9);
  assert.throws(
    () =>
      createSecurityUniverse(
        baseInput({
          projects: [{ projectId, organisationId: foreignOrganisationId, name: "foreign" }],
        }),
      ),
    TypeError,
  );
  assert.throws(
    () =>
      createSecurityUniverse(
        baseInput({
          findings: [
            {
              ...baseInput().findings[0]!,
              findingId: "NOT-A-UUID",
            },
          ],
        }),
      ),
    TypeError,
  );
});

test("same typed canonical records deduplicate without depending on input order", () => {
  const input = baseInput();
  const duplicateProject = input.projects[0]!;
  const forward = createSecurityUniverse({
    ...input,
    projects: [...input.projects, duplicateProject],
  });
  const reverse = createSecurityUniverse({
    ...input,
    projects: [duplicateProject, ...input.projects],
  });

  assert.equal(forward.nodes.filter((node) => node.entityRef.type === "project").length, 1);
  assert.deepEqual(forward, reverse);
});

test("conflicting duplicate identities fail closed instead of choosing stale data", () => {
  const input = baseInput();
  assert.throws(
    () =>
      createSecurityUniverse({
        ...input,
        projects: [
          ...input.projects,
          { projectId, organisationId, name: "Conflicting project projection" },
        ],
      }),
    TypeError,
  );
});

test("missing canonical endpoints leave relationships unlinked", () => {
  const scene = createSecurityUniverse(
    baseInput({ projects: [], repositories: [] }),
  );

  assert.equal(scene.nodes.length, 2);
  assert.equal(scene.edges.length, 0);
  assert.equal(nodeFor(scene, "finding", findingId).clusterId, "cluster:structural:findings");
});

test("risk comes only from evaluated current risk and stays separate from scanner severity", () => {
  const evaluated = createSecurityUniverse(
    baseInput({
      findings: [
        {
          ...baseInput().findings[0]!,
          scannerSeverity: "critical",
          currentRisk: { status: "evaluated", score: 73, band: "moderate" },
        },
      ],
    }),
  );
  const evaluatedNode = nodeFor(evaluated, "finding", findingId);
  assert.equal(evaluatedNode.riskBand, "moderate");
  assert.equal(evaluatedNode.metrics.score, 73);
  assert.equal(evaluatedNode.metrics.findingType, "vulnerability");
  assert.equal(evaluatedNode.metrics.scannerSeverity, "critical");
  assert.equal(nodeFor(evaluated, "repository", repositoryId).metrics.projectId, projectId);

  const notEvaluated = createSecurityUniverse(
    baseInput({
      findings: [
        {
          ...baseInput().findings[0]!,
          scannerSeverity: "critical",
          currentRisk: {
            status: "not_evaluated",
            score: 100,
            band: "immediate",
          },
        },
      ],
    }),
  );
  const unknownNode = nodeFor(notEvaluated, "finding", findingId);
  assert.equal(unknownNode.riskBand, null);
  assert.equal(unknownNode.metrics.score, null);
  assert.equal(unknownNode.metrics.projectId, projectId);
  assert.equal(unknownNode.metrics.repositoryId, repositoryId);
});

test("coverage cursors mark loaded counts as partial instead of estate totals", () => {
  const scene = createSecurityUniverse(
    baseInput({
      coverage: {
        projectsHasMore: false,
        repositoriesHasMore: true,
        findingsHasMore: false,
      },
    }),
  );

  assert.equal(scene.summary.partial, true);
  assert.equal(scene.summary.loadedNodeCount, scene.nodes.length);
  assert.equal(scene.summary.loadedEdgeCount, scene.edges.length);
});

test("labels are bounded text and repository links are generated internally", () => {
  const longLabel = `<script>${"x".repeat(300)}</script>`;
  const scene = createSecurityUniverse(
    baseInput({
      projects: [{ projectId, organisationId, name: longLabel }],
      repositories: [
        {
          repositoryId,
          organisationId,
          projectId,
          displayUri: "javascript:alert(1)",
        },
      ],
    }),
  );
  const project = nodeFor(scene, "project", projectId);
  const repository = nodeFor(scene, "repository", repositoryId);

  assert.ok(project.label.length <= 160);
  assert.ok(project.flags.includes("label_truncated"));
  assert.equal(repository.detailHref, `/nexus?focus=repository%3A${repositoryId}`);
  assert.ok(repository.detailHref?.startsWith("/"));
  assert.equal(repository.label, "javascript:alert(1)");
});

test("focus values preserve exact type and canonical ID without selecting a fallback", () => {
  const ref = { type: "finding", id: findingId } as const;
  const scene = createSecurityUniverse(baseInput());

  assert.equal(nexusFocus(ref), `finding:${findingId}`);
  assert.equal(nexusNodeId(ref), `node:finding:${findingId}`);
  assert.deepEqual(parseNexusFocus(nexusFocus(ref)), { requested: ref, invalid: false });
  assert.deepEqual(parseNexusFocus(null), { requested: null, invalid: false });
  assert.deepEqual(parseNexusFocus(`finding:${uuid(0xabc).toUpperCase()}`), {
    requested: null,
    invalid: true,
  });
  assert.deepEqual(parseNexusFocus(`unsupported:${findingId}`), {
    requested: null,
    invalid: true,
  });
  assert.deepEqual(parseNexusFocus(`scan:${findingId}`), { requested: { type: 'scan', id: findingId }, invalid: false });
  assert.equal(findFocusedNode(scene, nexusFocus(ref))?.id, nexusNodeId(ref));
  assert.equal(findFocusedNode(scene, `finding:${uuid(99)}`), null);
  assert.equal(findFocusedNode(scene, null), null);
});

test("entity node IDs remain distinct when two types share the same canonical UUID", () => {
  const sharedId = uuid(20);
  assert.notEqual(
    nexusNodeId({ type: "project", id: sharedId }),
    nexusNodeId({ type: "finding", id: sharedId }),
  );
});

test("layout stays finite, bounded, and stable across order, refresh time, and unrelated additions", () => {
  const first = createSecurityUniverse(baseInput());
  const refreshed = createSecurityUniverse(
    baseInput({ generatedAt: "2027-01-01T00:00:00.000Z" }),
  );
  const reordered = {
    ...first,
    nodes: [...first.nodes].reverse(),
    edges: [...first.edges].reverse(),
  };
  const added = createSecurityUniverse(
    baseInput({
      projects: [
        ...baseInput().projects,
        { projectId: uuid(5), organisationId, name: "Unrelated project" },
      ],
    }),
  );
  const firstLayout = layoutSecurityUniverse(first);

  assert.deepEqual(layoutSecurityUniverse(refreshed).positions, firstLayout.positions);
  assert.deepEqual(layoutSecurityUniverse(reordered).positions, firstLayout.positions);
  for (const node of first.nodes) {
    const position = firstLayout.positions[node.id];
    assert.ok(position);
    assert.ok(position.every((coordinate) => Number.isFinite(coordinate)));
    assert.ok(position.every((coordinate) => Math.abs(coordinate) <= 512));
    assert.deepEqual(layoutSecurityUniverse(added).positions[node.id], position);
  }
  const nodeIds = new Set(first.nodes.map((node) => node.id));
  assert.ok(first.edges.every((edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target)));
});

test("small and medium benchmark fixtures have exact sizes and deterministic valid references", () => {
  const cases = [
    { size: "small" as const, nodes: 250, edges: 500, clusters: 5 },
    { size: "medium" as const, nodes: 2_000, edges: 5_000, clusters: 25 },
  ];

  for (const { size, nodes, edges, clusters } of cases) {
    const scene = createNexusBenchmark(size);
    const repeat = createNexusBenchmark(size);
    const nodeIds = new Set(scene.nodes.map((node) => node.id));
    const edgeIds = new Set(scene.edges.map((edge) => edge.id));
    const entityRefs = new Set(
      scene.nodes.map((node) => `${node.entityRef.type}:${node.entityRef.id}`),
    );

    assert.equal(scene.source, "synthetic_benchmark");
    assert.equal(scene.nodes.length, nodes);
    assert.equal(scene.edges.length, edges);
    assert.equal(scene.clusters.length, clusters);
    assert.equal(nodeIds.size, nodes);
    assert.equal(edgeIds.size, edges);
    assert.equal(entityRefs.size, nodes);
    assert.equal(scene.summary.loadedNodeCount, nodes);
    assert.equal(scene.summary.loadedEdgeCount, edges);
    assert.equal(scene.summary.partial, false);
    assert.deepEqual(scene, repeat);
    assert.ok(
      scene.nodes.every((node) =>
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
          node.entityRef.id,
        ),
      ),
    );
    assert.ok(
      scene.edges.every((edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target)),
    );
    assert.ok(scene.nodes.every((node) => node.detailHref === null));
  }
});
