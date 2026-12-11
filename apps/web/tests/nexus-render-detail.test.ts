import assert from "node:assert/strict";
import test from "node:test";
import { createNexusBenchmark } from "../../../packages/nexus/src/fixtures.ts";
import { layoutSecurityUniverse } from "../../../packages/nexus/src/layout.ts";
import { getNearbyRenderGroup, getRenderGroupAnchors, selectRenderDetail } from "../components/nexus/render-detail.ts";

test("small scenes retain the original facts and no overview geometry", () => {
  const scene = createNexusBenchmark("small");
  const detail = selectRenderDetail(scene.nodes, scene.edges, {}, null, "balanced");
  assert.equal(detail.overview, false);
  assert.equal(detail.nodes, scene.nodes);
  assert.equal(detail.edges, scene.edges);
});

test("large scenes bound draw geometry while retaining focused canonical relationships", () => {
  const scene = createNexusBenchmark("large");
  assert.equal(scene.nodes.length, 10_000);
  assert.equal(scene.edges.length, 25_000);
  const { positions } = layoutSecurityUniverse(scene);
  const overview = selectRenderDetail(scene.nodes, scene.edges, positions, null, "balanced");
  assert.equal(overview.overview, true);
  assert(overview.nodes.length > 0 && overview.nodes.length <= 400);
  assert(overview.groups.length > 0 && overview.groups.length <= 96);
  assert(overview.bundles.length > 0 && overview.bundles.length <= 160);
  const finding = scene.nodes.find((node) => node.kind === "finding" && !overview.nodes.includes(node));
  assert(finding);
  const detail = selectRenderDetail(scene.nodes, scene.edges, positions, finding.id, "balanced");
  assert(detail.nodes.includes(finding));
  assert(detail.edges.length <= 600);
  const visibleIds = new Set(detail.nodes.map((node) => node.id));
  const canonicalEdges = new Set(scene.edges);
  const findingEdge = scene.edges.find((edge) => edge.target === finding.id)!;
  assert(detail.edges.includes(findingEdge));
  assert(detail.edges.every((edge) => canonicalEdges.has(edge) && visibleIds.has(edge.source) && visibleIds.has(edge.target)));
  assert.deepEqual(selectRenderDetail(scene.nodes, scene.edges, positions, null, "balanced"), overview);

  const anchors = getRenderGroupAnchors(scene.nodes, scene.edges.length, positions, "balanced");
  const anchor = anchors[0];
  assert(anchor);
  assert.equal(getNearbyRenderGroup(anchors, anchor.position, 32, null), null);
  assert.equal(getNearbyRenderGroup(anchors, anchor.position, 6, null), anchor.clusterId);
  assert.equal(getNearbyRenderGroup(anchors, anchor.position, 6, anchor.clusterId), anchor.clusterId);
  const near = selectRenderDetail(scene.nodes, scene.edges, positions, null, "balanced", anchor.clusterId);
  assert(near.nodes.length <= 400);
  assert(near.edges.length <= 600);
  assert(near.nodes.some((node) => node.clusterId === anchor.clusterId && !overview.nodes.includes(node)));
  assert(near.edges.some((edge) => near.nodes.some((node) => node.id === edge.target && node.clusterId === anchor.clusterId)));
  const explicit = selectRenderDetail(scene.nodes, scene.edges, positions, finding.id, "balanced", anchor.clusterId);
  assert.deepEqual(explicit, detail);
});

test("zoom detail has separate entry and exit distances", () => {
  const anchors = [{ clusterId: "cluster:a", position: [0, 0, 0] as const, radius: 5 }];
  assert.equal(getNearbyRenderGroup(anchors, [1, 0, 0], 14, null), null);
  assert.equal(getNearbyRenderGroup(anchors, [1, 0, 0], 14, "cluster:a"), "cluster:a");
  assert.equal(getNearbyRenderGroup(anchors, [1, 0, 0], 16, "cluster:a"), null);
  assert.equal(getNearbyRenderGroup(anchors, [15, 0, 0], 6, "cluster:a"), null);
});
