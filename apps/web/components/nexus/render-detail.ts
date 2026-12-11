import type { NexusEdge, NexusLayout, NexusNode, NexusVec3 } from "@repocheck/nexus/types";
import type { NexusQualityTier } from "./quality";

const DETAIL_LIMITS = {
  high: { nodes: 640, edges: 960, groups: 128, bundles: 256 },
  balanced: { nodes: 400, edges: 600, groups: 96, bundles: 160 },
  reduced: { nodes: 260, edges: 380, groups: 64, bundles: 96 },
} as const;

export interface RenderDetail {
  readonly overview: boolean;
  readonly nodes: readonly NexusNode[];
  readonly edges: readonly NexusEdge[];
  readonly groups: readonly NexusVec3[];
  readonly bundles: readonly (readonly [NexusVec3, NexusVec3])[];
}

const groupKey = (node: NexusNode) => node.clusterId === null ? `kind:${node.kind}` : `cluster:${node.clusterId}`;

export interface RenderGroupAnchor {
  readonly clusterId: string;
  readonly position: NexusVec3;
  readonly radius: number;
}

export function getRenderGroupAnchors(
  nodes: readonly NexusNode[],
  edgeCount: number,
  positions: NexusLayout["positions"],
  tier: NexusQualityTier,
): RenderGroupAnchor[] {
  const limit = DETAIL_LIMITS[tier];
  if (nodes.length <= limit.nodes && edgeCount <= limit.edges) return [];
  const bounds = new Map<string, { min: [number, number, number]; max: [number, number, number]; count: number }>();
  for (const { id, clusterId } of nodes) {
    const position = positions[id];
    if (clusterId === null || !position?.every(Number.isFinite)) continue;
    const box = bounds.get(clusterId);
    if (!box) {
      bounds.set(clusterId, { min: [...position], max: [...position], count: 1 });
      continue;
    }
    box.count += 1;
    for (const axis of [0, 1, 2] as const) {
      box.min[axis] = Math.min(box.min[axis], position[axis]);
      box.max[axis] = Math.max(box.max[axis], position[axis]);
    }
  }
  const anchors: RenderGroupAnchor[] = [];
  for (const [clusterId, { min, max, count }] of bounds) {
    if (count < 2) continue;
    const span = [max[0] - min[0], max[1] - min[1], max[2] - min[2]] as const;
    // A dispersed group needs an explicit selection. Its bounding box is too broad for zoom targeting.
    const radius = Math.hypot(...span) / 2;
    if (radius > 18) continue;
    anchors.push({
      clusterId,
      position: [min[0] + span[0] / 2, min[1] + span[1] / 2, min[2] + span[2] / 2],
      radius,
    });
  }
  return anchors;
}

export function getNearbyRenderGroup(
  anchors: readonly RenderGroupAnchor[],
  target: NexusVec3,
  cameraDistance: number,
  current: string | null,
): string | null {
  let nearest: string | null = null;
  let nearestDistance = Infinity;
  for (const { clusterId, position, radius } of anchors) {
    const retain = clusterId === current;
    const zoomLimit = Math.min(24, Math.max(9, radius * 2.6));
    const targetLimit = Math.min(12, Math.max(3, radius * 1.25));
    if (cameraDistance > zoomLimit * (retain ? 1.2 : 1)) continue;
    const distance = Math.hypot(position[0] - target[0], position[1] - target[1], position[2] - target[2]);
    if (distance > targetLimit * (retain ? 1.25 : 1)) continue;
    if (retain) return clusterId;
    if (distance < nearestDistance || (distance === nearestDistance && nearest !== null && clusterId < nearest)) {
      nearest = clusterId;
      nearestDistance = distance;
    }
  }
  return nearest;
}

/** Derive draw geometry only. Group marks and bundles have no entity or relationship identity. */
export function selectRenderDetail(
  nodes: readonly NexusNode[],
  edges: readonly NexusEdge[],
  positions: NexusLayout["positions"],
  selectedId: string | null,
  tier: NexusQualityTier,
  nearbyCluster: string | null = null,
): RenderDetail {
  const limit = DETAIL_LIMITS[tier];
  if (nodes.length <= limit.nodes && edges.length <= limit.edges) {
    return { overview: false, nodes, edges, groups: [], bundles: [] };
  }

  const available = nodes.filter(({ id }) => positions[id]?.every(Number.isFinite));
  const byId = new Map(available.map((node) => [node.id, node]));
  const selectedNodes = new Map<string, NexusNode>();
  const keep = (node: NexusNode | undefined) => {
    if (node && selectedNodes.size < limit.nodes) selectedNodes.set(node.id, node);
  };
  if (selectedId && byId.has(selectedId)) {
    keep(byId.get(selectedId));
    for (const edge of edges) {
      if (edge.source === selectedId) keep(byId.get(edge.target));
      if (edge.target === selectedId) keep(byId.get(edge.source));
    }
  }
  for (const node of available) if (node.kind === "organisation") keep(node);

  // Keep detail local to the focus. The remaining overview is expressed as group marks.
  const focused = selectedId ? byId.get(selectedId) : undefined;
  const focusCluster = focused?.kind === "project" ? `cluster:project:${focused.entityRef.id}` : focused?.clusterId;
  const expandedCluster = focused ? focusCluster : nearbyCluster;
  if (expandedCluster != null) {
    for (const node of available) {
      if (selectedNodes.size >= limit.nodes - 32) break;
      if (node.clusterId === expandedCluster) keep(node);
    }
  }
  for (const node of available) {
    if (node.kind === "project" || node.kind === "runtime_host") keep(node);
  }
  if (available.length <= limit.nodes) {
    for (const node of available) keep(node);
  } else {
    // Leave a real selectable entry point for each group when there is room.
    const represented = new Set([...selectedNodes.values()].map(groupKey));
    for (const node of available) {
      if (selectedNodes.size >= limit.nodes) break;
      const key = groupKey(node);
      if (represented.has(key)) continue;
      keep(node);
      represented.add(key);
    }
  }

  const groupSums = new Map<string, { position: [number, number, number]; count: number }>();
  for (const node of available) {
    if (selectedNodes.has(node.id)) continue;
    const key = groupKey(node);
    const sum = groupSums.get(key) ?? { position: [0, 0, 0], count: 0 };
    const [x, y, z] = positions[node.id]!;
    sum.position[0] += x;
    sum.position[1] += y;
    sum.position[2] += z;
    sum.count += 1;
    groupSums.set(key, sum);
  }
  const groupPositions = [...groupSums]
    .sort(([left, a], [right, b]) => b.count - a.count || left.localeCompare(right))
    .slice(0, limit.groups)
    .map(([id, { position: [x, y, z], count }]): [string, NexusVec3] => [id, [x / count, y / count, z / count]]);
  const groupIndex = new Map(groupPositions.map(([id], index) => [id, index]));

  const exact: NexusEdge[] = [];
  const counts = new Map<number, number>();
  const record = (edge: NexusEdge) => {
    if (exact.length < limit.edges && selectedNodes.has(edge.source) && selectedNodes.has(edge.target)) {
      exact.push(edge);
      return;
    }
    const from = byId.get(edge.source);
    const to = byId.get(edge.target);
    if (!from || !to) return;
    const a = groupIndex.get(groupKey(from));
    const b = groupIndex.get(groupKey(to));
    if (a === undefined || b === undefined || a === b) return;
    const key = Math.min(a, b) * limit.groups + Math.max(a, b);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  };
  const touchesSelection = (edge: NexusEdge) => edge.source === selectedId || edge.target === selectedId;
  const touchesExpanded = (edge: NexusEdge) => expandedCluster != null
    && (byId.get(edge.source)?.clusterId === expandedCluster || byId.get(edge.target)?.clusterId === expandedCluster);
  if (selectedId !== null) for (const edge of edges) if (touchesSelection(edge)) record(edge);
  if (expandedCluster != null) for (const edge of edges) if (!touchesSelection(edge) && touchesExpanded(edge)) record(edge);
  for (const edge of edges) if (!touchesSelection(edge) && !touchesExpanded(edge)) record(edge);
  const bundles = [...counts]
    .sort(([left, a], [right, b]) => b - a || left - right)
    .slice(0, limit.bundles)
    .map(([key]): readonly [NexusVec3, NexusVec3] => [
      groupPositions[Math.floor(key / limit.groups)]![1],
      groupPositions[key % limit.groups]![1],
    ]);
  return { overview: true, nodes: [...selectedNodes.values()], edges: exact, groups: groupPositions.map(([, position]) => position), bundles };
}
