import type { NexusLayout, NexusScene, NexusVec3 } from "./types.ts";
import { nexusNodeId } from "./selection.ts";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TWO_PI = Math.PI * 2;
const MAX_COORDINATE = 128;
export const DENSE_PROJECT_THRESHOLD = 16;
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

export function nexusPortfolioRadius(projectCount: number): number {
  return Math.min(115, 10 + 6.5 * Math.sqrt(projectCount));
}

function requireUuid(value: string): void {
  if (!UUID_PATTERN.test(value)) {
    throw new TypeError("Nexus layout received a non-canonical entity UUID.");
  }
}

/** A fixed 32-bit hash keeps positions independent from array order, time, and runtime RNG. */
function hash32(value: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

function unitHash(value: string): number {
  return hash32(value) / 0x1_0000_0000;
}

/** Shape of the spiral disc. The renderer draws its decorative dust from the same numbers. */
export const NEXUS_GALAXY = {
  arms: 3,
  innerRadius: 15,
  outerRadius: 50,
  /** Radians an arm winds between its inner and outer end. */
  twist: 2.5,
  halfThickness: 2.4,
} as const;

/** Radii, in the system's own orbital plane, of the planet band and the finding belt. */
export const NEXUS_SYSTEM = {
  planetInner: 3.2,
  planetOuter: 8.4,
  beltInner: 9.6,
  beltOuter: 11.4,
} as const;

/** Point on one spiral arm at t in [0, 1], in the disc plane. */
export function nexusGalaxyArmPoint(arm: number, t: number): readonly [number, number] {
  const angle = (arm / NEXUS_GALAXY.arms) * TWO_PI + t * NEXUS_GALAXY.twist;
  const radius = NEXUS_GALAXY.innerRadius + t * (NEXUS_GALAXY.outerRadius - NEXUS_GALAXY.innerRadius);
  return [Math.cos(angle) * radius, Math.sin(angle) * radius];
}

/**
 * Project clusters sit along the arms of a spiral disc around the organisation
 * core. Every coordinate derives only from tenant, entity and cluster identity,
 * so adding, removing or reordering records never moves another entity.
 */
function clusterCenter(organisationId: string, clusterId: string, galactic: boolean): NexusVec3 {
  const seed = `${organisationId}\u0000cluster\u0000${clusterId}`;
  if (!galactic) {
    // Focused scenes have no galactic core, so their few clusters sit on one close ring.
    const ringAngle = unitHash(`${seed}\u0000angle`) * TWO_PI;
    const ringRadius = 7 + unitHash(`${seed}\u0000radius`) * 4;
    return [
      Math.cos(ringAngle) * ringRadius,
      (unitHash(`${seed}\u0000lift`) - 0.5) * 3,
      Math.sin(ringAngle) * ringRadius,
    ];
  }
  const arm = Math.min(NEXUS_GALAXY.arms - 1, Math.floor(unitHash(`${seed}\u0000angle`) * NEXUS_GALAXY.arms));
  const [armX, armZ] = nexusGalaxyArmPoint(arm, unitHash(`${seed}\u0000radius`));
  // A little scatter off the arm's centre line keeps neighbours from stacking.
  const scatter = (unitHash(`${seed}\u0000depth`) - 0.5) * 5;
  const length = Math.hypot(armX, armZ);
  return [
    armX + (armX / length) * scatter,
    (unitHash(`${seed}\u0000lift`) - 0.5) * 2 * NEXUS_GALAXY.halfThickness,
    armZ + (armZ / length) * scatter,
  ];
}

function nodeClusterId(node: NexusScene["nodes"][number]): string | null {
  if (node.kind === "project") return `cluster:project:${node.entityRef.id}`;
  return node.clusterId;
}

/** Each system's orbital plane leans its own way, seeded by tenant and cluster only. */
export function nexusSystemTilt(organisationId: string, clusterId: string | null): readonly [number, number] {
  if (clusterId === null) return [0, 0];
  const seed = `${organisationId}\u0000cluster\u0000${clusterId}`;
  return [(unitHash(`${seed}\u0000tiltx`) - 0.5) * 0.8, (unitHash(`${seed}\u0000tiltz`) - 0.5) * 0.8];
}

/** Lean a point of the flat orbital plane into the system's plane. */
export function nexusTiltOffset(offset: NexusVec3, tilt: readonly [number, number]): NexusVec3 {
  const [x, y, z] = offset;
  const y1 = y * Math.cos(tilt[0]) - z * Math.sin(tilt[0]);
  const z1 = y * Math.sin(tilt[0]) + z * Math.cos(tilt[0]);
  return [x * Math.cos(tilt[1]) - y1 * Math.sin(tilt[1]), x * Math.sin(tilt[1]) + y1 * Math.cos(tilt[1]), z1];
}

/**
 * Repositories travel planetary orbits around their project, findings form a
 * belt outside them, and every other kind keeps a spherical shell.
 */
function orbitOffset(seed: string, kind: NexusScene["nodes"][number]["kind"]): NexusVec3 {
  const angle = unitHash(`${seed}\u0000angle`) * TWO_PI;
  if (kind === "repository") {
    const radius =
      NEXUS_SYSTEM.planetInner + unitHash(`${seed}\u0000radius`) * (NEXUS_SYSTEM.planetOuter - NEXUS_SYSTEM.planetInner);
    // Planets lie exactly in the orbital plane, so each one sits on its own drawn orbit.
    return [Math.cos(angle) * radius, 0, Math.sin(angle) * radius];
  }
  if (kind === "finding") {
    const radius =
      NEXUS_SYSTEM.beltInner + unitHash(`${seed}\u0000radius`) * (NEXUS_SYSTEM.beltOuter - NEXUS_SYSTEM.beltInner);
    const lift = (unitHash(`${seed}\u0000depth`) - 0.5) * 1.3;
    return [Math.cos(angle) * radius, lift, Math.sin(angle) * radius];
  }
  const radius = 6.2 + unitHash(`${seed}\u0000radius`) * 2.6;
  const elevation = Math.asin(unitHash(`${seed}\u0000depth`) * 1.6 - 0.8);
  return [
    Math.cos(angle) * Math.cos(elevation) * radius,
    Math.sin(elevation) * radius,
    Math.sin(angle) * Math.cos(elevation) * radius,
  ];
}

function nodePosition(
  scene: NexusScene, node: NexusScene["nodes"][number], galactic: boolean,
  portfolioCentres: ReadonlyMap<string, NexusVec3>,
): NexusVec3 {
  if (node.kind === "organisation") return [0, 0, 0];

  const clusterId = nodeClusterId(node);
  const centre = clusterId === null
    ? ([0, 0, 0] as const)
    : portfolioCentres.get(clusterId) ?? clusterCenter(scene.scope.organisationId, clusterId, galactic);
  if (node.kind === "project") return boundedVec3(centre[0], centre[1], centre[2]);

  const seed = [
    scene.scope.organisationId,
    node.entityRef.type,
    node.entityRef.id,
    clusterId ?? "root",
  ].join("\u0000");
  const flat = orbitOffset(seed, node.kind);
  const offset =
    node.kind === "repository" || node.kind === "finding"
      ? nexusTiltOffset(flat, nexusSystemTilt(scene.scope.organisationId, clusterId))
      : flat;
  return boundedVec3(centre[0] + offset[0], centre[1] + offset[1], centre[2] + offset[2]);
}

function boundedVec3(x: number, y: number, z: number): NexusVec3 {
  const values = [x, y, z];
  if (values.some((value) => !Number.isFinite(value))) {
    throw new TypeError("Nexus layout produced a non-finite coordinate.");
  }
  if (values.some((value) => Math.abs(value) > MAX_COORDINATE)) {
    throw new TypeError("Nexus layout exceeded its coordinate bounds.");
  }
  return [x, y, z];
}

function validateScene(scene: NexusScene): void {
  requireUuid(scene.scope.organisationId);
  const nodesById = new Map<string, NexusScene["nodes"][number]>();
  const refs = new Set<string>();
  for (const node of scene.nodes) {
    if (
      node.id !== nexusNodeId(node.entityRef) ||
      node.kind !== node.entityRef.type ||
      (node.entityRef.type === "organisation" &&
        node.entityRef.id !== scene.scope.organisationId)
    ) {
      throw new TypeError("Nexus layout received an invalid or foreign node identity.");
    }
    const refKey = `${node.entityRef.type}:${node.entityRef.id}`;
    if (nodesById.has(node.id) || refs.has(refKey)) {
      throw new TypeError("Nexus layout received duplicate node identities.");
    }
    nodesById.set(node.id, node);
    refs.add(refKey);
  }

  const clusterIds = new Set<string>();
  for (const cluster of scene.clusters) {
    if (!cluster.id || clusterIds.has(cluster.id)) {
      throw new TypeError("Nexus layout received an invalid or duplicate cluster.");
    }
    if (
      cluster.kind === "project" &&
      (cluster.entityRef?.type !== "project" || !UUID_PATTERN.test(cluster.entityRef.id))
    ) {
      throw new TypeError("Nexus project clusters require a canonical project reference.");
    }
    if (cluster.kind === "aggregate" && cluster.entityRef !== null) {
      throw new TypeError("Nexus structural clusters cannot select a security entity.");
    }
    clusterIds.add(cluster.id);
  }
  for (const node of scene.nodes) {
    const declaredClusterId = node.clusterId;
    const positionClusterId = nodeClusterId(node);
    if (
      (declaredClusterId !== null && !clusterIds.has(declaredClusterId)) ||
      (positionClusterId !== null && !clusterIds.has(positionClusterId))
    ) {
      throw new TypeError("Nexus layout received a node with a missing cluster.");
    }
  }

  const edgeIds = new Set<string>();
  for (const edge of scene.edges) {
    if (
      !edge.id ||
      edgeIds.has(edge.id) ||
      edge.source === edge.target ||
      !nodesById.has(edge.source) ||
      !nodesById.has(edge.target)
    ) {
      throw new TypeError("Nexus layout received an invalid graph edge.");
    }
    edgeIds.add(edge.id);
  }
}

/** Keep small systems on the spiral and give larger estates the whole disc. */
export function layoutSecurityUniverse(scene: NexusScene): NexusLayout {
  validateScene(scene);
  const positions: Record<string, NexusVec3> = {};
  // Only the estate view, with the organisation at its core, is laid out as a galaxy.
  const galactic = scene.nodes.some((node) => node.kind === "organisation");
  const portfolioCentres = new Map<string, NexusVec3>();
  if (galactic && scene.sceneType === "security_universe") {
    const projectClusters = scene.clusters.filter((cluster) => cluster.kind === "project")
      .map((cluster) => cluster.id).sort();
    if (projectClusters.length >= DENSE_PROJECT_THRESHOLD) {
      const rotation = unitHash(scene.scope.organisationId) * TWO_PI;
      const spacing = (nexusPortfolioRadius(projectClusters.length) - 10) / Math.sqrt(projectClusters.length);
      projectClusters.forEach((id, index) => {
        const angle = rotation + index * GOLDEN_ANGLE;
        const radius = 10 + spacing * Math.sqrt(index + 1);
        portfolioCentres.set(id, [Math.cos(angle) * radius, (unitHash(id) - 0.5) * 4, Math.sin(angle) * radius]);
      });
    }
  }
  for (const node of scene.nodes) {
    positions[node.id] = nodePosition(scene, node, galactic, portfolioCentres);
  }
  return { sceneId: scene.sceneId, positions };
}
