"use client";

import {
  Component,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ErrorInfo,
  type ReactNode,
} from "react";
import { Canvas, addAfterEffect, useFrame, useThree, type ThreeEvent } from "@react-three/fiber";
import {
  AdditiveBlending,
  CanvasTexture,
  Color,
  DoubleSide,
  InstancedMesh,
  MeshStandardMaterial,
  NormalBlending,
  Object3D,
  PerspectiveCamera,
  PointsMaterial,
  Raycaster,
  ShaderMaterial,
  Vector2,
  Vector3,
} from "three";
import type { Camera, WebGLRenderer } from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

import type {
  NexusEdge,
  NexusLayout,
  NexusNode,
  NexusRenderMetrics,
  NexusRiskBand,
  NexusScene,
  NexusVec3,
} from "@repocheck/nexus/types";
import {
  fitNexusOverview,
  getNexusQualityProfile,
  NexusQualityController,
  type NexusQualityTier,
} from "./quality";
import {
  getNearbyRenderGroup,
  getRenderGroupAnchors,
  selectRenderDetail,
  type RenderDetail,
  type RenderGroupAnchor,
} from "./render-detail";
import {
  ARC_SEGMENTS,
  Backdrop,
  Bloom,
  FlowParticles,
  SelectionRipple,
  arcControl,
  arcPoint,
  type FlowParticleArc,
} from "./effects";
import { DENSE_PROJECT_THRESHOLD, NEXUS_GALAXY, NEXUS_SYSTEM, nexusPortfolioRadius, nexusSystemTilt, nexusTiltOffset } from "@repocheck/nexus/layout";
import {
  Atmospheres,
  GalaxyDisc,
  PlanetRings,
  StarCorona,
  StarField,
  createAsteroidGeometry,
  createCelestialMaterial,
  planetTraits,
  type LitBody,
  type PlanetTraits,
} from "./celestial";

export interface NexusCanvasProps {
  readonly scene: NexusScene;
  readonly layout: NexusLayout;
  readonly selectedId: string | null;
  readonly onSelect: (nodeId: string) => void;
  readonly reducedMotion: boolean;
  readonly hidden: boolean;
  readonly onFailure: () => void;
  readonly onMetrics?: (metrics: NexusRenderMetrics) => void;
  readonly onRendererCreated?: (renderer: WebGLRenderer) => void;
  /** Entity kinds drawn in the spatial view; the structured list always keeps every entity. */
  readonly visibleKinds?: ReadonlySet<NexusNode["kind"]>;
  readonly foldedProjects?: ReadonlySet<string>;
  /** Ambient breathing and edge flow. Reduced motion and the reduced quality tier always disable it. */
  readonly ambient?: boolean;
  /** False for decorative previews: no focus stop, no orbit controls, no pointer picking. */
  readonly interactive?: boolean;
}

interface Palette {
  readonly risk: Readonly<Record<NexusRiskBand, string>>;
  readonly kinds: Readonly<Record<NexusNode["kind"], string>>;
  readonly unknown: string;
  readonly edge: string;
  readonly focus: string;
  readonly canvas: string;
}

const FALLBACK_PALETTE: Palette = {
  risk: {
    low: "#62d3a6",
    moderate: "#e5bd70",
    high: "#f5a36a",
    severe: "#ef817f",
    immediate: "#ff6f79",
  },
  kinds: {
    organisation: "#71c9d6",
    project: "#aa98ef",
    repository: "#8bb7e9",
    finding: "#91a1ae",
    collector: "#71c9d6", runtime_host: "#71c9d6", runtime_image: "#8bb7e9", runtime_workload: "#aa98ef",
    artifact: "#8bb7e9", component: "#8bb7e9", sbom: "#aa98ef",
    remediation: "#71c9d6", scan: "#8bb7e9", lesson_version: "#aa98ef", lesson_candidate: "#91a1ae", agent_task: "#71c9d6",
  },
  unknown: "#91a1ae",
  edge: "#405261",
  focus: "#71c9d6",
  canvas: "#0c1117",
};

const CSS_TOKEN_NAMES = {
  risk: {
    low: "--vw-risk-low",
    moderate: "--vw-risk-moderate",
    high: "--vw-risk-high",
    severe: "--vw-risk-severe",
    immediate: "--vw-risk-immediate",
  },
  kinds: {
    organisation: "--vw-flow-telemetry",
    project: "--vw-flow-intelligence",
    repository: "--vw-flow-evidence",
    finding: "--vw-text-muted",
    collector: "--vw-flow-telemetry", runtime_host: "--vw-flow-telemetry", runtime_image: "--vw-flow-evidence", runtime_workload: "--vw-flow-intelligence",
    artifact: "--vw-flow-evidence", component: "--vw-flow-evidence", sbom: "--vw-flow-intelligence",
    remediation: "--vw-flow-telemetry", scan: "--vw-flow-evidence", lesson_version: "--vw-flow-intelligence", lesson_candidate: "--vw-text-muted", agent_task: "--vw-flow-telemetry",
  },
  unknown: "--vw-text-muted",
  edge: "--vw-border-strong",
  focus: "--vw-flow-telemetry",
  canvas: "--vw-bg-canvas",
} as const;

/**
 * Tokens are read from the canvas element, so a space scope (dark tokens on
 * the Nexus stage in every theme) reaches the scene as well.
 */
function readSemanticPalette(element: Element | null): Palette {
  if (typeof document === "undefined") return FALLBACK_PALETTE;

  const styles = getComputedStyle(element ?? document.documentElement);
  const read = (token: string, fallback: string) => styles.getPropertyValue(token).trim() || fallback;

  return {
    risk: {
      low: read(CSS_TOKEN_NAMES.risk.low, FALLBACK_PALETTE.risk.low),
      moderate: read(CSS_TOKEN_NAMES.risk.moderate, FALLBACK_PALETTE.risk.moderate),
      high: read(CSS_TOKEN_NAMES.risk.high, FALLBACK_PALETTE.risk.high),
      severe: read(CSS_TOKEN_NAMES.risk.severe, FALLBACK_PALETTE.risk.severe),
      immediate: read(CSS_TOKEN_NAMES.risk.immediate, FALLBACK_PALETTE.risk.immediate),
    },
    kinds: {
      organisation: read(CSS_TOKEN_NAMES.kinds.organisation, FALLBACK_PALETTE.kinds.organisation),
      project: read(CSS_TOKEN_NAMES.kinds.project, FALLBACK_PALETTE.kinds.project),
      repository: read(CSS_TOKEN_NAMES.kinds.repository, FALLBACK_PALETTE.kinds.repository),
      finding: read(CSS_TOKEN_NAMES.kinds.finding, FALLBACK_PALETTE.kinds.finding),
      collector: read(CSS_TOKEN_NAMES.kinds.collector, FALLBACK_PALETTE.kinds.collector),
      runtime_host: read(CSS_TOKEN_NAMES.kinds.runtime_host, FALLBACK_PALETTE.kinds.runtime_host),
      runtime_image: read(CSS_TOKEN_NAMES.kinds.runtime_image, FALLBACK_PALETTE.kinds.runtime_image),
      runtime_workload: read(CSS_TOKEN_NAMES.kinds.runtime_workload, FALLBACK_PALETTE.kinds.runtime_workload),
      artifact: read(CSS_TOKEN_NAMES.kinds.artifact, FALLBACK_PALETTE.kinds.artifact),
      component: read(CSS_TOKEN_NAMES.kinds.component, FALLBACK_PALETTE.kinds.component),
      sbom: read(CSS_TOKEN_NAMES.kinds.sbom, FALLBACK_PALETTE.kinds.sbom),
      remediation: read(CSS_TOKEN_NAMES.kinds.remediation, FALLBACK_PALETTE.kinds.remediation),
      scan: read(CSS_TOKEN_NAMES.kinds.scan, FALLBACK_PALETTE.kinds.scan),
      lesson_version: read(CSS_TOKEN_NAMES.kinds.lesson_version, FALLBACK_PALETTE.kinds.lesson_version),
      lesson_candidate: read(CSS_TOKEN_NAMES.kinds.lesson_candidate, FALLBACK_PALETTE.kinds.lesson_candidate),
      agent_task: read(CSS_TOKEN_NAMES.kinds.agent_task, FALLBACK_PALETTE.kinds.agent_task),
    },
    unknown: read(CSS_TOKEN_NAMES.unknown, FALLBACK_PALETTE.unknown),
    edge: read(CSS_TOKEN_NAMES.edge, FALLBACK_PALETTE.edge),
    focus: read(CSS_TOKEN_NAMES.focus, FALLBACK_PALETTE.focus),
    canvas: read(CSS_TOKEN_NAMES.canvas, FALLBACK_PALETTE.canvas),
  };
}

function samePalette(left: Palette, right: Palette): boolean {
  return (
    left.unknown === right.unknown &&
    left.edge === right.edge &&
    left.focus === right.focus &&
    left.canvas === right.canvas &&
    left.risk.low === right.risk.low &&
    left.risk.moderate === right.risk.moderate &&
    left.risk.high === right.risk.high &&
    left.risk.severe === right.risk.severe &&
    left.risk.immediate === right.risk.immediate &&
    left.kinds.organisation === right.kinds.organisation &&
    left.kinds.project === right.kinds.project &&
    left.kinds.repository === right.kinds.repository &&
    left.kinds.finding === right.kinds.finding
  );
}

function useSemanticPalette(elementRef: { readonly current: Element | null }): Palette {
  const [palette, setPalette] = useState(FALLBACK_PALETTE);

  useEffect(() => {
    const update = () => {
      const next = readSemanticPalette(elementRef.current);
      setPalette((current) => (samePalette(current, next) ? current : next));
    };

    update();
    const observer = new MutationObserver(update);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => observer.disconnect();
  }, [elementRef]);

  return palette;
}

function nodeColor(node: NexusNode, palette: Palette): string {
  if (node.riskBand !== null) return palette.risk[node.riskBand];
  return node.kind === "finding" ? palette.unknown : palette.kinds[node.kind];
}

function isFinitePosition(position: NexusVec3 | undefined): position is NexusVec3 {
  return (
    position !== undefined &&
    Number.isFinite(position[0]) &&
    Number.isFinite(position[1]) &&
    Number.isFinite(position[2])
  );
}

function nodeRadius(kind: NexusNode["kind"]): number {
  switch (kind) {
    case "organisation":
      return 1.7;
    case "project":
      return 1.6;
    case "repository":
      return 0.3;
    case "finding":
      return 0.2;
    case "collector": case "runtime_host": return 1.0;
    case "runtime_image": return 0.65;
    case "runtime_workload": return 0.42;
    case "artifact": case "component": case "sbom": return 0.65;
    case "remediation": case "scan": case "lesson_version": case "lesson_candidate": case "agent_task": return 0.65;
  }
}

const HIGH_ATTENTION_BANDS: ReadonlySet<NexusRiskBand> = new Set(["severe", "immediate"]);
const FLOW_BANDS: ReadonlySet<NexusRiskBand> = new Set(["high", "severe", "immediate"]);

function isDarkCanvas(palette: Palette): boolean {
  const color = new Color(palette.canvas);
  return color.r * 0.2126 + color.g * 0.7152 + color.b * 0.0722 < 0.35;
}

/** Entities within two relationship hops of the selection stay lit; the rest recede. */
function relatedNodeIds(edges: readonly NexusEdge[], selectedId: string | null): ReadonlySet<string> | null {
  if (selectedId === null) return null;
  const neighbours = new Map<string, string[]>();
  for (const edge of edges) {
    (neighbours.get(edge.source) ?? neighbours.set(edge.source, []).get(edge.source)!).push(edge.target);
    (neighbours.get(edge.target) ?? neighbours.set(edge.target, []).get(edge.target)!).push(edge.source);
  }
  const related = new Set([selectedId]);
  let frontier = [selectedId];
  for (let depth = 0; depth < 2; depth += 1) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const neighbour of neighbours.get(id) ?? []) {
        if (!related.has(neighbour)) {
          related.add(neighbour);
          next.push(neighbour);
        }
      }
    }
    frontier = next;
  }
  return related;
}

function createGlowTexture(): CanvasTexture | null {
  if (typeof document === "undefined") return null;
  const canvas = document.createElement("canvas");
  canvas.width = 64;
  canvas.height = 64;
  const context = canvas.getContext("2d");
  if (!context) return null;
  const gradient = context.createRadialGradient(32, 32, 0, 32, 32, 32);
  gradient.addColorStop(0, "rgba(255,255,255,0.95)");
  gradient.addColorStop(0.22, "rgba(255,255,255,0.45)");
  gradient.addColorStop(0.55, "rgba(255,255,255,0.1)");
  gradient.addColorStop(1, "rgba(255,255,255,0)");
  context.fillStyle = gradient;
  context.fillRect(0, 0, 64, 64);
  return new CanvasTexture(canvas);
}

function updatePickTarget(
  canvas: HTMLCanvasElement,
  sceneObject: Object3D,
  camera: Parameters<Raycaster["setFromCamera"]>[1],
  nodes: readonly NexusNode[],
  positions: NexusLayout["positions"],
  raycaster: Raycaster,
  projected: Vector3,
  pointer: Vector2,
): void {
  const container = canvas.closest<HTMLElement>("[data-nexus-canvas]");
  if (!container) return;

  const clear = () => {
    delete container.dataset.nexusPickId;
    delete container.dataset.nexusPickX;
    delete container.dataset.nexusPickY;
  };
  const rect = canvas.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) {
    clear();
    return;
  }

  const selectableMeshes: InstancedMesh[] = [];
  sceneObject.traverse((object) => {
    if (object instanceof InstancedMesh) selectableMeshes.push(object);
  });

  for (const node of nodes) {
    const position = positions[node.id];
    if (!isFinitePosition(position)) continue;

    projected.set(position[0], position[1], position[2]).project(camera);
    if (
      projected.z < -1 || projected.z > 1 ||
      projected.x < -0.94 || projected.x > 0.94 ||
      projected.y < -0.94 || projected.y > 0.94
    ) {
      continue;
    }

    pointer.set(projected.x, projected.y);
    raycaster.setFromCamera(pointer, camera);
    const hit = raycaster.intersectObjects(selectableMeshes, false).find(
      (intersection) => intersection.instanceId !== undefined,
    );
    if (!hit || !(hit.object instanceof InstancedMesh) || hit.instanceId === undefined) continue;

    const hitIds = hit.object.userData.nexusNodeIds as readonly string[] | undefined;
    const hitId = hitIds?.[hit.instanceId];
    if (!hitId) continue;

    // Only advertise a point a real click reaches: HUD panels and labels sit
    // over the full-stage canvas, so a node beneath them is not pickable there.
    const x = ((projected.x + 1) / 2) * rect.width;
    const y = ((1 - projected.y) / 2) * rect.height;
    if (canvas.ownerDocument.elementFromPoint(rect.left + x, rect.top + y) !== canvas) continue;

    container.dataset.nexusPickId = hitId;
    container.dataset.nexusPickX = String(x);
    container.dataset.nexusPickY = String(y);
    return;
  }

  clear();
}

function updateCameraEvidence(
  canvas: HTMLCanvasElement,
  camera: Camera,
  controls: OrbitControls | null,
  selectedId: string | null,
  positions: NexusLayout["positions"],
): void {
  const container = canvas.closest<HTMLElement>("[data-nexus-canvas]");
  if (!container || !controls) return;

  container.dataset.nexusCameraPosition = JSON.stringify(camera.position.toArray());
  container.dataset.nexusCameraTarget = JSON.stringify(controls.target.toArray());

  const selectedPosition = selectedId === null ? undefined : positions[selectedId];
  if (
    selectedId !== null &&
    isFinitePosition(selectedPosition) &&
    Math.hypot(
      controls.target.x - selectedPosition[0],
      controls.target.y - selectedPosition[1],
      controls.target.z - selectedPosition[2],
    ) < 0.02
  ) {
    container.dataset.nexusFocusId = selectedId;
  } else {
    delete container.dataset.nexusFocusId;
  }
}

interface NodeInstancesProps {
  readonly kind: NexusNode["kind"];
  readonly nodes: readonly NexusNode[];
  readonly layout: NexusLayout;
  readonly selectedId: string | null;
  readonly related: ReadonlySet<string> | null;
  readonly palette: Palette;
  readonly qualityTier: NexusQualityTier;
  readonly onSelect: (nodeId: string) => void;
  /** Materialise outward from the core on first load. Disabled under reduced motion. */
  readonly intro: boolean;
  readonly animate: boolean;
  /** Position of the sun each planet orbits; planets without a system fall back to the core. */
  readonly planetById: ReadonlyMap<string, PlanetInfo>;
}

/** What the renderer derives for one planet: its sun, its class and size, and its orbit. */
interface PlanetInfo {
  readonly sun: NexusVec3;
  readonly traits: PlanetTraits;
  readonly orbit: { readonly system: StarSystem; readonly radius: number } | null;
}

function NodeInstances({
  kind,
  nodes,
  layout,
  selectedId,
  related,
  palette,
  qualityTier,
  onSelect,
  intro,
  animate,
  planetById,
}: NodeInstancesProps) {
  const planetData = useMemo(() => {
    const suns = new Float32Array(nodes.length * 3);
    const classes = new Float32Array(nodes.length);
    nodes.forEach((node, index) => {
      const planet = planetById.get(node.id);
      suns.set(planet?.sun ?? SUN_POSITION, index * 3);
      classes[index] = planet?.traits.planetClass ?? 1;
    });
    return { suns, classes };
  }, [nodes, planetById]);
  // Planets vary in size by class; every other kind keeps its semantic scale.
  const bodyScale = useCallback((nodeId: string) => planetById.get(nodeId)?.traits.scale ?? 1, [planetById]);
  const meshRef = useRef<InstancedMesh>(null);
  const introRef = useRef<{ start: number | null; done: boolean }>({ start: null, done: !intro });
  const scratch = useMemo(() => new Object3D(), []);
  const instanceColor = useMemo(() => new Color(), []);
  const recede = useMemo(() => new Color(), []);
  const material = useMemo(() => createCelestialMaterial(kind), [kind]);
  const asteroid = useMemo(() => (kind === "finding" ? createAsteroidGeometry(nodeRadius("finding")) : null), [kind]);
  useEffect(() => () => asteroid?.dispose(), [asteroid]);
  const nodeIds = useMemo(() => nodes.map((node) => node.id), [nodes]);
  const detail = qualityTier === "high" ? 1 : 0;

  useEffect(() => () => material.dispose(), [material]);

  useLayoutEffect(() => {
    const mesh = meshRef.current;
    if (!mesh) return;
    recede.set(palette.canvas);

    nodes.forEach((node, index) => {
      const position = layout.positions[node.id];
      if (!isFinitePosition(position)) return;

      const selected = node.id === selectedId;
      scratch.position.set(position[0], position[1], position[2]);
      // A stable per-entity rotation keeps faceted silhouettes from reading as a uniform grid.
      const spin = (index * 0.618034) % 1;
      scratch.rotation.set(spin * 0.9, spin * Math.PI * 2, 0);
      scratch.scale.setScalar(
        (selected ? 1.45 : 1) * bodyScale(node.id) * (introRef.current.done ? 1 : 0.0001),
      );
      scratch.updateMatrix();
      mesh.setMatrixAt(index, scratch.matrix);
      instanceColor.set(nodeColor(node, palette));
      if (related !== null && !related.has(node.id)) instanceColor.lerp(recede, 0.72);
      mesh.setColorAt(index, instanceColor);
    });

    mesh.userData.nexusNodeIds = nodeIds;
    mesh.instanceMatrix.needsUpdate = true;
    if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true;
    mesh.computeBoundingSphere();
  }, [bodyScale, instanceColor, layout.positions, nodeIds, nodes, palette, recede, related, scratch, selectedId]);

  useFrame((state) => {
    const shader = material.userData.vwShader;
    if (shader && animate) shader.uniforms.vwTime!.value = state.clock.elapsedTime;
  });

  useFrame((state) => {
    const progressState = introRef.current;
    const mesh = meshRef.current;
    if (progressState.done || !mesh) return;
    if (progressState.start === null) progressState.start = state.clock.elapsedTime;
    const elapsed = state.clock.elapsedTime - progressState.start;
    let finished = true;
    nodes.forEach((node, index) => {
      const position = layout.positions[node.id];
      if (!isFinitePosition(position)) return;
      const delay = Math.min(Math.hypot(position[0], position[1], position[2]) / 46, 1) * 0.95;
      const progress = Math.min(1, Math.max(0, (elapsed - delay) / 0.7));
      if (progress < 1) finished = false;
      const eased = 1 - Math.pow(1 - progress, 3);
      const spin = (index * 0.618034) % 1;
      scratch.position.set(position[0], position[1], position[2]);
      scratch.rotation.set(spin * 0.9, spin * Math.PI * 2 + (1 - eased) * 1.6, 0);
      scratch.scale.setScalar(
        Math.max(0.0001, eased) * (node.id === selectedId ? 1.45 : 1) * bodyScale(node.id),
      );
      scratch.updateMatrix();
      mesh.setMatrixAt(index, scratch.matrix);
    });
    mesh.instanceMatrix.needsUpdate = true;
    if (finished) {
      progressState.done = true;
      mesh.computeBoundingSphere();
    }
    state.invalidate();
  });

  const handleClick = useCallback(
    (event: ThreeEvent<MouseEvent>) => {
      event.stopPropagation();
      const nodeId = event.instanceId === undefined ? undefined : nodeIds[event.instanceId];
      if (nodeId !== undefined) onSelect(nodeId);
    },
    [nodeIds, onSelect],
  );

  if (nodes.length === 0) return null;

  return (
    <instancedMesh
      ref={meshRef}
      args={[undefined, material, nodes.length]}
      frustumCulled
      onClick={handleClick}
    >
      {kind === "organisation" ? (
        <sphereGeometry args={[nodeRadius(kind), 64, 48]} />
      ) : kind === "project" ? (
        <sphereGeometry args={[nodeRadius(kind), detail ? 56 : 40, detail ? 40 : 28]} />
      ) : kind === "repository" ? (
        <sphereGeometry args={[nodeRadius(kind), detail ? 40 : 32, detail ? 28 : 20]}>
          <instancedBufferAttribute attach="attributes-vwSunAt" args={[planetData.suns, 3]} />
          <instancedBufferAttribute attach="attributes-vwPlanetClass" args={[planetData.classes, 1]} />
        </sphereGeometry>
      ) : kind !== "finding" ? (
        <sphereGeometry args={[nodeRadius(kind), 24, 16]} />
      ) : (
        <primitive object={asteroid!} attach="geometry" />
      )}
    </instancedMesh>
  );
}

interface PreparedEdges {
  readonly positions: Float32Array;
  readonly colors: Float32Array;
  /** One value per vertex: 1 where the edge touches the selection. */
  readonly emphasis: Float32Array;
  readonly edgeCount: number;
}

function prepareEdges(
  edges: readonly NexusEdge[],
  layout: NexusLayout,
  selectedId: string | null,
  palette: Palette,
  related: ReadonlySet<string> | null = null,
): PreparedEdges {
  const positions = new Float32Array(edges.length * 6 * ARC_SEGMENTS);
  const colors = new Float32Array(edges.length * 6 * ARC_SEGMENTS);
  const emphasis = new Float32Array(edges.length * 2 * ARC_SEGMENTS);
  const quietColor = new Color(palette.edge);
  const focusColor = new Color(palette.focus);
  const recededColor = quietColor.clone().lerp(new Color(palette.canvas), 0.65);
  let edgeCount = 0;

  for (const edge of edges) {
    const source = layout.positions[edge.source];
    const target = layout.positions[edge.target];
    if (!isFinitePosition(source) || !isFinitePosition(target)) continue;

    const touchesSelection = edge.source === selectedId || edge.target === selectedId;
    const color = touchesSelection
      ? focusColor
      : related !== null && !(related.has(edge.source) && related.has(edge.target))
        ? recededColor
        : quietColor;
    const control = arcControl(source, target);
    for (let segment = 0; segment < ARC_SEGMENTS; segment += 1) {
      const from = arcPoint(source, control, target, segment / ARC_SEGMENTS);
      const to = arcPoint(source, control, target, (segment + 1) / ARC_SEGMENTS);
      const offset = (edgeCount * ARC_SEGMENTS + segment) * 6;
      positions.set(from, offset);
      positions.set(to, offset + 3);
      colors.set([color.r, color.g, color.b, color.r, color.g, color.b], offset);
      emphasis.fill(touchesSelection ? 1 : 0, offset / 3, offset / 3 + 2);
    }
    edgeCount += 1;
  }

  const usedValues = edgeCount * 6 * ARC_SEGMENTS;
  return {
    positions: positions.subarray(0, usedValues),
    colors: colors.subarray(0, usedValues),
    emphasis: emphasis.subarray(0, usedValues / 3),
    edgeCount,
  };
}

const EDGE_VERTEX_SHADER = `
attribute vec3 edgeColor;
attribute float emphasis;
uniform float floorPresence;
varying vec3 vColor;
varying float vAlpha;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  vColor = edgeColor;
  // Where orbits already show ownership, relationship lines appear only as the
  // camera approaches a system; scenes without suns keep them at every range.
  // Selected paths always stay lit.
  float presence = max(floorPresence, 1.0 - smoothstep(10.0, 44.0, -mv.z));
  vAlpha = mix(presence, max(presence, 0.85), emphasis);
}`;

const EDGE_FRAGMENT_SHADER = `
uniform float opacity;
varying vec3 vColor;
varying float vAlpha;
void main() {
  gl_FragColor = vec4(vColor, opacity * vAlpha);
}`;

function BatchedEdges({
  edges,
  layout,
  selectedId,
  related,
  palette,
  orbital,
}: {
  readonly edges: readonly NexusEdge[];
  readonly layout: NexusLayout;
  readonly selectedId: string | null;
  readonly related: ReadonlySet<string> | null;
  readonly palette: Palette;
  /** True when planetary orbits express ownership, so distant relationship lines can rest. */
  readonly orbital: boolean;
}) {
  const prepared = useMemo(
    () => prepareEdges(edges, layout, selectedId, palette, related),
    [edges, layout, palette, related, selectedId],
  );

  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { opacity: { value: 0.62 }, floorPresence: { value: 0 } },
        vertexShader: EDGE_VERTEX_SHADER,
        fragmentShader: EDGE_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    material.uniforms.floorPresence!.value = orbital ? 0 : 0.5;
  }, [material, orbital]);

  if (prepared.edgeCount === 0) return null;

  return (
    <lineSegments material={material} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute
          attach="attributes-position"
          args={[prepared.positions, 3]}
        />
        <bufferAttribute
          attach="attributes-edgeColor"
          args={[prepared.colors, 3]}
        />
        <bufferAttribute
          attach="attributes-emphasis"
          args={[prepared.emphasis, 1]}
        />
      </bufferGeometry>
    </lineSegments>
  );
}

function GroupOverview({
  groups,
  bundles,
  color,
}: {
  readonly groups: readonly NexusVec3[];
  readonly bundles: readonly (readonly [NexusVec3, NexusVec3])[];
  readonly color: string;
}) {
  const centres = useMemo(() => new Float32Array(groups.flat()), [groups]);
  // A gap at each end distinguishes overview bundles from exact relationship arcs.
  const segments = useMemo(() => {
    const positions = new Float32Array(bundles.length * 6);
    bundles.forEach(([from, to], index) => {
      for (let axis = 0; axis < 3; axis += 1) {
        const delta = to[axis]! - from[axis]!;
        positions[index * 6 + axis] = from[axis]! + delta * 0.12;
        positions[index * 6 + 3 + axis] = to[axis]! - delta * 0.12;
      }
    });
    return positions;
  }, [bundles]);
  if (!groups.length) return null;
  return (
    <>
      <points raycast={() => null}>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" args={[centres, 3]} />
        </bufferGeometry>
        <pointsMaterial color={color} size={5} sizeAttenuation={false} transparent opacity={0.7} depthWrite={false} />
      </points>
      {segments.length > 0 && (
        <lineSegments raycast={() => null}>
          <bufferGeometry>
            <bufferAttribute attach="attributes-position" args={[segments, 3]} />
          </bufferGeometry>
          <lineBasicMaterial color={color} transparent opacity={0.38} depthWrite={false} />
        </lineSegments>
      )}
    </>
  );
}

const FLOW_VERTEX_SHADER = `
attribute float flowProgress;
attribute vec3 flowColor;
varying float vProgress;
varying vec3 vColor;
varying float vPresence;
void main() {
  vProgress = flowProgress;
  vColor = flowColor;
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  vPresence = clamp(20.0 / max(-mv.z, 0.001), 0.2, 1.0);
}`;

const FLOW_FRAGMENT_SHADER = `
uniform float time;
uniform float opacity;
varying float vProgress;
varying vec3 vColor;
varying float vPresence;
void main() {
  // A comet: a long tail rising to a sharp leading edge in the direction of travel.
  float wave = fract(vProgress * 1.4 - time * 0.34);
  float pulse = smoothstep(0.0, 0.62, wave) * (1.0 - smoothstep(0.66, 0.72, wave));
  float trace = 0.02 + 0.07 * vPresence;
  gl_FragColor = vec4(vColor, opacity * (trace + (0.4 + 0.5 * vPresence) * pulse * pulse));
}`;

/**
 * Energy travels only along verified relationships that lead to high, severe or
 * immediate findings, or that touch the current selection. It never creates a relationship.
 */
function flowArcs(
  edges: readonly NexusEdge[],
  nodesById: ReadonlyMap<string, NexusNode>,
  layout: NexusLayout,
  selectedId: string | null,
  palette: Palette,
  limit: number,
): FlowParticleArc[] {
  const arcs: FlowParticleArc[] = [];
  if (limit === 0) return arcs;
  const selectedEdge = (edge: NexusEdge) => edge.source === selectedId || edge.target === selectedId;
  const ordered = selectedId === null ? edges : [...edges.filter(selectedEdge), ...edges.filter((edge) => !selectedEdge(edge))];
  for (const edge of ordered) {
    const touchesSelection = selectedEdge(edge);
    const finding = [nodesById.get(edge.target), nodesById.get(edge.source)].find(
      (node) => node?.kind === "finding",
    );
    const band = finding?.riskBand ?? null;
    if (!touchesSelection && (band === null || !FLOW_BANDS.has(band))) continue;
    const from = layout.positions[edge.source];
    const to = layout.positions[edge.target];
    if (!isFinitePosition(from) || !isFinitePosition(to)) continue;
    // Energy always travels toward the finding, or outward from the selection.
    const towardFinding = finding !== undefined && finding.id === edge.source;
    const source = towardFinding ? to : from;
    const target = towardFinding ? from : to;
    arcs.push({
      source,
      target,
      control: arcControl(source, target),
      color: touchesSelection || band === null ? palette.focus : palette.risk[band],
    });
    if (arcs.length >= limit) break;
  }
  return arcs;
}

function FlowEdges({
  arcs,
  animate,
  dark,
}: {
  readonly arcs: readonly FlowParticleArc[];
  readonly animate: boolean;
  readonly dark: boolean;
}) {
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { time: { value: 0 }, opacity: { value: 0.9 } },
        vertexShader: FLOW_VERTEX_SHADER,
        fragmentShader: FLOW_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    material.blending = dark ? AdditiveBlending : NormalBlending;
    material.uniforms.opacity!.value = dark ? 0.95 : 0.75;
    material.needsUpdate = true;
  }, [dark, material]);

  const prepared = useMemo(() => {
    const positions = new Float32Array(arcs.length * ARC_SEGMENTS * 6);
    const progress = new Float32Array(arcs.length * ARC_SEGMENTS * 2);
    const colors = new Float32Array(arcs.length * ARC_SEGMENTS * 6);
    const color = new Color();
    arcs.forEach((arc, arcIndex) => {
      color.set(arc.color);
      for (let segment = 0; segment < ARC_SEGMENTS; segment += 1) {
        const index = arcIndex * ARC_SEGMENTS + segment;
        const t0 = segment / ARC_SEGMENTS;
        const t1 = (segment + 1) / ARC_SEGMENTS;
        positions.set(arcPoint(arc.source, arc.control, arc.target, t0), index * 6);
        positions.set(arcPoint(arc.source, arc.control, arc.target, t1), index * 6 + 3);
        progress[index * 2] = t0;
        progress[index * 2 + 1] = t1;
        colors.set([color.r, color.g, color.b, color.r, color.g, color.b], index * 6);
      }
    });
    return { positions, progress, colors, count: arcs.length };
  }, [arcs]);

  useFrame((state) => {
    if (animate) material.uniforms.time!.value = state.clock.elapsedTime;
  });

  if (prepared.count === 0) return null;
  return (
    <lineSegments material={material} frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[prepared.positions, 3]} />
        <bufferAttribute attach="attributes-flowProgress" args={[prepared.progress, 1]} />
        <bufferAttribute attach="attributes-flowColor" args={[prepared.colors, 3]} />
      </bufferGeometry>
    </lineSegments>
  );
}

interface StarSystem {
  readonly centre: NexusVec3;
  readonly tilt: readonly [number, number];
}

function ringSegments(system: StarSystem, radius: number, segments: number, out: number[]): void {
  for (let index = 0; index < segments; index += 1) {
    for (const step of [index, index + 1]) {
      const angle = (step / segments) * Math.PI * 2;
      const offset = nexusTiltOffset([Math.cos(angle) * radius, 0, Math.sin(angle) * radius], system.tilt);
      out.push(system.centre[0] + offset[0], system.centre[1] + offset[1], system.centre[2] + offset[2]);
    }
  }
}

const ORBIT_VERTEX_SHADER = `
varying float vAlpha;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  // Orbits resolve as the camera nears a system and stay a hint from across the galaxy.
  vAlpha = clamp(26.0 / max(-mv.z, 0.001), 0.16, 1.0);
}`;

const ORBIT_FRAGMENT_SHADER = `
uniform vec3 color;
uniform float opacity;
varying float vAlpha;
void main() {
  gl_FragColor = vec4(color, opacity * vAlpha);
}`;

/**
 * One orbit per planet, in its system's own plane: ownership reads from which
 * sun a planet circles, without a relationship line.
 */
function OrbitRings({
  orbits,
  palette,
}: {
  readonly orbits: readonly { readonly system: StarSystem; readonly radius: number }[];
  readonly palette: Palette;
}) {
  const positions = useMemo(() => {
    const values: number[] = [];
    for (const orbit of orbits) ringSegments(orbit.system, orbit.radius, 72, values);
    return new Float32Array(values);
  }, [orbits]);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { color: { value: new Color() }, opacity: { value: 0.22 } },
        vertexShader: ORBIT_VERTEX_SHADER,
        fragmentShader: ORBIT_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    (material.uniforms.color!.value as Color).set(palette.edge).lerp(new Color(palette.focus), 0.25);
  }, [material, palette.edge, palette.focus]);

  if (positions.length === 0) return null;
  return (
    <lineSegments key={positions.length} material={material} frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[positions, 3]} />
      </bufferGeometry>
    </lineSegments>
  );
}

const BEACON_VERTEX_SHADER = `
attribute vec3 beaconColor;
varying vec3 vColor;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  // Never smaller than a clear dot, never larger than a marker.
  gl_PointSize = clamp(170.0 / max(-mv.z, 0.001), 5.5, 15.0);
  vColor = beaconColor;
}`;

const BEACON_FRAGMENT_SHADER = `
uniform float opacity;
varying vec3 vColor;
void main() {
  float d = length(gl_PointCoord - 0.5);
  float core = smoothstep(0.22, 0.08, d);
  float halo = smoothstep(0.5, 0.0, d);
  gl_FragColor = vec4(mix(vColor, vec3(1.0), core * 0.45), (core + halo * halo * 0.55) * opacity);
}`;

/**
 * Findings are small rocks at true scale, so each also carries a risk-coloured
 * point that stays readable from across the galaxy.
 */
function FindingBeacons({ points, dark }: { readonly points: readonly GlowPoint[]; readonly dark: boolean }) {
  const prepared = useMemo(() => {
    const positions = new Float32Array(points.length * 3);
    const colors = new Float32Array(points.length * 3);
    const color = new Color();
    points.forEach((point, index) => {
      positions.set(point.position, index * 3);
      color.set(point.color);
      colors.set([color.r, color.g, color.b], index * 3);
    });
    return { positions, colors };
  }, [points]);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { opacity: { value: 0.9 } },
        vertexShader: BEACON_VERTEX_SHADER,
        fragmentShader: BEACON_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    material.blending = dark ? AdditiveBlending : NormalBlending;
    material.needsUpdate = true;
  }, [dark, material]);

  if (points.length === 0) return null;
  return (
    <points key={points.length} material={material} frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[prepared.positions, 3]} />
        <bufferAttribute attach="attributes-beaconColor" args={[prepared.colors, 3]} />
      </bufferGeometry>
    </points>
  );
}

const PICK_PROXY_RADIUS = 0.55;

/** Invisible, larger click targets so a small body is as easy to select as a large one. */
function PickProxies({
  nodes,
  layout,
  onSelect,
}: {
  readonly nodes: readonly NexusNode[];
  readonly layout: NexusLayout;
  readonly onSelect: (nodeId: string) => void;
}) {
  const meshRef = useRef<InstancedMesh>(null);
  const scratch = useMemo(() => new Object3D(), []);
  const nodeIds = useMemo(() => nodes.map((node) => node.id), [nodes]);
  useLayoutEffect(() => {
    const mesh = meshRef.current;
    if (!mesh) return;
    nodes.forEach((node, index) => {
      const position = layout.positions[node.id];
      if (!isFinitePosition(position)) return;
      scratch.position.set(position[0], position[1], position[2]);
      scratch.updateMatrix();
      mesh.setMatrixAt(index, scratch.matrix);
    });
    mesh.userData.nexusNodeIds = nodeIds;
    mesh.instanceMatrix.needsUpdate = true;
    mesh.computeBoundingSphere();
  }, [layout.positions, nodeIds, nodes, scratch]);
  const handleClick = useCallback(
    (event: ThreeEvent<MouseEvent>) => {
      event.stopPropagation();
      const nodeId = event.instanceId === undefined ? undefined : nodeIds[event.instanceId];
      if (nodeId !== undefined) onSelect(nodeId);
    },
    [nodeIds, onSelect],
  );

  if (nodes.length === 0) return null;
  return (
    <instancedMesh key={nodes.length} ref={meshRef} args={[undefined, undefined, nodes.length]} onClick={handleClick}>
      <sphereGeometry args={[PICK_PROXY_RADIUS, 10, 8]} />
      <meshBasicMaterial colorWrite={false} depthWrite={false} />
    </instancedMesh>
  );
}

interface GlowPoint {
  readonly position: NexusVec3;
  readonly color: string;
}

interface GlowLayerProps {
  readonly points: readonly GlowPoint[];
  readonly size: number;
  readonly texture: CanvasTexture | null;
  readonly dark: boolean;
  readonly breathe: boolean;
  readonly phase?: number;
  readonly opacity?: number;
}

/**
 * Size-attenuated sprites grow without bound as the camera approaches; capping
 * their screen size keeps a close inspection from dissolving into glare.
 */
function capGlowSize(shader: { vertexShader: string }): void {
  shader.vertexShader = shader.vertexShader.replace(
    "#include <logdepthbuf_vertex>",
    "gl_PointSize = min(gl_PointSize, 84.0);\n#include <logdepthbuf_vertex>",
  );
}

const glowProgramKey = () => "vw-glow-capped-v1";

/** Glow is reserved for selection and severe or immediate anomalies; the core has its own corona. */
function GlowLayer({ points, size, texture, dark, breathe, phase = 0, opacity }: GlowLayerProps) {
  const materialRef = useRef<PointsMaterial>(null);
  const prepared = useMemo(() => {
    const positions = new Float32Array(points.length * 3);
    const colors = new Float32Array(points.length * 3);
    const color = new Color();
    points.forEach((point, index) => {
      positions.set(point.position, index * 3);
      color.set(point.color);
      colors.set([color.r, color.g, color.b], index * 3);
    });
    return { positions, colors };
  }, [points]);
  const baseOpacity = opacity ?? (dark ? 0.82 : 0.42);

  useFrame((state) => {
    const material = materialRef.current;
    if (!material) return;
    if (!breathe) {
      material.size = size;
      material.opacity = baseOpacity;
      return;
    }
    const wave = Math.sin((state.clock.elapsedTime / 3.4) * Math.PI * 2 + phase);
    material.size = size * (1 + wave * 0.16);
    material.opacity = baseOpacity + wave * 0.12;
  });

  if (points.length === 0 || texture === null) return null;
  return (
    <points frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[prepared.positions, 3]} />
        <bufferAttribute attach="attributes-color" args={[prepared.colors, 3]} />
      </bufferGeometry>
      <pointsMaterial
        ref={materialRef}
        map={texture}
        size={size}
        sizeAttenuation
        vertexColors
        transparent
        opacity={baseOpacity}
        depthWrite={false}
        blending={dark ? AdditiveBlending : NormalBlending}
        onBeforeCompile={capGlowSize}
        customProgramCacheKey={glowProgramKey}
      />
    </points>
  );
}

function SelectionHalo({
  kind,
  position,
  palette,
}: {
  readonly kind: NexusNode["kind"];
  readonly position: NexusVec3;
  readonly palette: Palette;
}) {
  const radius = nodeRadius(kind) * 1.45;
  return (
    <mesh position={position} rotation={[-Math.PI / 2, 0, 0]}>
      <ringGeometry args={[radius * 0.86, radius, 28]} />
      <meshBasicMaterial color={palette.focus} transparent opacity={0.9} side={DoubleSide} />
    </mesh>
  );
}

interface FocusMotion {
  readonly fromCamera: Vector3;
  readonly toCamera: Vector3;
  readonly fromTarget: Vector3;
  readonly toTarget: Vector3;
  readonly duration: number;
  /** The opening descent sweeps around the target; a focus move travels straight. */
  readonly sweep: number;
  elapsed: number;
}

/**
 * Camera pose on the opening descent: it starts higher, farther out and turned
 * around the target, and arrives exactly on the resting pose at eased = 1.
 */
function openingPose(restCamera: Vector3, target: Vector3, sweep: number, eased: number, out: Vector3): Vector3 {
  const remaining = 1 - eased;
  const angle = sweep * remaining;
  const reach = 1 + 0.75 * remaining;
  const dx = restCamera.x - target.x;
  const dy = restCamera.y - target.y;
  const dz = restCamera.z - target.z;
  const lift = Math.hypot(dx, dy, dz) * 0.3 * remaining;
  return out.set(
    target.x + (dx * Math.cos(angle) + dz * Math.sin(angle)) * reach,
    target.y + dy * reach + lift,
    target.z + (dz * Math.cos(angle) - dx * Math.sin(angle)) * reach,
  );
}

const SUN_POSITION: NexusVec3 = [0, 0, 0];
const FOCUS_SECONDS = 0.56;
const OPENING_SECONDS = 2.6;
const PREVIEW_ORBIT_RADIANS_PER_SECOND = 0.03;

interface SceneRuntimeProps {
  readonly scene: NexusScene;
  readonly layout: NexusLayout;
  readonly detail: RenderDetail;
  readonly groupAnchors: readonly RenderGroupAnchor[];
  readonly onNearbyGroup: (clusterId: string | null) => void;
  readonly selectedId: string | null;
  readonly reducedMotion: boolean;
  readonly hidden: boolean;
  readonly palette: Palette;
  readonly qualityTier: NexusQualityTier;
  readonly onQualityTierChange: (tier: NexusQualityTier) => void;
  readonly onSelect: (nodeId: string) => void;
  readonly onFailure: () => void;
  readonly onMetrics?: (metrics: NexusRenderMetrics) => void;
  readonly ambient: boolean;
  readonly interactive: boolean;
  readonly labelIds: readonly string[];
  /** False until every scene program has compiled off the main thread. */
  readonly warm: boolean;
  readonly onWarm: () => void;
}

function SceneRuntime({
  scene,
  layout,
  detail,
  groupAnchors,
  onNearbyGroup,
  selectedId,
  reducedMotion,
  hidden,
  palette,
  qualityTier,
  onQualityTierChange,
  onSelect,
  onFailure,
  onMetrics,
  ambient,
  interactive,
  labelIds,
  warm,
  onWarm,
}: SceneRuntimeProps) {
  const { camera, gl, invalidate, size, scene: threeScene } = useThree();

  // Compile every program in parallel before the first frame. A synchronous
  // first render on Windows/ANGLE blocked the main thread for several seconds.
  const onWarmRef = useRef(onWarm);
  useEffect(() => {
    onWarmRef.current = onWarm;
  }, [onWarm]);
  useEffect(() => {
    if (warm) return;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      onWarmRef.current();
    };
    const fallback = setTimeout(finish, 12_000);
    let compiling: Promise<unknown>;
    try {
      compiling = gl.compileAsync(threeScene, camera);
    } catch {
      compiling = Promise.resolve();
    }
    compiling.then(finish, finish).finally(() => clearTimeout(fallback));
    return () => {
      settled = true;
      clearTimeout(fallback);
    };
  }, [camera, gl, threeScene, warm]);
  useEffect(() => {
    if (warm) invalidate();
  }, [invalidate, warm]);
  const nodesById = useMemo(() => new Map(scene.nodes.map((node) => [node.id, node])), [scene.nodes]);
  const visibleNodes = detail.nodes;
  const visibleEdges = detail.edges;
  useEffect(() => {
    if (interactive && detail.overview) {
      gl.domElement.setAttribute("aria-description", "Grouped overview. Select an entity to reveal its local relationships. The structured view lists the loaded entities.");
    } else {
      gl.domElement.removeAttribute("aria-description");
    }
  }, [detail.overview, gl.domElement, interactive]);
  const related = useMemo(() => relatedNodeIds(scene.edges, selectedId), [scene.edges, selectedId]);
  const dark = isDarkCanvas(palette);
  const animate = ambient && !reducedMotion && !hidden && qualityTier !== "reduced";
  const controlsRef = useRef<OrbitControls | null>(null);
  const focusMotionRef = useRef<FocusMotion | null>(null);
  const initialFrameSceneIdRef = useRef<string | null>(null);
  const lastFocusRequestRef = useRef<{ sceneId: string; selectedId: string | null } | null>(null);
  const pointerActiveRef = useRef(false);
  const lastControlChangeRef = useRef(0);
  const qualityRef = useRef<NexusQualityController | null>(null);
  const callbacksRef = useRef({ onFailure, onMetrics, onQualityTierChange });
  const positionById = useMemo(() => layout.positions, [layout.positions]);
  const pickNodes = useMemo(
    () => [
      ...visibleNodes.filter((node) => node.kind === "organisation"),
      ...visibleNodes.filter((node) => node.kind !== "organisation"),
    ],
    [visibleNodes],
  );
  const pickRaycaster = useMemo(() => new Raycaster(), []);
  const pickProjected = useMemo(() => new Vector3(), []);
  const pickPointer = useMemo(() => new Vector2(), []);
  const focusedPosition = selectedId === null ? undefined : positionById[selectedId];

  useEffect(() => {
    callbacksRef.current = { onFailure, onMetrics, onQualityTierChange };
  }, [onFailure, onMetrics, onQualityTierChange]);

  useEffect(() => {
    qualityRef.current = new NexusQualityController(qualityTier);
    return () => {
      qualityRef.current?.endActivePeriod();
      qualityRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (interactive) {
      gl.domElement.tabIndex = 0;
      gl.domElement.setAttribute(
        "aria-label",
        "Interactive 3D security universe. Use arrow keys to pan, Shift plus arrow keys to orbit, and the mouse wheel or touch gesture to zoom.",
      );
    } else {
      gl.domElement.tabIndex = -1;
      gl.domElement.removeAttribute("aria-label");
    }
    const controls = new OrbitControls(camera, gl.domElement);
    controls.enabled = interactive;
    controls.enableDamping = !reducedMotion;
    controls.dampingFactor = 0.08;
    controls.enablePan = true;
    controls.screenSpacePanning = true;
    controls.minDistance = 3.5;
    controls.maxDistance = 42;
    controls.maxPolarAngle = Math.PI * 0.92;
    if (interactive) controls.listenToKeyEvents(gl.domElement);
    let activityEndTimer: ReturnType<typeof setTimeout> | null = null;
    controls.addEventListener("change", handleControlsChange);
    controls.addEventListener("start", handleControlsStart);
    controls.addEventListener("end", handleControlsEnd);
    controlsRef.current = controls;
    controls.update();
    invalidate();

    function handleControlsChange() {
      // The opening descent moves the camera itself; only user-driven change counts as activity.
      if (!focusMotionRef.current?.sweep) lastControlChangeRef.current = performance.now();
      invalidate();
      if (activityEndTimer !== null) clearTimeout(activityEndTimer);
      activityEndTimer = setTimeout(() => {
        activityEndTimer = null;
        invalidate();
      }, 190);
    }

    function handleControlsStart() {
      pointerActiveRef.current = true;
      focusMotionRef.current = null;
      invalidate();
    }

    function handleControlsEnd() {
      pointerActiveRef.current = false;
      invalidate();
    }

    return () => {
      controls.removeEventListener("change", handleControlsChange);
      controls.removeEventListener("start", handleControlsStart);
      controls.removeEventListener("end", handleControlsEnd);
      if (activityEndTimer !== null) clearTimeout(activityEndTimer);
      controls.dispose();
      controlsRef.current = null;
      pointerActiveRef.current = false;
      focusMotionRef.current = null;
      qualityRef.current?.endActivePeriod();
    };
    // The controls are intentionally created once for this canvas lifetime.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [camera, gl.domElement, invalidate]);

  useEffect(() => {
    const controls = controlsRef.current;
    if (!controls || !interactive || hidden || groupAnchors.length === 0) return;
    const zoomToCursor = controls.zoomToCursor;
    controls.zoomToCursor = true;
    let current: string | null = null;
    let pending: ReturnType<typeof setTimeout> | undefined;
    const observe = () => {
      if (pending !== undefined) return;
      pending = setTimeout(() => {
        pending = undefined;
        if (focusMotionRef.current) return;
        const { x, y, z } = controls.target;
        const next = getNearbyRenderGroup(groupAnchors, [x, y, z], controls.getDistance(), current);
        if (current !== next) {
          current = next;
          onNearbyGroup(next);
        }
      }, 100);
    };
    controls.addEventListener("change", observe);
    observe();
    return () => {
      if (pending !== undefined) clearTimeout(pending);
      controls.removeEventListener("change", observe);
      controls.zoomToCursor = zoomToCursor;
      onNearbyGroup(null);
    };
  }, [camera, gl.domElement, groupAnchors, hidden, interactive, onNearbyGroup]);

  useEffect(() => {
    if (initialFrameSceneIdRef.current === scene.sceneId) return;
    const controls = controlsRef.current;
    if (!controls || !(camera instanceof PerspectiveCamera)) return;

    const positions = scene.nodes
      .map((node) => positionById[node.id])
      .filter(isFinitePosition);
    // A near-empty estate still opens on the galactic core and its first winding.
    if (scene.nodes.some((node) => node.kind === "organisation")) {
      const reach = NEXUS_GALAXY.innerRadius * 1.5;
      positions.push([reach, 0, 0], [-reach, 0, 0], [0, 0, reach], [0, 0, -reach]);
    }
    const aspect = size.height > 0 ? size.width / size.height : camera.aspect;
    const frame = fitNexusOverview(positions, camera.fov, aspect);
    initialFrameSceneIdRef.current = scene.sceneId;

    controls.maxDistance = frame.maxDistance;
    camera.far = frame.far;
    camera.updateProjectionMatrix();

    const initiallyFocusedPosition = selectedId === null ? undefined : positionById[selectedId];
    if (!isFinitePosition(initiallyFocusedPosition)) {
      controls.target.set(...frame.center);
      // A raised three-quarter view reads the orbital disc as depth rather than a flat chart.
      // The bounding sphere overstates a shallow disc, so the opening pose sits closer than a sphere fit.
      // The disc is shallow, so its sphere fit overstates it; other scenes keep the full fit.
      const galactic = scene.nodes.some((node) => node.kind === "organisation");
      const dense = galactic && scene.sceneType === "security_universe" &&
        scene.clusters.filter((cluster) => cluster.kind === "project").length >= DENSE_PROJECT_THRESHOLD;
      const opening = Math.max(frame.radius * 0.9, frame.distance * (dense ? 0.95 : galactic ? 0.57 : 0.86));
      camera.position.set(
        frame.center[0] + opening * 0.16,
        frame.center[1] + opening * (dense ? 0.76 : 0.5),
        frame.center[2] + opening * (dense ? 0.63 : 0.85),
      );
      if (!reducedMotion && interactive) {
        // Arrive by descending around the estate; any input or selection takes over at once.
        const rest = camera.position.clone();
        const target = controls.target.clone();
        focusMotionRef.current = {
          fromCamera: rest,
          toCamera: rest,
          fromTarget: target,
          toTarget: target,
          duration: OPENING_SECONDS,
          sweep: 0.9,
          elapsed: 0,
        };
        openingPose(rest, target, 0.9, 0, camera.position);
      }
    }
    controls.update();
    invalidate();
  }, [camera, interactive, invalidate, positionById, reducedMotion, scene.clusters, scene.nodes, scene.sceneId, scene.sceneType, selectedId, size.height, size.width]);

  useEffect(() => {
    const control = controlsRef.current;
    const targetPosition = selectedId === null ? undefined : positionById[selectedId];
    if (!control) {
      focusMotionRef.current = null;
      return;
    }

    const previousRequest = lastFocusRequestRef.current;
    if (
      previousRequest?.sceneId === scene.sceneId &&
      previousRequest.selectedId === selectedId
    ) {
      return;
    }

    if (selectedId === null) {
      // Clearing a selection stops a focus move, but never the opening descent.
      if (focusMotionRef.current?.sweep === 0) focusMotionRef.current = null;
      lastFocusRequestRef.current = { sceneId: scene.sceneId, selectedId: null };
      updateCameraEvidence(gl.domElement, camera, control, null, positionById);
      return;
    }
    if (!isFinitePosition(targetPosition)) {
      updateCameraEvidence(gl.domElement, camera, control, selectedId, positionById);
      return;
    }

    lastFocusRequestRef.current = { sceneId: scene.sceneId, selectedId };
    updateCameraEvidence(gl.domElement, camera, control, selectedId, positionById);

    const target = new Vector3(...targetPosition);
    const cameraOffset = camera.position.clone().sub(control.target);
    // A sun is framed from further back than a planet or a rock.
    const focusKind = nodesById.get(selectedId)?.kind;
    const closest = Math.max(3.8, (focusKind ? nodeRadius(focusKind) : 1) * 8);
    const distance = Math.min(closest * 1.7, Math.max(closest, cameraOffset.length()));
    if (cameraOffset.lengthSq() < 0.001) cameraOffset.set(0, 1.8, 1);
    cameraOffset.normalize().multiplyScalar(distance);
    const destinationCamera = target.clone().add(cameraOffset);

    if (reducedMotion) {
      camera.position.copy(destinationCamera);
      control.target.copy(target);
      control.update();
      focusMotionRef.current = null;
      updateCameraEvidence(gl.domElement, camera, control, selectedId, positionById);
      invalidate();
      return;
    }

    focusMotionRef.current = {
      fromCamera: camera.position.clone(),
      toCamera: destinationCamera,
      fromTarget: control.target.clone(),
      toTarget: target,
      duration: FOCUS_SECONDS,
      sweep: 0,
      elapsed: 0,
    };
    invalidate();
  }, [camera, gl.domElement, invalidate, nodesById, positionById, reducedMotion, scene.sceneId, selectedId]);

  useEffect(() => {
    const controls = controlsRef.current;
    if (!controls) return;
    controls.enableDamping = !reducedMotion;
    const focus = focusMotionRef.current;
    if (reducedMotion && focus) {
      camera.position.copy(focus.toCamera);
      controls.target.copy(focus.toTarget);
      focusMotionRef.current = null;
    }
    controls.update();
    if (reducedMotion && focus) {
      updateCameraEvidence(gl.domElement, camera, controls, selectedId, positionById);
    }
    invalidate();
  }, [camera, gl.domElement, invalidate, positionById, reducedMotion, selectedId]);

  useEffect(() => {
    if (hidden) {
      pointerActiveRef.current = false;
      qualityRef.current?.endActivePeriod();
      return;
    }
    invalidate();
  }, [hidden, invalidate]);

  useEffect(() => {
    if (hidden) return;
    const previousAutoReset = gl.info.autoReset;
    gl.info.autoReset = false;
    gl.info.reset();
    const quality = qualityRef.current;
    const instanceCount = visibleNodes.reduce(
      (count, node) => count + (isFinitePosition(layout.positions[node.id]) ? 1 : 0),
      0,
    );
    let previousFrameTimestamp: number | null = null;
    let lastMetricTimestamp = 0;
    let lastPickTimestamp = 0;
    let hasPickSample = false;
    let hasPublishedMetrics = false;
    let qualityPeriodActive = false;
    let previousFrameWasActive = false;

    const removeAfterRender = addAfterEffect((timestamp) => {
      const frameMilliseconds =
        previousFrameTimestamp === null ? 0 : timestamp - previousFrameTimestamp;
      previousFrameTimestamp = timestamp;

      const now = performance.now();
      const active =
        pointerActiveRef.current ||
        // The opening descent overlaps first-frame warm-up; it must not decide the quality tier.
        focusMotionRef.current?.sweep === 0 ||
        now - lastControlChangeRef.current < 180;
      if (active !== qualityPeriodActive) {
        qualityPeriodActive = active;
        if (active) quality?.beginActivePeriod();
        else quality?.endActivePeriod();
      }
      const previousActive = previousFrameWasActive;
      previousFrameWasActive = active;
      const { calls, triangles } = gl.info.render;
      gl.info.reset();

      if (!hasPickSample || timestamp - lastPickTimestamp >= 250) {
        hasPickSample = true;
        lastPickTimestamp = timestamp;
        updatePickTarget(
          gl.domElement,
          threeScene,
          camera,
          pickNodes,
          positionById,
          pickRaycaster,
          pickProjected,
          pickPointer,
        );
        updateCameraEvidence(gl.domElement, camera, controlsRef.current, selectedId, positionById);
      }

      const validActiveFrame =
        active &&
        previousActive &&
        calls > 0 &&
        Number.isFinite(frameMilliseconds) &&
        frameMilliseconds > 0;
      if (validActiveFrame) {
        const nextTier = quality?.observeActiveFrame(frameMilliseconds) ?? qualityTier;
        if (nextTier !== qualityTier) callbacksRef.current.onQualityTierChange(nextTier);
      }

      const initialRenderSample = !hasPublishedMetrics && calls > 0;
      const laterActiveSample = validActiveFrame && timestamp - lastMetricTimestamp >= 250;
      if (initialRenderSample || laterActiveSample) {
        hasPublishedMetrics = true;
        lastMetricTimestamp = timestamp;
        callbacksRef.current.onMetrics?.({
          drawCalls: calls,
          triangles,
          instances: instanceCount,
          frameMilliseconds: validActiveFrame ? frameMilliseconds : 0,
        });
      }
    });

    return () => {
      removeAfterRender();
      gl.info.reset();
      gl.info.autoReset = previousAutoReset;
    };
  }, [camera, gl, hidden, layout.positions, pickNodes, pickPointer, pickProjected, pickRaycaster, positionById, qualityTier, visibleNodes, selectedId, threeScene]);

  useFrame((state, delta) => {
    const controls = controlsRef.current;
    if (!controls) return;

    let focusCompleted = false;
    const focus = focusMotionRef.current;
    // The clock keeps running while the frame loop is paused, so one step is bounded.
    const step = Math.min(delta, 0.1);
    if (focus) {
      focus.elapsed = Math.min(focus.elapsed + step, focus.duration);
      const progress = Math.min(focus.elapsed / focus.duration, 1);
      if (focus.sweep === 0) {
        const eased = 1 - Math.pow(1 - progress, 3);
        state.camera.position.lerpVectors(focus.fromCamera, focus.toCamera, eased);
        controls.target.lerpVectors(focus.fromTarget, focus.toTarget, eased);
      } else {
        openingPose(focus.toCamera, focus.toTarget, focus.sweep, 1 - Math.pow(1 - progress, 4), state.camera.position);
        controls.target.copy(focus.toTarget);
      }
      if (progress >= 1) {
        focusMotionRef.current = null;
        focusCompleted = true;
      } else {
        state.invalidate();
      }
    } else if (!interactive && animate) {
      // Decorative previews turn slowly; an interactive stage never moves the user's camera.
      const angle = step * PREVIEW_ORBIT_RADIANS_PER_SECOND;
      const dx = state.camera.position.x - controls.target.x;
      const dz = state.camera.position.z - controls.target.z;
      state.camera.position.x = controls.target.x + dx * Math.cos(angle) + dz * Math.sin(angle);
      state.camera.position.z = controls.target.z + dz * Math.cos(angle) - dx * Math.sin(angle);
    }

    controls.update();
    if (focusCompleted) {
      updateCameraEvidence(gl.domElement, camera, controls, selectedId, positionById);
    }
  });

  const groupedNodes = useMemo(() => {
    const kinds: NexusNode["kind"][] = ["organisation", "project", "repository", "finding", "collector", "runtime_host", "runtime_image", "runtime_workload", "artifact", "component", "sbom", "remediation", "scan", "lesson_version", "lesson_candidate", "agent_task"];
    return new Map(
      kinds.map((kind) => [
        kind,
        visibleNodes.filter((node) => node.kind === kind && isFinitePosition(layout.positions[node.id])),
      ]),
    );
  }, [layout.positions, visibleNodes]);

  const pickProxyNodes = useMemo(
    () => [...(groupedNodes.get("finding") ?? []), ...(groupedNodes.get("repository") ?? [])],
    [groupedNodes],
  );
  const focusedNode = selectedId === null ? undefined : scene.nodes.find((node) => node.id === selectedId);
  const projectCount = useMemo(() => scene.clusters.filter((cluster) => cluster.kind === "project").length, [scene.clusters]);
  const densePortfolio = scene.sceneType === "security_universe" && projectCount >= DENSE_PROJECT_THRESHOLD &&
    scene.nodes.some((node) => node.kind === "organisation");
  const galaxyShape = useMemo(() => densePortfolio
    ? { ...NEXUS_GALAXY, outerRadius: nexusPortfolioRadius(projectCount) }
    : NEXUS_GALAXY, [densePortfolio, projectCount]);
  const selectedPosition = focusedNode ? layout.positions[focusedNode.id] : undefined;

  const flowLimit = qualityTier === "high" ? 120 : qualityTier === "balanced" ? 40 : 0;
  const energyArcs = useMemo(
    () => flowArcs(visibleEdges, nodesById, layout, selectedId, palette, flowLimit),
    [flowLimit, layout, nodesById, palette, selectedId, visibleEdges],
  );
  // Each project is the sun of its system; its cluster carries the orbital plane.
  const systems = useMemo(() => {
    const byCluster = new Map<string, StarSystem>();
    for (const node of scene.nodes) {
      const centre = layout.positions[node.id];
      if (node.kind !== "project" || !isFinitePosition(centre)) continue;
      const clusterId = `cluster:project:${node.entityRef.id}`;
      byCluster.set(clusterId, { centre, tilt: nexusSystemTilt(scene.scope.organisationId, clusterId) });
    }
    return byCluster;
  }, [layout.positions, scene.nodes, scene.scope.organisationId]);
  const planetById = useMemo(() => {
    const planets = new Map<string, PlanetInfo>();
    const span = NEXUS_SYSTEM.planetOuter - NEXUS_SYSTEM.planetInner;
    for (const node of scene.nodes) {
      const position = layout.positions[node.id];
      if (node.kind !== "repository" || !isFinitePosition(position)) continue;
      const system = node.clusterId === null ? undefined : systems.get(node.clusterId);
      if (!system) {
        planets.set(node.id, { sun: SUN_POSITION, traits: planetTraits(position, null), orbit: null });
        continue;
      }
      const radius = Math.hypot(
        position[0] - system.centre[0],
        position[1] - system.centre[1],
        position[2] - system.centre[2],
      );
      const band = Math.min(1, Math.max(0, (radius - NEXUS_SYSTEM.planetInner) / span));
      planets.set(node.id, { sun: system.centre, traits: planetTraits(position, band), orbit: { system, radius } });
    }
    return planets;
  }, [layout.positions, scene.nodes, systems]);
  const visiblePlanets = useMemo(
    () => visibleNodes.filter((node) => planetById.has(node.id)),
    [planetById, visibleNodes],
  );
  const orbits = useMemo(
    () => visiblePlanets.flatMap((node) => planetById.get(node.id)!.orbit ?? []),
    [planetById, visiblePlanets],
  );
  const planets = useMemo(
    (): LitBody[] =>
      visiblePlanets.map((node) => {
        const planet = planetById.get(node.id)!;
        return {
          position: layout.positions[node.id]!,
          scale: planet.traits.scale * (node.id === selectedId ? 1.45 : 1),
          sun: planet.sun,
          ring: planet.traits.ring,
          atmosphere: planet.traits.atmosphere,
        };
      }),
    [layout.positions, planetById, selectedId, visiblePlanets],
  );
  const atmosphereCentres = useMemo(() => planets.filter((planet) => planet.atmosphere), [planets]);
  const glowTexture = useMemo(() => createGlowTexture(), []);
  useEffect(() => () => glowTexture?.dispose(), [glowTexture]);
  const glow = useMemo(() => {
    const core: GlowPoint[] = [];
    const anomalies: GlowPoint[] = [];
    const beacons: GlowPoint[] = [];
    for (const node of visibleNodes) {
      const position = layout.positions[node.id];
      if (!isFinitePosition(position)) continue;
      if (node.kind === "finding" && (related === null || related.has(node.id))) {
        beacons.push({ position, color: nodeColor(node, palette) });
      }
      if (node.kind === "organisation") core.push({ position, color: palette.focus });
      else if (
        node.kind === "finding" &&
        node.riskBand !== null &&
        HIGH_ATTENTION_BANDS.has(node.riskBand) &&
        (related === null || related.has(node.id))
      ) {
        anomalies.push({ position, color: palette.risk[node.riskBand] });
      }
    }
    return { core, anomalies, beacons };
  }, [layout.positions, palette, related, visibleNodes]);
  const selectionGlow = useMemo(
    (): GlowPoint[] =>
      focusedNode && isFinitePosition(selectedPosition)
        ? [{ position: selectedPosition, color: palette.focus }]
        : [],
    [focusedNode, palette.focus, selectedPosition],
  );

  // Ambient motion renders at a capped rate and only while the stage is on screen.
  const [onScreen, setOnScreen] = useState(true);
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver(([entry]) => setOnScreen(entry?.isIntersecting ?? true), {
      threshold: 0.05,
    });
    observer.observe(gl.domElement);
    return () => observer.disconnect();
  }, [gl.domElement]);
  useEffect(() => {
    if (!animate || !onScreen) return;
    let frame = 0;
    let last = 0;
    const tick = (timestamp: number) => {
      if (timestamp - last >= 33) {
        last = timestamp;
        invalidate();
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [animate, invalidate, onScreen]);

  // Floating labels are DOM text projected from canonical positions after each rendered frame.
  useEffect(() => {
    if (hidden) return;
    const container = gl.domElement.closest<HTMLElement>("[data-nexus-canvas]");
    if (!container) return;
    const projected = new Vector3();
    const labels = labelIds
      .map((id) => ({ id, element: container.querySelector<HTMLElement>(`[data-nexus-label="${CSS.escape(id)}"]`) }))
      .filter((label): label is { id: string; element: HTMLElement } => label.element !== null)
      .map((label) => ({ ...label, width: label.element.offsetWidth, height: label.element.offsetHeight }))
      .sort((left, right) => Number(right.id === selectedId) - Number(left.id === selectedId));
    const remove = addAfterEffect(() => {
      const width = gl.domElement.clientWidth;
      const height = gl.domElement.clientHeight;
      const placed: { left: number; right: number; top: number; bottom: number }[] = [];
      const limit = Math.min(20, Math.max(4, Math.floor(width * height / 42000)));
      for (const { id, element, width: labelWidth, height: labelHeight } of labels) {
        const position = layout.positions[id];
        const node = nodesById.get(id);
        if (!isFinitePosition(position) || !node) {
          element.style.opacity = "0";
          continue;
        }
        projected.set(position[0], position[1] + nodeRadius(node.kind) * 1.6, position[2]).project(camera);
        const onScreen = projected.z > -1 && projected.z < 1 && Math.abs(projected.x) < 1.05 && Math.abs(projected.y) < 1.05;
        const receded = related !== null && !related.has(id);
        const x = ((projected.x + 1) / 2) * width;
        const y = ((1 - projected.y) / 2) * height;
        const box = { left: x - labelWidth / 2 - 7, right: x + labelWidth / 2 + 7, top: y - labelHeight - 4, bottom: y + 4 };
        const room = placed.length < limit && box.left >= 0 && box.right <= width && box.top >= 0 && box.bottom <= height &&
          !placed.some((other) => box.left < other.right && box.right > other.left && box.top < other.bottom && box.bottom > other.top);
        const show = onScreen && (!densePortfolio || id === selectedId || (!receded && room));
        if (show) placed.push(box);
        element.style.opacity = show ? (receded ? "0.28" : "1") : "0";
        if (show) element.style.transform = `translate(${x}px, ${y}px) translate(-50%, -100%)`;
      }
    });
    invalidate();
    return remove;
  }, [camera, densePortfolio, gl.domElement, hidden, invalidate, labelIds, layout.positions, nodesById, related, selectedId]);

  return (
    <>
      {dark ? (
        <>
          {/* The organisation star lights its system; a faint fill keeps night sides readable. */}
          <pointLight position={[0, 0, 0]} intensity={5.2} decay={0} color="#eef6ff" />
          <hemisphereLight args={["#9fb8ff", "#1a1426", 0.3]} />
          <ambientLight intensity={0.1} />
          {/* Scenes without an organisation star have no sun at the origin; light them evenly. */}
          {glow.core.length === 0 && <hemisphereLight args={["#dbe8ff", "#39445c", 1.5]} />}
        </>
      ) : (
        <>
          <hemisphereLight args={[palette.focus, palette.canvas, 0.9]} />
          <ambientLight intensity={0.7} />
          <directionalLight position={[8, 14, 10]} intensity={1.1} />
        </>
      )}
      <fog attach="fog" args={[palette.canvas, 60, 150]} />
      <Backdrop base={palette.canvas} tintA={palette.focus} tintB={palette.kinds.project} dark={dark} />
      {dark && <StarField count={qualityTier === "reduced" ? 1800 : 4200} animate={animate} />}
      {glow.core.length > 0 && (
        <GalaxyDisc shape={galaxyShape} count={qualityTier === "reduced" ? 14000 : 48000} dark={dark} />
      )}
      <OrbitRings orbits={orbits} palette={palette} />
      {qualityTier !== "reduced" && (
        <PlanetRings centres={planets} radius={nodeRadius("repository")} dark={dark} />
      )}
      {dark && (
        <Atmospheres centres={atmosphereCentres} radius={nodeRadius("repository")} color="#5f9bff" />
      )}
      <BatchedEdges
        edges={visibleEdges}
        layout={layout}
        selectedId={selectedId}
        related={related}
        palette={palette}
        orbital={planetById.size > 0}
      />
      <GroupOverview groups={detail.groups} bundles={detail.bundles} color={palette.edge} />
      <FlowEdges arcs={energyArcs} animate={animate} dark={dark} />
      {!reducedMotion && qualityTier !== "reduced" && <FlowParticles arcs={energyArcs} dark={dark} animate={animate} />}
      {Array.from(groupedNodes.entries()).map(([kind, nodes]) => (
        <NodeInstances
          key={kind}
          kind={kind}
          nodes={nodes}
          layout={layout}
          selectedId={selectedId}
          related={related}
          palette={palette}
          qualityTier={qualityTier}
          onSelect={onSelect}
          intro={!reducedMotion}
          animate={animate}
          planetById={planetById}
        />
      ))}
      {glow.core.map((point) => (
        <StarCorona
          key={point.position.join(":")}
          position={point.position}
          radius={nodeRadius("organisation")}
          color={point.color}
          dark={dark}
          animate={animate}
        />
      ))}
      <FindingBeacons points={glow.beacons} dark={dark} />
      <PickProxies
        nodes={pickProxyNodes}
        layout={layout}
        onSelect={onSelect}
      />
      <GlowLayer points={glow.anomalies} size={1.5} texture={glowTexture} dark={dark} breathe={animate} phase={1.3} />
      <GlowLayer points={selectionGlow} size={4.2} texture={glowTexture} dark={dark} breathe={false} />
      {focusedNode && isFinitePosition(selectedPosition) ? (
        <SelectionHalo kind={focusedNode.kind} position={selectedPosition} palette={palette} />
      ) : null}
      <SelectionRipple
        position={focusedNode && isFinitePosition(selectedPosition) ? selectedPosition : null}
        selectionKey={selectedId}
        color={palette.focus}
        enabled={!reducedMotion}
        radius={focusedNode ? nodeRadius(focusedNode.kind) * 1.4 : 1}
      />
      {dark && qualityTier !== "reduced" && <Bloom strength={qualityTier === "high" ? 0.8 : 0.68} />}
      <WebGLContextGuard onFailure={onFailure} />
    </>
  );
}

function WebGLContextGuard({ onFailure }: { readonly onFailure: () => void }) {
  const { gl } = useThree();
  const reported = useRef(false);

  useEffect(() => {
    const canvas = gl.domElement;
    const report = () => {
      if (reported.current) return;
      reported.current = true;
      onFailure();
    };
    const handleContextLost = (event: Event) => {
      event.preventDefault();
      report();
    };

    try {
      const context = gl.getContext();
      if (context.isContextLost() || context.getContextAttributes() === null) report();
    } catch {
      report();
    }

    canvas.addEventListener("webglcontextlost", handleContextLost);
    return () => canvas.removeEventListener("webglcontextlost", handleContextLost);
  }, [gl, onFailure]);

  return null;
}

interface RendererErrorBoundaryProps {
  readonly children: ReactNode;
  readonly onFailure: () => void;
}

interface RendererErrorBoundaryState {
  readonly failed: boolean;
}

class RendererErrorBoundary extends Component<RendererErrorBoundaryProps, RendererErrorBoundaryState> {
  state: RendererErrorBoundaryState = { failed: false };

  static getDerivedStateFromError(): RendererErrorBoundaryState {
    return { failed: true };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo): void {
    this.props.onFailure();
  }

  render(): ReactNode {
    return this.state.failed ? null : this.props.children;
  }
}

export function NexusCanvas({
  scene,
  layout,
  selectedId,
  onSelect,
  reducedMotion,
  hidden,
  onFailure,
  onMetrics,
  onRendererCreated,
  visibleKinds,
  foldedProjects,
  ambient = true,
  interactive = true,
}: NexusCanvasProps) {
  const metricsElementRef = useRef<HTMLDivElement>(null);
  const palette = useSemanticPalette(metricsElementRef);
  const [qualityTier, setQualityTier] = useState<NexusQualityTier>("balanced");
  const [cameraGroup, setCameraGroup] = useState<{ sceneId: string; clusterId: string } | null>(null);
  const setNearbyGroup = useCallback((clusterId: string | null) => {
    setCameraGroup(clusterId === null ? null : { sceneId: scene.sceneId, clusterId });
  }, [scene.sceneId]);
  const eligible = useMemo(() => {
    if (!visibleKinds && !foldedProjects?.size) return { nodes: scene.nodes, edges: scene.edges };
    const nodes = scene.nodes.filter((node) => {
      const projectId = node.kind === "project" ? node.entityRef.id : node.metrics.projectId;
      return (!visibleKinds || visibleKinds.has(node.kind)) &&
        (typeof projectId !== "string" || !foldedProjects?.has(projectId));
    });
    const ids = new Set(nodes.map((node) => node.id));
    const edges = scene.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));
    return { nodes, edges };
  }, [foldedProjects, scene.edges, scene.nodes, visibleKinds]);
  const groupAnchors = useMemo(
    () => getRenderGroupAnchors(eligible.nodes, eligible.edges.length, layout.positions, qualityTier),
    [eligible, layout.positions, qualityTier],
  );
  const nearbyGroup = selectedId === null && cameraGroup?.sceneId === scene.sceneId ? cameraGroup.clusterId : null;
  const detail = useMemo(
    () => selectRenderDetail(eligible.nodes, eligible.edges, layout.positions, selectedId, qualityTier, nearbyGroup),
    [eligible, layout.positions, selectedId, qualityTier, nearbyGroup],
  );
  const labelNodes = useMemo(
    () => {
      const focused = detail.nodes.find((node) => node.id === selectedId);
      const labels = detail.nodes.filter((node) =>
        node.id !== selectedId && node.kind === "project" &&
        isFinitePosition(layout.positions[node.id])).slice(0, 99);
      if (focused && focused.kind !== "organisation" && isFinitePosition(layout.positions[focused.id])) labels.push(focused);
      return labels;
    },
    [detail.nodes, layout.positions, selectedId],
  );
  const labelIds = useMemo(() => labelNodes.map((node) => node.id), [labelNodes]);
  const [warm, setWarm] = useState(false);
  const markWarm = useCallback(() => setWarm(true), []);
  const failureRef = useRef(false);
  const failureCallbackRef = useRef(onFailure);
  const metricsCallbackRef = useRef(onMetrics);
  const reportFailure = useCallback(() => {
    if (failureRef.current) return;
    failureRef.current = true;
    failureCallbackRef.current();
  }, []);

  useEffect(() => {
    failureCallbackRef.current = onFailure;
  }, [onFailure]);

  useEffect(() => {
    metricsCallbackRef.current = onMetrics;
  }, [onMetrics]);

  const handleMetrics = useCallback((metrics: NexusRenderMetrics) => {
    const element = metricsElementRef.current;
    if (element) {
      element.dataset.nexusMetricsReady = "true";
      element.dataset.nexusDrawCalls = String(metrics.drawCalls);
      element.dataset.nexusTriangles = String(metrics.triangles);
      element.dataset.nexusInstances = String(metrics.instances);
      element.dataset.nexusFrameMilliseconds = String(metrics.frameMilliseconds);
    }
    metricsCallbackRef.current?.(metrics);
  }, []);

  useEffect(() => {
    failureRef.current = false;
  }, [scene.sceneId]);
  const sceneIdRef = useRef(scene.sceneId);
  useEffect(() => {
    if (sceneIdRef.current === scene.sceneId) return;
    sceneIdRef.current = scene.sceneId;
    setWarm(false);
  }, [scene.sceneId]);

  const profile = getNexusQualityProfile(qualityTier);
  const groupedNodeCount = scene.nodes.reduce(
    (count, node) => count + (isFinitePosition(layout.positions[node.id]) ? 1 : 0),
    0,
  );

  return (
    <div
      ref={metricsElementRef}
      aria-hidden={hidden}
      aria-label={interactive ? `Interactive 3D security universe with ${groupedNodeCount} entities and ${scene.edges.length} relationships.` : undefined}
      data-nexus-canvas="true"
      data-nexus-entity-count={groupedNodeCount}
      data-nexus-quality={qualityTier}
      data-nexus-detail={detail.overview ? "overview" : "exact"}
      data-nexus-group-count={detail.groups.length}
      data-nexus-bundle-count={detail.bundles.length}
      data-nexus-local-detail={nearbyGroup ?? undefined}
      style={{ display: hidden ? "none" : "block", width: "100%", height: "100%", position: "relative" }}
    >
      {!warm && (
        <div className="nexus-stage__placeholder nexus-warmup" role="status">
          <span className="nexus-stage__core" aria-hidden="true" />
          <p>Igniting the security universe…</p>
        </div>
      )}
      <div className="nexus-labels" aria-hidden="true">
        {labelNodes.map((node) => (
          <span
            key={node.id}
            className={`nexus-label nexus-label--${node.kind}${node.id === selectedId ? " nexus-label--selected" : ""}`}
            data-nexus-label={node.id}
          >
            {node.label}
          </span>
        ))}
      </div>
      <RendererErrorBoundary key={scene.sceneId} onFailure={reportFailure}>
        <Canvas
          aria-label={interactive ? "Interactive 3D security universe. Use arrow keys to pan, Shift plus arrow keys to orbit, and the mouse wheel or touch gesture to zoom." : undefined}
          camera={{ position: [0, 0.8, 14], fov: 48, near: 0.1, far: 250 }}
          dpr={profile.pixelRatio}
          frameloop={hidden || !warm ? "never" : "demand"}
          gl={{ alpha: true, antialias: true, powerPreference: "high-performance" }}
          onCreated={onRendererCreated && (({ gl }) => onRendererCreated(gl))}
          style={{ width: "100%", height: "100%" }}
        >
          <SceneRuntime
            scene={scene}
            layout={layout}
            detail={detail}
            groupAnchors={groupAnchors}
            onNearbyGroup={setNearbyGroup}
            selectedId={selectedId}
            reducedMotion={reducedMotion}
            hidden={hidden}
            palette={palette}
            qualityTier={qualityTier}
            onQualityTierChange={setQualityTier}
            onSelect={onSelect}
            onFailure={reportFailure}
            onMetrics={handleMetrics}
            interactive={interactive}
            ambient={ambient}
            labelIds={labelIds}
            warm={warm}
            onWarm={markWarm}
          />
        </Canvas>
      </RendererErrorBoundary>
    </div>
  );
}
