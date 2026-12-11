"use client";

import { useEffect, useLayoutEffect, useMemo, useRef } from "react";
import { useFrame } from "@react-three/fiber";
import {
  AdditiveBlending,
  BufferGeometry,
  Color,
  DoubleSide,
  Group,
  IcosahedronGeometry,
  InstancedMesh,
  Mesh,
  MeshStandardMaterial,
  NormalBlending,
  Object3D,
  ShaderMaterial,
  type WebGLProgramParametersWithUniforms,
} from "three";

import type { NexusNode, NexusVec3 } from "@repocheck/nexus/types";

/*
 * Celestial rendering for the Security Universe. Each entity kind keeps one
 * stable silhouette class: the organisation is the galactic core, projects
 * are the suns of their own systems, repositories are the planets lit by that
 * sun, and findings are asteroids glowing in their risk colour. Surfaces are
 * procedural and seeded by canonical position, so they are stable per entity
 * and carry no security meaning of their own.
 */

type Kind = NexusNode["kind"];

const NOISE_GLSL = `
uniform float vwTime;
varying vec3 vwLocal;
varying float vwSeed;
varying vec3 vwToSun;
varying float vwClass;
float vwHash(vec3 p) {
  p = fract(p * 0.3183099 + vec3(0.11, 0.17, 0.13));
  p *= 17.0;
  return fract(p.x * p.y * p.z * (p.x + p.y + p.z));
}
float vwNoise(vec3 p) {
  vec3 i = floor(p);
  vec3 f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(mix(vwHash(i), vwHash(i + vec3(1.0, 0.0, 0.0)), f.x),
        mix(vwHash(i + vec3(0.0, 1.0, 0.0)), vwHash(i + vec3(1.0, 1.0, 0.0)), f.x), f.y),
    mix(mix(vwHash(i + vec3(0.0, 0.0, 1.0)), vwHash(i + vec3(1.0, 0.0, 1.0)), f.x),
        mix(vwHash(i + vec3(0.0, 1.0, 1.0)), vwHash(i + vec3(1.0, 1.0, 1.0)), f.x), f.y),
    f.z);
}
float vwFbm(vec3 p) {
  float value = 0.0;
  float amplitude = 0.5;
  for (int octave = 0; octave < 4; octave++) {
    value += amplitude * vwNoise(p);
    p *= 2.02;
    amplitude *= 0.5;
  }
  return value;
}
vec3 vwTurn(vec3 p, float angle) {
  float c = cos(angle);
  float s = sin(angle);
  return vec3(c * p.x + s * p.z, p.y, c * p.z - s * p.x);
}
`;

/*
 * Bodies turn by rotating the procedural lookup, not the instance, so picking
 * and canonical positions are untouched. Faceted asteroids stay fixed: their
 * pattern must not slide over real geometry.
 */
const SPIN_GLSL: Record<Kind, string> = {
  artifact: "",
  collector: "", runtime_host: "", runtime_image: "", runtime_workload: "", component: "", sbom: "",
  remediation: "", scan: "", lesson_version: "", lesson_candidate: "", agent_task: "", finding: "",
  organisation: "vwP = vwTurn(vwP, vwTime * 0.012);",
  project: "vwP = vwTurn(vwP, vwTime * (0.01 + 0.012 * vwSeed));",
  repository: "vwP = vwTurn(vwP, vwTime * (0.018 + 0.03 * vwSeed));",
};

const SURFACE_GLSL: Record<Kind, string> = {
  artifact: 'diffuseColor.rgb = vwTint * 0.65;',
  collector: 'diffuseColor.rgb = vwTint * (0.6 + 0.4 * vwFbm(vwP * 4.0));',
  runtime_host: 'diffuseColor.rgb = vwTint * (0.6 + 0.4 * vwFbm(vwP * 4.0));',
  runtime_image: 'diffuseColor.rgb = vwTint * 0.65;',
  runtime_workload: 'diffuseColor.rgb = vwTint * 0.8;',
  component: 'diffuseColor.rgb = vwTint * 0.65;',
  sbom: 'diffuseColor.rgb = vwTint * 0.8;',
  remediation: 'diffuseColor.rgb = vwTint * 0.8;', scan: 'diffuseColor.rgb = vwTint * 0.65;', lesson_version: 'diffuseColor.rgb = vwTint * 0.8;', lesson_candidate: 'diffuseColor.rgb = vwTint * 0.65;', agent_task: 'diffuseColor.rgb = vwTint * 0.8;',
  organisation: `
    diffuseColor.rgb = vec3(0.0);
  `,
  project: `
    diffuseColor.rgb = vec3(0.0);
  `,
  repository: `
    vec3 vwAlt = vwSeed < 0.33 ? vec3(0.84, 0.6, 0.34) : (vwSeed < 0.66 ? vec3(0.28, 0.56, 0.78) : vec3(0.74, 0.4, 0.3));
    // The entity tint stays readable, but the world's own palette leads so planets differ.
    vec3 vwBase = mix(vwTint, vwAlt, 0.7);
    float vwTurb = vwFbm(vwP * vec3(2.0, 7.0, 2.0) + vwSeed * 13.0);
    float vwBands = 0.5 + 0.5 * sin(vwP.y * 10.0 + vwTurb * 5.5 + vwSeed * 6.28);
    vec3 vwGas = mix(vwBase * 0.42, vwBase * 1.18 + 0.04, vwBands);
    float vwLand = smoothstep(0.5, 0.58, vwFbm(vwP * 2.4 + vwSeed * 31.0));
    vec3 vwOcean = mix(vec3(0.04, 0.10, 0.24), vwBase * 0.35, 0.3);
    vec3 vwGround = mix(vec3(0.42, 0.40, 0.30), vwBase * 0.8, 0.45) * (0.7 + 0.5 * vwFbm(vwP * 8.0 + vwSeed));
    vec3 vwRocky = mix(vwOcean, vwGround, vwLand);
    float vwIce = smoothstep(0.78, 0.9, abs(vwP.y));
    vwRocky = mix(vwRocky, vec3(0.86, 0.9, 0.95), vwIce);
    // A cloud deck drifts slightly faster than the ground beneath it.
    vec3 vwSky = vwTurn(vwP, vwTime * 0.011 + vwSeed * 4.0);
    float vwCloud = smoothstep(0.52, 0.72, vwFbm(vwSky * vec3(3.0, 4.6, 3.0) + vwSeed * 19.0));
    vwRocky = mix(vwRocky, vec3(0.92, 0.95, 0.98), vwCloud * 0.62);
    // One slow oval storm on banded worlds.
    vec3 vwStormAt = normalize(vec3(cos(vwSeed * 40.0), -0.32, sin(vwSeed * 40.0)));
    float vwStorm = smoothstep(0.93, 0.985, dot(vwP, vwStormAt));
    vwGas = mix(vwGas, vwBase * 1.35 + 0.08, vwStorm * 0.7);
    // Dry and frozen worlds reuse the terrain fields, so variety costs no extra noise.
    vec3 vwDesert = mix(vec3(0.62, 0.34, 0.2), vec3(0.86, 0.6, 0.38), vwTurb) * (0.72 + 0.4 * vwLand);
    vwDesert = mix(vwDesert, vec3(0.9, 0.88, 0.84), vwIce * 0.8);
    vec3 vwFrozen = mix(vec3(0.62, 0.78, 0.9), vec3(0.94, 0.97, 1.0), vwTurb) * (1.0 - 0.3 * vwLand);
    vec3 vwAlbedo = vwClass < 0.5 ? vwGas : (vwClass < 1.5 ? vwRocky : (vwClass < 2.5 ? vwDesert : vwFrozen));
    // Lit from this planet's own sun in the emissive term; scene lights add only a faint fill.
    diffuseColor.rgb = vwAlbedo * 0.12;
  `,
  finding: `
    diffuseColor.rgb = vec3(0.16, 0.15, 0.14) * (0.65 + 0.8 * vwFbm(vwP * 4.0 + vwSeed * 9.0));
  `,
};

const EMISSIVE_GLSL: Record<Kind, string> = {
  artifact: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  collector: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  runtime_host: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  runtime_image: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  runtime_workload: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  component: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  sbom: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  remediation: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;', scan: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;', lesson_version: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;', lesson_candidate: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;', agent_task: 'totalEmissiveRadiance += vwTint * vwRim * 0.25;',
  organisation: `
    float vwCells = vwFbm(vwP * 3.4 + vec3(vwTime * 0.05, -vwTime * 0.03, vwTime * 0.04));
    float vwFlare = vwFbm(vwP * 8.0 - vec3(vwTime * 0.09));
    vec3 vwHot = vec3(1.0, 0.98, 0.94);
    // Kept below saturation so granulation survives bloom at close range.
    vec3 vwPlasma = mix(vwTint * 0.85, vwHot * 1.45, smoothstep(0.3, 0.8, vwCells)) + vwHot * smoothstep(0.62, 0.9, vwFlare) * 0.6;
    totalEmissiveRadiance = vwPlasma * (1.05 + vwRim * 1.0);
  `,
  project: `
    // Stellar class follows the seed: orange dwarfs, yellow-white suns and a few blue-white giants.
    vec3 vwStellar = vwSeed < 0.3 ? vec3(1.0, 0.46, 0.16) : (vwSeed < 0.76 ? vec3(1.0, 0.74, 0.36) : vec3(0.46, 0.68, 1.0));
    // The tint's brightness still dims a star that recedes behind the selection.
    vec3 vwStar = mix(vwStellar, vwTint, 0.22) * (0.3 + 0.78 * max(vwTint.r, max(vwTint.g, vwTint.b)));
    float vwGranules = vwFbm(vwP * 4.2 + vec3(vwTime * 0.04, -vwTime * 0.025, vwTime * 0.03) + vwSeed * 9.0);
    float vwSpots = smoothstep(0.66, 0.8, vwFbm(vwP * 2.2 + vwSeed * 23.0));
    vec3 vwSurface = mix(vwStar * 0.55, vwStar * 1.14, smoothstep(0.3, 0.75, vwGranules)) * (1.0 - vwSpots * 0.3);
    totalEmissiveRadiance = vwSurface * (0.9 + vwRim * 0.7);
  `,
  repository: `
    float vwDay = dot(normalize(normal), normalize(vwToSun));
    float vwLit = smoothstep(-0.1, 0.42, vwDay);
    // A warm band at the terminator and a thin blue limb sell the sphere as a world.
    vec3 vwDusk = vec3(1.0, 0.56, 0.32) * smoothstep(0.2, 0.0, abs(vwDay)) * 0.1;
    totalEmissiveRadiance += vwAlbedo * (vwLit * 0.76 + 0.012) + vwAlbedo * vwDusk
      + vec3(0.42, 0.66, 1.0) * vwRim * (0.05 + 0.3 * vwLit);
  `,
  finding: `
    float vwVeins = smoothstep(0.56, 0.68, vwFbm(vwP * 5.5 + vwSeed * 21.0));
    totalEmissiveRadiance += vwTint * (vwVeins * 2.4 + vwRim * 1.2 + 0.22);
  `,
};

export interface CelestialMaterial extends MeshStandardMaterial {
  userData: { vwShader?: WebGLProgramParametersWithUniforms };
}

export function createCelestialMaterial(kind: Kind): CelestialMaterial {
  const material = new MeshStandardMaterial({
    color: "white",
    roughness: kind === "finding" ? 0.92 : kind === "repository" ? 0.96 : 0.82,
    metalness: kind === "finding" ? 0.12 : 0,
    flatShading: kind === "finding",
  }) as CelestialMaterial;
  material.onBeforeCompile = (shader) => {
    shader.uniforms.vwTime = { value: 0 };
    shader.vertexShader = shader.vertexShader
      .replace(
        "#include <common>",
        `#include <common>\nvarying vec3 vwLocal;\nvarying float vwSeed;\nvarying vec3 vwToSun;\nvarying float vwClass;${kind === "repository" ? "\nattribute vec3 vwSunAt;\nattribute float vwPlanetClass;" : ""}`,
      )
      .replace(
        "#include <begin_vertex>",
        [
          "#include <begin_vertex>",
          "vwLocal = position;",
          "vwToSun = vec3(0.0, 0.0, 1.0);",
          kind === "repository" ? "vwClass = vwPlanetClass;" : "vwClass = 0.0;",
          "#ifdef USE_INSTANCING",
          "vwSeed = fract(sin(dot(instanceMatrix[3].xyz, vec3(12.9898, 78.233, 37.719))) * 43758.5453);",
          // View-space direction from the surface to this planet's own sun.
          kind === "repository"
            ? "vwToSun = (viewMatrix * vec4(vwSunAt - (modelMatrix * instanceMatrix * vec4(position, 1.0)).xyz, 0.0)).xyz;"
            : "",
          "#else",
          "vwSeed = 0.0;",
          "#endif",
        ].join("\n"),
      );
    shader.fragmentShader = shader.fragmentShader
      .replace("#include <common>", `#include <common>\n${NOISE_GLSL}`)
      .replace(
        "#include <color_fragment>",
        `#include <color_fragment>\nvec3 vwTint = diffuseColor.rgb;\nvec3 vwP = normalize(vwLocal);\n${SPIN_GLSL[kind]}\n${SURFACE_GLSL[kind]}`,
      )
      .replace(
        "#include <emissivemap_fragment>",
        [
          "#include <emissivemap_fragment>",
          "float vwRim = pow(1.0 - clamp(dot(normalize(normal), normalize(vViewPosition)), 0.0, 1.0), 2.4);",
          EMISSIVE_GLSL[kind],
        ].join("\n"),
      );
    material.userData.vwShader = shader;
  };
  material.customProgramCacheKey = () => `vw-celestial-${kind}-v4`;
  return material;
}

/** Irregular, closed rock: vertices sharing a position share their displacement. */
export function createAsteroidGeometry(radius: number): BufferGeometry {
  const geometry = new IcosahedronGeometry(radius, 1);
  const position = geometry.attributes.position!;
  const offsets = new Map<string, number>();
  for (let index = 0; index < position.count; index += 1) {
    const x = position.getX(index);
    const y = position.getY(index);
    const z = position.getZ(index);
    const key = `${x.toFixed(4)}:${y.toFixed(4)}:${z.toFixed(4)}`;
    let scale = offsets.get(key);
    if (scale === undefined) {
      const hash = Math.abs(Math.sin(x * 127.1 + y * 311.7 + z * 74.7) * 43758.5453) % 1;
      scale = 0.72 + hash * 0.5;
      offsets.set(key, scale);
    }
    position.setXYZ(index, x * scale, y * scale * 0.82, z * scale);
  }
  geometry.computeVertexNormals();
  return geometry;
}

/* ------------------------------------------------------------ atmospheres */

const ATMOSPHERE_VERTEX = `
attribute vec3 sunAt;
varying vec3 vNormalWorld;
varying vec3 vToCamera;
varying vec3 vWorld;
varying vec3 vSun;
void main() {
  vec4 world = modelMatrix * instanceMatrix * vec4(position, 1.0);
  vWorld = world.xyz;
  vSun = sunAt;
  vNormalWorld = normalize(mat3(modelMatrix) * mat3(instanceMatrix) * normal);
  vToCamera = normalize(cameraPosition - world.xyz);
  gl_Position = projectionMatrix * viewMatrix * world;
}`;

const ATMOSPHERE_FRAGMENT = `
uniform vec3 color;
varying vec3 vNormalWorld;
varying vec3 vToCamera;
varying vec3 vWorld;
varying vec3 vSun;
void main() {
  float fresnel = pow(1.0 - abs(dot(vNormalWorld, vToCamera)), 4.0);
  float daylight = clamp(dot(vNormalWorld, normalize(vSun - vWorld)) * 0.8 + 0.4, 0.06, 1.0);
  gl_FragColor = vec4(color * daylight, fresnel * 0.55);
}`;

/** A body with the position of the sun that lights it. */
export interface LitBody {
  readonly position: NexusVec3;
  readonly scale: number;
  readonly sun: NexusVec3;
  readonly ring: boolean;
  readonly atmosphere: boolean;
}

function sunArray(bodies: readonly LitBody[]): Float32Array {
  const suns = new Float32Array(bodies.length * 3);
  bodies.forEach((body, index) => suns.set(body.sun, index * 3));
  return suns;
}

/** 0 gas giant, 1 temperate rocky world, 2 dry rocky world, 3 ice world. */
export type PlanetClass = 0 | 1 | 2 | 3;

export interface PlanetTraits {
  readonly planetClass: PlanetClass;
  readonly scale: number;
  readonly ring: boolean;
  readonly atmosphere: boolean;
}

function positionHash(position: NexusVec3, a: number, b: number, c: number, spread: number): number {
  const value = Math.sin(position[0] * a + position[1] * b + position[2] * c) * spread;
  return value - Math.floor(value);
}

/**
 * A planet's class follows its orbit the way real systems are built: small
 * rocky worlds close to the sun, gas giants and ice worlds further out. Only
 * gas giants carry rings and only rocky and ice worlds hold a thin atmosphere.
 * `band` is the orbit's place between the innermost (0) and outermost (1)
 * planetary orbit; a planet without a system falls back to its own seed.
 */
export function planetTraits(position: NexusVec3, band: number | null): PlanetTraits {
  const pick = positionHash(position, 41.3, 17.9, 29.1, 24634.6345);
  const size = positionHash(position, 7.13, 91.7, 53.9, 15731.743);
  const inner = band === null ? pick < 0.5 : band < 0.46;
  const planetClass: PlanetClass = inner ? (pick < 0.58 ? 1 : 2) : pick < 0.66 ? 0 : 3;
  const scale =
    planetClass === 0 ? 1.5 + size * 0.75 : planetClass === 3 ? 0.85 + size * 0.4 : 0.6 + size * 0.45;
  return {
    planetClass,
    scale,
    ring: planetClass === 0 && positionHash(position, 12.9898, 78.233, 37.719, 43758.5453) < 0.45,
    atmosphere: planetClass === 1 || planetClass === 3,
  };
}

/** Thin scattering shells around planets, lit from each planet's own sun. Never pickable. */
export function Atmospheres({
  centres,
  radius,
  color,
}: {
  readonly centres: readonly LitBody[];
  readonly radius: number;
  readonly color: string;
}) {
  const meshRef = useRef<InstancedMesh>(null);
  const scratch = useMemo(() => new Object3D(), []);
  const suns = useMemo(() => sunArray(centres), [centres]);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { color: { value: new Color() } },
        vertexShader: ATMOSPHERE_VERTEX,
        fragmentShader: ATMOSPHERE_FRAGMENT,
        transparent: true,
        depthWrite: false,
        blending: AdditiveBlending,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    (material.uniforms.color!.value as Color).set(color);
  }, [color, material]);

  useLayoutEffect(() => {
    const mesh = meshRef.current;
    if (!mesh) return;
    centres.forEach((centre, index) => {
      scratch.position.set(...centre.position);
      scratch.rotation.set(0, 0, 0);
      scratch.scale.setScalar(centre.scale);
      scratch.updateMatrix();
      mesh.setMatrixAt(index, scratch.matrix);
    });
    mesh.instanceMatrix.needsUpdate = true;
    mesh.computeBoundingSphere();
  }, [centres, scratch]);

  if (centres.length === 0) return null;
  return (
    <instancedMesh
      key={centres.length}
      ref={meshRef}
      args={[undefined, material, centres.length]}
      raycast={() => null}
      frustumCulled={false}
    >
      <sphereGeometry args={[radius * 1.16, 24, 16]}>
        <instancedBufferAttribute attach="attributes-sunAt" args={[suns, 3]} />
      </sphereGeometry>
    </instancedMesh>
  );
}

/* ------------------------------------------------------------- starfield */

const STAR_VERTEX = `
attribute float starSize;
attribute vec3 starColor;
varying vec3 vColor;
void main() {
  vColor = starColor;
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  gl_PointSize = starSize;
}`;

const STAR_FRAGMENT = `
varying vec3 vColor;
void main() {
  float d = length(gl_PointCoord - 0.5);
  float core = smoothstep(0.5, 0.0, d);
  gl_FragColor = vec4(vColor * core * core, core);
}`;

/**
 * A deterministic sky of a few thousand stars concentrated toward a tilted
 * galactic plane. It follows the camera, so it reads as infinitely far away.
 */
export function StarField({ count = 4200, animate = false }: { readonly count?: number; readonly animate?: boolean }) {
  const groupRef = useRef<Group>(null);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        vertexShader: STAR_VERTEX,
        fragmentShader: STAR_FRAGMENT,
        transparent: true,
        depthWrite: false,
        depthTest: false,
        blending: AdditiveBlending,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);

  const data = useMemo(() => {
    let state = 0x2f6b9d1;
    const random = () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
    const positions = new Float32Array(count * 3);
    const sizes = new Float32Array(count);
    const colors = new Float32Array(count * 3);
    const color = new Color();
    const tilt = 0.42;
    for (let index = 0; index < count; index += 1) {
      const u = random() * 2 - 1;
      const theta = random() * Math.PI * 2;
      // Half the stars hug the galactic plane.
      const latitude = index % 2 === 0 ? (random() - 0.5) * 0.36 : Math.asin(u);
      const x = Math.cos(latitude) * Math.cos(theta);
      const y0 = Math.sin(latitude);
      const z0 = Math.cos(latitude) * Math.sin(theta);
      const y = y0 * Math.cos(tilt) - z0 * Math.sin(tilt);
      const z = y0 * Math.sin(tilt) + z0 * Math.cos(tilt);
      positions.set([x * 140, y * 140, z * 140], index * 3);
      const magnitude = Math.pow(random(), 3.2);
      sizes[index] = 1.1 + magnitude * 3.4;
      const temperature = random();
      color.setRGB(
        temperature < 0.25 ? 0.72 : 1.0,
        temperature < 0.25 ? 0.82 : temperature > 0.85 ? 0.82 : 0.94,
        temperature > 0.85 ? 0.68 : 1.0,
      );
      color.multiplyScalar(0.35 + magnitude * 0.9);
      colors.set([color.r, color.g, color.b], index * 3);
    }
    return { positions, sizes, colors };
  }, [count]);

  useFrame((state, delta) => {
    const group = groupRef.current;
    if (!group) return;
    group.position.copy(state.camera.position);
    // The sky turns almost imperceptibly, so a resting view never looks frozen.
    if (animate) group.rotation.y += Math.min(delta, 0.05) * 0.0035;
  });

  return (
    <group ref={groupRef}>
      <points material={material} frustumCulled={false} renderOrder={-9} raycast={() => null}>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" args={[data.positions, 3]} />
          <bufferAttribute attach="attributes-starSize" args={[data.sizes, 1]} />
          <bufferAttribute attach="attributes-starColor" args={[data.colors, 3]} />
        </bufferGeometry>
      </points>
    </group>
  );
}

/* ---------------------------------------------------------------- corona */

const CORONA_VERTEX = `
varying vec2 vUv;
void main() {
  vUv = uv * 2.0 - 1.0;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
}`;

const CORONA_FRAGMENT = `
uniform vec3 color;
uniform float time;
uniform float disc;
uniform float strength;
varying vec2 vUv;
float hash2(vec2 p) {
  return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453);
}
float noise2(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash2(i), hash2(i + vec2(1.0, 0.0)), f.x),
             mix(hash2(i + vec2(0.0, 1.0)), hash2(i + vec2(1.0, 1.0)), f.x), f.y);
}
void main() {
  float r = length(vUv);
  float beyond = max(r - disc, 0.0);
  // Sampling noise on the unit circle keeps streamers seamless around the limb.
  vec2 limb = vUv / max(r, 0.0001);
  float streamers = noise2(limb * 5.0 + time * 0.03) * noise2(limb * 13.0 - time * 0.045 + 7.0);
  float halo = exp(-beyond * 10.0);
  float haze = exp(-beyond * 2.8) * 0.2;
  float rays = exp(-beyond * 3.6) * smoothstep(0.1, 0.62, streamers) * 0.3;
  float edge = 1.0 - smoothstep(0.7, 1.0, r);
  float outside = smoothstep(disc * 0.86, disc, r);
  float alpha = (halo * 0.62 + haze + rays) * edge * mix(0.2, 1.0, outside) * strength;
  gl_FragColor = vec4(mix(color, vec3(1.0, 0.97, 0.92), halo * 0.7), alpha);
}`;

const CORONA_REACH = 6;

/** Full strength from afar, a restrained rim once the camera is within a few radii. */
export function coronaStrength(distance: number, radius: number): number {
  if (!Number.isFinite(distance) || !Number.isFinite(radius) || radius <= 0) return 0;
  const near = radius * 3;
  const far = radius * 14;
  const t = Math.min(1, Math.max(0, (distance - near) / (far - near)));
  return 0.34 + 0.66 * t * t * (3 - 2 * t);
}

/**
 * A camera-facing corona around the organisation star. Unlike a size-attenuated
 * sprite it falls off with distance from the limb, and it dims as the camera
 * closes in, so approaching the core never washes the view out.
 */
export function StarCorona({
  position,
  radius,
  color,
  dark,
  animate,
}: {
  readonly position: NexusVec3;
  readonly radius: number;
  readonly color: string;
  readonly dark: boolean;
  readonly animate: boolean;
}) {
  const meshRef = useRef<Mesh>(null);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: {
          color: { value: new Color() },
          time: { value: 0 },
          disc: { value: 1 / CORONA_REACH },
          strength: { value: 1 },
        },
        vertexShader: CORONA_VERTEX,
        fragmentShader: CORONA_FRAGMENT,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    (material.uniforms.color!.value as Color).set(color);
    material.blending = dark ? AdditiveBlending : NormalBlending;
    material.needsUpdate = true;
  }, [color, dark, material]);

  useFrame((state) => {
    const mesh = meshRef.current;
    if (!mesh) return;
    mesh.quaternion.copy(state.camera.quaternion);
    const distance = state.camera.position.distanceTo(mesh.position);
    material.uniforms.strength!.value = coronaStrength(distance, radius) * (dark ? 1 : 0.45);
    if (animate) material.uniforms.time!.value = state.clock.elapsedTime;
  });

  return (
    <mesh ref={meshRef} position={position} material={material} raycast={() => null} frustumCulled={false} renderOrder={2}>
      <planeGeometry args={[radius * CORONA_REACH * 2, radius * CORONA_REACH * 2]} />
    </mesh>
  );
}

/* ----------------------------------------------------------------- rings */

const RING_INNER = 1.5;
const RING_OUTER = 2.15;

const RING_VERTEX = `
uniform float planetRadius;
attribute vec3 sunAt;
varying vec3 vSun;
varying float vBand;
varying float vSeed;
varying vec3 vWorld;
varying vec3 vCentre;
varying float vPlanetRadius;
void main() {
  vec4 world = modelMatrix * instanceMatrix * vec4(position, 1.0);
  vWorld = world.xyz;
  vSun = sunAt;
  vCentre = (modelMatrix * instanceMatrix * vec4(0.0, 0.0, 0.0, 1.0)).xyz;
  vPlanetRadius = planetRadius * length(instanceMatrix[0].xyz);
  vBand = (length(position.xy) / planetRadius - ${RING_INNER.toFixed(2)}) / ${(RING_OUTER - RING_INNER).toFixed(2)};
  vSeed = fract(sin(dot(instanceMatrix[3].xyz, vec3(12.9898, 78.233, 37.719))) * 43758.5453);
  gl_Position = projectionMatrix * viewMatrix * world;
}`;

const RING_FRAGMENT = `
uniform float lit;
varying vec3 vSun;
varying float vBand;
varying float vSeed;
varying vec3 vWorld;
varying vec3 vCentre;
varying float vPlanetRadius;
float ringHash(float n) {
  return fract(sin(n * 91.345) * 47453.5453);
}
float ringNoise(float x) {
  float i = floor(x);
  float f = fract(x);
  f = f * f * (3.0 - 2.0 * f);
  return mix(ringHash(i), ringHash(i + 1.0), f);
}
void main() {
  float lanes = 0.55 * ringNoise(vBand * 9.0 + vSeed * 31.0) + 0.45 * ringNoise(vBand * 38.0 + vSeed * 77.0);
  float division = smoothstep(0.0, 0.035, abs(vBand - (0.52 + 0.2 * (vSeed - 0.5))));
  float edges = smoothstep(0.0, 0.05, vBand) * (1.0 - smoothstep(0.9, 1.0, vBand));
  // The planet casts a true shadow across its own ring.
  vec3 toSun = normalize(vSun - vWorld);
  vec3 toCentre = vCentre - vWorld;
  float along = dot(toCentre, toSun);
  float miss = sqrt(max(dot(toCentre, toCentre) - along * along, 0.0));
  float open = 0.12 + 0.88 * smoothstep(vPlanetRadius * 0.92, vPlanetRadius * 1.08, miss);
  float shadow = mix(1.0, open, step(0.0, along) * lit);
  vec3 dust = mix(vec3(0.62, 0.56, 0.48), vec3(0.86, 0.84, 0.8), ringNoise(vBand * 5.0 + vSeed * 13.0));
  gl_FragColor = vec4(dust * shadow * (0.34 + 0.34 * lit), (0.14 + 0.5 * lanes) * division * edges);
}`;

/** Dust rings on some gas giants. Decorative only, never pickable. */
export function PlanetRings({
  centres,
  radius,
  dark,
}: {
  readonly centres: readonly LitBody[];
  readonly radius: number;
  readonly dark: boolean;
}) {
  const meshRef = useRef<InstancedMesh>(null);
  const scratch = useMemo(() => new Object3D(), []);
  const ringed = useMemo(() => centres.filter((centre) => centre.ring), [centres]);
  const suns = useMemo(() => sunArray(ringed), [ringed]);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { planetRadius: { value: 1 }, lit: { value: 1 } },
        vertexShader: RING_VERTEX,
        fragmentShader: RING_FRAGMENT,
        transparent: true,
        depthWrite: false,
        side: DoubleSide,
      }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    material.uniforms.planetRadius!.value = radius;
    material.uniforms.lit!.value = dark ? 1 : 0;
  }, [dark, material, radius]);

  useLayoutEffect(() => {
    const mesh = meshRef.current;
    if (!mesh) return;
    ringed.forEach((centre, index) => {
      const [x, y, z] = centre.position;
      scratch.position.set(x, y, z);
      scratch.rotation.set(-Math.PI / 2 + Math.sin(x * 3.1 + z * 1.7) * 0.42, Math.sin(y * 2.3 + x * 0.9) * 0.3, 0);
      scratch.scale.setScalar(centre.scale);
      scratch.updateMatrix();
      mesh.setMatrixAt(index, scratch.matrix);
    });
    mesh.instanceMatrix.needsUpdate = true;
    mesh.computeBoundingSphere();
  }, [ringed, scratch]);

  if (ringed.length === 0) return null;
  return (
    <instancedMesh
      key={ringed.length}
      ref={meshRef}
      args={[undefined, material, ringed.length]}
      raycast={() => null}
      frustumCulled={false}
    >
      <ringGeometry args={[radius * RING_INNER, radius * RING_OUTER, 64, 1]}>
        <instancedBufferAttribute attach="attributes-sunAt" args={[suns, 3]} />
      </ringGeometry>
    </instancedMesh>
  );
}

/* ---------------------------------------------------------------- galaxy */

const GALAXY_VERTEX = `
attribute float dustSize;
attribute vec3 dustColor;
uniform float pixelRatio;
varying vec3 vColor;
varying float vNear;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  float depth = max(-mv.z, 0.001);
  gl_PointSize = clamp(dustSize * pixelRatio * (220.0 / depth), 1.0, 72.0);
  vColor = dustColor;
  // Dust thins out right in front of the lens instead of veiling a close inspection.
  vNear = smoothstep(8.0, 62.0, depth);
}`;

const GALAXY_FRAGMENT = `
uniform float opacity;
varying vec3 vColor;
varying float vNear;
void main() {
  float d = length(gl_PointCoord - 0.5);
  float soft = smoothstep(0.5, 0.0, d);
  gl_FragColor = vec4(vColor, soft * soft * opacity * vNear);
}`;

/**
 * Looking along the disc stacks every arm into one line of sight. The dust
 * yields as the view drops toward the plane, so a system inspected from inside
 * the disc is not buried in glare.
 */
export function discPresence(camera: { readonly x: number; readonly y: number; readonly z: number }): number {
  const distance = Math.hypot(camera.x, camera.y, camera.z);
  if (!Number.isFinite(distance) || distance <= 0) return 0.25;
  const elevation = Math.abs(camera.y) / distance;
  const t = Math.min(1, Math.max(0, (elevation - 0.08) / 0.34));
  return 0.25 + 0.75 * t * t * (3 - 2 * t);
}

export interface GalaxyShape {
  readonly arms: number;
  readonly innerRadius: number;
  readonly outerRadius: number;
  readonly twist: number;
  readonly halfThickness: number;
}

/**
 * The stellar disc the estate sits in: a warm bulge and spiral arms of dust
 * following the same arm curve the layout places systems on. It is scenery
 * only: deterministic, never pickable, and it encodes no record.
 */
export function GalaxyDisc({
  shape,
  count,
  dark,
}: {
  readonly shape: GalaxyShape;
  readonly count: number;
  readonly dark: boolean;
}) {
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { opacity: { value: 1 }, pixelRatio: { value: 1 } },
        vertexShader: GALAXY_VERTEX,
        fragmentShader: GALAXY_FRAGMENT,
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

  const data = useMemo(() => {
    let state = 0x51f15e7;
    const random = () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
    // Sum of uniforms: a cheap bell curve for scatter around an arm.
    const bell = () => (random() + random() + random() - 1.5) / 1.5;
    const positions = new Float32Array(count * 3);
    const sizes = new Float32Array(count);
    const colors = new Float32Array(count * 3);
    const warm = new Color(1.0, 0.82, 0.58);
    const cool = new Color(0.52, 0.68, 1.0);
    const blush = new Color(1.0, 0.5, 0.62);
    const color = new Color();
    const span = shape.outerRadius - shape.innerRadius;
    for (let index = 0; index < count; index += 1) {
      const pick = random();
      let x: number;
      let y: number;
      let z: number;
      let t: number;
      if (pick < 0.2) {
        // Central bulge: dense, warm and slightly thicker than the disc.
        const radius = Math.pow(random(), 1.7) * shape.innerRadius * 0.95;
        const angle = random() * Math.PI * 2;
        x = Math.cos(angle) * radius;
        z = Math.sin(angle) * radius;
        y = bell() * shape.halfThickness * 1.3 * (1 - radius / (shape.innerRadius * 1.4));
        t = -0.35 + radius / shape.innerRadius * 0.35;
      } else {
        // Arms extend a little past both ends of the populated band and fan out with radius.
        t = -0.32 + random() * 1.5;
        const arm = Math.floor(random() * shape.arms);
        const angle = (arm / shape.arms) * Math.PI * 2 + t * shape.twist;
        const radius = shape.innerRadius + t * span;
        const spread = (pick < 0.42 ? 7.5 : 2.8) * (0.55 + 0.6 * Math.max(t, 0));
        const along = bell() * spread;
        const across = bell() * spread;
        x = Math.cos(angle) * (radius + across) - Math.sin(angle) * along;
        z = Math.sin(angle) * (radius + across) + Math.cos(angle) * along;
        y = bell() * shape.halfThickness * 0.85;
      }
      positions.set([x, y, z], index * 3);
      const outward = Math.min(1, Math.max(0, (t + 0.35) / 1.1));
      color.copy(warm).lerp(cool, outward);
      // Sparse pink knots along the arms, like star-forming regions.
      if (pick > 0.42 && random() < 0.07) color.copy(blush);
      const magnitude = Math.pow(random(), 4);
      const fade = 1 - 0.45 * Math.max(0, t - 0.75);
      if (index % 6 === 0) {
        // Wide, faint sprites overlap into the continuous glow of unresolved stars.
        color.multiplyScalar(0.05 * fade * (pick < 0.2 ? 0.55 : 1));
        sizes[index] = 9 + random() * 9;
      } else {
        color.multiplyScalar((0.2 + magnitude * 0.6) * fade * (pick < 0.2 ? 0.7 : 1));
        sizes[index] = 0.5 + magnitude * 1.5;
      }
      colors.set([color.r, color.g, color.b], index * 3);
    }
    return { positions, sizes, colors };
  }, [count, shape]);

  useFrame((state) => {
    material.uniforms.pixelRatio!.value = state.gl.getPixelRatio();
    material.uniforms.opacity!.value = (dark ? 0.46 : 0.16) * discPresence(state.camera.position);
  });

  return (
    <points material={material} frustumCulled={false} raycast={() => null} renderOrder={-5}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[data.positions, 3]} />
        <bufferAttribute attach="attributes-dustSize" args={[data.sizes, 1]} />
        <bufferAttribute attach="attributes-dustColor" args={[data.colors, 3]} />
      </bufferGeometry>
    </points>
  );
}
