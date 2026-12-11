"use client";

import { useEffect, useMemo, useRef } from "react";
import { useFrame, useThree } from "@react-three/fiber";
import {
  AdditiveBlending,
  BackSide,
  ClampToEdgeWrapping,
  Color,
  DoubleSide,
  EdgesGeometry,
  Group,
  HalfFloatType,
  IcosahedronGeometry,
  LinearFilter,
  Mesh,
  MeshBasicMaterial,
  NormalBlending,
  OrthographicCamera,
  PlaneGeometry,
  RepeatWrapping,
  Scene,
  ShaderMaterial,
  Vector2,
  WebGLRenderTarget,
} from "three";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";
import { RenderPass } from "three/examples/jsm/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";

import type { NexusVec3 } from "@repocheck/nexus/types";

/* ------------------------------------------------------------------ arcs */

export const ARC_SEGMENTS = 10;

/** Relationships arc above the disc so overlapping straight lines separate in depth. */
export function arcControl(source: NexusVec3, target: NexusVec3): NexusVec3 {
  const length = Math.hypot(target[0] - source[0], target[1] - source[1], target[2] - source[2]);
  return [
    (source[0] + target[0]) / 2,
    (source[1] + target[1]) / 2 + length * 0.17,
    (source[2] + target[2]) / 2,
  ];
}

export function arcPoint(source: NexusVec3, control: NexusVec3, target: NexusVec3, t: number): NexusVec3 {
  const a = (1 - t) * (1 - t);
  const b = 2 * (1 - t) * t;
  const c = t * t;
  return [
    a * source[0] + b * control[0] + c * target[0],
    a * source[1] + b * control[1] + c * target[1],
    a * source[2] + b * control[2] + c * target[2],
  ];
}

/* -------------------------------------------------------------- backdrop */

const BACKDROP_VERTEX = `
varying vec2 vUv;
void main() {
  vUv = uv;
  gl_Position = vec4(position.xy, 0.0, 1.0);
}`;

const BACKDROP_FRAGMENT = `
uniform vec3 base;
uniform vec3 tintA;
uniform vec3 tintB;
uniform float nebula;
varying vec2 vUv;

float hash(vec3 p) {
  p = fract(p * 0.3183099 + vec3(0.1, 0.2, 0.3));
  p *= 17.0;
  return fract(p.x * p.y * p.z * (p.x + p.y + p.z));
}

float noise(vec3 p) {
  vec3 i = floor(p);
  vec3 f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(mix(hash(i), hash(i + vec3(1.0, 0.0, 0.0)), f.x),
        mix(hash(i + vec3(0.0, 1.0, 0.0)), hash(i + vec3(1.0, 1.0, 0.0)), f.x), f.y),
    mix(mix(hash(i + vec3(0.0, 0.0, 1.0)), hash(i + vec3(1.0, 0.0, 1.0)), f.x),
        mix(hash(i + vec3(0.0, 1.0, 1.0)), hash(i + vec3(1.0, 1.0, 1.0)), f.x), f.y),
    f.z);
}

float fbm(vec3 p) {
  float value = 0.0;
  float amplitude = 0.5;
  for (int octave = 0; octave < 4; octave++) {
    value += amplitude * noise(p);
    p *= 2.03;
    amplitude *= 0.5;
  }
  return value;
}

void main() {
  // Baked once from an equirectangular quad: longitude and latitude give the sky direction.
  float longitude = (vUv.x - 0.5) * 6.28318530718;
  float latitude = (vUv.y - 0.5) * 3.14159265359;
  vec3 d = vec3(cos(latitude) * cos(longitude), sin(latitude), cos(latitude) * sin(longitude));
  // Domain-warped clouds read as filaments rather than uniform smoke.
  vec3 warp = vec3(fbm(d * 1.7 + 4.1), fbm(d * 1.7 + 9.3), fbm(d * 1.7 + 15.7)) - 0.5;
  float cloudA = fbm(d * 2.2 + warp * 1.9);
  float cloudB = fbm(d * 3.1 - warp * 1.6 + 11.7);
  float veil = fbm(d * 6.5 + warp * 2.4 + 2.2);
  // Tilted galactic plane with a warm core, cool arms and dark dust lanes.
  float tilt = 0.42;
  float planeY = d.y * cos(tilt) - d.z * sin(tilt);
  float planeZ = d.y * sin(tilt) + d.z * cos(tilt);
  float band = exp(-abs(planeY + 0.06 * sin(d.x * 3.0)) * 6.5);
  float bulge = exp(-length(vec2(d.x - 0.55, planeY)) * 3.2);
  float dust = smoothstep(0.42, 0.68, fbm(vec3(d.x * 7.0, planeY * 22.0, planeZ * 7.0) + 3.1));
  float starsInBand = fbm(d * 26.0);
  vec3 milky = mix(vec3(0.42, 0.50, 0.72), vec3(0.95, 0.80, 0.62), bulge);
  vec3 color = base * 0.55;
  color += milky * band * (0.012 + pow(starsInBand, 4.0) * 0.09) * (1.0 - dust * 0.95) * nebula;
  color += vec3(1.0, 0.86, 0.68) * bulge * 0.035 * (1.0 - dust * 0.9) * nebula;
  float massA = smoothstep(0.5, 0.86, cloudA);
  float massB = smoothstep(0.54, 0.9, cloudB);
  color += tintA * massA * (0.035 + 0.075 * veil) * nebula;
  color += tintB * massB * (0.035 + 0.07 * veil) * nebula;
  // A faint warm rim where the two clouds meet keeps the sky from reading as two flat tints.
  color += vec3(0.9, 0.62, 0.5) * massA * massB * 0.05 * nebula;

  gl_FragColor = vec4(color, 1.0);
}`;

const SKY_VERTEX = `
varying vec3 vDirection;
void main() {
  vDirection = normalize(position);
  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
}`;

const SKY_FRAGMENT = `
uniform sampler2D sky;
varying vec3 vDirection;
void main() {
  vec3 d = normalize(vDirection);
  vec2 uv = vec2(atan(d.z, d.x) / 6.28318530718 + 0.5, asin(clamp(d.y, -1.0, 1.0)) / 3.14159265359 + 0.5);
  gl_FragColor = vec4(texture2D(sky, uv).rgb, 1.0);
}`;

const SKY_WIDTH = 2048;
const SKY_HEIGHT = 1024;

/**
 * A distant nebula sphere that follows the camera: depth and atmosphere without
 * implying data. The procedural sky takes dozens of noise lookups per pixel, so
 * it is painted once into a texture and each frame only samples it. The sky
 * itself is therefore static; the star field supplies the slow motion.
 */
export function Backdrop({
  base,
  tintA,
  tintB,
  dark,
}: {
  readonly base: string;
  readonly tintA: string;
  readonly tintB: string;
  readonly dark: boolean;
}) {
  const groupRef = useRef<Group>(null);
  const { gl, invalidate } = useThree();
  const bake = useMemo(() => {
    const target = new WebGLRenderTarget(SKY_WIDTH, SKY_HEIGHT, {
      type: HalfFloatType,
      minFilter: LinearFilter,
      magFilter: LinearFilter,
      wrapS: RepeatWrapping,
      wrapT: ClampToEdgeWrapping,
      depthBuffer: false,
      generateMipmaps: false,
    });
    const painter = new ShaderMaterial({
      uniforms: {
        base: { value: new Color() },
        tintA: { value: new Color() },
        tintB: { value: new Color() },
        nebula: { value: 1 },
      },
      vertexShader: BACKDROP_VERTEX,
      fragmentShader: BACKDROP_FRAGMENT,
      depthWrite: false,
      depthTest: false,
    });
    const quad = new Mesh(new PlaneGeometry(2, 2), painter);
    quad.frustumCulled = false;
    const stage = new Scene();
    stage.add(quad);
    return { target, painter, quad, stage, camera: new OrthographicCamera(-1, 1, 1, -1, 0, 1) };
  }, []);
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { sky: { value: bake.target.texture } },
        vertexShader: SKY_VERTEX,
        fragmentShader: SKY_FRAGMENT,
        side: BackSide,
        depthWrite: false,
        depthTest: false,
      }),
    [bake],
  );
  useEffect(
    () => () => {
      material.dispose();
      bake.painter.dispose();
      bake.quad.geometry.dispose();
      bake.target.dispose();
    },
    [bake, material],
  );
  useEffect(() => {
    bake.painter.uniforms.base!.value.set(base);
    bake.painter.uniforms.tintA!.value.set(tintA);
    bake.painter.uniforms.tintB!.value.set(tintB);
    bake.painter.uniforms.nebula!.value = dark ? 1 : 0.35;
    const previous = gl.getRenderTarget();
    gl.setRenderTarget(bake.target);
    gl.render(bake.stage, bake.camera);
    gl.setRenderTarget(previous);
    invalidate();
  }, [bake, base, dark, gl, invalidate, tintA, tintB]);

  useFrame((state) => {
    groupRef.current?.position.copy(state.camera.position);
  });

  return (
    <group ref={groupRef} renderOrder={-10}>
      <mesh material={material} renderOrder={-10} frustumCulled={false} raycast={() => null}>
        <sphereGeometry args={[160, 48, 32]} />
      </mesh>
    </group>
  );
}

/* ----------------------------------------------------------------- bloom */

/**
 * Tightly thresholded bloom: only emissive selection, anomalies, the core and
 * energy flow cross the threshold. Taking over rendering at priority 1.
 */
export function Bloom({ strength }: { readonly strength: number }) {
  const { gl, scene, camera, size } = useThree();
  const pipeline = useMemo(() => {
    const composer = new EffectComposer(gl);
    composer.addPass(new RenderPass(scene, camera));
    const bloom = new UnrealBloomPass(new Vector2(256, 256), strength, 0.62, 0.58);
    composer.addPass(bloom);
    const output = new OutputPass();
    composer.addPass(output);
    return { composer, bloom, output };
    // Strength is applied below without rebuilding render targets.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [camera, gl, scene]);

  useEffect(() => () => {
    // EffectComposer owns its buffers, but does not dispose added passes.
    pipeline.bloom.dispose();
    // This Three version leaves the high-pass material out of pass.dispose().
    pipeline.bloom.materialHighPassFilter.dispose();
    pipeline.output.dispose();
    pipeline.composer.dispose();
  }, [pipeline]);
  useEffect(() => {
    pipeline.composer.setPixelRatio(gl.getPixelRatio());
    pipeline.composer.setSize(size.width, size.height);
  }, [gl, pipeline, size.height, size.width]);
  useEffect(() => {
    pipeline.bloom.strength = strength;
  }, [pipeline, strength]);

  useFrame(() => {
    pipeline.composer.render();
  }, 1);

  return null;
}

/* ------------------------------------------------------------ polar grid */

/** A precision reference plane below the universe; fades out with distance. */
export function PolarGrid({ edge, canvas }: { readonly edge: string; readonly canvas: string }) {
  const geometry = useMemo(() => {
    const positions: number[] = [];
    const colors: number[] = [];
    const near = new Color(edge);
    const far = new Color(canvas);
    const level = -10;
    const color = new Color();
    const push = (x: number, z: number) => {
      const fade = Math.min(1, Math.hypot(x, z) / 52);
      color.copy(near).lerp(far, 0.25 + fade * 0.75);
      positions.push(x, level, z);
      colors.push(color.r, color.g, color.b);
    };
    for (let radius = 8; radius <= 48; radius += 8) {
      const segments = 96;
      for (let index = 0; index < segments; index += 1) {
        const a = (index / segments) * Math.PI * 2;
        const b = ((index + 1) / segments) * Math.PI * 2;
        push(Math.cos(a) * radius, Math.sin(a) * radius);
        push(Math.cos(b) * radius, Math.sin(b) * radius);
      }
    }
    for (let spoke = 0; spoke < 24; spoke += 1) {
      const a = (spoke / 24) * Math.PI * 2;
      push(Math.cos(a) * 8, Math.sin(a) * 8);
      push(Math.cos(a) * 48, Math.sin(a) * 48);
    }
    return { positions: new Float32Array(positions), colors: new Float32Array(colors) };
  }, [canvas, edge]);

  return (
    <lineSegments frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[geometry.positions, 3]} />
        <bufferAttribute attach="attributes-color" args={[geometry.colors, 3]} />
      </bufferGeometry>
      <lineBasicMaterial vertexColors transparent opacity={0.55} depthWrite={false} />
    </lineSegments>
  );
}

/* --------------------------------------------------------- core instrument */

/** A slowly turning lattice and gimbal rings around the organisation core. */
export function CoreInstrument({
  color,
  animate,
  dark,
}: {
  readonly color: string;
  readonly animate: boolean;
  readonly dark: boolean;
}) {
  const latticeRef = useRef<Group>(null);
  const gimbalRef = useRef<Group>(null);
  const lattice = useMemo(() => new EdgesGeometry(new IcosahedronGeometry(2.3, 1)), []);
  useEffect(() => () => lattice.dispose(), [lattice]);

  useFrame((_, delta) => {
    if (!animate) return;
    if (latticeRef.current) latticeRef.current.rotation.y += delta * 0.09;
    if (gimbalRef.current) {
      gimbalRef.current.rotation.z += delta * 0.05;
      gimbalRef.current.rotation.x -= delta * 0.03;
    }
  });

  return (
    <group raycast={() => null}>
      <group ref={latticeRef}>
        <lineSegments geometry={lattice} raycast={() => null}>
          <lineBasicMaterial color={color} transparent opacity={dark ? 0.42 : 0.6} depthWrite={false} />
        </lineSegments>
      </group>
      <group ref={gimbalRef}>
        <mesh rotation={[Math.PI / 2, 0, 0]} raycast={() => null}>
          <torusGeometry args={[3.1, 0.018, 6, 128]} />
          <meshBasicMaterial color={color} transparent opacity={0.7} />
        </mesh>
        <mesh rotation={[0.35, 0.9, 0]} raycast={() => null}>
          <torusGeometry args={[3.6, 0.012, 6, 128]} />
          <meshBasicMaterial color={color} transparent opacity={0.4} />
        </mesh>
      </group>
    </group>
  );
}

/* ------------------------------------------------------ selection ripple */

/** One expanding ring when the selection changes (motion-event, 900 ms). */
export function SelectionRipple({
  position,
  selectionKey,
  color,
  enabled,
  radius,
}: {
  readonly position: NexusVec3 | null;
  readonly selectionKey: string | null;
  readonly color: string;
  readonly enabled: boolean;
  readonly radius: number;
}) {
  const meshRef = useRef<Mesh>(null);
  const startRef = useRef<number | null>(null);
  const { invalidate } = useThree();
  const material = useMemo(
    () => new MeshBasicMaterial({ transparent: true, depthWrite: false, side: DoubleSide, blending: AdditiveBlending }),
    [],
  );
  useEffect(() => () => material.dispose(), [material]);
  useEffect(() => {
    material.color.set(color);
  }, [color, material]);
  useEffect(() => {
    startRef.current = enabled && selectionKey !== null ? -1 : null;
    invalidate();
  }, [enabled, invalidate, selectionKey]);

  useFrame((state) => {
    const mesh = meshRef.current;
    if (!mesh) return;
    if (startRef.current === -1) startRef.current = state.clock.elapsedTime;
    const start = startRef.current;
    if (start === null || position === null) {
      mesh.visible = false;
      return;
    }
    const progress = Math.min(1, (state.clock.elapsedTime - start) / 0.9);
    const eased = 1 - Math.pow(1 - progress, 3);
    mesh.visible = progress < 1;
    mesh.position.set(position[0], position[1], position[2]);
    mesh.quaternion.copy(state.camera.quaternion);
    mesh.scale.setScalar(1 + eased * 3.2);
    material.opacity = (1 - progress) * 0.85;
    if (progress < 1) state.invalidate();
    else startRef.current = null;
  });

  return (
    <mesh ref={meshRef} material={material} visible={false} raycast={() => null} frustumCulled={false}>
      <ringGeometry args={[radius * 0.92, radius, 64]} />
    </mesh>
  );
}

/* -------------------------------------------------------- flow particles */

const PARTICLE_VERTEX = `
attribute vec3 arcStart;
attribute vec3 arcControl;
attribute vec3 arcEnd;
attribute float seed;
attribute vec3 particleColor;
uniform float time;
uniform float size;
varying vec3 vColor;
varying float vFade;
void main() {
  float t = fract(seed + time * 0.23);
  float a = (1.0 - t) * (1.0 - t);
  float b = 2.0 * (1.0 - t) * t;
  float c = t * t;
  vec3 p = a * arcStart + b * arcControl + c * arcEnd;
  vec4 mv = modelViewMatrix * vec4(p, 1.0);
  gl_Position = projectionMatrix * mv;
  // Packets stay sparks at any range instead of swelling into soft discs up close.
  gl_PointSize = clamp(size * (180.0 / -mv.z), 2.0, 11.0);
  vColor = particleColor;
  vFade = smoothstep(0.0, 0.12, t) * (1.0 - smoothstep(0.85, 1.0, t));
}`;

const PARTICLE_FRAGMENT = `
varying vec3 vColor;
varying float vFade;
void main() {
  float d = length(gl_PointCoord - 0.5);
  float glow = smoothstep(0.5, 0.0, d);
  float core = smoothstep(0.2, 0.0, d);
  gl_FragColor = vec4(mix(vColor, vec3(1.0), core * 0.55) * (0.7 + core * 1.5), glow * glow * vFade);
}`;

export interface FlowParticleArc {
  readonly source: NexusVec3;
  readonly control: NexusVec3;
  readonly target: NexusVec3;
  readonly color: string;
}

/** Energy packets travel along meaningful relationships toward risk. Hidden in reduced visual modes. */
export function FlowParticles({
  arcs,
  dark,
  animate,
}: {
  readonly arcs: readonly FlowParticleArc[];
  readonly dark: boolean;
  readonly animate: boolean;
}) {
  const material = useMemo(
    () =>
      new ShaderMaterial({
        uniforms: { time: { value: 0 }, size: { value: 2.6 } },
        vertexShader: PARTICLE_VERTEX,
        fragmentShader: PARTICLE_FRAGMENT,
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
    const perArc = 3;
    const count = arcs.length * perArc;
    const start = new Float32Array(count * 3);
    const control = new Float32Array(count * 3);
    const end = new Float32Array(count * 3);
    const seeds = new Float32Array(count);
    const colors = new Float32Array(count * 3);
    const color = new Color();
    arcs.forEach((arc, arcIndex) => {
      color.set(arc.color);
      for (let k = 0; k < perArc; k += 1) {
        const index = arcIndex * perArc + k;
        start.set(arc.source, index * 3);
        control.set(arc.control, index * 3);
        end.set(arc.target, index * 3);
        seeds[index] = k / perArc + ((arcIndex * 0.618) % 1) * 0.2;
        colors.set([color.r, color.g, color.b], index * 3);
      }
    });
    return { start, control, end, seeds, colors, count, positions: new Float32Array(count * 3) };
  }, [arcs]);

  useFrame((state) => {
    if (animate) material.uniforms.time!.value = state.clock.elapsedTime;
  });

  if (data.count === 0) return null;
  return (
    <points material={material} frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[data.positions, 3]} />
        <bufferAttribute attach="attributes-arcStart" args={[data.start, 3]} />
        <bufferAttribute attach="attributes-arcControl" args={[data.control, 3]} />
        <bufferAttribute attach="attributes-arcEnd" args={[data.end, 3]} />
        <bufferAttribute attach="attributes-seed" args={[data.seeds, 1]} />
        <bufferAttribute attach="attributes-particleColor" args={[data.colors, 3]} />
      </bufferGeometry>
    </points>
  );
}
