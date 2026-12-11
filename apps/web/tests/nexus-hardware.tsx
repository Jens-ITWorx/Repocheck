import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import type { Camera, Object3D, WebGLRenderer } from "three";

import { NexusCanvas } from "../components/nexus/canvas";
import { createNexusBenchmark } from "@repocheck/nexus/fixtures";
import type {
  NexusLayout,
  NexusRenderMetrics,
  NexusScene,
} from "@repocheck/nexus/types";
import {
  classifyHardwareRenderer,
  LONG_FRAME_THRESHOLD_MS,
  summarizeActiveCapture,
} from "./nexus-hardware-metrics";

declare const __NEXUS_LAYOUT_WORKER_SOURCE__: string;
declare const __NEXUS_BENCHMARK_FIXTURE__: "medium" | "large";
declare const __NEXUS_SOURCE_METADATA__: {
  readonly head: string;
  readonly tree: string;
  readonly branch: string;
  readonly sourceDigest: string;
  readonly status: string;
  readonly trackedDirtyPaths: readonly string[];
  readonly untrackedInputPaths: readonly string[];
  readonly inputDigests: Readonly<Record<string, string>>;
};

type RendererStatus = "pending" | "reported" | "generic" | "software" | "unavailable";
type HardwareClass = "unknown" | "A" | "B" | "C";

interface RendererEvidence {
  readonly status: RendererStatus;
  readonly renderer: string;
  readonly version: string;
  readonly source: string;
}

interface FrameGroup {
  readonly rafTimestamp: number;
  readonly renderedAt: number;
  readonly cameraMoved: boolean;
  directInputRecent: boolean;
  directInputEventCount: number;
  readonly captureId: number | null;
  callDurationMs: number;
  drawCalls: number;
  triangles: number;
}

interface ActiveCapture {
  readonly id: number;
  readonly startedAt: number;
  manualCameraInteractionObserved: boolean;
  renderFramesObserved: number;
  motionFrameCount: number;
  firstMotionTimestamp: number | null;
  lastMotionTimestamp: number | null;
  lastMotionFrame: FrameGroup | null;
  nonMotionFrameSinceLastMotion: boolean;
  readonly inputEventTimestampsMs: number[];
  readonly activeMotionIntervalsMs: number[];
  readonly sustainedInputStallIntervalsMs: number[];
  readonly demandIdleGapsMs: number[];
  readonly renderCallDurationsMs: number[];
  readonly canvasFrameSamplesMs: number[];
  maxDrawCalls: number;
  maxTriangles: number;
  maxInstances: number;
}

interface CaptureResult {
  readonly startedAt: number;
  readonly durationMs: number;
  readonly activeMotionSpanMs: number;
  readonly manualCameraInteractionObserved: boolean;
  readonly renderFramesObserved: number;
  readonly motionFrameCount: number;
  readonly activeMotionIntervalsMs: readonly number[];
  readonly sustainedInputStallIntervalsMs: readonly number[];
  readonly demandIdleGapsMs: readonly number[];
  readonly renderCallDurationsMs: readonly number[];
  readonly canvasFrameSamplesMs: readonly number[];
  readonly maxDrawCalls: number;
  readonly maxTriangles: number;
  readonly maxInstances: number;
}

interface ProbeSnapshot {
  readonly renderedFrameGroups: number;
  readonly visibleQuietNoRenderMs: number;
  readonly longestVisibleQuietGapMs: number;
  readonly completedVisibleDemandGaps: number;
  readonly longestCompletedVisibleDemandGapMs: number;
  readonly capturing: boolean;
  readonly activeCapture: CaptureResult | null;
}

const fixtureSize = __NEXUS_BENCHMARK_FIXTURE__;
const scene: NexusScene = createNexusBenchmark(fixtureSize);
const MemoizedNexusCanvas = memo(NexusCanvas);
const MAX_INTERVAL_FOR_ACTIVE_FPS_MS = 250;
const DIRECT_INPUT_TAIL_MS = 550;
const CAMERA_QUIET_TAIL_MS = 650;
const IDLE_DEMAND_GAP_MS = 250;

function poseChanged(left: readonly number[], right: readonly number[]): boolean {
  const positionDelta =
    (left[0] - right[0]) ** 2 +
    (left[1] - right[1]) ** 2 +
    (left[2] - right[2]) ** 2;
  const quaternionDot = Math.abs(
    left[3] * right[3] +
    left[4] * right[4] +
    left[5] * right[5] +
    left[6] * right[6],
  );
  return positionDelta > 1e-8 || quaternionDot < 1 - 1e-8;
}

function formatMilliseconds(value: number | null | undefined, digits = 1): string {
  return value === null || value === undefined || !Number.isFinite(value)
    ? "—"
    : value.toFixed(digits) + " ms";
}

function formatFps(value: number | null): string {
  return value === null ? "—" : value.toFixed(1) + " FPS";
}

function inspectRenderer(): RendererEvidence {
  const canvas = document.querySelector<HTMLCanvasElement>("[data-nexus-canvas] canvas");
  if (!canvas) {
    return { status: "pending", renderer: "Waiting for WebGL canvas", version: "", source: "" };
  }

  try {
    const context =
      canvas.getContext("webgl2") ??
      canvas.getContext("webgl") ??
      canvas.getContext("experimental-webgl");
    if (!context) {
      return { status: "unavailable", renderer: "WebGL context unavailable", version: "", source: "" };
    }

    const gl = context as WebGLRenderingContext;
    const debugInfo = gl.getExtension("WEBGL_debug_renderer_info") as
      | { readonly UNMASKED_RENDERER_WEBGL: number; readonly UNMASKED_VENDOR_WEBGL: number }
      | null;
    const rendererParameter = debugInfo?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER;
    const renderer = String(gl.getParameter(rendererParameter) ?? "").trim();
    const version = String(gl.getParameter(gl.VERSION) ?? "").trim();
    const source = debugInfo ? "WEBGL_debug_renderer_info (unmasked)" : "WebGL RENDERER (masked)";
    const classification = classifyHardwareRenderer(renderer, Boolean(debugInfo), true);
    return {
      status: classification.status,
      renderer: classification.renderer,
      version,
      source,
    };
  } catch {
    return { status: "unavailable", renderer: "Renderer details unavailable", version: "", source: "" };
  }
}

class RendererProbe {
  private installed = false;
  private detachRenderer: (() => void) | null = null;
  private originalRequestAnimationFrame: typeof window.requestAnimationFrame | null = null;
  private wrappedRequestAnimationFrame: typeof window.requestAnimationFrame | null = null;
  private rafTimestamp: number | null = null;
  private rendererFrameGroups = 0;
  private previousGroupTimestamp: number | null = null;
  private pendingFrame: FrameGroup | null = null;
  private previousPose: readonly number[] | null = null;
  private lastRendererCallAt: number | null = null;
  private lastCameraMotionAt = 0;
  private lastDirectInputAt = 0;
  private pointerDown = false;
  private captureSequence = 0;
  private capture: ActiveCapture | null = null;
  private visibleQuietGapMaximumMs = 0;
  private completedVisibleDemandGaps = 0;
  private completedVisibleDemandGapMaximumMs = 0;
  private canvasHidden = false;
  private latestCanvasMetrics: NexusRenderMetrics | null = null;
  private onPointerDown = (event: PointerEvent) => {
    if (!this.isCanvasEvent(event)) return;
    this.pointerDown = true;
    this.noteDirectInput(event);
  };
  private onPointerMove = (event: PointerEvent) => {
    if (!this.isCanvasEvent(event) || (event.buttons === 0 && !this.pointerDown)) return;
    this.noteDirectInput(event);
  };
  private onPointerUp = () => {
    this.pointerDown = false;
  };
  private onWheel = (event: WheelEvent) => {
    if (this.isCanvasEvent(event)) this.noteDirectInput(event);
  };
  private onKeyDown = (event: KeyboardEvent) => {
    if (
      this.isCanvasEvent(event) &&
      ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "+", "-", "="].includes(event.key)
    ) {
      this.noteDirectInput(event);
    }
  };
  private onWindowBlur = () => {
    this.pointerDown = false;
  };

  attachRenderer = (renderer: WebGLRenderer): void => {
    this.detachRenderer?.();
    this.pendingFrame = null;
    this.previousPose = null;
    const probe = this;
    // Three.js installs render on each renderer instance.
    const render = renderer.render;
    const wrappedRender: WebGLRenderer["render"] = function (
      this: WebGLRenderer,
      renderScene: Object3D,
      camera: Camera,
    ) {
      const startedAt = performance.now();
      const result = render.call(this, renderScene, camera);
      const elapsed = performance.now() - startedAt;
      probe.recordRendererCall(this, camera, elapsed);
      return result;
    };
    renderer.render = wrappedRender;
    this.detachRenderer = () => {
      if (renderer.render === wrappedRender) renderer.render = render;
    };
  };

  install(): void {
    if (this.installed) return;
    this.installed = true;
    const probe = this;
    const originalRequestAnimationFrame = window.requestAnimationFrame;
    this.originalRequestAnimationFrame = originalRequestAnimationFrame;
    const wrappedRequestAnimationFrame: typeof window.requestAnimationFrame = function (
      this: Window,
      callback: FrameRequestCallback,
    ): number {
      const receiver = this ?? window;
      return originalRequestAnimationFrame.call(receiver, function (timestamp) {
        const previous = probe.rafTimestamp;
        probe.rafTimestamp = timestamp;
        try {
          return callback.call(receiver, timestamp);
        } finally {
          probe.rafTimestamp = previous;
        }
      });
    };
    this.wrappedRequestAnimationFrame = wrappedRequestAnimationFrame;
    window.requestAnimationFrame = wrappedRequestAnimationFrame;

    document.addEventListener("pointerdown", this.onPointerDown, true);
    document.addEventListener("pointermove", this.onPointerMove, true);
    document.addEventListener("pointerup", this.onPointerUp, true);
    document.addEventListener("pointercancel", this.onPointerUp, true);
    document.addEventListener("wheel", this.onWheel, true);
    document.addEventListener("keydown", this.onKeyDown, true);
    window.addEventListener("blur", this.onWindowBlur);
  }

  restore(): void {
    if (!this.installed) return;
    this.installed = false;
    document.removeEventListener("pointerdown", this.onPointerDown, true);
    document.removeEventListener("pointermove", this.onPointerMove, true);
    document.removeEventListener("pointerup", this.onPointerUp, true);
    document.removeEventListener("pointercancel", this.onPointerUp, true);
    document.removeEventListener("wheel", this.onWheel, true);
    document.removeEventListener("keydown", this.onKeyDown, true);
    window.removeEventListener("blur", this.onWindowBlur);

    this.detachRenderer?.();
    this.detachRenderer = null;
    if (
      this.originalRequestAnimationFrame &&
      this.wrappedRequestAnimationFrame &&
      window.requestAnimationFrame === this.wrappedRequestAnimationFrame
    ) {
      window.requestAnimationFrame = this.originalRequestAnimationFrame;
    }
    this.originalRequestAnimationFrame = null;
    this.wrappedRequestAnimationFrame = null;
    this.pointerDown = false;
    this.pendingFrame = null;
    this.capture = null;
  }

  beginActiveCapture(): number {
    this.flushPendingFrame();
    this.captureSequence += 1;
    const startedAt = performance.now();
    this.capture = {
      id: this.captureSequence,
      startedAt,
      manualCameraInteractionObserved: false,
      renderFramesObserved: 0,
      motionFrameCount: 0,
      firstMotionTimestamp: null,
      lastMotionTimestamp: null,
      lastMotionFrame: null,
      nonMotionFrameSinceLastMotion: false,
      inputEventTimestampsMs: [],
      activeMotionIntervalsMs: [],
      sustainedInputStallIntervalsMs: [],
      demandIdleGapsMs: [],
      renderCallDurationsMs: [],
      canvasFrameSamplesMs: [],
      maxDrawCalls: 0,
      maxTriangles: 0,
      maxInstances: 0,
    };
    return startedAt;
  }

  finishActiveCapture(): CaptureResult | null {
    this.flushPendingFrame();
    const capture = this.capture;
    if (!capture) return null;
    const finishedAt = performance.now();
    const activeMotionSpanMs =
      capture.firstMotionTimestamp === null || capture.lastMotionTimestamp === null
        ? 0
        : Math.max(0, capture.lastMotionTimestamp - capture.firstMotionTimestamp);
    const result: CaptureResult = {
      startedAt: capture.startedAt,
      durationMs: Math.max(0, finishedAt - capture.startedAt),
      activeMotionSpanMs,
      manualCameraInteractionObserved: capture.manualCameraInteractionObserved,
      renderFramesObserved: capture.renderFramesObserved,
      motionFrameCount: capture.motionFrameCount,
      activeMotionIntervalsMs: [...capture.activeMotionIntervalsMs],
      sustainedInputStallIntervalsMs: [...capture.sustainedInputStallIntervalsMs],
      demandIdleGapsMs: [...capture.demandIdleGapsMs],
      renderCallDurationsMs: [...capture.renderCallDurationsMs],
      canvasFrameSamplesMs: [...capture.canvasFrameSamplesMs],
      maxDrawCalls: capture.maxDrawCalls,
      maxTriangles: capture.maxTriangles,
      maxInstances: capture.maxInstances,
    };
    this.capture = null;
    return result;
  }

  recordCanvasMetrics(metrics: NexusRenderMetrics): void {
    this.latestCanvasMetrics = metrics;
    const capture = this.capture;
    if (!capture) return;

    if (Number.isFinite(metrics.frameMilliseconds) && metrics.frameMilliseconds > 0) {
      capture.canvasFrameSamplesMs.push(metrics.frameMilliseconds);
    }
    capture.maxDrawCalls = Math.max(capture.maxDrawCalls, metrics.drawCalls);
    capture.maxTriangles = Math.max(capture.maxTriangles, metrics.triangles);
    capture.maxInstances = Math.max(capture.maxInstances, metrics.instances);
  }

  setCanvasHidden(hidden: boolean): void {
    this.canvasHidden = hidden;
  }

  observeIdle(now: number, documentVisible: boolean): ProbeSnapshot {
    const lastRenderAt = this.lastRendererCallAt;
    const isQuiet =
      now - this.lastDirectInputAt > CAMERA_QUIET_TAIL_MS &&
      now - this.lastCameraMotionAt > CAMERA_QUIET_TAIL_MS &&
      this.capture === null;
    if (
      lastRenderAt !== null &&
      documentVisible &&
      !this.canvasHidden &&
      isQuiet
    ) {
      const quietGap = Math.max(0, now - lastRenderAt);
      this.visibleQuietGapMaximumMs = Math.max(this.visibleQuietGapMaximumMs, quietGap);
    }

    return {
      renderedFrameGroups: this.rendererFrameGroups,
      visibleQuietNoRenderMs:
        lastRenderAt === null || this.canvasHidden || !documentVisible || !isQuiet
          ? 0
          : Math.max(0, now - lastRenderAt),
      longestVisibleQuietGapMs: this.visibleQuietGapMaximumMs,
      completedVisibleDemandGaps: this.completedVisibleDemandGaps,
      longestCompletedVisibleDemandGapMs: this.completedVisibleDemandGapMaximumMs,
      capturing: this.capture !== null,
      activeCapture: this.capture ? this.snapshotCapture(this.capture, now) : null,
    };
  }

  getLatestCanvasMetrics(): NexusRenderMetrics | null {
    return this.latestCanvasMetrics;
  }

  isCapturing(): boolean {
    return this.capture !== null;
  }

  private isCanvasEvent(event: Event): boolean {
    const target = event.target;
    return target instanceof Element && target.closest("[data-nexus-canvas]") !== null;
  }

  private noteDirectInput(event: Event): void {
    const now = performance.now();
    this.lastDirectInputAt = now;
    if (this.capture) {
      this.capture.manualCameraInteractionObserved = true;
      const timestamp = event.timeStamp;
      const timestampUsesWallClock = Number.isFinite(timestamp) && timestamp > now + 60_000;
      this.capture.inputEventTimestampsMs.push(
        Number.isFinite(timestamp)
          ? timestampUsesWallClock
            ? timestamp - performance.timeOrigin
            : timestamp
          : now,
      );
    }
  }

  private snapshotCapture(capture: ActiveCapture, now: number): CaptureResult {
    const activeMotionSpanMs =
      capture.firstMotionTimestamp === null || capture.lastMotionTimestamp === null
        ? 0
        : Math.max(0, capture.lastMotionTimestamp - capture.firstMotionTimestamp);
    return {
      startedAt: capture.startedAt,
      durationMs: Math.max(0, now - capture.startedAt),
      activeMotionSpanMs,
      manualCameraInteractionObserved: capture.manualCameraInteractionObserved,
      renderFramesObserved: capture.renderFramesObserved,
      motionFrameCount: capture.motionFrameCount,
      activeMotionIntervalsMs: [...capture.activeMotionIntervalsMs],
      sustainedInputStallIntervalsMs: [...capture.sustainedInputStallIntervalsMs],
      demandIdleGapsMs: [...capture.demandIdleGapsMs],
      renderCallDurationsMs: [...capture.renderCallDurationsMs],
      canvasFrameSamplesMs: [...capture.canvasFrameSamplesMs],
      maxDrawCalls: capture.maxDrawCalls,
      maxTriangles: capture.maxTriangles,
      maxInstances: capture.maxInstances,
    };
  }

  private recordRendererCall(
    renderer: WebGLRenderer,
    camera: Camera,
    callDurationMs: number,
  ): void {
    const now = performance.now();
    const pose = [
      camera.position.x,
      camera.position.y,
      camera.position.z,
      camera.quaternion.x,
      camera.quaternion.y,
      camera.quaternion.z,
      camera.quaternion.w,
    ];
    const timestamp = this.rafTimestamp ?? now;
    const currentCapture = this.capture;

    if (this.pendingFrame && this.pendingFrame.rafTimestamp === timestamp) {
      this.pendingFrame.callDurationMs += callDurationMs;
      this.pendingFrame.drawCalls = renderer.info.render.calls;
      this.pendingFrame.triangles = renderer.info.render.triangles;
      this.pendingFrame.directInputRecent = now - this.lastDirectInputAt <= DIRECT_INPUT_TAIL_MS;
      this.pendingFrame.directInputEventCount = this.capture?.inputEventTimestampsMs.length ?? 0;
      this.lastRendererCallAt = now;
      return;
    }

    this.flushPendingFrame();
    const cameraMoved = this.previousPose !== null && poseChanged(this.previousPose, pose);
    if (cameraMoved) this.lastCameraMotionAt = now;
    this.previousPose = pose;

    this.pendingFrame = {
      rafTimestamp: timestamp,
      renderedAt: now,
      cameraMoved,
      directInputRecent: now - this.lastDirectInputAt <= DIRECT_INPUT_TAIL_MS,
      directInputEventCount: currentCapture?.inputEventTimestampsMs.length ?? 0,
      captureId: currentCapture?.id ?? null,
      callDurationMs,
      drawCalls: renderer.info.render.calls,
      triangles: renderer.info.render.triangles,
    };
    this.lastRendererCallAt = now;
  }

  private flushPendingFrame(): void {
    const frame = this.pendingFrame;
    if (!frame) return;
    this.pendingFrame = null;
    this.rendererFrameGroups += 1;

    const capture = this.capture;
    if (capture && frame.captureId === capture.id && frame.renderedAt >= capture.startedAt) {
      capture.renderFramesObserved += 1;
      const activeMotionFrame =
        capture.manualCameraInteractionObserved &&
        frame.cameraMoved &&
        frame.directInputRecent;

      if (activeMotionFrame) {
        capture.motionFrameCount += 1;
        capture.renderCallDurationsMs.push(frame.callDurationMs);
        capture.firstMotionTimestamp ??= frame.rafTimestamp;
        capture.lastMotionTimestamp = frame.rafTimestamp;

        const previousMotion = capture.lastMotionFrame;
        if (previousMotion) {
          const interval = frame.rafTimestamp - previousMotion.rafTimestamp;
          if (
            Number.isFinite(interval) &&
            interval > 0 &&
            interval <= MAX_INTERVAL_FOR_ACTIVE_FPS_MS &&
            !capture.nonMotionFrameSinceLastMotion
          ) {
            capture.activeMotionIntervalsMs.push(interval);
          } else if (Number.isFinite(interval) && interval > 0) {
            const inputTimes = capture.inputEventTimestampsMs
              .slice(previousMotion.directInputEventCount, frame.directInputEventCount)
              .filter((inputAt) => inputAt >= previousMotion.renderedAt && inputAt <= frame.renderedAt);
            const sustainedInputWasPresent =
              !capture.nonMotionFrameSinceLastMotion &&
              interval > MAX_INTERVAL_FOR_ACTIVE_FPS_MS &&
              inputTimes.length >= 2 &&
              inputTimes[inputTimes.length - 1]! - inputTimes[0]! >= interval * 0.5;
            if (sustainedInputWasPresent) {
              capture.sustainedInputStallIntervalsMs.push(interval);
            } else {
              capture.demandIdleGapsMs.push(interval);
            }
          }
        }
        capture.lastMotionFrame = frame;
        capture.nonMotionFrameSinceLastMotion = false;
      } else {
        // Preserve the last motion timestamp to account for the gap, but exclude
        // any interval spanning a rendered non-motion frame from active motion.
        capture.nonMotionFrameSinceLastMotion = true;
      }
    }

    const previousTimestamp = this.previousGroupTimestamp;
    if (previousTimestamp !== null) {
      const gap = frame.rafTimestamp - previousTimestamp;
      const quietAtPreviousFrame =
        frame.renderedAt - this.lastDirectInputAt > CAMERA_QUIET_TAIL_MS &&
        frame.renderedAt - this.lastCameraMotionAt > CAMERA_QUIET_TAIL_MS;
      if (
        Number.isFinite(gap) &&
        gap >= IDLE_DEMAND_GAP_MS &&
        quietAtPreviousFrame &&
        !this.canvasHidden &&
        this.capture === null
      ) {
        this.completedVisibleDemandGaps += 1;
        this.completedVisibleDemandGapMaximumMs = Math.max(
          this.completedVisibleDemandGapMaximumMs,
          gap,
        );
      }
    }
    this.previousGroupTimestamp = frame.rafTimestamp;
  }
}

const rendererProbe = new RendererProbe();
rendererProbe.install();
window.addEventListener("pagehide", () => rendererProbe.restore(), { once: true });

function createInlineLayoutWorker(): { readonly worker: Worker; readonly objectUrl: string } {
  if (typeof Worker === "undefined" || typeof Blob === "undefined") {
    throw new Error("This browser does not support the offline layout worker.");
  }
  const objectUrl = URL.createObjectURL(
    new Blob([__NEXUS_LAYOUT_WORKER_SOURCE__], { type: "text/javascript" }),
  );
  try {
    return { worker: new Worker(objectUrl, { name: "nexus-layout-benchmark" }), objectUrl };
  } catch (error) {
    URL.revokeObjectURL(objectUrl);
    throw error;
  }
}

function summarizeCapture(capture: CaptureResult) {
  return summarizeActiveCapture(capture);
}

function Benchmark() {
  const [layout, setLayout] = useState<NexusLayout | null>(null);
  const [layoutError, setLayoutError] = useState<string | null>(null);
  const [workerMilliseconds, setWorkerMilliseconds] = useState<number | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [reducedMotion, setReducedMotion] = useState(
    () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false,
  );
  const [hidden, setHidden] = useState(false);
  const [renderError, setRenderError] = useState<string | null>(null);
  const [rendererEvidence, setRendererEvidence] = useState<RendererEvidence>({
    status: "pending",
    renderer: "Waiting for WebGL canvas",
    version: "",
    source: "",
  });
  const [canvasMetrics, setCanvasMetrics] = useState<NexusRenderMetrics | null>(null);
  const [hardwareClassState, setHardwareClassState] = useState<{
    readonly value: HardwareClass;
    readonly operatorVerified: boolean;
  }>({ value: "unknown", operatorVerified: false });
  const [capture, setCapture] = useState<CaptureResult | null>(null);
  const [probeSnapshot, setProbeSnapshot] = useState<ProbeSnapshot>({
    renderedFrameGroups: 0,
    visibleQuietNoRenderMs: 0,
    longestVisibleQuietGapMs: 0,
    completedVisibleDemandGaps: 0,
    longestCompletedVisibleDemandGapMs: 0,
    capturing: false,
    activeCapture: null,
  });
  const [clock, setClock] = useState(() => performance.now());
  const [notice, setNotice] = useState("");
  const captureStartedAtRef = useRef<number | null>(null);

  useEffect(() => {
    rendererProbe.install();
    return () => rendererProbe.restore();
  }, []);

  useEffect(() => {
    let worker: Worker;
    let objectUrl: string;
    try {
      const created = createInlineLayoutWorker();
      worker = created.worker;
      objectUrl = created.objectUrl;
    } catch (error) {
      setLayoutError(error instanceof Error ? error.message : "Offline layout worker unavailable.");
      return;
    }

    worker.onmessage = (event: MessageEvent<{
      readonly jobId: number;
      readonly layout?: NexusLayout;
      readonly computeMilliseconds?: number;
      readonly error?: string;
    }>) => {
      if (event.data.jobId !== 1) return;
      if (event.data.error || event.data.layout?.sceneId !== scene.sceneId) {
        setLayoutError("The synthetic scene layout could not be computed.");
        return;
      }
      setLayout(event.data.layout);
      setWorkerMilliseconds(
        Number.isFinite(event.data.computeMilliseconds)
          ? event.data.computeMilliseconds!
          : null,
      );
    };
    worker.onerror = () => setLayoutError("The offline layout worker stopped unexpectedly.");
    worker.postMessage({ jobId: 1, scene });

    return () => {
      worker.terminate();
      URL.revokeObjectURL(objectUrl);
    };
  }, []);

  useEffect(() => {
    rendererProbe.setCanvasHidden(hidden);
  }, [hidden]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      const now = performance.now();
      setClock(now);
      setProbeSnapshot(rendererProbe.observeIdle(now, document.visibilityState === "visible"));
      const nextRendererEvidence = inspectRenderer();
      setRendererEvidence((current) =>
        current.status === nextRendererEvidence.status &&
        current.renderer === nextRendererEvidence.renderer &&
        current.version === nextRendererEvidence.version
          ? current
          : nextRendererEvidence,
      );
      setCanvasMetrics(rendererProbe.getLatestCanvasMetrics());
    }, 250);

    return () => window.clearInterval(timer);
  }, []);

  const handleMetrics = useCallback((metrics: NexusRenderMetrics) => {
    rendererProbe.recordCanvasMetrics(metrics);
    setCanvasMetrics(metrics);
  }, []);

  const stopCapture = useCallback(() => {
    const result = rendererProbe.finishActiveCapture();
    captureStartedAtRef.current = null;
    if (result) {
      setCapture(result);
      setNotice("Active capture stopped. The summary distinguishes render intervals from renderer call duration.");
    }
  }, []);

  const startCapture = useCallback(() => {
    if (!layout || hidden || renderError || rendererProbe.isCapturing()) return;
    setCapture(null);
    captureStartedAtRef.current = rendererProbe.beginActiveCapture();
    setNotice("Capture started. Drag, orbit, or zoom the scene continuously for at least ten seconds.");
  }, [hidden, layout, renderError]);

  const toggleHidden = useCallback(() => {
    if (!hidden && rendererProbe.isCapturing()) stopCapture();
    setHidden((value) => !value);
  }, [hidden, stopCapture]);

  const selectedFinding = useMemo(
    () => scene.nodes.find((node) => node.kind === "finding"),
    [],
  );

  const displayedCapture = capture ?? probeSnapshot.activeCapture;
  const captureSummary = displayedCapture ? summarizeCapture(displayedCapture) : null;
  const liveDuration =
    rendererProbe.isCapturing() && captureStartedAtRef.current !== null
      ? Math.max(0, clock - captureStartedAtRef.current)
      : 0;
  const hardwareProofState =
    rendererEvidence.status === "software" || rendererEvidence.status === "unavailable"
      ? "rejected: software or unavailable renderer"
      : rendererEvidence.status !== "reported"
        ? "unproven: a hardware renderer string is unavailable"
        : hardwareClassState.value === "unknown" || !hardwareClassState.operatorVerified
          ? "renderer reported; hardware class is unverified"
          : "renderer reported; class is operator-attested; performance still requires review";

  const onRendererFailure = useCallback(() => {
    if (rendererProbe.isCapturing()) stopCapture();
    setRenderError("WebGL rendering failed or the context was lost.");
    setRendererEvidence(inspectRenderer());
  }, [stopCapture]);

  function requestContextLoss() {
    const canvas = document.querySelector<HTMLCanvasElement>("[data-nexus-canvas] canvas");
    const context = canvas?.getContext("webgl2") ?? canvas?.getContext("webgl");
    const extension = context?.getExtension("WEBGL_lose_context") as
      | { loseContext: () => void }
      | null;
    if (!extension) {
      setNotice("This renderer does not expose WEBGL_lose_context, so the context-loss control is unavailable.");
      return;
    }
    if (rendererProbe.isCapturing()) stopCapture();
    setNotice("Context loss requested. The structured benchmark summary remains available.");
    extension.loseContext();
  }

  function onHardwareClassChange(value: HardwareClass) {
    if (value === "unknown") {
      setHardwareClassState({ value: "unknown", operatorVerified: false });
      return;
    }
    setHardwareClassState((current) => ({
      value,
      operatorVerified: current.value === value ? current.operatorVerified : false,
    }));
  }

  function exportResults() {
    const activeSummary = capture ? summarizeCapture(capture) : null;
    const result = {
      schema: "vulnweave.nexus-hardware-benchmark.v1",
      recordedAt: new Date().toISOString(),
      source: __NEXUS_SOURCE_METADATA__,
      fixture: {
        source: scene.source,
        size: fixtureSize,
        nodeCount: scene.nodes.length,
        edgeCount: scene.edges.length,
        clusterCount: scene.clusters.length,
        workerLayoutMilliseconds: workerMilliseconds,
      },
      renderer: rendererEvidence,
      hardwareClass: {
        value: hardwareClassState.operatorVerified ? hardwareClassState.value : "unknown",
        operatorSelection: hardwareClassState.value,
        independentlyVerifiedByOperator: hardwareClassState.operatorVerified,
        rendererEligibleForHardwareEvidence: rendererEvidence.status === "reported",
        evidenceStatus: hardwareProofState,
      },
      canvas: {
        latestMetrics: canvasMetrics,
        observedDrawCallsMaximum: activeSummary?.maxDrawCalls ?? null,
        observedTrianglesMaximum: activeSummary?.maxTriangles ?? null,
        observedInstancesMaximum: activeSummary?.maxInstances ?? null,
      },
      activeCameraCapture: activeSummary,
      visibleDemandObservation: {
        longestOpenQuietNoRenderMilliseconds: probeSnapshot.visibleQuietNoRenderMs,
        longestObservedQuietNoRenderMilliseconds: probeSnapshot.longestVisibleQuietGapMs,
        completedGapsOver250Milliseconds: probeSnapshot.completedVisibleDemandGaps,
        longestCompletedGapMilliseconds: probeSnapshot.longestCompletedVisibleDemandGapMs,
        pageVisible: document.visibilityState === "visible",
        canvasHidden: hidden,
      },
      controls: {
        reducedMotion,
        selectedNodeId: selectedId,
      },
      observations: {
        workerUnder500Milliseconds:
          workerMilliseconds === null ? "unmeasured" : workerMilliseconds < 500,
        drawCallsAtMost150:
          canvasMetrics === null ? "unmeasured" : canvasMetrics.drawCalls <= 150,
        activeSampleAdequate: activeSummary?.adequate ?? false,
        ordinaryHardwareAcceptance: "not-certified-by-this-offline-artifact",
      },
      targets: {
        workerLayoutMilliseconds: "<500",
        preferredPortfolioDrawCalls: "<=150",
        activeInteractionTargetFps: 60,
        typicalFloorFps: 45,
        sustainedBelowFps: 30,
        longFrameThresholdMilliseconds: LONG_FRAME_THRESHOLD_MS,
      },
    };
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "vulnweave-nexus-hardware-results.json";
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice("Local JSON results exported. No benchmark data was uploaded.");
  }

  const statusMessage = layoutError
    ? "Layout unavailable; the fixture summary remains usable."
    : renderError
      ? "Spatial renderer unavailable; the fixture summary remains usable."
      : layout
        ? `Synthetic ${fixtureSize} scene ready.`
        : `Computing the synthetic ${fixtureSize} layout in an inline worker.`;

  const canvasContent = useMemo(
    () =>
      layout && !layoutError && !renderError ? (
        <MemoizedNexusCanvas
          scene={scene}
          layout={layout}
          selectedId={selectedId}
          onSelect={setSelectedId}
          reducedMotion={reducedMotion}
          hidden={hidden}
          onFailure={onRendererFailure}
          onMetrics={handleMetrics}
          onRendererCreated={rendererProbe.attachRenderer}
        />
      ) : (
        <div className="fallback" role="status">
          <h3>Structured benchmark summary</h3>
          <p>
            The 3D view is unavailable. Fixture counts, worker status, controls, and any
            captured evidence remain readable here.
          </p>
        </div>
      ),
    [handleMetrics, hidden, layout, layoutError, onRendererFailure, reducedMotion, renderError, selectedId],
  );

  return (
    <main
      className="page"
      data-benchmark-source={scene.source}
      data-benchmark-nodes={scene.nodes.length}
      data-benchmark-edges={scene.edges.length}
      data-benchmark-clusters={scene.clusters.length}
      data-benchmark-layout-ms={workerMilliseconds ?? undefined}
      data-benchmark-selected={selectedId ?? ""}
      data-benchmark-renderer-status={rendererEvidence.status}
      data-benchmark-source-head={__NEXUS_SOURCE_METADATA__.head}
      data-benchmark-source-tree={__NEXUS_SOURCE_METADATA__.tree}
      data-benchmark-source-status={__NEXUS_SOURCE_METADATA__.status}
      data-benchmark-active-samples={captureSummary?.intervalCount ?? 0}
      data-benchmark-active-motion-ms={captureSummary?.activeMotionDurationMs ?? 0}
      data-benchmark-input-stalls={captureSummary?.sustainedInputStallCount ?? 0}
      data-benchmark-demand-gaps={captureSummary?.demandIdleGapCount ?? 0}
      data-benchmark-draw-calls={canvasMetrics?.drawCalls ?? ""}
      data-benchmark-idle-gap-max={probeSnapshot.longestVisibleQuietGapMs.toFixed(1)}
    >
      <header className="page-header">
        <p className="eyebrow">Offline measurement artifact · synthetic data only</p>
        <h1>Nexus hardware benchmark</h1>
        <p className="lede">
          This page measures the production Nexus renderer against a deterministic {fixtureSize} fixture.
          It makes no network requests and cannot certify hardware class or project acceptance.
        </p>
      </header>

      <section className="source-panel" aria-label="Bundled source provenance">
        <strong>Source provenance: {__NEXUS_SOURCE_METADATA__.status}</strong>
        <p>
          HEAD {__NEXUS_SOURCE_METADATA__.head} · tree {__NEXUS_SOURCE_METADATA__.tree} · branch{" "}
          {__NEXUS_SOURCE_METADATA__.branch || "unknown"}
        </p>
        <p>
          Bundled input digest: <code>{__NEXUS_SOURCE_METADATA__.sourceDigest}</code>
        </p>
        <p className="muted">
          Tracked source changes: {__NEXUS_SOURCE_METADATA__.trackedDirtyPaths.length}
          {" · "}uncommitted benchmark inputs: {__NEXUS_SOURCE_METADATA__.untrackedInputPaths.length}.
          A dirty or untracked source artifact is exploratory evidence, not commit acceptance.
        </p>
      </section>

      <section className="notice-panel" aria-labelledby="fixture-title">
        <div>
          <p className="eyebrow">Fixture</p>
          <h2 id="fixture-title">Synthetic {fixtureSize} estate</h2>
          <p className="muted">
            {scene.nodes.length.toLocaleString("en-US")} nodes · {scene.edges.length.toLocaleString("en-US")} edges · {scene.clusters.length} clusters.
            All records are generated locally and carry no application or customer data.
          </p>
        </div>
        <div className="status-stack">
          <p role="status" aria-live="polite">{statusMessage}</p>
          <p className="muted">
            Worker layout: <strong>{formatMilliseconds(workerMilliseconds, 2)}</strong>
            {workerMilliseconds !== null && fixtureSize === "medium" ? (
              workerMilliseconds < 500 ? " · under the 500 ms target" : " · above the 500 ms target"
            ) : ""}
          </p>
        </div>
      </section>

      <section className="control-panel" aria-label="Benchmark controls">
        <div className="control-row">
          <button
            type="button"
            onClick={rendererProbe.isCapturing() ? stopCapture : startCapture}
            disabled={!layout || Boolean(layoutError) || Boolean(renderError) || hidden}
          >
            {rendererProbe.isCapturing() ? "Stop active capture" : "Start active capture"}
          </button>
          <button type="button" onClick={toggleHidden} disabled={!layout || Boolean(renderError)}>
            {hidden ? "Show canvas" : "Pause canvas"}
          </button>
          <button
            type="button"
            aria-pressed={reducedMotion}
            onClick={() => setReducedMotion((value) => !value)}
          >
            Reduced motion: {reducedMotion ? "on" : "off"}
          </button>
          <button
            type="button"
            onClick={() => selectedFinding && setSelectedId(selectedFinding.id)}
            disabled={!layout || !selectedFinding || Boolean(renderError)}
          >
            Focus a finding
          </button>
          <button type="button" onClick={requestContextLoss} disabled={Boolean(renderError)}>
            Test context-loss fallback
          </button>
          <button type="button" onClick={exportResults}>
            Export JSON
          </button>
        </div>
        <p className="muted" role="status" aria-live="polite">{notice}</p>
        <p className="instructions">
          For an active sample, start capture and physically drag/orbit or zoom the scene for at
          least ten seconds, then stop. Keep moving the camera for eight seconds or more. The
          benchmark requires both an eight-second first-to-last motion span and at least eight
          seconds of accumulated active interaction, plus 60 active intervals and 20 production
          metric samples. It keeps long render intervals when sustained pointer/key input is
          evidenced, while separating demand-idle gaps. The page counts distinct browser
          render-frame timestamps; sparse metric callbacks cannot pass this threshold.
        </p>
      </section>

      <section className="workspace" aria-label="3D benchmark and measured results">
        <div className="canvas-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Production NexusCanvas</p>
              <h2>Interactive camera sample</h2>
            </div>
            <span className={hidden ? "state-pill paused" : "state-pill"}>
              {hidden ? "Paused" : "Demand rendering"}
            </span>
          </div>
          <div className="canvas-stage">
            {canvasContent}
          </div>
          <p className="canvas-help">
            Drag to orbit. Use the wheel or touch gesture to zoom. Focus a finding to exercise
            camera focus. This synthetic scene is not a security decision.
          </p>
        </div>

        <aside className="results-panel" aria-labelledby="results-title">
          <p className="eyebrow">Observed on this browser</p>
          <h2 id="results-title">Renderer and frame evidence</h2>

          <dl className="measurements">
            <div>
              <dt>WebGL renderer</dt>
              <dd className="renderer-value" data-testid="renderer-value">{rendererEvidence.renderer}</dd>
            </div>
            <div>
              <dt>Renderer evidence</dt>
              <dd>
                <span className={"state-pill state-" + rendererEvidence.status}>
                  {rendererEvidence.status}
                </span>
                {rendererEvidence.source ? <span className="muted"> · {rendererEvidence.source}</span> : null}
              </dd>
            </div>
            <div>
              <dt>WebGL version</dt>
              <dd>{rendererEvidence.version || "—"}</dd>
            </div>
            <div>
              <dt>Latest Nexus draw calls</dt>
              <dd>{canvasMetrics ? String(canvasMetrics.drawCalls) : "—"}</dd>
            </div>
            <div>
              <dt>Latest triangles</dt>
              <dd>{canvasMetrics ? String(canvasMetrics.triangles) : "—"}</dd>
            </div>
            <div>
              <dt>Latest instances</dt>
              <dd>{canvasMetrics ? String(canvasMetrics.instances) : "—"}</dd>
            </div>
          </dl>

          <div className="evidence-note" data-hardware-evidence={hardwareProofState}>
            <strong>Hardware evidence: {hardwareProofState}</strong>
            <p>
              Software or unavailable renderer information cannot support ordinary-hardware
              evidence. A/B/C is never inferred from browser or Node data.
            </p>
          </div>

          <fieldset className="hardware-fieldset">
            <legend>Hardware class, only after independent verification</legend>
            <label>
              Class
              <select
                value={hardwareClassState.value}
                onChange={(event) => onHardwareClassChange(event.target.value as HardwareClass)}
              >
                <option value="unknown">Unknown</option>
                <option value="A">A · modern integrated-GPU laptop, 16 GB RAM</option>
                <option value="B">B · midrange discrete-GPU desktop</option>
                <option value="C">C · high-end workstation</option>
              </select>
            </label>
            <label className="check-label">
              <input
                type="checkbox"
                checked={hardwareClassState.operatorVerified}
                disabled={hardwareClassState.value === "unknown"}
                onChange={(event) =>
                  setHardwareClassState((current) => ({
                    ...current,
                    operatorVerified: event.target.checked,
                  }))
                }
              />
              I independently verified this class outside this benchmark
            </label>
            <p className="muted">
              Until both the class and verification box are set, the exported class remains
              Unknown. This is an operator attestation, not automatic device detection.
            </p>
          </fieldset>

          <section className="capture-card" aria-labelledby="capture-title">
            <div className="panel-heading compact">
              <h3 id="capture-title">Active camera capture</h3>
              <span className={rendererProbe.isCapturing() ? "state-pill active" : "state-pill"}>
                {rendererProbe.isCapturing() ? "Sampling" : capture ? "Complete" : "Not started"}
              </span>
            </div>
            <p>
              Duration: <strong>{formatMilliseconds(captureSummary?.durationMs ?? liveDuration, 0)}</strong>
              {" · "}camera-motion frame groups: <strong>{captureSummary?.motionFrameCount ?? 0}</strong>
            </p>
            <p>
              Accumulated active interaction: <strong>{formatMilliseconds(captureSummary?.activeMotionDurationMs ?? 0, 0)}</strong>
              {" / "}8,000 ms required
              {" · "}first-to-last motion span: <strong>{formatMilliseconds(captureSummary?.activeMotionSpanMs ?? 0, 0)}</strong>
            </p>
            <p>
              Active render intervals: <strong>{captureSummary?.intervalCount ?? 0}</strong>
              {" · "}Nexus metric samples: <strong>{captureSummary?.canvasMetricSampleCount ?? 0}</strong>
            </p>
            <div className="stat-grid">
              <div><span>FPS p50</span><strong>{formatFps(captureSummary?.p50Fps ?? null)}</strong></div>
              <div><span>FPS p95</span><strong>{formatFps(captureSummary?.p95Fps ?? null)}</strong></div>
              <div><span>Frame p50</span><strong>{formatMilliseconds(captureSummary?.p50FrameMs)}</strong></div>
              <div><span>Frame p95</span><strong>{formatMilliseconds(captureSummary?.p95FrameMs)}</strong></div>
              <div><span>Frames over 33.3 ms</span><strong>{captureSummary?.longFrameCount ?? 0}</strong></div>
              <div><span>Sustained-input stalls</span><strong>{captureSummary?.sustainedInputStallCount ?? 0}</strong></div>
              <div><span>Longest input stall</span><strong>{formatMilliseconds(captureSummary?.longestSustainedInputStallMs ?? null)}</strong></div>
              <div><span>Demand-idle gaps</span><strong>{captureSummary?.demandIdleGapCount ?? 0}</strong></div>
              <div><span>Longest demand gap</span><strong>{formatMilliseconds(captureSummary?.longestDemandIdleGapMs ?? null)}</strong></div>
            </div>
            <p>
              WebGLRenderer.render CPU call p50/p95:{" "}
              <strong>{formatMilliseconds(captureSummary?.p50RenderCallMs)}</strong>
              {" / "}<strong>{formatMilliseconds(captureSummary?.p95RenderCallMs)}</strong>
            </p>
            <p className="muted">
              FPS includes consecutive camera-motion intervals and evidenced stalls during
              sustained input. Demand-idle gaps are reported separately and excluded. Renderer
              call time is synchronous JavaScript/driver submission only; it is not total frame,
              JavaScript/layout, or GPU completion time. The 250 ms observer and wrappers add
              measurement overhead.
            </p>
            {captureSummary ? (
              <p className={captureSummary.adequate ? "evidence-note" : "evidence-note warning"}>
                {captureSummary.adequate
                  ? "Adequately sampled active interaction. This remains a measurement, not hardware acceptance."
                  : "Insufficient active samples for an FPS conclusion. Do not treat this capture as a pass."}
              </p>
            ) : null}
          </section>

          <section className="capture-card" aria-labelledby="idle-title">
            <div className="panel-heading compact">
              <h3 id="idle-title">Visible demand-render gaps</h3>
              <span className={hidden ? "state-pill paused" : "state-pill"}>
                {hidden ? "Canvas hidden" : document.visibilityState === "visible" ? "Page visible" : "Page hidden"}
              </span>
            </div>
            <p>
              Open quiet no-render gap:{" "}
              <strong>
                {hidden || document.visibilityState !== "visible"
                  ? "not sampled while hidden"
                  : formatMilliseconds(probeSnapshot.visibleQuietNoRenderMs, 0)}
              </strong>
            </p>
            <p>
              Longest observed quiet gap:{" "}
              <strong>{formatMilliseconds(probeSnapshot.longestVisibleQuietGapMs, 0)}</strong>
              {" · "}completed gaps ≥250 ms: <strong>{probeSnapshot.completedVisibleDemandGaps}</strong>
            </p>
            <p className="muted">
              Quiet intervals are based on actual WebGLRenderer.render calls while the page and
              canvas are visible, after camera motion settles. Hidden time is reported separately.
            </p>
          </section>
        </aside>
      </section>

      <section className="instructions-panel" aria-labelledby="instructions-title">
        <h2 id="instructions-title">How to run a useful sample</h2>
        <ol>
          <li>Open this saved HTML locally in a browser with hardware acceleration enabled.</li>
          <li>Confirm the WebGL renderer string. Software and unavailable renderer strings are rejected as hardware evidence.</li>
          <li>Leave the class Unknown unless you independently confirm the machine class; the page does not infer RAM or GPU tier.</li>
          <li>Start capture, drag/orbit or zoom continuously for at least ten seconds, then stop and review the sample counts.</li>
          <li>Export the JSON with the measurements and compare it with the documented Nexus targets.</li>
        </ol>
        <p>
          Target references: 60 FPS interaction target, 45 FPS typical floor, sustained below 30
          FPS triggers adaptive degradation, medium layout below 500 ms, and at most 150 preferred
          portfolio draw calls. A missing or undersampled result is not a pass.
        </p>
        <p className="muted">
          This artifact has no API client, credentials, external assets, analytics, or upload path.
          Its only worker is created from code inlined in this HTML file.
        </p>
      </section>
    </main>
  );
}

const rootElement = document.getElementById("root");
if (!rootElement) throw new Error("Benchmark root element is missing.");
createRoot(rootElement).render(<Benchmark />);
