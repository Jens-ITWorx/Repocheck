export type RendererEvidenceStatus = "reported" | "generic" | "software" | "unavailable";

export interface HardwareRendererClassification {
  readonly status: RendererEvidenceStatus;
  readonly renderer: string;
}

export interface ActiveCaptureMeasurement {
  readonly durationMs: number;
  readonly activeMotionSpanMs: number;
  readonly manualCameraInteractionObserved: boolean;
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

export const MIN_ACTIVE_CAPTURE_DURATION_MS = 10_000;
export const MIN_ACTIVE_CAMERA_SPAN_MS = 8_000;
export const MIN_ACTIVE_FRAME_INTERVALS = 60;
export const MIN_PRODUCTION_METRIC_SAMPLES = 20;
export const LONG_FRAME_THRESHOLD_MS = 1000 / 30;

export function percentile(values: readonly number[], proportion: number): number | null {
  const valid = values
    .filter((value) => Number.isFinite(value) && value >= 0)
    .sort((left, right) => left - right);
  if (valid.length === 0) return null;
  const index = Math.max(0, Math.ceil(proportion * valid.length) - 1);
  return valid[index] ?? null;
}

export function classifyHardwareRenderer(
  rendererValue: string | null | undefined,
  hasUnmaskedRenderer: boolean,
  contextAvailable: boolean,
): HardwareRendererClassification {
  const renderer = rendererValue?.trim() ?? "";
  if (!contextAvailable || !renderer) {
    return { status: "unavailable", renderer: renderer || "Renderer details unavailable" };
  }
  if (/swiftshader|llvmpipe|softpipe|lavapipe|software|basic render|warp/i.test(renderer)) {
    return { status: "software", renderer };
  }
  return { status: hasUnmaskedRenderer ? "reported" : "generic", renderer };
}

export function summarizeActiveCapture(capture: ActiveCaptureMeasurement) {
  const motionIntervals = capture.activeMotionIntervalsMs.filter(
    (interval) => Number.isFinite(interval) && interval > 0,
  );
  const sustainedInputStalls = capture.sustainedInputStallIntervalsMs.filter(
    (interval) => Number.isFinite(interval) && interval > 0,
  );
  const demandIdleGaps = capture.demandIdleGapsMs.filter(
    (gap) => Number.isFinite(gap) && gap > 0,
  );
  const intervals = [...motionIntervals, ...sustainedInputStalls];
  const activeMotionDurationMs = intervals.reduce((total, interval) => total + interval, 0);
  const canvasSamples = capture.canvasFrameSamplesMs.filter(
    (sample) => Number.isFinite(sample) && sample > 0,
  );
  const fpsSamples = intervals.map((interval) => 1000 / interval);
  const durationIsValid = Number.isFinite(capture.durationMs) && capture.durationMs >= 0;
  const motionFrameSpanIsValid =
    Number.isFinite(capture.activeMotionSpanMs) && capture.activeMotionSpanMs >= 0;
  const adequate =
    capture.manualCameraInteractionObserved &&
    Number.isFinite(capture.motionFrameCount) &&
    capture.motionFrameCount > 0 &&
    durationIsValid &&
    capture.durationMs >= MIN_ACTIVE_CAPTURE_DURATION_MS &&
    motionFrameSpanIsValid &&
    capture.activeMotionSpanMs >= MIN_ACTIVE_CAMERA_SPAN_MS &&
    Number.isFinite(activeMotionDurationMs) &&
    activeMotionDurationMs >= MIN_ACTIVE_CAMERA_SPAN_MS &&
    intervals.length >= MIN_ACTIVE_FRAME_INTERVALS &&
    canvasSamples.length >= MIN_PRODUCTION_METRIC_SAMPLES;

  return {
    adequate,
    durationMs: capture.durationMs,
    activeMotionSpanMs: capture.activeMotionSpanMs,
    activeMotionDurationMs,
    motionFrameCount: capture.motionFrameCount,
    intervalCount: intervals.length,
    canvasMetricSampleCount: canvasSamples.length,
    manualCameraInteractionObserved: capture.manualCameraInteractionObserved,
    p50Fps: percentile(fpsSamples, 0.5),
    p95Fps: percentile(fpsSamples, 0.95),
    p50FrameMs: percentile(intervals, 0.5),
    p95FrameMs: percentile(intervals, 0.95),
    longFrameCount: intervals.filter((value) => value > LONG_FRAME_THRESHOLD_MS).length,
    sustainedInputStallCount: sustainedInputStalls.length,
    longestSustainedInputStallMs:
      sustainedInputStalls.length > 0
        ? Math.max(...sustainedInputStalls)
        : null,
    demandIdleGapCount: demandIdleGaps.length,
    longestDemandIdleGapMs:
      demandIdleGaps.length > 0
        ? Math.max(...demandIdleGaps)
        : null,
    p50RenderCallMs: percentile(capture.renderCallDurationsMs, 0.5),
    p95RenderCallMs: percentile(capture.renderCallDurationsMs, 0.95),
    activeMotionIntervalsMs: [...motionIntervals],
    sustainedInputStallIntervalsMs: [...sustainedInputStalls],
    demandIdleGapsMs: [...demandIdleGaps],
    activeIntervalsMs: [...intervals],
    renderCallDurationsMs: [...capture.renderCallDurationsMs],
    canvasFrameSamplesMs: [...canvasSamples],
    maxDrawCalls: capture.maxDrawCalls,
    maxTriangles: capture.maxTriangles,
    maxInstances: capture.maxInstances,
  };
}
