import type { NexusVec3 } from "@repocheck/nexus/types";

export type NexusQualityTier = "high" | "balanced" | "reduced";

export interface NexusQualityProfile {
  /** Maximum canvas pixel ratio. DOM controls and text stay at device resolution. */
  readonly pixelRatio: number;
}

export const NEXUS_QUALITY_PROFILES: Readonly<Record<NexusQualityTier, NexusQualityProfile>> = {
  high: { pixelRatio: 1.35 },
  balanced: { pixelRatio: 1 },
  reduced: { pixelRatio: 0.78 },
};

const SAMPLE_WINDOW = 24;
const SLOW_WINDOW_COUNT = 18;
const RECOVERY_FRAMES = 180;
const RECOVERY_FRAME_MS = 18;

const SLOW_FRAME_LIMIT: Partial<Record<NexusQualityTier, number>> = {
  high: 28,
  balanced: 33,
};

const LOWER_TIER: Partial<Record<NexusQualityTier, NexusQualityTier>> = {
  high: "balanced",
  balanced: "reduced",
};

const HIGHER_TIER: Partial<Record<NexusQualityTier, NexusQualityTier>> = {
  reduced: "balanced",
  balanced: "high",
};

/**
 * Adapts only from frames sampled during active camera or focus movement.
 * Downshifts require a slow majority over a rolling window; recovery is slower
 * and requires three seconds of consistently smooth active frames.
 */
export class NexusQualityController {
  #tier: NexusQualityTier;
  #active = false;
  #slowWindow: boolean[] = [];
  #smoothFrames = 0;

  constructor(initialTier: NexusQualityTier = "balanced") {
    this.#tier = initialTier;
  }

  get tier(): NexusQualityTier {
    return this.#tier;
  }

  beginActivePeriod(): void {
    this.#active = true;
    this.#resetMeasurements();
  }

  endActivePeriod(): void {
    this.#active = false;
    this.#resetMeasurements();
  }

  observeActiveFrame(frameMilliseconds: number): NexusQualityTier {
    if (!this.#active || !Number.isFinite(frameMilliseconds) || frameMilliseconds <= 0) {
      return this.#tier;
    }

    const slowLimit = SLOW_FRAME_LIMIT[this.#tier];
    if (slowLimit !== undefined) {
      this.#slowWindow.push(frameMilliseconds > slowLimit);
      if (this.#slowWindow.length > SAMPLE_WINDOW) this.#slowWindow.shift();
      if (
        this.#slowWindow.length === SAMPLE_WINDOW &&
        this.#slowWindow.filter(Boolean).length >= SLOW_WINDOW_COUNT
      ) {
        this.#tier = LOWER_TIER[this.#tier] ?? this.#tier;
        this.#resetMeasurements();
        return this.#tier;
      }
    } else {
      this.#slowWindow = [];
    }

    if (frameMilliseconds < RECOVERY_FRAME_MS) {
      this.#smoothFrames += 1;
      if (this.#smoothFrames >= RECOVERY_FRAMES) {
        this.#tier = HIGHER_TIER[this.#tier] ?? this.#tier;
        this.#resetMeasurements();
      }
    } else {
      this.#smoothFrames = 0;
    }

    return this.#tier;
  }

  #resetMeasurements(): void {
    this.#slowWindow = [];
    this.#smoothFrames = 0;
  }
}

export function getNexusQualityProfile(tier: NexusQualityTier): NexusQualityProfile {
  return NEXUS_QUALITY_PROFILES[tier];
}

export interface NexusOverviewFrame {
  readonly center: NexusVec3;
  readonly radius: number;
  readonly distance: number;
  readonly maxDistance: number;
  readonly far: number;
}

/** Compute a perspective-camera fit for the loaded scene without moving its camera. */
export function fitNexusOverview(
  positions: readonly NexusVec3[],
  verticalFovDegrees: number,
  aspect: number,
  objectPadding = 0.85,
): NexusOverviewFrame {
  const validPositions = positions.filter(
    ([x, y, z]) => Number.isFinite(x) && Number.isFinite(y) && Number.isFinite(z),
  );
  if (validPositions.length === 0) {
    return { center: [0, 0, 0], radius: 1, distance: 3, maxDistance: 42, far: 250 };
  }

  const minimum = [Number.POSITIVE_INFINITY, Number.POSITIVE_INFINITY, Number.POSITIVE_INFINITY];
  const maximum = [Number.NEGATIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NEGATIVE_INFINITY];
  for (const position of validPositions) {
    for (let axis = 0; axis < 3; axis += 1) {
      minimum[axis] = Math.min(minimum[axis]!, position[axis]!);
      maximum[axis] = Math.max(maximum[axis]!, position[axis]!);
    }
  }

  const center: NexusVec3 = [
    (minimum[0]! + maximum[0]!) / 2,
    (minimum[1]! + maximum[1]!) / 2,
    (minimum[2]! + maximum[2]!) / 2,
  ];
  let radius = 0;
  for (const position of validPositions) {
    radius = Math.max(
      radius,
      Math.hypot(position[0] - center[0], position[1] - center[1], position[2] - center[2]),
    );
  }
  radius = Math.max(0.5, radius + Math.max(0, objectPadding));

  const fovDegrees = Number.isFinite(verticalFovDegrees)
    ? Math.min(160, Math.max(10, verticalFovDegrees))
    : 48;
  const safeAspect = Number.isFinite(aspect) && aspect > 0 ? aspect : 1;
  const verticalFov = (fovDegrees * Math.PI) / 180;
  const horizontalFov = 2 * Math.atan(Math.tan(verticalFov / 2) * safeAspect);
  const limitingHalfFov = Math.min(verticalFov, horizontalFov) / 2;
  const distance = Math.max(radius + 1, (radius / Math.sin(limitingHalfFov)) * 1.16);
  const maxDistance = Math.max(42, distance * 1.8);
  const far = Math.max(250, maxDistance + radius * 1.5 + 20);

  return { center, radius, distance, maxDistance, far };
}
