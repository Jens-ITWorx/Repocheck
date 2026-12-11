/**
 * Presentation-only reading of a stored risk explanation. Values come from the
 * API's retained contribution records; nothing here recalculates the score.
 */

export type RiskBandKey = 'low' | 'moderate' | 'high' | 'severe' | 'immediate';

/** Band floors from docs/risk-v1.md; the engine keeps these ranges for every model. */
export const RISK_BAND_FLOORS: readonly { band: RiskBandKey; from: number }[] = [
  { band: 'low', from: 0 },
  { band: 'moderate', from: 25 },
  { band: 'high', from: 50 },
  { band: 'severe', from: 70 },
  { band: 'immediate', from: 85 },
];

export const RISK_SCORE_CAP = 100;

const FACTOR_LABELS: Record<string, string> = {
  severity: 'Scanner severity',
  known_exploited: 'Known exploitation',
  exploit_probability: 'Exploit probability (EPSS)',
  runtime_exposure: 'Runtime exposure',
  asset_criticality: 'Asset criticality',
  fix_available: 'Reported fix available',
};

export interface RiskFactor {
  readonly key: string;
  readonly label: string;
  readonly points: number;
  /** True when the server marked the input unknown; it then contributes nothing. */
  readonly unknown: boolean;
  readonly synthetic: boolean;
  readonly input: string;
}

export interface RiskComposition {
  readonly factors: readonly RiskFactor[];
  /** Sum of contribution points before the cap. */
  readonly rawTotal: number;
  readonly capped: boolean;
  readonly unknownCount: number;
}

function inputText(value: unknown): string {
  if (value === null || value === undefined) return 'Unknown';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'string' || typeof value === 'number') return String(value);
  if (Array.isArray(value)) return value.length ? value.map((item) => String(item).replace(/_/g, ' ')).join(', ') : 'None';
  return 'Available';
}

export function composeRisk(contributions: readonly Record<string, unknown>[]): RiskComposition {
  const factors = contributions.map((record, index): RiskFactor => {
    const key = typeof record.key === 'string' ? record.key : `factor-${index}`;
    const raw = record.value;
    const points = typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : 0;
    return {
      key,
      label: FACTOR_LABELS[key] ?? key.replace(/_/g, ' '),
      points,
      unknown: record.status === 'unknown',
      synthetic: record.source === 'synthetic_fixture' || record.status === 'synthetic',
      input: inputText(record.input),
    };
  });
  const rawTotal = factors.reduce((sum, factor) => sum + factor.points, 0);
  return {
    factors,
    rawTotal,
    capped: rawTotal > RISK_SCORE_CAP,
    unknownCount: factors.filter((factor) => factor.unknown).length,
  };
}

/** Band for a score using the documented floors; null when no score exists. */
export function bandForScore(score: number | null | undefined): RiskBandKey | null {
  if (typeof score !== 'number' || !Number.isFinite(score)) return null;
  let band: RiskBandKey = 'low';
  for (const floor of RISK_BAND_FLOORS) if (score >= floor.from) band = floor.band;
  return band;
}
