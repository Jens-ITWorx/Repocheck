/** A bounded description of selected provided-candidate runs, never an experiment. */
import { isLabExecutionId, readLabRun, verifyLabRun, type LabRun } from './lab-execution.ts';

export const LAB_COMPARISON_MAX_BYTES = 256 * 1024;
export const LAB_COMPARISON_LIMITATIONS = ['selected_runs_only', 'not_a_controlled_experiment', 'small_sample', 'live_states_can_change', 'no_general_security_claim'] as const;
export interface LabComparison {
  schemaVersion: 'lab-run-comparison-v1'; organisationId: string;
  authority: 'descriptive_provided_candidate'; observedAt: string;
  limitations: [...typeof LAB_COMPARISON_LIMITATIONS];
  compatibility: { challengeVersionId: string; challengeManifestDigest: string; profileDigest: string; scoringVersion: 'lab-case-counts-v1' };
  runs: LabRun[];
}
function object(v: unknown): v is Record<string, unknown> { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function keys(v: Record<string, unknown>, names: string): boolean { const all = names.split(' '); return Object.keys(v).length === all.length && all.every(key => Object.hasOwn(v, key)); }
function digest(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && /^sha256:[0-9a-f]{64}$/.test(v); }
function instant(v: unknown): v is string {
  if (typeof v !== 'string' || v.length !== 27 || v.startsWith('0000') || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v)) return false;
  return Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`;
}
function selected(v: readonly string[]): boolean { return Array.isArray(v) && v.length >= 2 && v.length <= 4 && v.every(isLabExecutionId) && new Set(v).size === v.length; }
export function labComparisonPath(runIds: readonly string[]): string {
  if (!selected(runIds)) throw new Error('Select two to four distinct canonical Lab run IDs.');
  return `/api/v1/lab/run-comparison?${new URLSearchParams(runIds.map(id => ['runId', id])).toString()}`;
}
export function parseLabComparisonSelectors(params: Record<string, string | string[] | undefined>): string[] | null {
  const ids = params.runId;
  return Object.keys(params).length === 1 && Object.hasOwn(params, 'runId') && Array.isArray(ids) && selected(ids) ? [...ids] : null;
}
export function readLabComparison(raw: unknown, organisationId: string, runIds: readonly string[]): LabComparison | null {
  if (!isLabExecutionId(organisationId) || !selected(runIds) || !object(raw) || !keys(raw, 'schemaVersion organisationId authority observedAt limitations compatibility runs') || raw.schemaVersion !== 'lab-run-comparison-v1' || raw.organisationId !== organisationId || raw.authority !== 'descriptive_provided_candidate' || !instant(raw.observedAt)) return null;
  try { if (new TextEncoder().encode(JSON.stringify(raw)).byteLength > LAB_COMPARISON_MAX_BYTES) return null; } catch { return null; }
  const limitations = raw.limitations;
  if (!Array.isArray(limitations) || limitations.length !== LAB_COMPARISON_LIMITATIONS.length || !LAB_COMPARISON_LIMITATIONS.every((value, index) => limitations[index] === value)) return null;
  const c = raw.compatibility;
  if (!object(c) || !keys(c, 'challengeVersionId challengeManifestDigest profileDigest scoringVersion') || !isLabExecutionId(c.challengeVersionId) || !digest(c.challengeManifestDigest) || !digest(c.profileDigest) || c.scoringVersion !== 'lab-case-counts-v1' || !Array.isArray(raw.runs) || raw.runs.length !== runIds.length) return null;
  const runs: LabRun[] = [];
  for (let i = 0; i < runIds.length; i++) {
    const run = readLabRun(raw.runs[i], organisationId, runIds[i]);
    if (!run || run.challengeVersionId !== c.challengeVersionId || run.challengeManifestDigest !== c.challengeManifestDigest || run.profileDigest !== c.profileDigest || run.manifestDigest !== c.profileDigest || run.result !== null && run.result.scores.scoringVersion !== c.scoringVersion) return null;
    runs.push(run);
  }
  return { schemaVersion: 'lab-run-comparison-v1', organisationId, authority: 'descriptive_provided_candidate', observedAt: raw.observedAt, limitations: [...LAB_COMPARISON_LIMITATIONS], compatibility: { challengeVersionId: c.challengeVersionId, challengeManifestDigest: c.challengeManifestDigest, profileDigest: c.profileDigest, scoringVersion: 'lab-case-counts-v1' }, runs };
}
export async function verifyLabComparison(value: LabComparison): Promise<boolean> {
  try {
    const parsed = readLabComparison(value, value.organisationId, value.runs.map(run => run.runId));
    return parsed !== null && (await Promise.all(parsed.runs.map(verifyLabRun))).every(Boolean);
  } catch { return false; }
}
