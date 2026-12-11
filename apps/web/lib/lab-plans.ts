/** Prospective supplied-candidate identities; never generation or causal evidence. */
import { isLabExecutionId, labRunRequest, readLabRun, verifyLabRun, type LabCandidateReview, type LabRun } from './lab-execution.ts';

export const LAB_PLAN_LIMITATIONS = ['declared_candidate_identities', 'candidate_generation_not_instrumented', 'not_a_controlled_experiment', 'small_sample', 'live_states_can_change', 'no_general_security_claim'] as const;
const UNSUPPORTED = ['provider', 'model', 'generationHarness', 'context', 'lessonVersions', 'seed', 'actualUsage', 'estimatedCost', 'verifiedBilledCost'] as const;
export type LabPlanCandidate = LabRun['candidate'];
export interface LabPlanVariant { variantKey: 'baseline' | 'variant'; label: string; candidate: LabPlanCandidate }
export interface LabPlanSlot { slotId: string; requestId: string; ordinal: number; variantKey: 'baseline' | 'variant'; replication: number }
export interface LabPlanCreate { schemaVersion: 'lab-candidate-plan-create-v1'; requestId: string; challengeVersionId: string; profileId: string; replications: 1 | 2; variants: LabPlanVariant[] }
export interface LabPlanSummary { planId: string; requestId: string; createdAt: string; createdBy: { actorType: 'user'; actorId: string }; manifestDigest: string; challengeVersionId: string; profileId: string; replications: 1 | 2; slotCount: number }
export interface LabPlanManifest { schemaVersion: 'lab-candidate-plan-manifest-v1'; organisationId: string; planId: string; requestId: string; createdAt: string; createdBy: { actorType: 'user'; actorId: string }; authority: 'prospective_provided_candidate'; challengeVersionId: string; challengeManifestDigest: string; profileId: string; profileDigest: string; scoringVersion: 'lab-case-counts-v1'; replications: 1 | 2; variants: LabPlanVariant[]; assignedOrder: 'counterbalanced_rotation_v1'; slots: LabPlanSlot[]; unsupported: Record<typeof UNSUPPORTED[number], null> }
export interface LabPlan { schemaVersion: 'lab-candidate-plan-v1'; organisationId: string; planId: string; requestId: string; createdAt: string; createdBy: { actorType: 'user'; actorId: string }; manifestDigest: string; manifest: LabPlanManifest; observedAt: string; limitations: [...typeof LAB_PLAN_LIMITATIONS]; slots: { slotId: string; status: 'not_run' | LabRun['status']; run: LabRun | null }[] }
function object(v: unknown): v is Record<string, unknown> { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function keys(v: Record<string, unknown>, names: string): boolean { const all = names.split(' '); return Object.keys(v).length === all.length && all.every(k => Object.hasOwn(v, k)); }
function integer(v: unknown, min: number, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max; }
function digest(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && /^sha256:[0-9a-f]{64}$/.test(v); }
function instant(v: unknown): v is string { return typeof v === 'string' && v.length === 27 && !v.startsWith('0000') && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`; }
function actor(v: unknown): v is LabPlan['createdBy'] { return object(v) && keys(v, 'actorType actorId') && v.actorType === 'user' && isLabExecutionId(v.actorId); }
function canonical(v: unknown): string { return Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : object(v) ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v); }
async function hash(v: unknown): Promise<string> { const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(v))); return `sha256:${Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('')}`; }
function bounded(v: unknown): boolean { try { return new TextEncoder().encode(JSON.stringify(v)).length <= 262144; } catch { return false; } }
function label(v: unknown): v is string { return typeof v === 'string' && v.isWellFormed() && [...v].length >= 1 && [...v].length <= 80 && v.trim() === v && ![...v].some(c => /\p{C}/u.test(c)); }
function candidate(v: unknown): v is LabPlanCandidate { return object(v) && keys(v, 'path bytes sha256 candidateDigest') && v.path === 'app.py' && integer(v.bytes, 1, 262144) && digest(v.sha256) && digest(v.candidateDigest); }
function variants(v: unknown): v is LabPlanVariant[] { return Array.isArray(v) && v.length === 2 && v.every((item, i) => object(item) && keys(item, 'variantKey label candidate') && item.variantKey === (i === 0 ? 'baseline' : 'variant') && label(item.label) && candidate(item.candidate)) && v[0].candidate.candidateDigest !== v[1].candidate.candidateDigest; }
function readManifest(v: unknown, org: string): LabPlanManifest | null {
  if (!object(v) || !keys(v, 'schemaVersion organisationId planId requestId createdAt createdBy authority challengeVersionId challengeManifestDigest profileId profileDigest scoringVersion replications variants assignedOrder slots unsupported') || v.schemaVersion !== 'lab-candidate-plan-manifest-v1' || v.organisationId !== org || !isLabExecutionId(v.planId) || !isLabExecutionId(v.requestId) || !instant(v.createdAt) || !actor(v.createdBy) || v.authority !== 'prospective_provided_candidate' || !isLabExecutionId(v.challengeVersionId) || !digest(v.challengeManifestDigest) || !isLabExecutionId(v.profileId) || !digest(v.profileDigest) || v.scoringVersion !== 'lab-case-counts-v1' || !(v.replications === 1 || v.replications === 2) || !variants(v.variants) || v.assignedOrder !== 'counterbalanced_rotation_v1' || !object(v.unsupported) || !keys(v.unsupported, UNSUPPORTED.join(' ')) || !UNSUPPORTED.every(k => v.unsupported && (v.unsupported as Record<string, unknown>)[k] === null) || !Array.isArray(v.slots) || v.slots.length !== 2 * v.replications) return null;
  const expected = ['baseline', 'variant', 'variant', 'baseline'];
  if (!v.slots.every((s, i) => object(s) && keys(s, 'slotId requestId ordinal variantKey replication') && isLabExecutionId(s.slotId) && isLabExecutionId(s.requestId) && s.ordinal === i + 1 && s.replication === Math.floor(i / 2) + 1 && s.variantKey === expected[i]) || new Set(v.slots.map(s => s.slotId)).size !== v.slots.length || new Set(v.slots.map(s => s.requestId)).size !== v.slots.length) return null;
  return v as unknown as LabPlanManifest;
}
export function labPlanPath(planId: unknown): string | null { return isLabExecutionId(planId) ? `/api/v1/lab/candidate-plans/${planId}` : null; }
export function readLabPlans(raw: unknown, org: string, offset: number): { items: LabPlanSummary[]; nextOffset: number | null } | null {
  if (!isLabExecutionId(org) || !integer(offset, 0, 100000) || offset % 25 || !bounded(raw) || !object(raw) || !keys(raw, 'schemaVersion organisationId items nextOffset') || raw.schemaVersion !== 'lab-candidate-plan-list-v1' || raw.organisationId !== org || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextOffset === null || raw.nextOffset === offset + 25 && raw.items.length === 25 && integer(raw.nextOffset, 0, 100000))) return null;
  if (!raw.items.every(v => object(v) && keys(v, 'planId requestId createdAt createdBy manifestDigest challengeVersionId profileId replications slotCount') && isLabExecutionId(v.planId) && isLabExecutionId(v.requestId) && instant(v.createdAt) && actor(v.createdBy) && digest(v.manifestDigest) && isLabExecutionId(v.challengeVersionId) && isLabExecutionId(v.profileId) && (v.replications === 1 || v.replications === 2) && v.slotCount === v.replications * 2) || new Set(raw.items.map(v => v.planId)).size !== raw.items.length || new Set(raw.items.map(v => v.requestId)).size !== raw.items.length) return null;
  return { items: raw.items as LabPlanSummary[], nextOffset: raw.nextOffset as number | null };
}
export function readLabPlan(raw: unknown, org: string, planId?: string): LabPlan | null {
  if (!isLabExecutionId(org) || !bounded(raw) || !object(raw) || !keys(raw, 'schemaVersion organisationId planId requestId createdAt createdBy manifestDigest manifest observedAt limitations slots') || raw.schemaVersion !== 'lab-candidate-plan-v1' || raw.organisationId !== org || !isLabExecutionId(raw.planId) || planId !== undefined && raw.planId !== planId || !isLabExecutionId(raw.requestId) || !instant(raw.createdAt) || !actor(raw.createdBy) || !digest(raw.manifestDigest) || !instant(raw.observedAt) || raw.observedAt < raw.createdAt || canonical(raw.limitations) !== canonical(LAB_PLAN_LIMITATIONS)) return null;
  const m = readManifest(raw.manifest, org);
  if (!m || m.planId !== raw.planId || m.requestId !== raw.requestId || m.createdAt !== raw.createdAt || canonical(m.createdBy) !== canonical(raw.createdBy) || !Array.isArray(raw.slots) || raw.slots.length !== m.slots.length) return null;
  const states: LabPlan['slots'] = [];
  for (let i = 0; i < m.slots.length; i++) {
    const s = raw.slots[i], declared = m.slots[i];
    if (!object(s) || !keys(s, 'slotId status run') || s.slotId !== declared.slotId) return null;
    if (s.status === 'not_run') { if (s.run !== null) return null; states.push({ slotId: declared.slotId, status: 'not_run', run: null }); continue; }
    const run = readLabRun(s.run, org), c = m.variants.find(v => v.variantKey === declared.variantKey)!.candidate;
    if (!run || s.status !== run.status || run.requestId !== declared.requestId || run.createdAt < m.createdAt || run.createdAt > raw.observedAt || run.challengeVersionId !== m.challengeVersionId || run.challengeManifestDigest !== m.challengeManifestDigest || run.profileId !== m.profileId || run.profileDigest !== m.profileDigest || canonical(run.candidate) !== canonical(c) || run.startedAt !== null && run.startedAt > raw.observedAt || run.finishedAt !== null && run.finishedAt > raw.observedAt) return null;
    states.push({ slotId: declared.slotId, status: run.status, run });
  }
  if (new Set(states.flatMap(s => s.run ? [s.run.runId] : [])).size !== states.filter(s => s.run).length) return null;
  return { schemaVersion: 'lab-candidate-plan-v1', organisationId: org, planId: raw.planId, requestId: raw.requestId, createdAt: raw.createdAt, createdBy: { ...raw.createdBy }, manifestDigest: raw.manifestDigest, manifest: m, observedAt: raw.observedAt, limitations: [...LAB_PLAN_LIMITATIONS], slots: states };
}
export async function verifyLabPlan(value: LabPlan): Promise<boolean> {
  try { const parsed = readLabPlan(value, value.organisationId, value.planId); return parsed !== null && await hash(parsed.manifest) === parsed.manifestDigest && (await Promise.all(parsed.manifest.variants.map(async v => await hash({ schemaVersion: 'lab-candidate-v1', files: [{ path: 'app.py', bytes: v.candidate.bytes, sha256: v.candidate.sha256 }] }) === v.candidate.candidateDigest))).every(Boolean) && (await Promise.all(parsed.slots.flatMap(s => s.run ? [verifyLabRun(s.run)] : []))).every(Boolean); } catch { return false; }
}

/** Serialize the already verified view using its existing API envelope. */
export function labPlanExportJson(value: LabPlan): string {
  return canonical(value);
}

export function labPlanCreateRequest(challengeVersionId: string, profileId: string, requestId: string, replications: 1 | 2, baseline: LabCandidateReview, variant: LabCandidateReview, labels: [string, string]): LabPlanCreate | null {
  if (![challengeVersionId, profileId, requestId].every(isLabExecutionId) || !(replications === 1 || replications === 2) || !labRunRequest(challengeVersionId, profileId, requestId, baseline) || !labRunRequest(challengeVersionId, profileId, requestId, variant)) return null;
  const values: LabPlanVariant[] = [baseline, variant].map((v, i) => ({ variantKey: i === 0 ? 'baseline' : 'variant', label: labels[i], candidate: { path: 'app.py', bytes: v.bytes, sha256: v.sha256, candidateDigest: v.candidateDigest } }));
  return variants(values) ? { schemaVersion: 'lab-candidate-plan-create-v1', requestId, challengeVersionId, profileId, replications, variants: values } : null;
}
export function matchesLabPlanCreate(value: LabPlan, body: LabPlanCreate, actorId: string, challengeDigest: string, profileDigest: string): boolean { const m = value.manifest; return value.requestId === body.requestId && value.createdBy.actorId === actorId && m.challengeVersionId === body.challengeVersionId && m.challengeManifestDigest === challengeDigest && m.profileId === body.profileId && m.profileDigest === profileDigest && m.replications === body.replications && canonical(m.variants) === canonical(body.variants); }
export function nextLabPlanSlot(value: LabPlan): LabPlanSlot | null { const i = value.slots.findIndex(s => s.status === 'not_run'); return i >= 0 && value.slots.slice(0, i).every(s => ['completed', 'failed', 'cancelled'].includes(s.status)) ? value.manifest.slots[i] : null; }
export function labPlanSlotRequest(value: LabPlan, slotId: string, review: LabCandidateReview) {
  const slot = nextLabPlanSlot(value), declared = slot && value.manifest.variants.find(v => v.variantKey === slot.variantKey)?.candidate;
  return slot?.slotId === slotId && declared && review.bytes === declared.bytes && review.sha256 === declared.sha256 && review.candidateDigest === declared.candidateDigest ? labRunRequest(value.manifest.challengeVersionId, value.manifest.profileId, slot.requestId, review) : null;
}
