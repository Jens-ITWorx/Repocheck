/** Metadata preflight only. Signature, trust purpose and native evidence are server authority. */
import { isLabExecutionId, readLabExecutorManifest, type LabExecutorManifest } from './lab-execution.ts';

export const LAB_ADMIN_JSON_MAX_BYTES = 65536;
export const LAB_NATIVE_PURPOSE = 'lab-native-execution-qualification-v1';
export const LAB_NATIVE_CHECKS = ['realExecutor', 'runscBothContainers', 'separateEvaluator', 'noNetwork', 'noHostMounts', 'nonRoot', 'readOnlyRoot', 'resourceLimits', 'fixedLoopbackRelay', 'maliciousCandidate', 'cancellation', 'cleanup', 'hostCrashBounded', 'independentScoring'] as const;
const SHA = /^sha256:[0-9a-f]{64}$/;
function object(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function keys(raw: Record<string, unknown>, expected: readonly string[]): boolean { return Object.keys(raw).sort().join('|') === [...expected].sort().join('|'); }
function sha(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 71 && SHA.test(raw); }
function instant(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 27 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw) && !raw.startsWith('0000') && Number.isFinite(Date.parse(raw)) && new Date(raw).toISOString() === `${raw.slice(0, 23)}Z`; }
function integer(raw: unknown, min: number, max: number): raw is number { return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= min && raw <= max; }
function validChecks(raw: unknown): boolean { return object(raw) && keys(raw, LAB_NATIVE_CHECKS) && LAB_NATIVE_CHECKS.every(key => raw[key] === true); }
function micros(raw: string): bigint { return BigInt(Date.parse(raw)) * 1000n + BigInt(raw.slice(23, 26)); }
function canonical(raw: unknown): string { if (Array.isArray(raw)) return `[${raw.map(canonical).join(',')}]`; if (object(raw)) return `{${Object.keys(raw).sort().map(key => `${JSON.stringify(key)}:${canonical(raw[key])}`).join(',')}}`; return JSON.stringify(raw); }
async function digest(raw: unknown): Promise<string> { const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(raw))); return `sha256:${Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('')}`; }
function parseUnique(raw: string): unknown {
  if (!raw.isWellFormed() || new TextEncoder().encode(raw).length > LAB_ADMIN_JSON_MAX_BYTES) throw new Error('JSON budget');
  let at = 0, nodes = 0;
  const space = () => { while (/[\t\r\n ]/.test(raw[at] ?? '\0')) at++; };
  const string = (): string => { const start = at++; while (at < raw.length) { const character = raw[at++]; if (character === '"') return JSON.parse(raw.slice(start, at)); if (character === '\\') at++; } throw new Error('Invalid JSON'); };
  const value = (depth: number): unknown => {
    if (depth > 16 || ++nodes > 2000) throw new Error('JSON budget');
    space(); const character = raw[at];
    if (character === '"') return string();
    if (character === '{') { at++; space(); const result = Object.create(null) as Record<string, unknown>; if (raw[at] === '}') { at++; return result; } while (true) { space(); if (raw[at] !== '"') throw new Error('Invalid JSON'); const key = string(); if (Object.hasOwn(result, key)) throw new Error('Duplicate key'); space(); if (raw[at++] !== ':') throw new Error('Invalid JSON'); result[key] = value(depth + 1); space(); const end = raw[at++]; if (end === '}') return result; if (end !== ',') throw new Error('Invalid JSON'); } }
    if (character === '[') { at++; space(); const result: unknown[] = []; if (raw[at] === ']') { at++; return result; } while (true) { result.push(value(depth + 1)); space(); const end = raw[at++]; if (end === ']') return result; if (end !== ',') throw new Error('Invalid JSON'); } }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(raw.slice(at)); if (!match) throw new Error('Invalid JSON'); at += match[0].length; const parsed: unknown = JSON.parse(match[0]); if (typeof parsed === 'number' && !Number.isFinite(parsed)) throw new Error('Invalid number'); return parsed;
  };
  const result = value(0); space(); if (at !== raw.length) throw new Error('Trailing JSON'); return result;
}
export function decodeLabAdminJSON(bytes: Uint8Array): string | null { try { if (bytes.length === 0 || bytes.length > LAB_ADMIN_JSON_MAX_BYTES) return null; return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return null; } }
export interface LabProfileReview { body: { schemaVersion: 'lab-execution-profile-register-v1'; manifest: LabExecutorManifest }; manifestDigest: string }
export async function reviewLabProfileJSON(raw: string): Promise<LabProfileReview | null> {
  try {
    const value = parseUnique(raw);
    const manifest = readLabExecutorManifest(object(value) && value.schemaVersion === 'lab-execution-profile-register-v1' && keys(value, ['schemaVersion', 'manifest']) ? value.manifest : value);
    if (!manifest) return null;
    const body = { schemaVersion: 'lab-execution-profile-register-v1' as const, manifest };
    if (new TextEncoder().encode(JSON.stringify(body)).length > LAB_ADMIN_JSON_MAX_BYTES) return null;
    return { body, manifestDigest: await digest(manifest) };
  } catch { return null; }
}
export interface LabQualificationPayload { schemaVersion: 'lab-native-qualification-v1'; qualificationId: string; organisationId: string; manifestDigest: string; profileDigest: string; executorArtifactDigest: string; relayArtifactDigest: string; evaluatorArtifactDigest: string; isolationEnvironmentDigest: string; isolationProfile: 'docker-runsc-separated-v1'; platform: 'linux-amd64'; executedAt: string; expiresAt: string; evidenceReferences: { evidenceId: string; sha256: string; sizeBytes: number }[]; checks: Record<typeof LAB_NATIVE_CHECKS[number], true> }
export interface LabQualificationEnvelope { schemaVersion: 'lab-qualification-envelope-v1'; keyId: string; algorithm: 'ed25519'; payload: LabQualificationPayload; signature: string }
export function readLabQualificationEnvelope(raw: unknown, organisationId: string): LabQualificationEnvelope | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'keyId', 'algorithm', 'payload', 'signature']) || raw.schemaVersion !== 'lab-qualification-envelope-v1' || typeof raw.keyId !== 'string' || raw.keyId.length < 1 || raw.keyId.length > 80 || !/^[A-Za-z0-9._-]+$/.test(raw.keyId) || raw.keyId.trim() !== raw.keyId || raw.algorithm !== 'ed25519' || typeof raw.signature !== 'string' || raw.signature.length !== 86 || !/^[A-Za-z0-9_-]{86}$/.test(raw.signature)) return null;
  const p = raw.payload;
  if (!object(p) || !keys(p, ['schemaVersion', 'qualificationId', 'organisationId', 'manifestDigest', 'profileDigest', 'executorArtifactDigest', 'relayArtifactDigest', 'evaluatorArtifactDigest', 'isolationEnvironmentDigest', 'isolationProfile', 'platform', 'executedAt', 'expiresAt', 'evidenceReferences', 'checks']) || p.schemaVersion !== 'lab-native-qualification-v1' || !isLabExecutionId(organisationId) || p.organisationId !== organisationId || !isLabExecutionId(p.qualificationId) || !sha(p.manifestDigest) || p.profileDigest !== p.manifestDigest || !sha(p.executorArtifactDigest) || !sha(p.relayArtifactDigest) || !sha(p.evaluatorArtifactDigest) || !sha(p.isolationEnvironmentDigest) || p.isolationProfile !== 'docker-runsc-separated-v1' || p.platform !== 'linux-amd64' || !instant(p.executedAt) || !instant(p.expiresAt) || micros(p.expiresAt) <= micros(p.executedAt) || micros(p.expiresAt) - micros(p.executedAt) > 2592000000000n || !Array.isArray(p.evidenceReferences) || p.evidenceReferences.length < 1 || p.evidenceReferences.length > 10 || !validChecks(p.checks)) return null;
  const evidenceReferences: LabQualificationPayload['evidenceReferences'] = [];
  for (const ref of p.evidenceReferences) { if (!object(ref) || !keys(ref, ['evidenceId', 'sha256', 'sizeBytes']) || !isLabExecutionId(ref.evidenceId) || !sha(ref.sha256) || !integer(ref.sizeBytes, 1, 1048576) || evidenceReferences.some(item => item.evidenceId === ref.evidenceId)) return null; evidenceReferences.push({ evidenceId: ref.evidenceId, sha256: ref.sha256, sizeBytes: ref.sizeBytes }); }
  const checks = Object.fromEntries(LAB_NATIVE_CHECKS.map(key => [key, true])) as LabQualificationPayload['checks'];
  return { schemaVersion: 'lab-qualification-envelope-v1', keyId: raw.keyId, algorithm: 'ed25519', payload: { schemaVersion: 'lab-native-qualification-v1', qualificationId: p.qualificationId, organisationId, manifestDigest: p.manifestDigest, profileDigest: p.manifestDigest, executorArtifactDigest: p.executorArtifactDigest, relayArtifactDigest: p.relayArtifactDigest, evaluatorArtifactDigest: p.evaluatorArtifactDigest, isolationEnvironmentDigest: p.isolationEnvironmentDigest, isolationProfile: 'docker-runsc-separated-v1', platform: 'linux-amd64', executedAt: p.executedAt, expiresAt: p.expiresAt, evidenceReferences, checks }, signature: raw.signature };
}
export interface LabQualificationReview { body: { schemaVersion: 'lab-execution-qualification-import-v1'; envelope: LabQualificationEnvelope } }
export function reviewLabQualificationJSON(raw: string, organisationId: string): LabQualificationReview | null {
  try {
    const value = parseUnique(raw), envelope = readLabQualificationEnvelope(object(value) && value.schemaVersion === 'lab-execution-qualification-import-v1' && keys(value, ['schemaVersion', 'envelope']) ? value.envelope : value, organisationId);
    if (!envelope) return null;
    const body = { schemaVersion: 'lab-execution-qualification-import-v1' as const, envelope };
    return new TextEncoder().encode(JSON.stringify(body)).length <= LAB_ADMIN_JSON_MAX_BYTES ? { body } : null;
  } catch { return null; }
}
export interface LabQualification { schemaVersion: 'lab-execution-qualification-v1'; qualificationId: string; profileId: string; profileDigest: string; manifestDigest: string; executedAt: string; expiresAt: string; revokedAt: string | null; active: boolean }
export function readLabQualification(raw: unknown): LabQualification | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'qualificationId', 'profileId', 'profileDigest', 'manifestDigest', 'executedAt', 'expiresAt', 'revokedAt', 'active']) || raw.schemaVersion !== 'lab-execution-qualification-v1' || !isLabExecutionId(raw.qualificationId) || !isLabExecutionId(raw.profileId) || !sha(raw.manifestDigest) || raw.profileDigest !== raw.manifestDigest || !instant(raw.executedAt) || !instant(raw.expiresAt) || micros(raw.expiresAt) <= micros(raw.executedAt) || micros(raw.expiresAt) - micros(raw.executedAt) > 2592000000000n || !(raw.revokedAt === null || instant(raw.revokedAt)) || typeof raw.active !== 'boolean' || raw.revokedAt !== null && raw.active) return null;
  return { schemaVersion: 'lab-execution-qualification-v1', qualificationId: raw.qualificationId, profileId: raw.profileId, profileDigest: raw.manifestDigest, manifestDigest: raw.manifestDigest, executedAt: raw.executedAt, expiresAt: raw.expiresAt, revokedAt: raw.revokedAt, active: raw.active };
}
export function readLabQualifications(raw: unknown, organisationId: string, offset: number): { items: LabQualification[]; nextOffset: number | null } | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'items', 'nextOffset']) || raw.schemaVersion !== 'lab-execution-qualification-list-v1' || !isLabExecutionId(organisationId) || raw.organisationId !== organisationId || !integer(offset, 0, 100000) || offset % 25 !== 0 || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextOffset === null || raw.items.length === 25 && raw.nextOffset === offset + 25 && integer(raw.nextOffset, 0, 100000))) return null;
  const items = raw.items.map(readLabQualification);
  return items.some(item => !item) || new Set(items.map(item => item?.qualificationId)).size !== items.length ? null : { items: items as LabQualification[], nextOffset: raw.nextOffset };
}
export function matchesLabQualificationImport(raw: unknown, review: LabQualificationReview): { qualification: LabQualification; executorCredential: string | null } | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'qualification', 'executorCredential']) || raw.schemaVersion !== 'lab-execution-qualification-imported-v1' || !(raw.executorCredential === null || typeof raw.executorCredential === 'string' && raw.executorCredential.length === 48 && /^vwle_[A-Za-z0-9_-]{43}$/.test(raw.executorCredential))) return null;
  const q = readLabQualification(raw.qualification), p = review.body.envelope.payload;
  return q && !(raw.executorCredential !== null && q.revokedAt !== null) && q.qualificationId === p.qualificationId && q.profileDigest === p.profileDigest && q.manifestDigest === p.manifestDigest && q.executedAt === p.executedAt && q.expiresAt === p.expiresAt ? { qualification: q, executorCredential: raw.executorCredential } : null;
}
export function labQualificationRevokePath(identifier: unknown): string | null { return isLabExecutionId(identifier) ? `/api/v1/lab/execution-qualifications/${identifier}/revoke` : null; }
export function matchesLabQualificationRevocation(raw: unknown, previous: LabQualification): LabQualification | null { const value = readLabQualification(raw); return value && value.qualificationId === previous.qualificationId && value.profileId === previous.profileId && value.profileDigest === previous.profileDigest && value.executedAt === previous.executedAt && value.expiresAt === previous.expiresAt && value.revokedAt !== null && !value.active ? value : null; }
