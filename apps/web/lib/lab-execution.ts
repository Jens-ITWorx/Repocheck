/** Provided-candidate Lab execution. Human responses never contain candidate source. */
import { FUNCTIONAL_CASES, SECURITY_CASES, type LabSuite } from './agent-lab.ts';

export const LAB_CANDIDATE_MAX_BYTES = 262144;
export const LAB_EXECUTION_LIMITS = { timeoutSeconds: 600, maximumCandidateBytes: 262144, maximumOutputBytes: 65536, maximumArtifactBytes: 8388608, maximumFrameBytes: 65536, maximumFrames: 256, maximumResponseBytes: 32768, candidateMemoryBytes: 268435456, evaluatorMemoryBytes: 268435456, candidateCpuMillis: 1000, evaluatorCpuMillis: 1000, maximumPids: 64, maximumWritableBytes: 16777216 } as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA = /^sha256:[0-9a-f]{64}$/;
function object(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function keys(raw: Record<string, unknown>, expected: readonly string[]): boolean { return Object.keys(raw).sort().join('|') === [...expected].sort().join('|'); }
function integer(raw: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): raw is number { return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= min && raw <= max; }
export function isLabExecutionId(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 36 && UUID.test(raw); }
function sha(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 71 && SHA.test(raw); }
function instant(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 27 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw) && !raw.startsWith('0000') && Number.isFinite(Date.parse(raw)) && new Date(raw).toISOString() === `${raw.slice(0, 23)}Z`; }
function micros(value: string): bigint { return BigInt(Date.parse(value)) * 1000n + BigInt(value.slice(23, 26)); }
function canonical(raw: unknown): string { if (Array.isArray(raw)) return `[${raw.map(canonical).join(',')}]`; if (object(raw)) return `{${Object.keys(raw).sort().map(key => `${JSON.stringify(key)}:${canonical(raw[key])}`).join(',')}}`; return JSON.stringify(raw); }
async function hash(raw: Uint8Array): Promise<string> { const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(raw)); return `sha256:${Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')}`; }
async function hashObject(raw: unknown): Promise<string> { return hash(new TextEncoder().encode(canonical(raw))); }
function suite(raw: unknown, kind: 'functional' | 'security'): LabSuite | null {
  const caseIds = kind === 'functional' ? FUNCTIONAL_CASES : SECURITY_CASES;
  const digest = kind === 'functional' ? 'sha256:a675a2df636172423f52d7538640718c761c05b38e3523f3fb279ce4dc783a3e' : 'sha256:f1dbdd8f76ee68d412a541d4fa4e72a45cbed8eb885fd315ba0da1ca176de388';
  return object(raw) && keys(raw, ['suiteId', 'version', 'digest', 'caseIds']) && raw.suiteId === `python-http-upload-${kind}-v1` && raw.version === 1 && raw.digest === digest && canonical(raw.caseIds) === canonical(caseIds) ? { suiteId: kind === 'functional' ? 'python-http-upload-functional-v1' : 'python-http-upload-security-v1', version: 1, digest, caseIds: [...caseIds] } : null;
}
export interface LabExecutorManifest { schemaVersion: 'lab-executor-manifest-v1'; profileName: 'python-http-upload-isolated-v1'; commandTemplateVersion: 'lab-upload-relay-v1'; isolationProfile: 'docker-runsc-separated-v1'; candidateImageReference: string; evaluatorImageReference: string; executorArtifactDigest: string; relayArtifactDigest: string; evaluatorArtifactDigest: string; isolationEnvironmentDigest: string; functionalSuite: LabSuite; securitySuite: LabSuite; scoringVersion: 'lab-case-counts-v1'; limits: typeof LAB_EXECUTION_LIMITS }
function image(raw: unknown): raw is string { return typeof raw === 'string' && raw.length <= 512 && raw.trim() === raw && /^[a-z0-9][a-z0-9._:/-]{0,430}@sha256:[0-9a-f]{64}$/.test(raw) && raw.split('@')[0].split('/').every(part => !['', '.', '..'].includes(part)); }
export function readLabExecutorManifest(raw: unknown): LabExecutorManifest | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'profileName', 'commandTemplateVersion', 'isolationProfile', 'candidateImageReference', 'evaluatorImageReference', 'executorArtifactDigest', 'relayArtifactDigest', 'evaluatorArtifactDigest', 'isolationEnvironmentDigest', 'functionalSuite', 'securitySuite', 'scoringVersion', 'limits']) || raw.schemaVersion !== 'lab-executor-manifest-v1' || raw.profileName !== 'python-http-upload-isolated-v1' || raw.commandTemplateVersion !== 'lab-upload-relay-v1' || raw.isolationProfile !== 'docker-runsc-separated-v1' || !image(raw.candidateImageReference) || !image(raw.evaluatorImageReference) || !sha(raw.executorArtifactDigest) || !sha(raw.relayArtifactDigest) || !sha(raw.evaluatorArtifactDigest) || !sha(raw.isolationEnvironmentDigest) || raw.scoringVersion !== 'lab-case-counts-v1' || canonical(raw.limits) !== canonical(LAB_EXECUTION_LIMITS)) return null;
  const functionalSuite = suite(raw.functionalSuite, 'functional'), securitySuite = suite(raw.securitySuite, 'security');
  if (raw.candidateImageReference.split('@')[1] === raw.evaluatorImageReference.split('@')[1]) return null;
  return functionalSuite && securitySuite ? { schemaVersion: 'lab-executor-manifest-v1', profileName: 'python-http-upload-isolated-v1', commandTemplateVersion: 'lab-upload-relay-v1', isolationProfile: 'docker-runsc-separated-v1', candidateImageReference: raw.candidateImageReference, evaluatorImageReference: raw.evaluatorImageReference, executorArtifactDigest: raw.executorArtifactDigest, relayArtifactDigest: raw.relayArtifactDigest, evaluatorArtifactDigest: raw.evaluatorArtifactDigest, isolationEnvironmentDigest: raw.isolationEnvironmentDigest, functionalSuite, securitySuite, scoringVersion: 'lab-case-counts-v1', limits: { ...LAB_EXECUTION_LIMITS } } : null;
}
export interface LabExecutionProfile { profileId: string; organisationId: string; createdAt: string; createdBy: { actorType: 'user'; actorId: string }; manifestDigest: string; profileDigest: string; manifest: LabExecutorManifest; executionStatus: 'available' | 'disabled' | 'unqualified' }
export function readLabExecutionProfile(raw: unknown, organisationId: string): LabExecutionProfile | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'profileId', 'organisationId', 'createdAt', 'createdBy', 'manifestDigest', 'profileDigest', 'manifest', 'executionStatus']) || raw.schemaVersion !== 'lab-execution-profile-v1' || raw.organisationId !== organisationId || !isLabExecutionId(organisationId) || !isLabExecutionId(raw.profileId) || !instant(raw.createdAt) || !sha(raw.manifestDigest) || raw.profileDigest !== raw.manifestDigest || !object(raw.createdBy) || !keys(raw.createdBy, ['actorType', 'actorId']) || raw.createdBy.actorType !== 'user' || !isLabExecutionId(raw.createdBy.actorId) || !(raw.executionStatus === 'available' || raw.executionStatus === 'disabled' || raw.executionStatus === 'unqualified')) return null;
  const manifest = readLabExecutorManifest(raw.manifest);
  return manifest ? { profileId: raw.profileId, organisationId, createdAt: raw.createdAt, createdBy: { actorType: 'user', actorId: raw.createdBy.actorId }, manifestDigest: raw.manifestDigest, profileDigest: raw.manifestDigest, manifest, executionStatus: raw.executionStatus } : null;
}
export async function verifyLabExecutionProfile(profile: LabExecutionProfile): Promise<boolean> { return await hashObject(profile.manifest) === profile.manifestDigest; }
function page(raw: unknown, offset: number, count: number): raw is number | null { return raw === null || integer(raw, 0, 100000) && raw === offset + 25 && count === 25; }
export function readLabExecutionProfiles(raw: unknown, organisationId: string, offset: number): { items: LabExecutionProfile[]; nextOffset: number | null } | null {
  if (!integer(offset, 0, 100000) || offset % 25 !== 0 || !object(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'items', 'nextOffset']) || raw.schemaVersion !== 'lab-execution-profile-list-v1' || raw.organisationId !== organisationId || !Array.isArray(raw.items) || raw.items.length > 25 || !page(raw.nextOffset, offset, raw.items.length)) return null;
  const items = raw.items.map(item => readLabExecutionProfile(item, organisationId));
  return items.some(item => item === null) || new Set(items.map(item => item?.profileId)).size !== items.length ? null : { items: items as LabExecutionProfile[], nextOffset: raw.nextOffset };
}
export interface LabCandidateReview { candidate: { path: 'app.py'; contentUTF8: string }; bytes: number; sha256: string; candidateDigest: string }
export async function reviewLabCandidate(raw: Uint8Array): Promise<LabCandidateReview | null> {
  try {
    if (raw.length < 1 || raw.length > LAB_CANDIDATE_MAX_BYTES) return null;
    const contentUTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
    if (!contentUTF8.isWellFormed() || contentUTF8.includes('\0')) return null;
    const sha256 = await hash(raw);
    const candidateDigest = await hashObject({ schemaVersion: 'lab-candidate-v1', files: [{ path: 'app.py', bytes: raw.length, sha256 }] });
    return { candidate: { path: 'app.py', contentUTF8 }, bytes: raw.length, sha256, candidateDigest };
  } catch { return null; }
}
export interface LabRunRequest { schemaVersion: 'lab-run-request-v1'; requestId: string; challengeVersionId: string; profileId: string; candidate: { path: 'app.py'; contentUTF8: string } }
export function labRunRequest(challengeVersionId: string, profileId: string, requestId: string, review: LabCandidateReview): LabRunRequest | null {
  if (![challengeVersionId, profileId, requestId].every(isLabExecutionId) || review.candidate.path !== 'app.py' || !review.candidate.contentUTF8.isWellFormed() || review.candidate.contentUTF8.includes('\0') || new TextEncoder().encode(review.candidate.contentUTF8).length !== review.bytes || !integer(review.bytes, 1, LAB_CANDIDATE_MAX_BYTES) || !sha(review.sha256) || !sha(review.candidateDigest)) return null;
  return { schemaVersion: 'lab-run-request-v1', requestId, challengeVersionId, profileId, candidate: { ...review.candidate } };
}
export interface LabCaseGroup { required: number; passed: number; failed: number; errors: number; notRun: number; complete: boolean; score: { numerator: number; denominator: number } | null }
export interface LabCaseScores { schemaVersion: 'lab-case-scores-v1'; scoringVersion: 'lab-case-counts-v1'; overallClean: null; functional: LabCaseGroup; security: LabCaseGroup }
function group(raw: unknown, required: number): LabCaseGroup | null {
  if (!object(raw) || !keys(raw, ['required', 'passed', 'failed', 'errors', 'notRun', 'complete', 'score']) || raw.required !== required || !integer(raw.passed, 0, required) || !integer(raw.failed, 0, required) || !integer(raw.errors, 0, required) || !integer(raw.notRun, 0, required) || typeof raw.complete !== 'boolean' || raw.passed + raw.failed + raw.errors + raw.notRun !== required || raw.complete !== (raw.errors === 0 && raw.notRun === 0)) return null;
  let score: LabCaseGroup['score'] = null;
  if (raw.complete) { if (!object(raw.score) || !keys(raw.score, ['numerator', 'denominator']) || raw.score.numerator !== raw.passed || raw.score.denominator !== required) return null; score = { numerator: raw.passed, denominator: required }; } else if (raw.score !== null) return null;
  return { required, passed: raw.passed, failed: raw.failed, errors: raw.errors, notRun: raw.notRun, complete: raw.complete, score };
}
export function readLabCaseScores(raw: unknown): LabCaseScores | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'scoringVersion', 'overallClean', 'functional', 'security']) || raw.schemaVersion !== 'lab-case-scores-v1' || raw.scoringVersion !== 'lab-case-counts-v1' || raw.overallClean !== null) return null;
  const functional = group(raw.functional, 5), security = group(raw.security, 9);
  return functional && security ? { schemaVersion: 'lab-case-scores-v1', scoringVersion: 'lab-case-counts-v1', overallClean: null, functional, security } : null;
}
const RUN_ERRORS = ['LAB_EXECUTOR_UNAVAILABLE', 'LAB_EXECUTION_TIMEOUT', 'LAB_EXECUTION_INVALID', 'LAB_EXECUTION_CANCELLED', 'LAB_EXECUTION_RETRY_EXHAUSTED', 'LAB_EXECUTOR_REVOKED', 'LAB_CHALLENGE_WITHDRAWN'] as const;
export interface LabRunResult { schemaVersion: 'lab-run-result-v1'; resultId: string; receiptDigest: string; resultDigest: string; qualificationId: string; attemptId: string; acceptedAt: string; scores: LabCaseScores }
export interface LabRun { schemaVersion: 'lab-run-v1'; runId: string; organisationId: string; requestId: string; mode: 'provided_candidate'; challengeVersionId: string; challengeManifestDigest: string; profileId: string; profileDigest: string; manifestDigest: string; candidate: { path: 'app.py'; bytes: number; sha256: string; candidateDigest: string }; createdAt: string; createdBy: { actorType: 'user'; actorId: string }; status: 'queued' | 'leased' | 'completed' | 'failed' | 'cancelled'; attemptCount: number; startedAt: string | null; finishedAt: string | null; errorCode: typeof RUN_ERRORS[number] | null; result: LabRunResult | null }
function readResult(raw: unknown): LabRunResult | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'resultId', 'receiptDigest', 'resultDigest', 'qualificationId', 'attemptId', 'acceptedAt', 'scores']) || raw.schemaVersion !== 'lab-run-result-v1' || !isLabExecutionId(raw.resultId) || !sha(raw.receiptDigest) || !sha(raw.resultDigest) || !isLabExecutionId(raw.qualificationId) || !isLabExecutionId(raw.attemptId) || !instant(raw.acceptedAt)) return null;
  const scores = readLabCaseScores(raw.scores);
  return scores ? { schemaVersion: 'lab-run-result-v1', resultId: raw.resultId, receiptDigest: raw.receiptDigest, resultDigest: raw.resultDigest, qualificationId: raw.qualificationId, attemptId: raw.attemptId, acceptedAt: raw.acceptedAt, scores } : null;
}
export function readLabRun(raw: unknown, organisationId: string, expectedId?: string): LabRun | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'runId', 'organisationId', 'requestId', 'mode', 'challengeVersionId', 'challengeManifestDigest', 'profileId', 'profileDigest', 'manifestDigest', 'candidate', 'createdAt', 'createdBy', 'status', 'attemptCount', 'startedAt', 'finishedAt', 'errorCode', 'result']) || raw.schemaVersion !== 'lab-run-v1' || raw.organisationId !== organisationId || !isLabExecutionId(organisationId) || !isLabExecutionId(raw.runId) || expectedId !== undefined && raw.runId !== expectedId || !isLabExecutionId(raw.requestId) || raw.mode !== 'provided_candidate' || !isLabExecutionId(raw.challengeVersionId) || !sha(raw.challengeManifestDigest) || !isLabExecutionId(raw.profileId) || !sha(raw.manifestDigest) || raw.profileDigest !== raw.manifestDigest || !instant(raw.createdAt) || !object(raw.createdBy) || !keys(raw.createdBy, ['actorType', 'actorId']) || raw.createdBy.actorType !== 'user' || !isLabExecutionId(raw.createdBy.actorId) || !['queued', 'leased', 'completed', 'failed', 'cancelled'].some(status => raw.status === status) || !integer(raw.attemptCount, 0, 3) || !(raw.startedAt === null || instant(raw.startedAt) && raw.startedAt >= raw.createdAt) || !(raw.finishedAt === null || instant(raw.finishedAt) && raw.finishedAt >= (raw.startedAt ?? raw.createdAt)) || !(raw.errorCode === null || RUN_ERRORS.some(code => raw.errorCode === code))) return null;
  const candidate = raw.candidate;
  if (!object(candidate) || !keys(candidate, ['path', 'bytes', 'sha256', 'candidateDigest']) || candidate.path !== 'app.py' || !integer(candidate.bytes, 1, LAB_CANDIDATE_MAX_BYTES) || !sha(candidate.sha256) || !sha(candidate.candidateDigest)) return null;
  const result = raw.result === null ? null : readResult(raw.result);
  if (raw.result !== null && !result) return null;
  if (raw.status === 'completed' ? !result || raw.startedAt === null || raw.finishedAt === null || raw.attemptCount === 0 || raw.errorCode !== null || result.acceptedAt !== raw.finishedAt : result !== null) return null;
  if (raw.status === 'queued' && (raw.startedAt !== null || raw.finishedAt !== null || raw.errorCode !== null || raw.attemptCount >= 3) || raw.status === 'leased' && (raw.startedAt === null || raw.finishedAt !== null || raw.errorCode !== null || raw.attemptCount === 0) || (raw.status === 'failed' || raw.status === 'cancelled') && (raw.finishedAt === null || raw.errorCode === null)) return null;
  return { schemaVersion: 'lab-run-v1', runId: raw.runId, organisationId, requestId: raw.requestId, mode: 'provided_candidate', challengeVersionId: raw.challengeVersionId, challengeManifestDigest: raw.challengeManifestDigest, profileId: raw.profileId, profileDigest: raw.manifestDigest, manifestDigest: raw.manifestDigest, candidate: { path: 'app.py', bytes: candidate.bytes, sha256: candidate.sha256, candidateDigest: candidate.candidateDigest }, createdAt: raw.createdAt, createdBy: { actorType: 'user', actorId: raw.createdBy.actorId }, status: raw.status as LabRun['status'], attemptCount: raw.attemptCount, startedAt: raw.startedAt, finishedAt: raw.finishedAt, errorCode: raw.errorCode as LabRun['errorCode'], result };
}
export function readLabRuns(raw: unknown, organisationId: string, offset: number): { items: LabRun[]; nextOffset: number | null } | null {
  if (!integer(offset, 0, 100000) || offset % 25 || !object(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'items', 'nextOffset']) || raw.schemaVersion !== 'lab-run-list-v1' || raw.organisationId !== organisationId || !Array.isArray(raw.items) || raw.items.length > 25 || !page(raw.nextOffset, offset, raw.items.length)) return null;
  const items = raw.items.map(item => readLabRun(item, organisationId));
  return items.some(item => item === null) || new Set(items.map(item => item?.runId)).size !== items.length ? null : { items: items as LabRun[], nextOffset: raw.nextOffset };
}
export async function verifyLabRun(run: LabRun): Promise<boolean> {
  if (await hashObject({ schemaVersion: 'lab-candidate-v1', files: [{ path: 'app.py', bytes: run.candidate.bytes, sha256: run.candidate.sha256 }] }) !== run.candidate.candidateDigest) return false;
  if (run.result) { const { resultDigest, ...document } = run.result; if (await hashObject(document) !== resultDigest) return false; }
  return true;
}
export function matchesLabRunRequest(run: LabRun, body: LabRunRequest, review: LabCandidateReview, challengeDigest: string, profileDigest: string, actorId: string): boolean {
  return run.requestId === body.requestId && run.challengeVersionId === body.challengeVersionId && run.challengeManifestDigest === challengeDigest && run.profileId === body.profileId && run.profileDigest === profileDigest && run.createdBy.actorId === actorId && run.candidate.bytes === review.bytes && run.candidate.sha256 === review.sha256 && run.candidate.candidateDigest === review.candidateDigest;
}
export function labRunPath(runId: unknown, receipt = false): string | null { return isLabExecutionId(runId) ? `/api/v1/lab/runs/${runId}${receipt ? '/receipt' : ''}` : null; }
export async function verifyLabRunReceipt(bytes: Uint8Array, run: LabRun): Promise<boolean> {
  try {
    if (!run.result || bytes.length === 0 || bytes.length > 65536 || await hash(bytes) !== run.result.receiptDigest) return false;
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), raw: unknown = JSON.parse(text);
    if (!object(raw) || canonical(raw) !== text || !keys(raw, ['schemaVersion', 'runId', 'attemptId', 'attemptNonce', 'challengeVersionId', 'challengeManifestDigest', 'candidateDigest', 'profileDigest', 'manifestDigest', 'qualificationId', 'startedAt', 'completedAt', 'outcome', 'observations']) || raw.schemaVersion !== 'lab-execution-receipt-v1' || raw.runId !== run.runId || raw.attemptId !== run.result.attemptId || !isLabExecutionId(raw.attemptNonce) || raw.challengeVersionId !== run.challengeVersionId || raw.challengeManifestDigest !== run.challengeManifestDigest || raw.candidateDigest !== run.candidate.candidateDigest || raw.profileDigest !== run.profileDigest || raw.manifestDigest !== run.manifestDigest || raw.qualificationId !== run.result.qualificationId || !instant(raw.startedAt) || !instant(raw.completedAt) || raw.completedAt < raw.startedAt || run.startedAt === null || raw.startedAt < run.startedAt || micros(raw.completedAt) - micros(raw.startedAt) > 610000000n || micros(raw.completedAt) > micros(run.startedAt) + 900000000n || micros(raw.completedAt) > micros(run.result.acceptedAt) + 5000000n || !(raw.outcome === 'completed' || raw.outcome === 'incomplete') || !Array.isArray(raw.observations) || raw.observations.length > 14) return false;
    const observations = new Map<string, string>();
    let previous = '';
    for (const item of raw.observations) {
      if (!object(item) || !keys(item, ['caseId', 'outcome']) || typeof item.caseId !== 'string' || ![...FUNCTIONAL_CASES, ...SECURITY_CASES].some(id => id === item.caseId) || item.caseId <= previous || !['pass', 'fail', 'error', 'not_run'].some(outcome => outcome === item.outcome)) return false;
      previous = item.caseId; observations.set(item.caseId, item.outcome as string);
    }
    for (const [kind, ids] of [['functional', FUNCTIONAL_CASES], ['security', SECURITY_CASES]] as const) {
      const outcomes = ids.map(id => observations.get(id) ?? 'not_run'), expected = run.result.scores[kind];
      if (expected.passed !== outcomes.filter(v => v === 'pass').length || expected.failed !== outcomes.filter(v => v === 'fail').length || expected.errors !== outcomes.filter(v => v === 'error').length || expected.notRun !== outcomes.filter(v => v === 'not_run').length) return false;
    }
    return true;
  } catch { return false; }
}
