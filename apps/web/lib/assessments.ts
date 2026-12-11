/** Public repository assessments retain source and scanner authority separately. */
import { FINDING_SEVERITIES, FINDING_TYPES } from './view-models.ts';

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const SHA = /^[0-9a-f]{40}$/;
export const ASSESSMENT_STATES = ['queued', 'blocked', 'leased', 'processing', 'completed', 'failed', 'cancelled', 'expired'] as const;
export const ASSESSMENT_LIMITS = { timeoutSeconds: 300, maximumReportBytes: 16777216, maximumOutputBytes: 65536, maximumArchiveBytes: 67108864, maximumSourceBytes: 268435456, maximumFileBytes: 16777216, maximumFiles: 20000, maximumDepth: 32, maximumPathBytes: 512 };
function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function text(value: unknown, pattern: RegExp): value is string { return typeof value === 'string' && pattern.test(value); }
function integer(value: unknown, maximum = Number.MAX_SAFE_INTEGER): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= maximum; }
function keys(value: Record<string, unknown>, expected: string[]): boolean { return Object.keys(value).sort().join('|') === expected.sort().join('|'); }
function nullableId(value: unknown): value is string | null { return value === null || text(value, UUID); }
function nullableDigest(value: unknown): value is string | null { return value === null || text(value, DIGEST); }
function instant(value: unknown): value is string { return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) && !value.startsWith('0000') && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`; }
function next(value: unknown): value is number | null { return value === null || integer(value, 100000); }
export function canonicalRepository(value: unknown): string | null {
  if (typeof value !== 'string' || !/^[\x21-\x7e]+$/.test(value) || !value.startsWith('https://github.com/') || /[?#%\\]/.test(value)) return null;
  const match = /^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\/([A-Za-z0-9_.-]{1,100})$/.exec(value);
  if (!match) return null;
  const name = match[2].replace(/\.git$/i, '');
  return !name || ['.', '..'].includes(name) || name.endsWith('.') || name.toLowerCase().endsWith('.git') ? null : `https://github.com/${match[1].toLowerCase()}/${name.toLowerCase()}`;
}
const GITEA_HOST = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
/**
 * github.com or a self-hosted Gitea-shaped https://host[:port]/owner/name, canonical
 * and lowercase. Shape only: the API decides whether the origin is allow-listed.
 */
export function canonicalSourceUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !/^[\x21-\x7e]+$/.test(value) || /[?#%\@]/.test(value)) return null;
  if (value.startsWith('https://github.com/')) return canonicalRepository(value);
  const match = /^https:\/\/([A-Za-z0-9.-]+)(?::(\d{1,5}))?\/([A-Za-z0-9](?:[A-Za-z0-9_.-]{0,38}[A-Za-z0-9])?)\/([A-Za-z0-9_.-]{1,100})\/?$/.exec(value);
  if (!match) return null;
  const host = match[1].toLowerCase(), port = match[2] === undefined ? null : Number(match[2]);
  if (!GITEA_HOST.test(host) || /^[0-9.]+$/.test(host) || ['github.com', 'api.github.com', 'codeload.github.com'].includes(host) || port !== null && (port < 1 || port > 65535) || match[3].includes('..')) return null;
  const name = match[4].replace(/\.git$/i, '');
  if (!name || ['.', '..'].includes(name) || name.endsWith('.') || name.toLowerCase().endsWith('.git')) return null;
  return `https://${host}${port === null || port === 443 ? '' : `:${port}`}/${match[3].toLowerCase()}/${name.toLowerCase()}`;
}
export function assessmentRef(value: string): string | null | undefined {
  if (!value) return null;
  if (SHA.test(value)) return value;
  if (!/^(branch:|tag:)/.test(value)) return undefined;
  const name = value.slice(value.indexOf(':') + 1);
  if (!name || name.length > 200 || !/^[\x21-\x7e]+$/.test(name) || /[~^:?*\[\\]/.test(name) || name.includes('..') || name.includes('@{') || name.includes('//') || /^[/.]/.test(name) || /[/.]$/.test(name) || name.split('/').some(part => part.startsWith('.') || part.endsWith('.lock'))) return undefined;
  return value;
}
interface Database { databaseSha256: string; metadataSha256: string; updatedAt: string; nextUpdate: string }
function database(value: unknown): Database | null {
  if (!object(value) || !keys(value, ['databaseSha256', 'metadataSha256', 'updatedAt', 'nextUpdate']) || !text(value.databaseSha256, DIGEST) || !text(value.metadataSha256, DIGEST) || !instant(value.updatedAt) || !instant(value.nextUpdate) || Date.parse(value.nextUpdate) <= Date.parse(value.updatedAt)) return null;
  return { databaseSha256: value.databaseSha256, metadataSha256: value.metadataSha256, updatedAt: value.updatedAt, nextUpdate: value.nextUpdate };
}
export interface AssessmentManifest {
  schemaVersion: 'assessment-executor-manifest-v1'; profileName: 'external-quick-offline-v1'; commandTemplateVersion: 'trivy-assessment-quick-v1';
  imageReference: string; executorArtifactDigest: string; isolationProfile: 'docker-rootless-isolated-v1'; isolationEnvironmentDigest: string;
  scanner: { kind: 'trivy'; version: '0.75.0'; sourceCommit: string; archiveSha256: string; binarySha256: string };
  database: { vulnerability: Database; java: Database }; limits: typeof ASSESSMENT_LIMITS;
}
export function readAssessmentManifest(value: unknown): AssessmentManifest | null {
  if (!object(value) || !keys(value, ['schemaVersion', 'profileName', 'commandTemplateVersion', 'imageReference', 'executorArtifactDigest', 'isolationProfile', 'isolationEnvironmentDigest', 'scanner', 'database', 'limits']) || value.schemaVersion !== 'assessment-executor-manifest-v1' || value.profileName !== 'external-quick-offline-v1' || value.commandTemplateVersion !== 'trivy-assessment-quick-v1' || value.isolationProfile !== 'docker-rootless-isolated-v1' || !text(value.executorArtifactDigest, DIGEST) || !text(value.isolationEnvironmentDigest, DIGEST) || !text(value.imageReference, /^[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[0-9a-f]{64}$/) || value.imageReference.includes('//') || value.imageReference.includes('..')) return null;
  const scanner = value.scanner;
  if (!object(scanner) || !keys(scanner, ['kind', 'version', 'sourceCommit', 'archiveSha256', 'binarySha256']) || scanner.kind !== 'trivy' || scanner.version !== '0.75.0' || scanner.sourceCommit !== '591e9799316a602e703f0b484f6c6d7b234ec8f3' || scanner.archiveSha256 !== 'sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f' || !text(scanner.binarySha256, DIGEST) || !object(value.database) || !keys(value.database, ['vulnerability', 'java']) || !object(value.limits) || !keys(value.limits, Object.keys(ASSESSMENT_LIMITS))) return null;
  const limits = value.limits;
  if ((Object.keys(ASSESSMENT_LIMITS) as (keyof typeof ASSESSMENT_LIMITS)[]).some(key => limits[key] !== ASSESSMENT_LIMITS[key])) return null;
  const vulnerability = database(value.database.vulnerability), java = database(value.database.java);
  return vulnerability && java ? { schemaVersion: 'assessment-executor-manifest-v1', profileName: 'external-quick-offline-v1', commandTemplateVersion: 'trivy-assessment-quick-v1',
    imageReference: value.imageReference, executorArtifactDigest: value.executorArtifactDigest, isolationProfile: 'docker-rootless-isolated-v1', isolationEnvironmentDigest: value.isolationEnvironmentDigest,
    scanner: { kind: 'trivy', version: '0.75.0', sourceCommit: scanner.sourceCommit, archiveSha256: scanner.archiveSha256, binarySha256: scanner.binarySha256 }, database: { vulnerability, java }, limits: { ...ASSESSMENT_LIMITS } } : null;
}
export interface AssessmentProfile { profileId: string; profileDigest: string; manifestDigest: string; manifest: AssessmentManifest; approvedAt: string; revokedAt: string | null; executionStatus: 'qualified' | 'unqualified' }
export function readAssessmentProfile(value: unknown): AssessmentProfile | null {
  if (!object(value) || value.schemaVersion !== 'assessment-profile-v1' || !text(value.profileId, UUID) || !text(value.profileDigest, DIGEST) || !text(value.manifestDigest, DIGEST) || !instant(value.approvedAt) || !(value.revokedAt === null || instant(value.revokedAt)) || !['qualified', 'unqualified'].includes(typeof value.executionStatus === 'string' ? value.executionStatus : '') || value.executionStatus === 'qualified' && (value.executionReason !== null || value.revokedAt !== null) || value.executionStatus === 'unqualified' && value.executionReason !== 'EXTERNAL_EXECUTOR_UNQUALIFIED') return null;
  const manifest = readAssessmentManifest(value.manifest);
  return manifest ? { profileId: value.profileId, profileDigest: value.profileDigest, manifestDigest: value.manifestDigest, manifest, approvedAt: value.approvedAt, revokedAt: value.revokedAt, executionStatus: value.executionStatus as AssessmentProfile['executionStatus'] } : null;
}
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
async function hash(value: unknown): Promise<string> { const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(value))); return `sha256:${Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('')}`; }
export async function verifyAssessmentProfile(profile: AssessmentProfile): Promise<boolean> {
  if (await hash(profile.manifest) !== profile.manifestDigest) return false;
  return await hash({ schemaVersion: 'trivy-scan-profile-v1', scannerKind: 'trivy', scannerVersion: '0.75.0', scannerArtifactDigest: profile.manifest.scanner.binarySha256, adapterId: 'trivy-json', adapterVersion: '1', normalizerVersion: 'scan-normalization-v1', reportFormat: 'trivy-json', reportSchema: 2, subjectType: 'assessment_source', scopeMode: 'whole_subject',
    enabledAnalyzers: ['misconfiguration_config', 'secret_filesystem', 'vulnerability_library', 'vulnerability_os'], filters: { includePaths: [], excludePaths: [], excludedRuleIds: [], excludedPackageIds: [], severityAllowlist: null, ignoreUnfixed: false, ignorePolicyDigest: null }, externalConfigDigest: profile.manifestDigest, externalConfigMode: 'default_full' }) === profile.profileDigest;
}
export function sameAssessmentManifest(a: AssessmentManifest, b: AssessmentManifest): boolean { return canonical(a) === canonical(b); }
export function readAssessmentProfiles(value: unknown): { items: AssessmentProfile[]; nextOffset: number | null } | null {
  if (!object(value) || value.schemaVersion !== 'assessment-profile-list-v1' || !Array.isArray(value.items) || value.items.length > 100 || !next(value.nextOffset)) return null;
  const items = value.items.map(readAssessmentProfile);
  return items.some(item => !item) || new Set(items.map(item => item?.profileId)).size !== items.length ? null : { items: items as AssessmentProfile[], nextOffset: value.nextOffset };
}
export interface AssessmentJob {
  jobId: string; profileId: string; profileDigest: string; manifestDigest: string; status: typeof ASSESSMENT_STATES[number]; repositoryUrl: string; requestedRef: string | null;
  resolvedSha: string | null; providerRepositoryId: number | null; subjectDigest: string | null; treeDigest: string | null; archiveDigest: string | null; sourceBinding: 'provider_asserted' | null;
  createdAt: string; updatedAt: string; expiresAt: string; attempt: number; scanId: string | null; errorCode: string | null;
}
export function readAssessmentJob(value: unknown, jobId?: string): AssessmentJob | null {
  if (!object(value) || value.schemaVersion !== 'external-assessment-v1' || !text(value.jobId, UUID) || jobId !== undefined && value.jobId !== jobId || !text(value.profileId, UUID) || !text(value.profileDigest, DIGEST) || !text(value.manifestDigest, DIGEST) || typeof value.status !== 'string' || !(ASSESSMENT_STATES as readonly string[]).includes(value.status) || typeof value.repositoryUrl !== 'string' || canonicalSourceUrl(value.repositoryUrl) !== value.repositoryUrl || !(value.requestedRef === null || typeof value.requestedRef === 'string' && assessmentRef(value.requestedRef) === value.requestedRef) || !instant(value.createdAt) || !instant(value.updatedAt) || !instant(value.expiresAt) || !integer(value.attempt, 3) || !nullableId(value.scanId) || !(value.errorCode === null || text(value.errorCode, /^[A-Z][A-Z0-9_]{0,79}$/)) || value.assessmentScope !== 'quick' || value.overallClean !== null) return null;
  if (['completed', 'processing'].includes(value.status) && value.scanId === null || !['completed', 'processing', 'failed'].includes(value.status) && value.scanId !== null) return null;
  const source = [value.resolvedSha, value.providerRepositoryId, value.subjectDigest, value.treeDigest, value.archiveDigest, value.sourceBinding];
  if (!source.every(item => item === null) && (!text(value.resolvedSha, SHA) || !integer(value.providerRepositoryId) || value.providerRepositoryId < 1 || !text(value.subjectDigest, DIGEST) || !text(value.treeDigest, DIGEST) || !text(value.archiveDigest, DIGEST) || value.sourceBinding !== 'provider_asserted')) return null;
  if (value.scanId !== null && value.resolvedSha === null || !nullableDigest(value.subjectDigest) || !nullableDigest(value.treeDigest) || !nullableDigest(value.archiveDigest)) return null;
  return { jobId: value.jobId, profileId: value.profileId, profileDigest: value.profileDigest, manifestDigest: value.manifestDigest, status: value.status as AssessmentJob['status'], repositoryUrl: value.repositoryUrl, requestedRef: value.requestedRef,
    resolvedSha: value.resolvedSha as string | null, providerRepositoryId: value.providerRepositoryId as number | null, subjectDigest: value.subjectDigest, treeDigest: value.treeDigest, archiveDigest: value.archiveDigest, sourceBinding: value.sourceBinding as AssessmentJob['sourceBinding'], createdAt: value.createdAt, updatedAt: value.updatedAt, expiresAt: value.expiresAt, attempt: value.attempt, scanId: value.scanId, errorCode: value.errorCode };
}
export function readAssessmentJobs(value: unknown): { items: AssessmentJob[]; nextOffset: number | null } | null {
  if (!object(value) || value.schemaVersion !== 'external-assessment-list-v1' || !Array.isArray(value.items) || value.items.length > 100 || !next(value.nextOffset)) return null;
  const items = value.items.map(item => readAssessmentJob(item));
  return items.some(item => !item) || new Set(items.map(item => item?.jobId)).size !== items.length ? null : { items: items as AssessmentJob[], nextOffset: value.nextOffset };
}
export function readAssessmentFindings(value: unknown, job: AssessmentJob): { items: { findingId: string; type: string; severity: string }[]; nextOffset: number | null } | null {
  if (!object(value) || value.schemaVersion !== 'external-assessment-finding-list-v1' || value.jobId !== job.jobId || value.scanId !== job.scanId || value.assessmentScope !== 'quick' || value.overallClean !== null || !Array.isArray(value.items) || value.items.length > 100 || !next(value.nextOffset) || job.scanId === null && (value.items.length > 0 || value.nextOffset !== null)) return null;
  const items: { findingId: string; type: string; severity: string }[] = [];
  for (const item of value.items) {
    if (!object(item) || !text(item.findingId, UUID) || typeof item.type !== 'string' || !(FINDING_TYPES as readonly string[]).includes(item.type) || typeof item.severity !== 'string' || !(FINDING_SEVERITIES as readonly string[]).includes(item.severity)) return null;
    items.push({ findingId: item.findingId, type: item.type, severity: item.severity });
  }
  return new Set(items.map(item => item.findingId)).size !== items.length ? null : { items, nextOffset: value.nextOffset };
}
export interface AssessmentQualification { qualificationId: string; profileId: string; keyId: string; executedAt: string; expiresAt: string; revokedAt: string | null; active: boolean }
export function readAssessmentQualification(value: unknown): AssessmentQualification | null {
  if (!object(value) || value.schemaVersion !== 'assessment-qualification-v1' || !text(value.qualificationId, UUID) || !text(value.profileId, UUID) || !text(value.keyId, /^[A-Za-z0-9._-]{1,80}$/) || !instant(value.executedAt) || !instant(value.expiresAt) || Date.parse(value.expiresAt) <= Date.parse(value.executedAt) || !(value.revokedAt === null || instant(value.revokedAt)) || typeof value.active !== 'boolean' || value.revokedAt !== null && value.active || 'executorCredential' in value) return null;
  return { qualificationId: value.qualificationId, profileId: value.profileId, keyId: value.keyId, executedAt: value.executedAt, expiresAt: value.expiresAt, revokedAt: value.revokedAt, active: value.active };
}
export function readAssessmentQualifications(value: unknown): { items: AssessmentQualification[]; nextOffset: number | null } | null {
  if (!object(value) || value.schemaVersion !== 'assessment-qualification-list-v1' || !Array.isArray(value.items) || value.items.length > 100 || !next(value.nextOffset)) return null;
  const items = value.items.map(readAssessmentQualification);
  return items.some(item => !item) || new Set(items.map(item => item?.qualificationId)).size !== items.length ? null : { items: items as AssessmentQualification[], nextOffset: value.nextOffset };
}
export function readImportedQualification(value: unknown, expected: { qualificationId: string; profile: AssessmentProfile; keyId: string }): (AssessmentQualification & { executorCredential: string | null }) | null {
  if (!object(value) || value.schemaVersion !== 'assessment-qualification-imported-v1' || !('executorCredential' in value) || value.executorCredential !== null && !text(value.executorCredential, /^vwae_[A-Za-z0-9_-]{43}$/)) return null;
  const { executorCredential, ...metadata } = value;
  const checked = readAssessmentQualification({ ...metadata, schemaVersion: 'assessment-qualification-v1' });
  return checked && checked.qualificationId === expected.qualificationId && checked.profileId === expected.profile.profileId && checked.keyId === expected.keyId ? { ...checked, executorCredential: typeof executorCredential === 'string' ? executorCredential : null } : null;
}
export interface QualificationReview { envelope: Record<string, unknown>; qualificationId: string; keyId: string; executedAt: string; expiresAt: string; evidenceCount: number }
export function readQualificationEnvelope(value: unknown, profile: AssessmentProfile, organisationId: string): QualificationReview | null {
  if (!object(value) || !keys(value, ['schemaVersion', 'keyId', 'algorithm', 'payload', 'signature']) || value.schemaVersion !== 'assessment-qualification-envelope-v1' || value.algorithm !== 'ed25519' || !text(value.keyId, /^[A-Za-z0-9._-]{1,80}$/) || !text(value.signature, /^[A-Za-z0-9_-]{86}$/) || !object(value.payload)) return null;
  const payload = value.payload;
  if (!keys(payload, ['schemaVersion', 'qualificationId', 'organisationId', 'manifestDigest', 'profileDigest', 'executorArtifactDigest', 'isolationProfile', 'platform', 'executedAt', 'expiresAt', 'evidenceReferences', 'checks']) || payload.schemaVersion !== 'assessment-native-qualification-v1' || !text(payload.qualificationId, UUID) || payload.organisationId !== organisationId || payload.manifestDigest !== profile.manifestDigest || payload.profileDigest !== profile.profileDigest || payload.executorArtifactDigest !== profile.manifest.executorArtifactDigest || payload.isolationProfile !== profile.manifest.isolationProfile || payload.platform !== 'linux-amd64' || !instant(payload.executedAt) || !instant(payload.expiresAt) || Date.parse(payload.expiresAt) <= Date.parse(payload.executedAt) || Date.parse(payload.expiresAt) - Date.parse(payload.executedAt) > 30 * 86400000 || !Array.isArray(payload.evidenceReferences) || payload.evidenceReferences.length < 1 || payload.evidenceReferences.length > 10 || !object(payload.checks)) return null;
  const checks = ['realExecutor', 'noNetwork', 'noHostMounts', 'nonRoot', 'resourceLimits', 'cancellation', 'cleanup', 'hostCrashBounded', 'maliciousSource', 'normalIngest', 'secretProjection'];
  const validatedChecks = payload.checks;
  if (!keys(validatedChecks, [...checks]) || checks.some(key => validatedChecks[key] !== true)) return null;
  const ids = new Set<string>();
  for (const item of payload.evidenceReferences) {
    if (!object(item) || !keys(item, ['evidenceId', 'sha256', 'sizeBytes']) || !text(item.evidenceId, UUID) || ids.has(item.evidenceId) || !text(item.sha256, DIGEST) || !integer(item.sizeBytes, 1048576) || item.sizeBytes < 1) return null;
    ids.add(item.evidenceId);
  }
  return { envelope: value, qualificationId: payload.qualificationId, keyId: value.keyId, executedAt: payload.executedAt, expiresAt: payload.expiresAt, evidenceCount: ids.size };
}
export function assessmentOffset(search: string): number | null {
  const params = new URLSearchParams(search), value = params.get('offset');
  return params.getAll('offset').length > 1 ? null : value === null ? 0 : /^\d{1,6}$/.test(value) && Number(value) <= 100000 && Number(value) % 25 === 0 ? Number(value) : null;
}
