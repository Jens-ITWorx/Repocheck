import { FINDING_SEVERITIES, FINDING_STATES, FINDING_TYPES } from './view-models.ts';
import { readRuntimeScanObservation } from './runtime-artifact-links.ts';
import { OBSERVATION_SCAN_PAGE_SIZE, readObservationScanOffset, type InventorySummary } from './runtime-inventory.ts';
import type { ActorDTO } from './types.ts';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const HOST = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX = /^[a-f0-9]{64}$/;
export const RUNTIME_JOB_STATES = ['queued', 'leased', 'processing', 'completed', 'failed', 'cancelled', 'expired'] as const;
const LIMITS = { timeoutSeconds: 300, maximumReportBytes: 16777216, maximumOutputBytes: 65536, maximumImageBytes: 2147483648 };
export function canRequestRuntimeScan(actor: Pick<ActorDTO, 'actor_type' | 'role'> | null | undefined): boolean {
  return actor?.actor_type === 'user' && (actor.role === 'administrator' || actor.role === 'security_analyst');
}

export function matchesCurrentRuntimeInventory(observed: InventorySummary | null | undefined, current: InventorySummary | null | undefined): boolean {
  return Boolean(observed?.complete && current?.complete
    && observed.snapshotId === current.snapshotId && observed.manifestDigest === current.manifestDigest
    && observed.credentialGeneration === current.credentialGeneration);
}

function record(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function text(raw: unknown, pattern: RegExp): raw is string { return typeof raw === 'string' && pattern.test(raw); }
function count(raw: unknown, maximum = Number.MAX_SAFE_INTEGER): raw is number { return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0 && raw <= maximum; }
function instant(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$/.test(raw) || raw.startsWith('0000')) return false;
  const value = Date.parse(raw);
  return Number.isFinite(value) && new Date(value).toISOString() === `${raw.slice(0, 23)}Z`;
}
function keys(raw: Record<string, unknown>, fields: string[]): boolean { return Object.keys(raw).sort().join('|') === fields.sort().join('|'); }
function next(raw: unknown): raw is number | null { return raw === null || count(raw, 100000); }
export interface RuntimeProfileManifest {
  schemaVersion: 'runtime-scan-profile-manifest-v1'; profileName: 'runtime-vuln-offline-v1'; commandTemplateVersion: 'trivy-runtime-vuln-v1';
  scanner: { kind: 'trivy'; version: '0.75.0'; sourceCommit: string; archiveSha256: string; binarySha256: string };
  database: { vulnerability: RuntimeDatabase; java: RuntimeDatabase };
  limits: typeof LIMITS;
}
interface RuntimeDatabase { databaseSha256: string; metadataSha256: string; updatedAt: string; nextUpdate: string }
function database(raw: unknown): RuntimeDatabase | null {
  if (!record(raw) || !keys(raw, ['databaseSha256', 'metadataSha256', 'updatedAt', 'nextUpdate']) || !text(raw.databaseSha256, DIGEST) || !text(raw.metadataSha256, DIGEST) || !instant(raw.updatedAt) || !instant(raw.nextUpdate) || Date.parse(raw.nextUpdate) <= Date.parse(raw.updatedAt)) return null;
  return { databaseSha256: raw.databaseSha256, metadataSha256: raw.metadataSha256, updatedAt: raw.updatedAt, nextUpdate: raw.nextUpdate };
}
export function readRuntimeManifest(raw: unknown): RuntimeProfileManifest | null {
  if (!record(raw) || !keys(raw, ['schemaVersion', 'profileName', 'commandTemplateVersion', 'scanner', 'database', 'limits']) || raw.schemaVersion !== 'runtime-scan-profile-manifest-v1' || raw.profileName !== 'runtime-vuln-offline-v1' || raw.commandTemplateVersion !== 'trivy-runtime-vuln-v1') return null;
  const scanner = raw.scanner;
  if (!record(scanner) || !keys(scanner, ['kind', 'version', 'sourceCommit', 'archiveSha256', 'binarySha256']) || scanner.kind !== 'trivy' || scanner.version !== '0.75.0' || scanner.sourceCommit !== '591e9799316a602e703f0b484f6c6d7b234ec8f3' || scanner.archiveSha256 !== 'sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f' || !text(scanner.binarySha256, DIGEST)) return null;
  if (!record(raw.database) || !keys(raw.database, ['vulnerability', 'java']) || !record(raw.limits) || !keys(raw.limits, Object.keys(LIMITS))) return null;
  const limits = raw.limits;
  if ((Object.keys(LIMITS) as (keyof typeof LIMITS)[]).some(key => limits[key] !== LIMITS[key])) return null;
  const vulnerability = database(raw.database.vulnerability), java = database(raw.database.java);
  if (!vulnerability || !java) return null;
  return { schemaVersion: 'runtime-scan-profile-manifest-v1', profileName: 'runtime-vuln-offline-v1', commandTemplateVersion: 'trivy-runtime-vuln-v1',
    scanner: { kind: 'trivy', version: '0.75.0', sourceCommit: scanner.sourceCommit, archiveSha256: scanner.archiveSha256, binarySha256: scanner.binarySha256 },
    database: { vulnerability, java }, limits: { ...LIMITS } };
}
export interface RuntimeScanProfile { profileId: string; profileDigest: string; manifestDigest: string; manifest: RuntimeProfileManifest; approvedAt: string; revokedAt: string | null }
export function readRuntimeProfile(raw: unknown): RuntimeScanProfile | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-profile-v1' || !text(raw.profileId, UUID) || !text(raw.profileDigest, DIGEST) || !text(raw.manifestDigest, DIGEST) || !instant(raw.approvedAt) || !(raw.revokedAt === null || instant(raw.revokedAt))) return null;
  const manifest = readRuntimeManifest(raw.manifest);
  return manifest ? { profileId: raw.profileId, profileDigest: raw.profileDigest, manifestDigest: raw.manifestDigest, manifest, approvedAt: raw.approvedAt, revokedAt: raw.revokedAt } : null;
}
export const RUNTIME_PROFILE_PAGE_SIZE = 25;

export function runtimeProfilePagePath(offset: number): string {
  return `/api/v1/runtime/scan-profiles?limit=${RUNTIME_PROFILE_PAGE_SIZE}&offset=${offset}`;
}

export function readRuntimeProfiles(raw: unknown, offset: number): { items: RuntimeScanProfile[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-profile-list-v1' || !Array.isArray(raw.items)
      || raw.items.length > RUNTIME_PROFILE_PAGE_SIZE || !next(raw.nextOffset)
      || (raw.nextOffset !== null && (raw.nextOffset !== offset + RUNTIME_PROFILE_PAGE_SIZE || raw.items.length !== RUNTIME_PROFILE_PAGE_SIZE))) return null;
  const items = raw.items.map(readRuntimeProfile);
  if (items.some(item => item === null)) return null;
  const checked = items as RuntimeScanProfile[];
  return new Set(checked.map(item => item.profileId)).size === checked.length ? { items: checked, nextOffset: raw.nextOffset } : null;
}
function canonical(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number' && Number.isSafeInteger(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (record(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  throw new Error('Unsupported runtime profile.');
}
async function digest(value: unknown): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(value)));
  return `sha256:${Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('')}`;
}
export async function verifyRuntimeProfile(profile: RuntimeScanProfile): Promise<boolean> {
  try {
    if (await digest(profile.manifest) !== profile.manifestDigest) return false;
    const document = { schemaVersion: 'trivy-scan-profile-v1', scannerKind: 'trivy', scannerVersion: '0.75.0', scannerArtifactDigest: profile.manifest.scanner.binarySha256,
      adapterId: 'trivy-json', adapterVersion: '1', normalizerVersion: 'scan-normalization-v1', reportFormat: 'trivy-json', reportSchema: 2,
      subjectType: 'runtime_image', scopeMode: 'whole_subject', enabledAnalyzers: ['vulnerability_library', 'vulnerability_os'],
      filters: { includePaths: [], excludePaths: [], excludedRuleIds: [], excludedPackageIds: [], severityAllowlist: null, ignoreUnfixed: false, ignorePolicyDigest: null },
      externalConfigDigest: profile.manifestDigest, externalConfigMode: 'default_full' };
    return await digest(document) === profile.profileDigest;
  } catch { return false; }
}
export function sameRuntimeManifest(a: RuntimeProfileManifest, b: RuntimeProfileManifest): boolean { return canonical(a) === canonical(b); }
export interface RuntimeScanGrant {
  grantId: string; collectorId: string; hostIdentity: string; credentialGeneration: string; profileId: string; profileDigest: string; manifestDigest: string; createdAt: string;
  revokedAt: string | null; active: boolean;
}
export function readRuntimeGrant(raw: unknown, collectorId: string, host: string): RuntimeScanGrant | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-grant-summary-v1' || !text(raw.grantId, UUID) || raw.collectorId !== collectorId || raw.hostIdentity !== host || !text(raw.hostIdentity, HOST) || !text(raw.credentialGeneration, UUID) || !text(raw.profileId, UUID) || !text(raw.profileDigest, DIGEST) || !text(raw.manifestDigest, DIGEST) || !instant(raw.createdAt) || !(raw.revokedAt === null || instant(raw.revokedAt)) || typeof raw.active !== 'boolean' || raw.revokedAt !== null && raw.active || 'scanCredential' in raw) return null;
  return { grantId: raw.grantId, collectorId, hostIdentity: host, credentialGeneration: raw.credentialGeneration, profileId: raw.profileId, profileDigest: raw.profileDigest, manifestDigest: raw.manifestDigest, createdAt: raw.createdAt, revokedAt: raw.revokedAt, active: raw.active };
}
export function readRuntimeGrants(raw: unknown, collectorId: string, host: string): { items: RuntimeScanGrant[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-grant-list-v1' || raw.collectorId !== collectorId || !Array.isArray(raw.items) || raw.items.length > 100 || !next(raw.nextOffset)) return null;
  const items = raw.items.map(item => readRuntimeGrant(item, collectorId, host));
  if (items.some(item => item === null)) return null;
  const checked = items as RuntimeScanGrant[];
  return new Set(checked.map(item => item.grantId)).size === checked.length ? { items: checked, nextOffset: raw.nextOffset } : null;
}
export function readIssuedRuntimeGrant(raw: unknown, collectorId: string, host: string, profile: RuntimeScanProfile): (RuntimeScanGrant & { scanCredential: string }) | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-grant-v1' || typeof raw.scanCredential !== 'string' || !/^vwcs_[A-Za-z0-9_-]{43}$/.test(raw.scanCredential)) return null;
  if (raw.active !== undefined && raw.active !== true || raw.revokedAt !== undefined && raw.revokedAt !== null) return null;
  const { scanCredential, ...metadata } = raw;
  const grant = readRuntimeGrant({ ...metadata, schemaVersion: 'runtime-scan-grant-summary-v1', revokedAt: null, active: true }, collectorId, host);
  return grant && grant.profileId === profile.profileId && grant.profileDigest === profile.profileDigest && grant.manifestDigest === profile.manifestDigest ? { ...grant, scanCredential } : null;
}
export interface RuntimeScanJob { jobId: string; collectorId: string; configDigest: string; profileId: string; profileDigest: string; manifestDigest: string; status: typeof RUNTIME_JOB_STATES[number]; createdAt: string; expiresAt: string; attempt: number; scanId: string | null; errorCode: string | null; sourceCollectorId: string | null }
interface RuntimeJobAttempt { attemptId: string; number: number; leaseExpiresAt: string; closedAt: string | null; acceptedAt: string | null }

export function readRuntimeJobAttempts(raw: unknown, job: RuntimeScanJob): RuntimeJobAttempt[] | null {
  if (!record(raw) || raw.jobId !== job.jobId || raw.collectorId !== job.collectorId
      || !Array.isArray(raw.attemptHistory) || raw.attemptHistory.length !== job.attempt || job.attempt > 3) return null;
  const attempts: RuntimeJobAttempt[] = [];
  for (const [index, entry] of raw.attemptHistory.entries()) {
    if (!record(entry) || !keys(entry, ['attemptId', 'number', 'leaseExpiresAt', 'closedAt', 'acceptedAt'])
        || !text(entry.attemptId, UUID) || entry.attemptId.length !== 36 || attempts.some(attempt => attempt.attemptId === entry.attemptId)
        || entry.number !== index + 1 || !instant(entry.leaseExpiresAt)
        || !(entry.closedAt === null || instant(entry.closedAt))
        || !(entry.acceptedAt === null || instant(entry.acceptedAt) && entry.closedAt !== null && entry.acceptedAt <= entry.closedAt)) return null;
    attempts.push({ attemptId: entry.attemptId, number: entry.number, leaseExpiresAt: entry.leaseExpiresAt, closedAt: entry.closedAt, acceptedAt: entry.acceptedAt });
  }
  return attempts;
}
export function runtimeScanJobPage(collectorId: string, jobId: string): string | null {
  return collectorId.length === 36 && jobId.length === 36 && UUID.test(collectorId) && UUID.test(jobId)
    ? `/runtime/${collectorId}/scans/${jobId}` : null;
}
export function runtimeScanJobReferencePath(jobId: string): string | null {
  return jobId.length === 36 && UUID.test(jobId) ? `/api/v1/runtime/scan-jobs/${jobId}/reference` : null;
}
export function runtimeScanAttemptReferencePath(attemptId: string): string | null {
  return attemptId.length === 36 && UUID.test(attemptId) ? `/api/v1/runtime/scan-attempts/${attemptId}/reference` : null;
}
export function readRuntimeScanAttemptReference(raw: unknown, organisationId: string, attemptId: string): string | null {
  if (!record(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'collectorId', 'jobId', 'attemptId'])
      || raw.schemaVersion !== 'runtime-scan-attempt-reference-v1'
      || !text(organisationId, UUID) || organisationId.length !== 36 || raw.organisationId !== organisationId
      || !runtimeScanAttemptReferencePath(attemptId) || raw.attemptId !== attemptId
      || typeof raw.collectorId !== 'string' || typeof raw.jobId !== 'string') return null;
  const job = runtimeScanJobPage(raw.collectorId, raw.jobId);
  return job ? `${job}?${new URLSearchParams({ attemptId })}` : null;
}
export function readRuntimeScanJobReference(raw: unknown, organisationId: string, jobId: string): string | null {
  if (!record(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'collectorId', 'jobId'])
      || raw.schemaVersion !== 'runtime-scan-job-reference-v1'
      || !text(organisationId, UUID) || organisationId.length !== 36 || raw.organisationId !== organisationId
      || raw.jobId !== jobId || typeof raw.collectorId !== 'string') return null;
  return runtimeScanJobPage(raw.collectorId, jobId);
}
export interface RuntimeObservationScanScope { collectorId: string; snapshotId: string; configDigest: string; manifestDigest: string }
export function readRuntimeJobObservation(raw: unknown, job: RuntimeScanJob): RuntimeObservationScanScope | null {
  if (!record(raw) || raw.jobId !== job.jobId || raw.collectorId !== job.collectorId) return null;
  const observation = readRuntimeScanObservation(raw.requestObservation, job.configDigest);
  return observation?.collectorId === job.collectorId ? observation : null;
}
export function readRuntimeObservationScans(raw: unknown, scope: RuntimeObservationScanScope, offset: number, focusScanId: string | null = null): { items: { scanId: string; completedAt: string }[]; offset: number; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-observation-scans-v1'
      || raw.collectorId !== scope.collectorId || raw.snapshotId !== scope.snapshotId
      || raw.configDigest !== scope.configDigest || raw.manifestDigest !== scope.manifestDigest
      || typeof raw.offset !== 'number' || readObservationScanOffset(String(raw.offset)) === null
      || (focusScanId === null ? raw.offset !== offset || raw.focusScanId !== undefined : raw.focusScanId !== focusScanId)
      || !Array.isArray(raw.items) || raw.items.length > OBSERVATION_SCAN_PAGE_SIZE
      || !(raw.nextOffset === null || raw.nextOffset === raw.offset + OBSERVATION_SCAN_PAGE_SIZE
        && raw.items.length === OBSERVATION_SCAN_PAGE_SIZE)) return null;
  const items: { scanId: string; completedAt: string }[] = [];
  for (const item of raw.items) {
    if (!record(item) || !text(item.scanId, UUID) || !instant(item.completedAt)
        || Object.keys(item).length !== 2 || items.some(row => row.scanId === item.scanId)) return null;
    items.push({ scanId: item.scanId, completedAt: item.completedAt });
  }
  if (focusScanId !== null && !items.some(item => item.scanId === focusScanId)) return null;
  return { items, offset: raw.offset, nextOffset: raw.nextOffset };
}
export function readRuntimeJob(raw: unknown, collectorId: string, expectedJobId?: string): RuntimeScanJob | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-job-v1' || !text(raw.jobId, UUID) || raw.collectorId !== collectorId
      || (expectedJobId !== undefined && raw.jobId !== expectedJobId)
      || !text(raw.configDigest, DIGEST) || !text(raw.profileId, UUID) || !text(raw.profileDigest, DIGEST) || !text(raw.manifestDigest, DIGEST)
      || typeof raw.status !== 'string' || !(RUNTIME_JOB_STATES as readonly string[]).includes(raw.status)) return null;
  if (!instant(raw.createdAt) || !instant(raw.expiresAt) || Date.parse(raw.expiresAt) <= Date.parse(raw.createdAt) || !count(raw.attempt, 1000) || !(raw.scanId === null || text(raw.scanId, UUID)) || !(raw.errorCode === null || text(raw.errorCode, /^[A-Z][A-Z0-9_]{0,79}$/)) || !(raw.sourceCollectorId === null || raw.sourceCollectorId === collectorId)) return null;
  if (['processing', 'completed'].includes(raw.status) && raw.scanId === null || ['queued', 'leased', 'cancelled', 'expired'].includes(raw.status) && raw.scanId !== null) return null;
  return { jobId: raw.jobId, collectorId, configDigest: raw.configDigest, profileId: raw.profileId, profileDigest: raw.profileDigest, manifestDigest: raw.manifestDigest,
    status: raw.status as RuntimeScanJob['status'], createdAt: raw.createdAt, expiresAt: raw.expiresAt, attempt: raw.attempt, scanId: raw.scanId, errorCode: raw.errorCode, sourceCollectorId: raw.sourceCollectorId };
}
export function readRuntimeJobs(raw: unknown, collectorId: string): { items: RuntimeScanJob[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-job-list-v1' || raw.collectorId !== collectorId || !Array.isArray(raw.items) || raw.items.length > 100 || !next(raw.nextOffset)) return null;
  const items = raw.items.map(item => readRuntimeJob(item, collectorId));
  if (items.some(item => item === null)) return null;
  const checked = items as RuntimeScanJob[];
  return new Set(checked.map(item => item.jobId)).size === checked.length ? { items: checked, nextOffset: raw.nextOffset } : null;
}
export function readRuntimeScanRequest(raw: unknown, collectorId: string, profileId: string, selected: string[] | null): { items: RuntimeScanJob[]; deduplicatedCount: number } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-scan-request-result-v1' || !Array.isArray(raw.items) || raw.items.length > 512 || !count(raw.deduplicatedCount, raw.items.length)) return null;
  const items = raw.items.map(item => readRuntimeJob(item, collectorId));
  if (items.some(item => item === null || item.profileId !== profileId || selected !== null && !selected.includes(item.configDigest))) return null;
  const checked = items as RuntimeScanJob[];
  if (new Set(checked.map(item => item.jobId)).size !== checked.length || new Set(checked.map(item => item.configDigest)).size !== checked.length || selected !== null && (selected.length !== checked.length || selected.some(digest => !checked.some(item => item.configDigest === digest)))) return null;
  return { items: checked, deduplicatedCount: raw.deduplicatedCount };
}
export interface RuntimeFinding { findingId: string; configDigest: string; scanId: string; type: string; severity: string; status: string; workloadIds: string[] }
export function readRuntimeFindings(raw: unknown, collectorId: string, snapshotId: string | null): { items: RuntimeFinding[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'runtime-finding-list-v1' || raw.collectorId !== collectorId || raw.snapshotId !== snapshotId || raw.assessmentScope !== 'vulnerability_only' || raw.overallClean !== null || !Array.isArray(raw.items) || raw.items.length > 100 || !next(raw.nextOffset)) return null;
  if (snapshotId === null && (raw.items.length > 0 || raw.nextOffset !== null)) return null;
  const items: RuntimeFinding[] = [];
  for (const item of raw.items) {
    if (!record(item) || !text(item.findingId, UUID) || !text(item.scanId, UUID) || !text(item.configDigest, DIGEST) || typeof item.type !== 'string' || !(FINDING_TYPES as readonly string[]).includes(item.type) || typeof item.status !== 'string' || !(FINDING_STATES as readonly string[]).includes(item.status) || typeof item.severity !== 'string' || !(FINDING_SEVERITIES as readonly string[]).includes(item.severity.toLowerCase())) return null;
    if (!Array.isArray(item.workloadIds) || item.workloadIds.length === 0 || item.workloadIds.length > 512 || item.workloadIds.some(id => !text(id, HEX)) || item.workloadIds.some((id, index, all) => index > 0 && all[index - 1] >= id)) return null;
    items.push({ findingId: item.findingId, configDigest: item.configDigest, scanId: item.scanId, type: item.type, severity: item.severity.toLowerCase(), status: item.status, workloadIds: item.workloadIds });
  }
  return new Set(items.map(item => `${item.configDigest}:${item.findingId}`)).size === items.length ? { items, nextOffset: raw.nextOffset } : null;
}
