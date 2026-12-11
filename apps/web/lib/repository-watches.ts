/**
 * Repository watches: scheduled ordinary external assessments of one branch.
 * A watch only decides when to queue; findings stay on the assessment it queued.
 */
import { ASSESSMENT_STATES, assessmentRef, canonicalSourceUrl } from './assessments.ts';

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const SHA = /^[0-9a-f]{40}$/;
export const WATCHES_PATH = '/api/v1/external-assessments/watches';
export const WATCH_MIN_INTERVAL = 6 * 3600;
export const WATCH_MAX_INTERVAL = 7 * 86400;
export const WATCH_DEFAULT_INTERVAL = 86400;
export const WATCH_INTERVALS: readonly { seconds: number; label: string }[] = [
  { seconds: 21600, label: 'Every 6 hours' },
  { seconds: 43200, label: 'Every 12 hours' },
  { seconds: 86400, label: 'Daily' },
  { seconds: 259200, label: 'Every 3 days' },
  { seconds: 604800, label: 'Weekly' },
];
export const WATCH_STATES = ['scheduled', 'paused', 'dispatch_disabled'] as const;
export const WATCH_DECISIONS = ['enqueued', 'manual', 'unchanged', 'running', 'profile_unavailable', 'provider_not_allowed', 'queue_full'] as const;
const LAST_STATES = [...ASSESSMENT_STATES, 'unavailable'] as const;
export const DECISION_TEXT: Readonly<Record<typeof WATCH_DECISIONS[number], string>> = {
  enqueued: 'Assessment queued by schedule',
  manual: 'Assessment queued by Scan now',
  unchanged: 'Skipped: branch head unchanged since the last completed assessment',
  running: 'Skipped: the previous assessment is still running',
  profile_unavailable: 'Not queued: the assessment profile is revoked or outdated',
  provider_not_allowed: 'Not queued: the repository origin is no longer allowed',
  queue_full: 'Not queued: the assessment queue is full; retrying within the hour',
};
export const STATE_TEXT: Readonly<Record<typeof WATCH_STATES[number], string>> = {
  scheduled: 'Scheduled',
  paused: 'Paused',
  dispatch_disabled: 'Waiting: assessment dispatch is disabled by the operator',
};

export interface WatchAssessment { jobId: string; status: typeof LAST_STATES[number]; resolvedSha: string | null; scanId: string | null; errorCode: string | null; createdAt: string }
export interface RepositoryWatch {
  watchId: string; projectId: string; repositoryId: string; profileId: string; provider: 'github' | 'gitea'; repositoryUrl: string; branch: string;
  intervalSeconds: number; enabled: boolean; state: typeof WATCH_STATES[number]; revision: number; nextDueAt: string | null; lastCheckedAt: string | null;
  lastDecision: typeof WATCH_DECISIONS[number] | null; lastResolvedSha: string | null; lastCompletedSha: string | null; lastCompletedAt: string | null;
  lastAssessment: WatchAssessment | null; createdAt: string; updatedAt: string;
}

function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function text(value: unknown, pattern: RegExp): value is string { return typeof value === 'string' && pattern.test(value); }
function instant(value: unknown): value is string { return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`; }
function nullable<T>(value: unknown, check: (item: unknown) => item is T): value is T | null { return value === null || check(value); }
function sha(value: unknown): value is string { return text(value, SHA); }
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T { return typeof value === 'string' && (values as readonly string[]).includes(value); }

/** Same rules as `branch:<name>` assessment refs, without the prefix. */
export function validBranch(value: string): boolean { return value.length > 0 && assessmentRef(`branch:${value}`) === `branch:${value}`; }
export function validInterval(value: number): boolean { return Number.isSafeInteger(value) && value >= WATCH_MIN_INTERVAL && value <= WATCH_MAX_INTERVAL; }
export function intervalText(seconds: number): string {
  return WATCH_INTERVALS.find(item => item.seconds === seconds)?.label ?? (seconds % 86400 === 0 ? `Every ${seconds / 86400} days` : `Every ${Math.round(seconds / 3600)} hours`);
}

function assessment(value: unknown): WatchAssessment | null {
  if (!object(value) || Object.keys(value).sort().join('|') !== 'createdAt|errorCode|jobId|resolvedSha|scanId|status' || !text(value.jobId, UUID) || !oneOf(value.status, LAST_STATES) || !nullable(value.resolvedSha, sha)
    || !(value.scanId === null || text(value.scanId, UUID)) || !(value.errorCode === null || text(value.errorCode, /^[A-Z][A-Z0-9_]{0,79}$/)) || !instant(value.createdAt)) return null;
  return { jobId: value.jobId, status: value.status, resolvedSha: value.resolvedSha, scanId: value.scanId, errorCode: value.errorCode, createdAt: value.createdAt };
}

export function readRepositoryWatch(value: unknown, watchId?: string): RepositoryWatch | null {
  if (!object(value) || value.schemaVersion !== 'repository-watch-v1' || !text(value.watchId, UUID) || watchId !== undefined && value.watchId !== watchId || !text(value.projectId, UUID) || !text(value.repositoryId, UUID) || !text(value.profileId, UUID)
    || !oneOf(value.provider, ['github', 'gitea'] as const) || typeof value.repositoryUrl !== 'string' || canonicalSourceUrl(value.repositoryUrl) !== value.repositoryUrl
    || (value.provider === 'github') !== value.repositoryUrl.startsWith('https://github.com/')
    || typeof value.branch !== 'string' || !validBranch(value.branch) || typeof value.intervalSeconds !== 'number' || !validInterval(value.intervalSeconds) || typeof value.enabled !== 'boolean'
    || !oneOf(value.state, WATCH_STATES) || (value.state === 'paused') === value.enabled || typeof value.revision !== 'number' || !Number.isSafeInteger(value.revision) || value.revision < 1
    || !nullable(value.nextDueAt, instant) || (value.nextDueAt === null) === value.enabled || !nullable(value.lastCheckedAt, instant) || !(value.lastDecision === null || oneOf(value.lastDecision, WATCH_DECISIONS))
    || !nullable(value.lastResolvedSha, sha) || !nullable(value.lastCompletedSha, sha) || !nullable(value.lastCompletedAt, instant) || (value.lastCompletedSha === null) !== (value.lastCompletedAt === null)
    || !instant(value.createdAt) || !instant(value.updatedAt) || !object(value.createdBy) || value.createdBy.actorType !== 'user' || !text(value.createdBy.actorId, UUID)) return null;
  const last = value.lastAssessment === null ? null : assessment(value.lastAssessment);
  if (value.lastAssessment !== null && last === null) return null;
  return {
    watchId: value.watchId, projectId: value.projectId, repositoryId: value.repositoryId, profileId: value.profileId, provider: value.provider, repositoryUrl: value.repositoryUrl, branch: value.branch,
    intervalSeconds: value.intervalSeconds, enabled: value.enabled, state: value.state, revision: value.revision, nextDueAt: value.nextDueAt, lastCheckedAt: value.lastCheckedAt,
    lastDecision: value.lastDecision, lastResolvedSha: value.lastResolvedSha, lastCompletedSha: value.lastCompletedSha, lastCompletedAt: value.lastCompletedAt, lastAssessment: last,
    createdAt: value.createdAt, updatedAt: value.updatedAt,
  };
}

export function readRepositoryWatches(value: unknown, projectId?: string): { items: RepositoryWatch[]; nextOffset: number | null } | null {
  if (!object(value) || value.schemaVersion !== 'repository-watch-list-v1' || !Array.isArray(value.items) || value.items.length > 100
    || !(value.nextOffset === null || typeof value.nextOffset === 'number' && Number.isSafeInteger(value.nextOffset) && value.nextOffset > 0 && value.nextOffset <= 100100)) return null;
  const items = value.items.map(item => readRepositoryWatch(item));
  if (items.some(item => !item || projectId !== undefined && item.projectId !== projectId) || new Set(items.map(item => item?.watchId)).size !== items.length) return null;
  return { items: items as RepositoryWatch[], nextOffset: value.nextOffset };
}

export function watchesPath(projectId?: string, offset = 0): string {
  const query = new URLSearchParams({ limit: '25', offset: String(offset) });
  if (projectId !== undefined) query.set('projectId', projectId);
  return `${WATCHES_PATH}?${query}`;
}

export interface WatchCreate { schemaVersion: 'repository-watch-create-v1'; projectId: string; repositoryUrl: string; branch: string; intervalSeconds: number; profileId: string }
/** Validated create body, or null; the API repeats every check. */
export function watchCreateBody(input: { projectId: string; repositoryUrl: string; branch: string; intervalSeconds: number; profileId: string }): WatchCreate | null {
  const repositoryUrl = canonicalSourceUrl(input.repositoryUrl.trim()), branch = input.branch.trim();
  if (!UUID.test(input.projectId) || !UUID.test(input.profileId) || !repositoryUrl || !validBranch(branch) || !validInterval(input.intervalSeconds)) return null;
  return { schemaVersion: 'repository-watch-create-v1', projectId: input.projectId, repositoryUrl, branch, intervalSeconds: input.intervalSeconds, profileId: input.profileId };
}
export function watchUpdateBody(change: { enabled?: boolean; branch?: string; intervalSeconds?: number }): Record<string, unknown> | null {
  const body: Record<string, unknown> = { schemaVersion: 'repository-watch-update-v1' };
  if (change.enabled !== undefined) body.enabled = change.enabled;
  if (change.branch !== undefined) { if (!validBranch(change.branch)) return null; body.branch = change.branch; }
  if (change.intervalSeconds !== undefined) { if (!validInterval(change.intervalSeconds)) return null; body.intervalSeconds = change.intervalSeconds; }
  return Object.keys(body).length > 1 ? body : null;
}
export const WATCH_SCAN_BODY = { schemaVersion: 'repository-watch-scan-v1' } as const;
export const WATCH_REMOVE_BODY = { schemaVersion: 'repository-watch-remove-v1' } as const;
export function watchActionPath(watchId: string, action: 'settings' | 'scan' | 'remove'): string | null {
  return UUID.test(watchId) ? `${WATCHES_PATH}/${watchId}/${action}` : null;
}
/** Only these roles may change watches; the API enforces the same rule. */
export function canManageWatches(actor: { actor_type: string; role?: string | null } | null | undefined): boolean {
  return actor?.actor_type === 'user' && ['administrator', 'security_analyst'].includes(actor.role ?? '');
}
