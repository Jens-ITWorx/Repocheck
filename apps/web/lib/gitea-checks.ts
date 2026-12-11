/** Gitea pull request checks (G02). Responses are read strictly; a check is never shown green without a decision. */
import { evidenceDigest, evidenceInstant, evidenceKeys, evidenceUuid } from './artifact-evidence.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export type CheckStatus = 'waiting' | 'evaluated' | 'evidence_missing' | 'superseded';
export type CommitState = 'pending' | 'success' | 'warning' | 'failure' | 'error';
export type DeliveryStatus = 'queued' | 'delivered' | 'failed' | 'superseded';

export const CHECK_TEXT: Readonly<Record<CheckStatus, string>> = {
  waiting: 'Waiting for scan evidence',
  evaluated: 'Decided by policy',
  evidence_missing: 'Decided: evidence missing',
  superseded: 'Superseded by a newer head',
};

export const REASON_TEXT: Readonly<Record<string, string>> = {
  target_scan_missing: 'No completed scan of the head commit arrived in time.',
  baseline_scan_missing: 'No completed scan of the merge base exists to compare with.',
};

export const DELIVERY_TEXT: Readonly<Record<DeliveryStatus, string>> = {
  queued: 'Queued for Gitea',
  delivered: 'Accepted by Gitea',
  failed: 'Delivery failed',
  superseded: 'Not sent (newer status)',
};

export interface StatusDelivery {
  deliveryId: string;
  commitSha: string;
  state: CommitState;
  description: string;
  status: DeliveryStatus;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  deliveredAt: string | null;
}

export interface Check {
  checkId: string;
  headSha: string;
  baselineSha: string;
  status: CheckStatus;
  decision: 'pass' | 'warn' | 'block' | null;
  reason: string | null;
  policyEvaluationId: string | null;
  createdAt: string;
  waitUntil: string;
  decidedAt: string | null;
  latestStatus: StatusDelivery | null;
}

export interface PullRequest {
  pullRequestId: string;
  repositoryId: string;
  fullName: string;
  number: number;
  state: 'open' | 'closed';
  headSha: string;
  baselineSha: string;
  baseRef: string;
  fromFork: boolean;
  updatedAt: string;
  check: Check | null;
}

export interface CheckDetail extends Check {
  pullRequest: Omit<PullRequest, 'check'>;
  current: boolean;
  statuses: StatusDelivery[];
  scanEvidence: { baselineScanId: string; targetScanId: string; evaluationDigest?: string } | null;
}

export interface IntegrationStatus {
  enabled: boolean;
  webhookConfigured: boolean;
  publishingConfigured: boolean;
  publishingPaused: boolean;
  evidenceWaitMinutes: number;
  queued: number;
  failed: number;
  delivered: number;
}

export interface Binding {
  bindingId: string;
  repositoryId: string;
  giteaRepositoryId: number;
  fullName: string;
  disabledAt: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

function sha(value: unknown): value is string {
  return typeof value === 'string' && SHA.test(value);
}

function text(value: unknown, max = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value);
}

const STATES = ['pending', 'success', 'warning', 'failure', 'error'] as const;
const DELIVERIES = ['queued', 'delivered', 'failed', 'superseded'] as const;
const CHECKS = ['waiting', 'evaluated', 'evidence_missing', 'superseded'] as const;
const DECISION_STATE = { pass: 'success', warn: 'warning', block: 'failure' } as const;

function readDelivery(value: unknown): StatusDelivery | null {
  if (!isRecord(value) || !uuid(value.deliveryId) || !sha(value.commitSha) || !oneOf(value.state, STATES) || !text(value.description, 140)) return null;
  if (!oneOf(value.status, DELIVERIES) || !count(value.attempts) || !(value.lastError === null || text(value.lastError, 40)) || !text(value.createdAt, 64)) return null;
  if (!(value.deliveredAt === null || text(value.deliveredAt, 64)) || (value.status === 'delivered') !== (value.deliveredAt !== null)) return null;
  return {
    deliveryId: value.deliveryId, commitSha: value.commitSha, state: value.state, description: value.description, status: value.status,
    attempts: value.attempts, lastError: value.lastError, createdAt: value.createdAt, deliveredAt: value.deliveredAt,
  };
}

function readCheck(value: unknown): Check | null {
  if (!isRecord(value) || !uuid(value.checkId) || !sha(value.headSha) || !sha(value.baselineSha) || !oneOf(value.status, CHECKS)) return null;
  const decision = value.decision;
  if (!(decision === null || oneOf(decision, ['pass', 'warn', 'block'] as const))) return null;
  if (!(value.reason === null || oneOf(value.reason, ['target_scan_missing', 'baseline_scan_missing'] as const))) return null;
  if (!(value.policyEvaluationId === null || uuid(value.policyEvaluationId))) return null;
  // The decision must match how the check was decided; waiting is never green.
  if (value.status === 'evaluated' && (decision === null || value.policyEvaluationId === null || value.reason !== null)) return null;
  if (value.status === 'evidence_missing' && (decision === null || value.reason === null || value.policyEvaluationId !== null)) return null;
  if ((value.status === 'waiting' || value.status === 'superseded') && decision !== null) return null;
  if (!text(value.createdAt, 64) || !text(value.waitUntil, 64) || !(value.decidedAt === null || text(value.decidedAt, 64))) return null;
  const latest = value.latestStatus === null ? null : readDelivery(value.latestStatus);
  if (value.latestStatus !== null && latest === null) return null;
  if (latest && latest.commitSha !== value.headSha) return null;
  if (latest && latest.state === 'success' && decision !== 'pass') return null;
  if (latest && decision !== null && latest.state !== 'pending' && latest.state !== DECISION_STATE[decision]) return null;
  return {
    checkId: value.checkId, headSha: value.headSha, baselineSha: value.baselineSha, status: value.status, decision, reason: value.reason,
    policyEvaluationId: value.policyEvaluationId, createdAt: value.createdAt, waitUntil: value.waitUntil, decidedAt: value.decidedAt, latestStatus: latest,
  };
}

function readPull(value: unknown): Omit<PullRequest, 'check'> | null {
  if (!isRecord(value) || !uuid(value.pullRequestId) || !uuid(value.repositoryId) || !text(value.fullName, 256) || !count(value.number) || value.number < 1) return null;
  if (!oneOf(value.state, ['open', 'closed'] as const) || !sha(value.headSha) || !sha(value.baselineSha) || !text(value.baseRef, 255)) return null;
  if (typeof value.fromFork !== 'boolean' || !text(value.updatedAt, 64)) return null;
  return {
    pullRequestId: value.pullRequestId, repositoryId: value.repositoryId, fullName: value.fullName, number: value.number, state: value.state,
    headSha: value.headSha, baselineSha: value.baselineSha, baseRef: value.baseRef, fromFork: value.fromFork, updatedAt: value.updatedAt,
  };
}

export const PULL_REQUEST_PAGE_SIZE = 25;
const MAX_PULL_REQUEST_OFFSET = 100_000;

export function readPullRequests(value: unknown, requestedOffset: number): { items: PullRequest[]; nextOffset: number | null } | null {
  if (!isRecord(value) || value.offset !== requestedOffset || !Array.isArray(value.items)
    || value.items.length > PULL_REQUEST_PAGE_SIZE) return null;
  const nextOffset = requestedOffset + PULL_REQUEST_PAGE_SIZE;
  if (value.nextOffset !== null && (value.nextOffset !== nextOffset || value.items.length !== PULL_REQUEST_PAGE_SIZE)) return null;
  const items: PullRequest[] = [];
  const seen = new Set<string>();
  for (const raw of value.items) {
    const pull = readPull(raw);
    if (!pull || !isRecord(raw) || seen.has(pull.pullRequestId)) return null;
    const check = raw.check === null ? null : readCheck(raw.check);
    if (raw.check !== null && (check === null || !matchesPullCheck(check, pull))) return null;
    seen.add(pull.pullRequestId);
    items.push({ ...pull, check });
  }
  return { items, nextOffset: value.nextOffset === null || nextOffset > MAX_PULL_REQUEST_OFFSET ? null : nextOffset };
}

export function matchesPullCheck(check: Check, pull: Omit<PullRequest, 'check'>): boolean {
  return check.headSha === pull.headSha && check.baselineSha === pull.baselineSha;
}

export function readCheckDetail(value: unknown, checkId: string): CheckDetail | null {
  const check = readCheck(value);
  if (!check || check.checkId !== checkId || !isRecord(value) || typeof value.current !== 'boolean' || !Array.isArray(value.statuses)) return null;
  const pull = readPull(value.pullRequest);
  if (!pull || value.current !== matchesPullCheck(check, pull)) return null;
  const statuses = value.statuses.map(readDelivery);
  if (statuses.some((item) => item === null || item.commitSha !== check.headSha)) return null;
  const evidence = value.scanEvidence ?? null;
  let scanEvidence: CheckDetail['scanEvidence'] = null;
  if (evidence !== null) {
    if (check.status !== 'evaluated' || !isRecord(evidence) || evidence.policyEvaluationId !== check.policyEvaluationId ||
        evidence.baselineSha !== check.baselineSha || evidence.headSha !== check.headSha ||
        !uuid(evidence.baselineScanId) || !uuid(evidence.targetScanId) || evidence.baselineScanId === evidence.targetScanId) return null;
    scanEvidence = { baselineScanId: evidence.baselineScanId, targetScanId: evidence.targetScanId };
    if ('evaluationDigest' in evidence) {
      if (!evidenceDigest(evidence.evaluationDigest)) return null;
      scanEvidence.evaluationDigest = evidence.evaluationDigest;
    }
  }
  return { ...check, pullRequest: pull, current: value.current, statuses: statuses as StatusDelivery[], scanEvidence };
}

const CHECK_HISTORY_PAGE_SIZE = 25;
const DELIVERY_HISTORY_PAGE_SIZE = 20;

export function checkDeliveryHistoryPath(checkId: string, before: string | null): string | null {
  if (!evidenceUuid(checkId) || before !== null && !evidenceUuid(before)) return null;
  const path = `/api/v1/policy-checks/${checkId}/deliveries`;
  return before ? `${path}?${new URLSearchParams({ before })}` : path;
}

export function readCheckDeliveryHistory(value: unknown, organisationId: string, check: Pick<Check, 'checkId' | 'headSha' | 'baselineSha'>, before: string | null) {
  if (!evidenceUuid(organisationId) || !isRecord(value)
    || !evidenceKeys(value, 'schemaVersion organisationId checkId headSha baselineSha before items nextBefore')
    || value.schemaVersion !== 'gitea-delivery-history-v1' || value.organisationId !== organisationId
    || value.checkId !== check.checkId || value.headSha !== check.headSha || value.baselineSha !== check.baselineSha || value.before !== before
    || !Array.isArray(value.items) || value.items.length > DELIVERY_HISTORY_PAGE_SIZE) return null;
  const items: StatusDelivery[] = [];
  const ids = new Set<string>();
  for (const raw of value.items) {
    if (!isRecord(raw) || !evidenceKeys(raw, 'deliveryId commitSha state description status attempts lastError createdAt deliveredAt')) return null;
    const item = readDelivery(raw);
    if (!item || !evidenceUuid(item.deliveryId) || item.commitSha !== check.headSha || item.deliveryId === before || ids.has(item.deliveryId)
      || !evidenceInstant(item.createdAt) || item.deliveredAt !== null && !evidenceInstant(item.deliveredAt)) return null;
    const previous = items.at(-1);
    if (previous && (item.createdAt > previous.createdAt || item.createdAt === previous.createdAt && item.deliveryId >= previous.deliveryId)) return null;
    ids.add(item.deliveryId);
    items.push(item);
  }
  const nextBefore = value.nextBefore;
  if (nextBefore !== null && (!evidenceUuid(nextBefore) || items.length !== DELIVERY_HISTORY_PAGE_SIZE || items.at(-1)?.deliveryId !== nextBefore)) return null;
  return { items, nextBefore };
}

export function pullCheckHistoryPath(pullRequestId: string, before: string | null): string | null {
  if (!uuid(pullRequestId) || (before !== null && !uuid(before))) return null;
  const path = `/api/v1/integrations/gitea/pull-requests/${pullRequestId}/checks`;
  return before ? `${path}?${new URLSearchParams({ before })}` : path;
}

export function readPullCheckHistory(value: unknown, pullRequestId: string, before: string | null) {
  if (!isRecord(value) || value.schemaVersion !== 'gitea-check-history-v1' || value.before !== before ||
      !Array.isArray(value.items) || value.items.length > CHECK_HISTORY_PAGE_SIZE) return null;
  const pull = readPull(value.pullRequest);
  if (!pull || pull.pullRequestId !== pullRequestId) return null;
  const items: Check[] = [];
  const ids = new Set<string>();
  const pairs = new Set<string>();
  for (const raw of value.items) {
    const item = readCheck(raw);
    if (!item || item.checkId === before || ids.has(item.checkId) ||
        !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/.test(item.createdAt) || !Number.isFinite(Date.parse(item.createdAt))) return null;
    const pair = `${item.headSha}:${item.baselineSha}`;
    if (pairs.has(pair)) return null;
    const previous = items.at(-1);
    if (previous && (item.createdAt > previous.createdAt || (item.createdAt === previous.createdAt && item.checkId >= previous.checkId))) return null;
    ids.add(item.checkId);
    pairs.add(pair);
    items.push(item);
  }
  const nextBefore = value.nextBefore;
  if (nextBefore !== null && (!uuid(nextBefore) || items.length !== CHECK_HISTORY_PAGE_SIZE || nextBefore !== items.at(-1)?.checkId)) return null;
  return { pull, items, nextBefore };
}

export function readIntegrationStatus(value: unknown): IntegrationStatus | null {
  if (!isRecord(value)) return null;
  for (const key of ['enabled', 'webhookConfigured', 'publishingConfigured', 'publishingPaused']) if (typeof value[key] !== 'boolean') return null;
  for (const key of ['evidenceWaitMinutes', 'queued', 'failed', 'delivered']) if (!count(value[key])) return null;
  return value as unknown as IntegrationStatus;
}

export function readBindings(value: unknown): Binding[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items: Binding[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || !uuid(raw.bindingId) || !uuid(raw.repositoryId) || !count(raw.giteaRepositoryId) || !text(raw.fullName, 256)) return null;
    if (!(raw.disabledAt === null || text(raw.disabledAt, 64))) return null;
    items.push({ bindingId: raw.bindingId, repositoryId: raw.repositoryId, giteaRepositoryId: raw.giteaRepositoryId, fullName: raw.fullName, disabledAt: raw.disabledAt });
  }
  return items;
}

export function parsePullRequestOffset(value: string | string[] | undefined): number {
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,5}$/.test(value)) return 0;
  const offset = Number(value);
  return String(offset) === value && offset <= MAX_PULL_REQUEST_OFFSET && offset % PULL_REQUEST_PAGE_SIZE === 0 ? offset : 0;
}

export function checksHref(offset: number, path = '/checks'): string {
  return offset === 0 ? path : `${path}?offset=${offset}`;
}

export function pullRequestsPath(offset: number): string {
  const query = new URLSearchParams({ offset: String(offset), limit: String(PULL_REQUEST_PAGE_SIZE) });
  return `/api/v1/integrations/gitea/pull-requests?${query}`;
}

export function shortSha(value: string): string {
  return value.slice(0, 10);
}
