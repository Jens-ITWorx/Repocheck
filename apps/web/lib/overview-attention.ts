import { formatUtc } from './time.ts';
import type { PostureFreshness, PostureWindowDays } from './types.ts';

/** Overview attention counts (D04): `GET /api/v1/posture/attention`. */

export const ATTENTION_SECTIONS = ['expiredExceptions', 'failedGates', 'failedScans', 'verifiedFixes'] as const;
export type AttentionSectionName = (typeof ATTENTION_SECTIONS)[number];
export const ATTENTION_ITEM_LIMIT = 5;

export interface ExpiredExceptionItem { exceptionId: string; findingId: string; kind: string; expiresAt: string }
export interface FailedGateItem {
  checkId: string; pullRequestId: string; repositoryFullName: string; number: number;
  status: 'evaluated' | 'evidence_missing'; decidedAt: string | null;
}
export interface FailedScanItem { scanId: string; projectId: string | null; repositoryId: string | null; stage: string | null; createdAt: string }
export interface VerifiedFixItem { remediationId: string; findingId: string; verifiedAt: string }

export interface AttentionSection<Item> {
  count: number | null;
  freshness: PostureFreshness;
  sourceAt: string | null;
  items: Item[];
}

export interface OverviewAttentionDTO {
  schemaVersion: 'overview-attention-v1';
  organisationId: string;
  assessedAt: string;
  windowDays: PostureWindowDays;
  windowStart: string;
  staleAfterDays: number;
  expiredExceptions: AttentionSection<ExpiredExceptionItem>;
  failedGates: AttentionSection<FailedGateItem>;
  failedScans: AttentionSection<FailedScanItem>;
  verifiedFixes: AttentionSection<VerifiedFixItem>;
}

const KEYS = ['schemaVersion', 'organisationId', 'assessedAt', 'windowDays', 'windowStart', 'staleAfterDays', ...ATTENTION_SECTIONS];
const SECTION_KEYS = ['count', 'freshness', 'sourceAt', 'items'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const EXCEPTION_KINDS = ['accepted_risk', 'not_affected', 'false_positive', 'suppression'];
const WINDOWS: readonly number[] = [7, 30, 90];

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

function utc(value: unknown): value is string {
  if (typeof value !== 'string' || !UTC_TIME.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 23) === value.slice(0, 23);
}

function optional<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === null || check(value);
}

const ITEM_CHECKS: Record<AttentionSectionName, (item: Record<string, unknown>) => boolean> = {
  expiredExceptions: (item) => exact(item, ['exceptionId', 'findingId', 'kind', 'expiresAt'])
    && uuid(item.exceptionId) && uuid(item.findingId) && EXCEPTION_KINDS.includes(item.kind as string) && utc(item.expiresAt),
  failedGates: (item) => exact(item, ['checkId', 'pullRequestId', 'repositoryFullName', 'number', 'status', 'decidedAt'])
    && uuid(item.checkId) && uuid(item.pullRequestId) && typeof item.repositoryFullName === 'string'
    && item.repositoryFullName.length > 0 && count(item.number) && item.number > 0
    && (item.status === 'evaluated' || item.status === 'evidence_missing') && optional(item.decidedAt, utc),
  failedScans: (item) => exact(item, ['scanId', 'projectId', 'repositoryId', 'stage', 'createdAt'])
    && uuid(item.scanId) && optional(item.projectId, uuid) && optional(item.repositoryId, uuid)
    && (item.stage === null || typeof item.stage === 'string') && utc(item.createdAt),
  verifiedFixes: (item) => exact(item, ['remediationId', 'findingId', 'verifiedAt'])
    && uuid(item.remediationId) && uuid(item.findingId) && utc(item.verifiedAt),
};

/** Unknown carries no count, time or rows; a known count lists exactly its newest rows up to the limit. */
function section(name: AttentionSectionName, value: unknown): boolean {
  if (!record(value) || !exact(value, SECTION_KEYS) || !Array.isArray(value.items)) return false;
  if (value.freshness === 'unknown') return value.count === null && value.sourceAt === null && value.items.length === 0;
  if (value.freshness !== 'current' && value.freshness !== 'stale') return false;
  if (!count(value.count) || !utc(value.sourceAt)) return false;
  if (value.items.length !== Math.min(value.count, ATTENTION_ITEM_LIMIT)) return false;
  return value.items.every((item) => record(item) && ITEM_CHECKS[name](item));
}

export function readOverviewAttention(value: unknown, organisationId?: string, windowDays?: PostureWindowDays): OverviewAttentionDTO | null {
  if (!record(value) || !exact(value, KEYS) || value.schemaVersion !== 'overview-attention-v1'
    || !uuid(value.organisationId) || (organisationId !== undefined && value.organisationId !== organisationId)
    || !utc(value.assessedAt) || !utc(value.windowStart) || !WINDOWS.includes(value.windowDays as number)
    || (windowDays !== undefined && value.windowDays !== windowDays)
    || !count(value.staleAfterDays) || value.staleAfterDays < 1) return null;
  if (!ATTENTION_SECTIONS.every((name) => section(name, value[name]))) return null;
  return value as unknown as OverviewAttentionDTO;
}

export function attentionApiPath(windowDays: PostureWindowDays): string {
  return `/api/v1/posture/attention?windowDays=${windowDays}`;
}

/** Locale-independent UTC display, always labelled; shared with every screen. */
export { formatUtc };

export interface AttentionSectionCopy {
  title: string;
  /** What the count means, including its window when it has one. */
  scope: (windowDays: PostureWindowDays) => string;
  /** Why an `unknown` section cannot give a count. */
  unknown: string;
  /** Which source is too old when `stale`. */
  staleSource: string;
  zero: string;
  listHref: string;
  listLabel: string;
  /** Positive outcomes are not problems; the tone of a non-zero count differs. */
  goodWhenPresent: boolean;
}

export const ATTENTION_COPY: Record<AttentionSectionName, AttentionSectionCopy> = {
  expiredExceptions: {
    title: 'Expired exceptions',
    scope: () => 'Active findings whose latest approved exception has expired',
    unknown: 'Exception expiry could not be determined.',
    staleSource: 'exception data',
    zero: 'No active finding has a lapsed exception.',
    listHref: '/findings?state=active&exception=none',
    listLabel: 'Active findings without an effective exception',
    goodWhenPresent: false,
  },
  failedGates: {
    title: 'Failed gates',
    scope: () => 'Open pull requests whose policy check blocks the current head',
    unknown: 'No pull request has been received from Gitea yet.',
    staleSource: 'Gitea pull request update',
    zero: 'No open pull request is blocked.',
    listHref: '/checks',
    listLabel: 'Pull request checks',
    goodWhenPresent: false,
  },
  failedScans: {
    title: 'Failed scans',
    scope: (days) => `Scans that failed in the last ${days} days (UTC)`,
    unknown: 'No scan has been recorded yet.',
    staleSource: 'scan record',
    zero: 'No scan failed in this window.',
    listHref: '/scans?state=failed',
    listLabel: 'All failed scans',
    goodWhenPresent: false,
  },
  verifiedFixes: {
    title: 'Verified fixes',
    scope: (days) => `Remediations verified by a newer scan in the last ${days} days (UTC)`,
    unknown: 'No completed repository scan exists, so no fix can be verified yet.',
    staleSource: 'completed repository scan',
    zero: 'No fix was verified in this window.',
    listHref: '/findings?state=resolved',
    listLabel: 'Resolved findings',
    goodWhenPresent: true,
  },
};

export type AttentionStatus = 'unknown' | 'stale' | 'zero' | 'present';

export interface AttentionSummary {
  status: AttentionStatus;
  /** Visible count text; never a number when the value is unknown. */
  value: string;
  /** Short status label shown next to the count, so state never depends on colour. */
  label: string;
  /** Full sentence for the card body and screen readers. */
  detail: string;
}

export function summarizeAttention(
  name: AttentionSectionName, data: AttentionSection<unknown>, staleAfterDays: number,
): AttentionSummary {
  const copy = ATTENTION_COPY[name];
  if (data.freshness === 'unknown' || data.count === null) {
    return { status: 'unknown', value: '—', label: 'Unknown', detail: copy.unknown };
  }
  const value = String(data.count);
  if (data.freshness === 'stale') {
    const since = data.sourceAt === null ? 'an unknown time' : formatUtc(data.sourceAt);
    return {
      status: 'stale', value, label: 'Stale',
      detail: `Newest ${copy.staleSource} is older than ${staleAfterDays} days (${since}); this count may be out of date.`,
    };
  }
  if (data.count === 0) return { status: 'zero', value, label: 'None', detail: copy.zero };
  const shown = data.items.length;
  return {
    status: 'present', value, label: copy.goodWhenPresent ? 'Verified' : 'Needs attention',
    detail: shown < data.count ? `Showing the newest ${shown} of ${data.count}.` : `Showing all ${data.count}.`,
  };
}

/** Exact record behind each listed row. */
export function attentionItemHref(name: AttentionSectionName, item: Record<string, unknown>): string {
  const id = (key: string) => encodeURIComponent(String(item[key]));
  switch (name) {
    case 'expiredExceptions': return `/findings/${id('findingId')}/exceptions/${id('exceptionId')}`;
    case 'failedGates': return `/checks/${id('checkId')}`;
    case 'failedScans': return `/scans/${id('scanId')}`;
    case 'verifiedFixes': return `/remediations/${id('remediationId')}`;
  }
}

/** Badge tone for the shared state badge; the text label always carries the same meaning. */
export function attentionTone(name: AttentionSectionName, status: AttentionStatus): 'neutral' | 'stale' | 'verified' | 'severe' {
  if (status === 'unknown') return 'neutral';
  if (status === 'stale') return 'stale';
  const good = ATTENTION_COPY[name].goodWhenPresent;
  if (status === 'zero') return good ? 'neutral' : 'verified';
  return good ? 'verified' : 'severe';
}
