/** Administrative audit metadata. Payloads are outside this read contract. */
import { collectorEnrollmentHref } from './runtime.ts';
import { humanAccessMemberHref } from './human-access.ts';
import { isServiceTokenIssuanceAction, serviceIdentityHref } from './settings.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LABEL = /^[a-z][a-z0-9_.-]{0,119}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const FIELDS = ['action', 'actorId', 'targetId', 'requestId', 'since'] as const;
const PARAMETERS = [...FIELDS, 'asOf', 'cursor', 'limit'];

export interface AuditSearch {
  action: string;
  actorId: string;
  targetId: string;
  requestId: string;
  since: string;
  asOf: string | null;
  cursor: string | null;
  limit: number;
  valid: boolean;
}

export interface AuditItem {
  eventId: string;
  occurredAt: string;
  actorType: string;
  actorId: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  requestId: string | null;
}

export interface AuditPage {
  assessedAt: string;
  items: AuditItem[];
  nextCursor: string | null;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

function label(value: unknown, maximum = 120): value is string {
  return typeof value === 'string' && value.length <= maximum && value === value.trim() && LABEL.test(value);
}

function timestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !value.endsWith('Z') || !INSTANT.test(value) || !Number.isFinite(Date.parse(value))) return false;
  return new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
}

function day(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(value) && timestamp(`${value}T00:00:00.000000Z`);
}

function cursor(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[\u0000-\u0020\u007f]/.test(value);
}

export function canReadAudit(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && role === 'administrator';
}

export function readAuditSearch(raw: string): AuditSearch {
  const params = new URLSearchParams(raw);
  const keys = [...params.keys()];
  const fields = Object.fromEntries(FIELDS.map(key => [key, params.get(key) ?? ''])) as Pick<AuditSearch, (typeof FIELDS)[number]>;
  const limit = params.get('limit') ?? '50';
  const asOf = params.get('asOf');
  const next = params.get('cursor');
  const valid = keys.every(key => PARAMETERS.includes(key as (typeof PARAMETERS)[number]) && params.get(key) !== '')
    && new Set(keys).size === keys.length
    && (!fields.action || label(fields.action))
    && ['actorId', 'targetId', 'requestId'].every(key => !fields[key as keyof typeof fields] || uuid(fields[key as keyof typeof fields]))
    && (!fields.since || day(fields.since))
    && (asOf === null || timestamp(asOf)) && (next === null || cursor(next))
    && /^[1-9][0-9]{0,2}$/.test(limit) && Number(limit) <= 100
    && (!fields.since || asOf === null || `${fields.since}T00:00:00.000000Z` <= asOf);
  return { ...fields, asOf, cursor: next, limit: /^[1-9][0-9]{0,2}$/.test(limit) && Number(limit) <= 100 ? Number(limit) : 50, valid };
}

function expectedFilters(search: AuditSearch): Record<string, string | null> {
  return {
    action: search.action || null, actorId: search.actorId || null,
    targetId: search.targetId || null, requestId: search.requestId || null,
    since: search.since ? `${search.since}T00:00:00.000000Z` : null,
  };
}

export function auditApiPath(search: AuditSearch): string | null {
  if (!search.valid) return null;
  const params = new URLSearchParams({ limit: String(search.limit) });
  for (const [key, value] of Object.entries(expectedFilters(search))) if (value) params.set(key, value);
  if (search.asOf) params.set('asOf', search.asOf);
  if (search.cursor) params.set('cursor', search.cursor);
  return `/api/v1/admin/audit-events?${params}`;
}

export function readAuditPage(value: unknown, search: AuditSearch): AuditPage | null {
  if (!search.valid || !record(value) || value.schemaVersion !== 'audit-log-v1' || !timestamp(value.assessedAt) || !record(value.filters)) return null;
  if (search.asOf !== null && value.assessedAt !== search.asOf) return null;
  const filters = expectedFilters(search);
  const actualFilters = value.filters;
  if (Object.keys(actualFilters).length !== FIELDS.length || FIELDS.some(key => actualFilters[key] !== filters[key])) return null;
  if (!Array.isArray(value.items) || value.items.length > search.limit || !(value.nextCursor === null || cursor(value.nextCursor))) return null;
  const items: AuditItem[] = [];
  const ids = new Set<string>();
  const allowed = ['eventId', 'occurredAt', 'actorType', 'actorId', 'action', 'targetType', 'targetId', 'requestId'];
  for (const raw of value.items) {
    if (!record(raw) || Object.keys(raw).length !== allowed.length || !Object.keys(raw).every(key => allowed.includes(key))) return null;
    if (!uuid(raw.eventId) || ids.has(raw.eventId) || !timestamp(raw.occurredAt) || raw.occurredAt > value.assessedAt) return null;
    if (!['actorType', 'action', 'targetType'].every(key => label(raw[key], key === 'actorType' ? 30 : key === 'targetType' ? 80 : 120))) return null;
    if (!['actorId', 'targetId', 'requestId'].every(key => raw[key] === null || uuid(raw[key]))) return null;
    if (FIELDS.some(key => key !== 'since' && filters[key] !== null && raw[key] !== filters[key])) return null;
    if (filters.since && raw.occurredAt < filters.since) return null;
    const previous = items.at(-1);
    if (previous && (raw.occurredAt > previous.occurredAt || (raw.occurredAt === previous.occurredAt && raw.eventId >= previous.eventId))) return null;
    ids.add(raw.eventId);
    items.push({ eventId: raw.eventId, occurredAt: raw.occurredAt, actorType: raw.actorType as string, actorId: raw.actorId as string | null,
      action: raw.action as string, targetType: raw.targetType as string, targetId: raw.targetId as string | null, requestId: raw.requestId as string | null });
  }
  if (value.nextCursor !== null && items.length === 0) return null;
  return { assessedAt: value.assessedAt, items, nextCursor: value.nextCursor };
}

export function auditPageExport(raw: unknown, search: AuditSearch, organisationId: string) {
  if (!uuid(organisationId)) return null;
  const page = readAuditPage(raw, search);
  if (!page) return null;
  return {
    schemaVersion: 'audit-log-page-export-v1',
    organisationId,
    assessedAt: page.assessedAt,
    filters: expectedFilters(search),
    limit: search.limit,
    continuedPage: search.cursor !== null,
    hasMore: page.nextCursor !== null,
    items: page.items,
  };
}

export function auditFilterParams(values: Pick<AuditSearch, (typeof FIELDS)[number]>, limit: number): URLSearchParams {
  const params = new URLSearchParams({ limit: String(limit) });
  for (const key of FIELDS) if (values[key].trim()) params.set(key, values[key].trim());
  return params;
}

export function auditPageParams(raw: string, assessedAt: string, next: string | null): URLSearchParams {
  const params = new URLSearchParams(raw);
  params.set('asOf', assessedAt);
  if (next) params.set('cursor', next);
  else params.delete('cursor');
  return params;
}

export function auditRefreshParams(raw: string): URLSearchParams {
  const params = new URLSearchParams(raw);
  params.delete('asOf'); params.delete('cursor');
  return params;
}

export function auditDrilldownHref(field: 'actorId' | 'requestId' | 'targetId', id: string, assessedAt: string, limit: number): string {
  const params = new URLSearchParams({ [field]: id, asOf: assessedAt, limit: String(limit) });
  return `/audit?${params}`;
}

export function auditRecordHistoryHref(targetId: string | undefined, role: string | null | undefined, actorType: string | undefined): string | null {
  return canReadAudit(role, actorType) && uuid(targetId) ? `/audit?${new URLSearchParams({ targetId })}` : null;
}

export function auditTargetHref(item: Pick<AuditItem, 'targetType' | 'targetId'>): string | null {
  if (!uuid(item.targetId)) return null;
  if (item.targetType === 'collector_enrollment') return collectorEnrollmentHref(item.targetId);
  if (item.targetType === 'organisation_membership') return humanAccessMemberHref(item.targetId);
  if (item.targetType === 'service_identity') return serviceIdentityHref(item.targetId);
  if (item.targetType === 'nexus_capture') return `/nexus/time?${new URLSearchParams({ captureId: item.targetId })}`;
  if (item.targetType === 'runtime_scan_job') return `/runtime/scan-jobs/${item.targetId}`;
  if (item.targetType === 'runtime_scan_attempt') return `/runtime/scan-attempts/${item.targetId}`;
  if (item.targetType === 'runtime_inventory_retirement') return `/runtime/retirements/${item.targetId}`;
  if (item.targetType === 'estate_evaluation') return `/runtime/estate-evaluations/${item.targetId}`;
  const routes: Record<string, string> = { finding: 'findings', scan: 'scans', evidence: 'evidence', evidence_object: 'evidence', project: 'projects', sbom: 'sboms',
    release_evaluation: 'releases', policy_evaluation: 'policy-evaluations', lesson: 'lessons', provenance_statement: 'provenance', finding_remediation: 'remediations', collector: 'runtime' };
  return Object.hasOwn(routes, item.targetType) ? `/${routes[item.targetType]}/${item.targetId}` : null;
}

export function auditTokenIssuanceHref(item: Pick<AuditItem, 'targetType' | 'targetId' | 'eventId' | 'action'>): string | null {
  return item.targetType === 'service_identity' && uuid(item.targetId) && isServiceTokenIssuanceAction(item.action)
    ? serviceIdentityHref(item.targetId, item.eventId) : null;
}
