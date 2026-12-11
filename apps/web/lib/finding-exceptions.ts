/** Expiring Finding exceptions (T02); see docs/finding-exceptions.md. */

export const EXCEPTION_KINDS = ['accepted_risk', 'not_affected', 'false_positive', 'suppression'] as const;
export type ExceptionKind = (typeof EXCEPTION_KINDS)[number];
export const VEX_JUSTIFICATIONS = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
] as const;
export type VexJustification = (typeof VEX_JUSTIFICATIONS)[number];
type StoredStatus = 'requested' | 'active' | 'rejected' | 'revoked';
export type EffectiveStatus = StoredStatus | 'expired';

export const KIND_LABELS: Readonly<Record<ExceptionKind, string>> = {
  accepted_risk: 'Accepted risk',
  not_affected: 'Not affected',
  false_positive: 'False positive',
  suppression: 'Suppressed',
};
export const VEX_LABELS: Readonly<Record<VexJustification, string>> = {
  component_not_present: 'Component not present',
  vulnerable_code_not_present: 'Vulnerable code not present',
  vulnerable_code_not_in_execute_path: 'Vulnerable code not in execute path',
  vulnerable_code_cannot_be_controlled_by_adversary: 'Vulnerable code cannot be controlled by an adversary',
  inline_mitigations_already_exist: 'Inline mitigations already exist',
};
export const STATUS_LABELS: Readonly<Record<EffectiveStatus, string>> = {
  requested: 'Awaiting decision',
  active: 'Effective',
  rejected: 'Rejected',
  revoked: 'Revoked',
  expired: 'Expired',
};

export const EXCEPTION_ROLES: ReadonlySet<string> = new Set(['security_analyst', 'administrator']);
export const MAX_LIFETIME_DAYS = 365;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export interface ExceptionPerson {
  userId: string;
  displayName: string | null;
  member: boolean;
}

export interface ExceptionHistoryItem {
  sequence: number;
  kind: 'requested' | 'approved' | 'rejected' | 'revoked';
  actorId: string;
  note: string | null;
  occurredAt: string;
}

export interface FindingExceptionRecord {
  exceptionId: string;
  findingId: string;
  kind: ExceptionKind;
  status: StoredStatus;
  effectiveStatus: EffectiveStatus;
  justification: string;
  vexJustification: VexJustification | null;
  compensatingControls: string | null;
  evidenceIds: string[];
  owner: ExceptionPerson;
  requestedBy: ExceptionPerson;
  requestedAt: string;
  reviewOn: string | null;
  expiresAt: string;
  decidedBy: ExceptionPerson | null;
  revokedBy: ExceptionPerson | null;
  renewsExceptionId: string | null;
  version: number;
  history: ExceptionHistoryItem[];
}

export interface FindingExceptions {
  findingId: string;
  assessedAt: string;
  effective: FindingExceptionRecord | null;
  items: FindingExceptionRecord[];
  truncated: boolean;
}

export interface ExceptionDraft {
  kind: ExceptionKind;
  justification: string;
  vexJustification: VexJustification | '';
  compensatingControls: string;
  expiresOn: string;
  reviewOn: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function oneOf<T extends string>(value: unknown, options: readonly T[]): value is T {
  return typeof value === 'string' && (options as readonly string[]).includes(value);
}

function text(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function nullableText(value: unknown): value is string | null {
  return value === null || text(value);
}

function person(value: unknown): ExceptionPerson | null | undefined {
  if (value === null) return null;
  if (!isRecord(value) || typeof value.userId !== 'string' || !UUID.test(value.userId)) return undefined;
  if (!nullableText(value.displayName) || typeof value.member !== 'boolean') return undefined;
  return { userId: value.userId, displayName: value.displayName, member: value.member };
}

export function findingExceptionPath(findingId: string, exceptionId: string): string {
  return `/findings/${encodeURIComponent(findingId)}/exceptions/${encodeURIComponent(exceptionId)}`;
}

export function isFindingExceptionReference(findingId: string, exceptionId: string): boolean {
  return UUID.test(findingId) && UUID.test(exceptionId);
}

export function readFindingException(value: unknown, findingId: string, exceptionId: string): FindingExceptionRecord | null {
  const record = readRecord(value, findingId);
  return record?.exceptionId === exceptionId ? record : null;
}

export function confirmsExceptionRequest(
  value: unknown, findingId: string, actorId: string, body: ReturnType<typeof exceptionRequestBody>,
): boolean {
  const record = readRecord(value, findingId);
  return Boolean(record && record.version === 1 && record.status === 'requested' && record.effectiveStatus === 'requested'
    && record.requestedBy.userId === actorId && record.owner.userId === actorId
    && record.kind === body.kind && record.justification === body.justification
    && record.compensatingControls === (body.compensatingControls ?? null)
    && record.vexJustification === (body.vexJustification ?? null) && record.reviewOn === (body.reviewOn ?? null)
    && body.expiresAt && Date.parse(record.expiresAt) === Date.parse(body.expiresAt)
    && record.evidenceIds.length === 0);
}

export function confirmsExceptionDecision(
  value: unknown, previous: FindingExceptionRecord, actorId: string, status: 'active' | 'rejected' | 'revoked',
): boolean {
  const record = readFindingException(value, previous.findingId, previous.exceptionId);
  return Boolean(record && record.version === previous.version + 1 && record.status === status
    && (status === 'revoked' ? record.revokedBy?.userId : record.decidedBy?.userId) === actorId);
}

function readRecord(value: unknown, findingId: string): FindingExceptionRecord | null {
  if (!isRecord(value) || value.findingId !== findingId || typeof value.exceptionId !== 'string' || !UUID.test(value.exceptionId)) return null;
  if (!oneOf(value.kind, EXCEPTION_KINDS) || !oneOf(value.status, ['requested', 'active', 'rejected', 'revoked'] as const)) return null;
  if (!oneOf(value.effectiveStatus, ['requested', 'active', 'rejected', 'revoked', 'expired'] as const)) return null;
  if (!text(value.justification) || !nullableText(value.compensatingControls)) return null;
  if (value.vexJustification !== null && !oneOf(value.vexJustification, VEX_JUSTIFICATIONS)) return null;
  if ((value.kind === 'not_affected') !== (value.vexJustification !== null)) return null;
  if (!Array.isArray(value.evidenceIds) || !value.evidenceIds.every((id) => typeof id === 'string' && UUID.test(id))) return null;
  if (!text(value.requestedAt) || !text(value.expiresAt)) return null;
  if (value.reviewOn !== null && !(typeof value.reviewOn === 'string' && DAY.test(value.reviewOn))) return null;
  if (value.renewsExceptionId !== null && !(typeof value.renewsExceptionId === 'string' && UUID.test(value.renewsExceptionId))) return null;
  if (typeof value.version !== 'number' || !Number.isSafeInteger(value.version) || value.version < 1) return null;
  const owner = person(value.owner);
  const requestedBy = person(value.requestedBy);
  const decidedBy = person(value.decidedBy);
  const revokedBy = person(value.revokedBy);
  if (!owner || !requestedBy || decidedBy === undefined || revokedBy === undefined) return null;
  if (!Array.isArray(value.history)) return null;
  const history: ExceptionHistoryItem[] = [];
  for (const raw of value.history) {
    if (!isRecord(raw) || typeof raw.sequence !== 'number' || !Number.isInteger(raw.sequence) || raw.sequence < 1) return null;
    if (!oneOf(raw.kind, ['requested', 'approved', 'rejected', 'revoked'] as const)) return null;
    if (!text(raw.actorId) || !nullableText(raw.note) || !text(raw.occurredAt)) return null;
    history.push({ sequence: raw.sequence, kind: raw.kind, actorId: raw.actorId, note: raw.note, occurredAt: raw.occurredAt });
  }
  return {
    exceptionId: value.exceptionId,
    findingId,
    kind: value.kind,
    status: value.status,
    effectiveStatus: value.effectiveStatus,
    justification: value.justification,
    vexJustification: value.vexJustification,
    compensatingControls: value.compensatingControls,
    evidenceIds: value.evidenceIds as string[],
    owner,
    requestedBy,
    requestedAt: value.requestedAt,
    reviewOn: value.reviewOn,
    expiresAt: value.expiresAt,
    decidedBy,
    revokedBy,
    renewsExceptionId: value.renewsExceptionId,
    version: value.version,
    history,
  };
}

export function readFindingExceptions(value: unknown, findingId: string): FindingExceptions | null {
  if (!isRecord(value) || value.findingId !== findingId || !text(value.assessedAt) || typeof value.truncated !== 'boolean') return null;
  if (!Array.isArray(value.items)) return null;
  const items: FindingExceptionRecord[] = [];
  for (const raw of value.items) {
    const record = readRecord(raw, findingId);
    if (!record) return null;
    items.push(record);
  }
  let effective: FindingExceptionRecord | null = null;
  if (value.effective !== null) {
    effective = readRecord(value.effective, findingId);
    if (!effective || effective.status !== 'active' || effective.effectiveStatus !== 'active') return null;
    const listed = items.find(item => item.exceptionId === effective?.exceptionId);
    if (listed && (listed.effectiveStatus !== 'active' || listed.version !== effective.version)) return null;
  }
  return { findingId, assessedAt: value.assessedAt, effective, items, truncated: value.truncated };
}

export function exceptionRecordsForDisplay(page: FindingExceptions, newest: boolean): FindingExceptionRecord[] {
  const current = page.effective;
  if (!newest || !current || page.items.some(item => item.exceptionId === current.exceptionId)) return page.items;
  return [current, ...page.items];
}

export function canManageExceptions(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && typeof role === 'string' && EXCEPTION_ROLES.has(role);
}

/** Local calendar date (YYYY-MM-DD) of an instant in the viewer's time zone. */
export function localDay(instant: Date = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${instant.getFullYear()}-${pad(instant.getMonth() + 1)}-${pad(instant.getDate())}`;
}

/**
 * The last second of the chosen day in the viewer's time zone is the hard
 * expiry, so "until 30 November" includes all of 30 November where they are.
 */
export function expiryInstant(day: string): string | null {
  if (!DAY.test(day)) return null;
  const [year, month, date] = day.split('-').map(Number);
  const end = new Date(year, month - 1, date, 23, 59, 59);
  if (end.getFullYear() !== year || end.getMonth() !== month - 1 || end.getDate() !== date) return null;
  return end.toISOString();
}

function addDays(day: string, days: number): string {
  const [year, month, date] = day.split('-').map(Number);
  return localDay(new Date(year, month - 1, date + days, 12));
}

export function draftProblem(draft: ExceptionDraft, today: string): string | null {
  if (!draft.justification.trim()) return 'Write why this exception is justified.';
  if (draft.kind === 'not_affected' && !draft.vexJustification) return 'Choose why the component is not affected.';
  if (draft.kind === 'accepted_risk' && !draft.compensatingControls.trim()) return 'Describe the compensating controls for an accepted risk.';
  if (!DAY.test(draft.expiresOn) || draft.expiresOn < today) return 'Choose an expiry date from today onwards.';
  const latest = addDays(today, MAX_LIFETIME_DAYS - 1);
  if (draft.expiresOn > latest) return `An exception can last at most ${MAX_LIFETIME_DAYS} days.`;
  if (draft.reviewOn && (draft.reviewOn < today || draft.reviewOn > draft.expiresOn)) return 'The review date must fall between today and the expiry date.';
  return null;
}

export function exceptionRequestBody(draft: ExceptionDraft) {
  const controls = draft.compensatingControls.trim();
  return {
    schemaVersion: 'finding-exception-request-v1',
    kind: draft.kind,
    justification: draft.justification.trim(),
    expiresAt: expiryInstant(draft.expiresOn),
    ...(draft.kind === 'not_affected' && draft.vexJustification ? { vexJustification: draft.vexJustification } : {}),
    ...(controls ? { compensatingControls: controls } : {}),
    ...(draft.reviewOn ? { reviewOn: draft.reviewOn } : {}),
  };
}

export function decisionBody(version: number, approve: boolean, note: string): Record<string, unknown> {
  const trimmed = note.trim();
  return {
    schemaVersion: 'finding-exception-decision-v1',
    expectedVersion: version,
    decision: approve ? 'approve' : 'reject',
    ...(trimmed ? { note: trimmed.slice(0, 500) } : {}),
  };
}

export function revokeBody(version: number, note: string): Record<string, unknown> {
  const trimmed = note.trim();
  return {
    schemaVersion: 'finding-exception-revoke-v1',
    expectedVersion: version,
    ...(trimmed ? { note: trimmed.slice(0, 500) } : {}),
  };
}
