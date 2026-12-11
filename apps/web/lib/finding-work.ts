/** Finding work status, assignment and planning (T01); see docs/finding-triage.md. */

export const WORK_STATUSES = ['untriaged', 'triaged', 'fix_planned', 'remediating', 'verifying', 'closed'] as const;
export type WorkStatus = (typeof WORK_STATUSES)[number];
export type ManualWorkStatus = Exclude<WorkStatus, 'untriaged' | 'closed'>;

/** Mirrors the API transition table; the API remains the authority. */
const TRANSITIONS: Readonly<Record<WorkStatus, readonly ManualWorkStatus[]>> = {
  untriaged: ['triaged'],
  triaged: ['fix_planned'],
  fix_planned: ['triaged', 'remediating'],
  remediating: ['triaged', 'verifying'],
  verifying: ['triaged', 'remediating'],
  closed: [],
};

export const TRIAGE_ROLES: ReadonlySet<string> = new Set(['security_analyst', 'administrator']);

export const WORK_STATUS_LABELS: Readonly<Record<WorkStatus, string>> = {
  untriaged: 'Untriaged',
  triaged: 'Triaged',
  fix_planned: 'Fix planned',
  remediating: 'Remediating',
  verifying: 'Verifying',
  closed: 'Closed by scan evidence',
};

const KINDS = ['status_changed', 'assigned', 'planned', 'lifecycle_closed', 'lifecycle_reopened'] as const;
export type WorkEventKind = (typeof KINDS)[number];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
export const NOTE_LIMIT = 500;

export interface WorkAssignee {
  userId: string;
  displayName: string | null;
  member: boolean;
}

interface WorkAssigneePage {
  items: Array<{ userId: string; displayName: string }>;
  nextAfter: string | null;
}

export interface FindingWork {
  findingId: string;
  status: WorkStatus;
  assignee: WorkAssignee | null;
  dueOn: string | null;
  version: number;
  lifecycleState: string;
  updatedAt: string | null;
}

export interface WorkSnapshot {
  status: WorkStatus;
  assigneeUserId: string | null;
  dueOn: string | null;
}

export interface WorkTimelineItem {
  sequence: number;
  kind: WorkEventKind;
  actorType: 'user' | 'system';
  actorId: string | null;
  previous: WorkSnapshot;
  current: WorkSnapshot;
  note: string | null;
  occurredAt: string;
}

export interface WorkTimeline {
  findingId: string;
  items: WorkTimelineItem[];
  truncated: boolean;
}

export type WorkChange =
  | { action: 'set_status'; status: ManualWorkStatus }
  | { action: 'assign'; assigneeUserId: string | null }
  | { action: 'plan'; dueOn: string | null };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function readWorkAssignees(
  value: unknown, organisationId: string, findingId: string, search: string, after: string | null,
): WorkAssigneePage | null {
  if (!isRecord(value) || value.organisationId !== organisationId || value.findingId !== findingId
    || value.search !== search || value.after !== after
    || !Array.isArray(value.items) || value.items.length > 25) return null;
  const items: WorkAssigneePage['items'] = [];
  let previous = after ?? '';
  for (const item of value.items) {
    if (!isRecord(item) || typeof item.userId !== 'string' || item.userId.length !== 36
      || !UUID.test(item.userId) || item.userId <= previous || typeof item.displayName !== 'string') return null;
    items.push({ userId: item.userId, displayName: item.displayName });
    previous = item.userId;
  }
  if (value.nextAfter !== null && (items.length !== 25 || value.nextAfter !== previous)) return null;
  return { items, nextAfter: value.nextAfter as string | null };
}

function isStatus(value: unknown): value is WorkStatus {
  return typeof value === 'string' && (WORK_STATUSES as readonly string[]).includes(value);
}

function nullableString(value: unknown, pattern?: RegExp): value is string | null {
  return value === null || (typeof value === 'string' && value.length > 0 && (!pattern || pattern.test(value)));
}

export function nextStatuses(status: WorkStatus): readonly ManualWorkStatus[] {
  return TRANSITIONS[status];
}

export function canChangeWork(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && typeof role === 'string' && TRIAGE_ROLES.has(role);
}

export function readFindingWork(value: unknown, findingId: string): FindingWork | null {
  if (!isRecord(value) || value.findingId !== findingId || !isStatus(value.status)) return null;
  if (typeof value.version !== 'number' || !Number.isSafeInteger(value.version) || value.version < 0) return null;
  if (typeof value.lifecycleState !== 'string' || !nullableString(value.dueOn, DAY) || !nullableString(value.updatedAt)) return null;
  let assignee: WorkAssignee | null = null;
  if (value.assignee !== null) {
    const raw = value.assignee;
    if (!isRecord(raw) || typeof raw.userId !== 'string' || !UUID.test(raw.userId)) return null;
    if (!nullableString(raw.displayName) || typeof raw.member !== 'boolean') return null;
    assignee = { userId: raw.userId, displayName: raw.displayName, member: raw.member };
  }
  return {
    findingId,
    status: value.status,
    assignee,
    dueOn: value.dueOn,
    version: value.version,
    lifecycleState: value.lifecycleState,
    updatedAt: value.updatedAt,
  };
}

export function readWorkChangeConfirmation(
  value: unknown, findingId: string, expectedVersion: number, change: WorkChange,
): FindingWork | null {
  const saved = readFindingWork(value, findingId);
  if (!saved || saved.version !== expectedVersion + 1) return null;
  switch (change.action) {
    case 'set_status':
      return saved.status === change.status ? saved : null;
    case 'assign':
      return (saved.assignee?.userId ?? null) === change.assigneeUserId ? saved : null;
    case 'plan':
      return saved.dueOn === change.dueOn ? saved : null;
  }
}

function readSnapshot(value: unknown): WorkSnapshot | null {
  if (!isRecord(value) || !isStatus(value.status)) return null;
  if (!nullableString(value.assigneeUserId, UUID) || !nullableString(value.dueOn, DAY)) return null;
  return { status: value.status, assigneeUserId: value.assigneeUserId, dueOn: value.dueOn };
}

export function readWorkTimeline(value: unknown, findingId: string, before: number | null = null): WorkTimeline | null {
  if (!isRecord(value) || value.findingId !== findingId || !Array.isArray(value.items) || value.items.length > 100
    || typeof value.truncated !== 'boolean' || value.truncated && value.items.length !== 100) {
    return null;
  }
  const items: WorkTimelineItem[] = [];
  let upper = before ?? 2 ** 31;
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.sequence !== 'number' || !Number.isInteger(raw.sequence) || raw.sequence < 1 || raw.sequence >= upper) return null;
    if (typeof raw.kind !== 'string' || !(KINDS as readonly string[]).includes(raw.kind)) return null;
    if (raw.actorType !== 'user' && raw.actorType !== 'system') return null;
    if (!nullableString(raw.actorId) || !nullableString(raw.note) || typeof raw.occurredAt !== 'string') return null;
    const previous = readSnapshot(raw.previous);
    const current = readSnapshot(raw.current);
    if (!previous || !current) return null;
    upper = raw.sequence;
    items.push({
      sequence: raw.sequence,
      kind: raw.kind as WorkEventKind,
      actorType: raw.actorType,
      actorId: raw.actorId,
      previous,
      current,
      note: raw.note,
      occurredAt: raw.occurredAt,
    });
  }
  return { findingId, items, truncated: value.truncated };
}

/** One strict API body; an empty note is omitted rather than sent. */
export function workChangeBody(change: WorkChange, expectedVersion: number, note: string): Record<string, unknown> {
  const trimmed = note.trim();
  return {
    schemaVersion: 'finding-work-change-v1',
    expectedVersion,
    ...change,
    ...(trimmed ? { note: trimmed.slice(0, NOTE_LIMIT) } : {}),
  };
}

export function describeWorkEvent(item: WorkTimelineItem, names: ReadonlyMap<string, string>): string {
  const person = (id: string | null) => (id ? names.get(id) ?? 'another member' : 'nobody');
  switch (item.kind) {
    case 'status_changed':
      return `${WORK_STATUS_LABELS[item.previous.status]} → ${WORK_STATUS_LABELS[item.current.status]}`;
    case 'assigned':
      return `Owner: ${person(item.previous.assigneeUserId)} → ${person(item.current.assigneeUserId)}`;
    case 'planned':
      return `Due date: ${item.previous.dueOn ?? 'none'} → ${item.current.dueOn ?? 'none'}`;
    case 'lifecycle_closed':
      return 'Closed: scan evidence resolved this Finding';
    case 'lifecycle_reopened':
      return 'Reopened: scan evidence shows a regression';
  }
}
