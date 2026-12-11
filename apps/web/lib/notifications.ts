/** Outbound notification channel status and recent deliveries (administrators only). */
export const NOTIFICATIONS_PATH = '/api/v1/notifications';
export const NOTIFICATION_TEST_PATH = '/api/v1/notifications/test';
export const NOTIFICATION_PAGE_SIZE = 25;
export const NOTIFICATION_KINDS = ['work_overdue', 'work_assigned', 'exception_review', 'exception_expiring', 'exception_expired', 'scan_failed', 'status_delivery_failed', 'assessment_failed', 'test'] as const;
export const NOTIFICATION_STATUSES = ['queued', 'delivered', 'failed'] as const;
export type NotificationKind = typeof NOTIFICATION_KINDS[number];
export type NotificationStatus = typeof NOTIFICATION_STATUSES[number];

export const KIND_TEXT: Readonly<Record<NotificationKind, string>> = {
  work_overdue: 'Overdue work',
  work_assigned: 'Assignment',
  exception_review: 'Exception review',
  exception_expiring: 'Exception expiring',
  exception_expired: 'Exception expired',
  scan_failed: 'Failed scan',
  status_delivery_failed: 'Gitea status failed',
  assessment_failed: 'Watched assessment failed',
  test: 'Test',
};

export interface NotificationItem {
  notificationId: string; kind: NotificationKind; title: string; body: string; targetPath: string | null;
  status: NotificationStatus; attempts: number; lastStatusCode: number | null;
  createdAt: string; deliveredAt: string | null; nextAttemptAt: string | null;
}
export interface NotificationPage { organisationId: string; configured: boolean; items: NotificationItem[]; nextCursor: string | null }
export interface NotificationTestResult { created: boolean; item: NotificationItem }

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const FIELDS = ['notificationId', 'kind', 'title', 'body', 'targetPath', 'status', 'attempts', 'lastStatusCode', 'createdAt', 'deliveredAt', 'nextAttemptAt'];
function record(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function exact(raw: Record<string, unknown>, fields: string[]): boolean { return Object.keys(raw).sort().join('|') === [...fields].sort().join('|'); }
function id(raw: unknown): raw is string { return typeof raw === 'string' && UUID.test(raw); }
function instant(raw: unknown): raw is string { return typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw) && Number.isFinite(Date.parse(raw)); }
function text(raw: unknown, limit: number): raw is string { return typeof raw === 'string' && raw.length > 0 && raw.length <= limit && !/[\u0000-\u001f\u007f]/.test(raw); }
/** Deep links are relative app paths only; anything else is dropped, never followed. */
export function safeTargetPath(raw: unknown): string | null {
  return typeof raw === 'string' && raw.length <= 200 && /^\/[A-Za-z0-9/_?=&.-]*$/.test(raw) && !raw.startsWith('//') && !raw.includes('..') ? raw : null;
}

function readItem(raw: unknown): NotificationItem | null {
  if (!record(raw) || !exact(raw, FIELDS) || !id(raw.notificationId)
    || !(NOTIFICATION_KINDS as readonly unknown[]).includes(raw.kind) || !(NOTIFICATION_STATUSES as readonly unknown[]).includes(raw.status)
    || !text(raw.title, 120) || !text(raw.body, 500) || !(raw.targetPath === null || safeTargetPath(raw.targetPath) !== null)
    || typeof raw.attempts !== 'number' || !Number.isSafeInteger(raw.attempts) || raw.attempts < 0
    || !(raw.lastStatusCode === null || typeof raw.lastStatusCode === 'number' && Number.isInteger(raw.lastStatusCode) && raw.lastStatusCode >= 100 && raw.lastStatusCode <= 599)
    || !instant(raw.createdAt) || !(raw.deliveredAt === null || instant(raw.deliveredAt)) || !(raw.nextAttemptAt === null || instant(raw.nextAttemptAt))) return null;
  const status = raw.status as NotificationStatus;
  if ((status === 'delivered') !== (raw.deliveredAt !== null) || (status === 'queued') !== (raw.nextAttemptAt !== null)) return null;
  return {
    notificationId: raw.notificationId, kind: raw.kind as NotificationKind, title: raw.title, body: raw.body,
    targetPath: raw.targetPath as string | null, status, attempts: raw.attempts, lastStatusCode: raw.lastStatusCode as number | null,
    createdAt: raw.createdAt, deliveredAt: raw.deliveredAt as string | null, nextAttemptAt: raw.nextAttemptAt as string | null,
  };
}

/** The API reports only whether a channel is configured; any URL- or token-like field is refused. */
export function readNotificationPage(raw: unknown, organisationId: string | undefined): NotificationPage | null {
  if (!id(organisationId) || !record(raw) || !exact(raw, ['schemaVersion', 'organisationId', 'configured', 'items', 'nextCursor'])
    || raw.schemaVersion !== 'notification-outbox-v1' || raw.organisationId !== organisationId || typeof raw.configured !== 'boolean'
    || !Array.isArray(raw.items) || raw.items.length > 100 || !(raw.nextCursor === null || typeof raw.nextCursor === 'string' && raw.nextCursor.length > 0 && raw.nextCursor.length <= 4096)) return null;
  const items: NotificationItem[] = [];
  for (const entry of raw.items) {
    const item = readItem(entry);
    if (!item) return null;
    items.push(item);
  }
  if (new Set(items.map(item => item.notificationId)).size !== items.length) return null;
  return { organisationId, configured: raw.configured, items, nextCursor: raw.nextCursor as string | null };
}

export function readNotificationTest(raw: unknown, organisationId: string | undefined): NotificationTestResult | null {
  if (!id(organisationId) || !record(raw) || !exact(raw, ['schemaVersion', 'organisationId', 'created', 'item'])
    || raw.schemaVersion !== 'notification-test-v1' || raw.organisationId !== organisationId || typeof raw.created !== 'boolean') return null;
  const item = readItem(raw.item);
  return item && item.kind === 'test' ? { created: raw.created, item } : null;
}

export function notificationTestBody() { return { schemaVersion: 'notification-test-request-v1' as const }; }

export function notificationsPath(cursor: string | null): string {
  const query = new URLSearchParams({ limit: String(NOTIFICATION_PAGE_SIZE) });
  if (cursor) query.set('cursor', cursor);
  return `${NOTIFICATIONS_PATH}?${query.toString()}`;
}

export function deliveryText(item: NotificationItem): string {
  if (item.status === 'delivered') return `Delivered after ${item.attempts} attempt${item.attempts === 1 ? '' : 's'}`;
  const last = item.lastStatusCode === null ? (item.attempts ? 'no response' : null) : `HTTP ${item.lastStatusCode}`;
  if (item.status === 'failed') return `Failed after ${item.attempts} attempt${item.attempts === 1 ? '' : 's'}${last ? ` (${last})` : ''}`;
  return item.attempts === 0 ? 'Queued' : `Retrying (${item.attempts} attempt${item.attempts === 1 ? '' : 's'}${last ? `, ${last}` : ''})`;
}
