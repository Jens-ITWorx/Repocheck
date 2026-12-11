import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deliveryText, notificationTestBody, notificationsPath, readNotificationPage, readNotificationTest, safeTargetPath } from '../lib/notifications.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import { readSection, SECTION_TEXT } from '../lib/settings.ts';

const ORG = '00000000-0000-4000-8000-000000000001';
const OTHER = '00000000-0000-4000-8000-000000000002';
const ROW = '00000000-0000-4000-8000-000000000003';
const TIME = '2026-12-09T12:00:00.000001Z';

function item(changes: Record<string, unknown> = {}) {
  return {
    notificationId: ROW, kind: 'scan_failed', title: 'Scan processing failed', body: 'Scan 01a2b3c4 failed.',
    targetPath: `/scans/${ROW}`, status: 'queued', attempts: 1, lastStatusCode: 503,
    createdAt: TIME, deliveredAt: null, nextAttemptAt: TIME, ...changes,
  };
}
function page(changes: Record<string, unknown> = {}) {
  return { schemaVersion: 'notification-outbox-v1', organisationId: ORG, configured: true, items: [item()], nextCursor: null, ...changes };
}

test('outbox pages are tenant-bound and expose only whether a channel is configured', () => {
  const value = readNotificationPage(page(), ORG);
  assert.ok(value);
  assert.equal(value.configured, true);
  assert.equal(value.items[0].kind, 'scan_failed');
  assert.ok(readNotificationPage(page({ configured: false, items: [] }), ORG));
  for (const raw of [
    page({ organisationId: OTHER }), page({ configured: 'yes' }), page({ url: 'https://ntfy.example/topic' }),
    page({ token: 'secret' }), page({ schemaVersion: 'notification-outbox-v2' }), page({ items: [item(), item()] }),
    page({ items: [item({ channelUrl: 'https://hooks.example' })] }), page({ items: [item({ kind: 'custom' })] }),
    page({ items: [item({ status: 'delivered' })] }), page({ items: [item({ status: 'failed' })] }),
    page({ items: [item({ title: 'a\u0000b' })] }), page({ items: [item({ targetPath: 'https://evil.example/' })] }),
    page({ items: [item({ targetPath: '//evil.example' })] }), page({ items: [item({ lastStatusCode: 42 })] }),
    page({ nextCursor: '' }), [],
  ]) assert.equal(readNotificationPage(raw, ORG), null);
  assert.equal(readNotificationPage(page(), undefined), null);
});

test('deep links stay relative app paths', () => {
  assert.equal(safeTargetPath('/settings?section=notifications'), '/settings?section=notifications');
  assert.equal(safeTargetPath(`/findings/${ROW}/exceptions/${ROW}`), `/findings/${ROW}/exceptions/${ROW}`);
  for (const raw of ['https://x.example/', '//x.example', '/a/../b', 'javascript:alert(1)', '/a b', 7]) assert.equal(safeTargetPath(raw), null);
});

test('test results bind the caller organisation and a test notification', () => {
  const raw = { schemaVersion: 'notification-test-v1', organisationId: ORG, created: true, item: item({ kind: 'test', attempts: 0, lastStatusCode: null }) };
  assert.equal(readNotificationTest(raw, ORG)?.created, true);
  assert.equal(readNotificationTest({ ...raw, organisationId: OTHER }, ORG), null);
  assert.equal(readNotificationTest({ ...raw, item: item() }, ORG), null);
  assert.deepEqual(notificationTestBody(), { schemaVersion: 'notification-test-request-v1' });
  assert.equal(notificationsPath(null), '/api/v1/notifications?limit=25');
  assert.equal(notificationsPath('a b'), '/api/v1/notifications?limit=25&cursor=a+b');
});

test('delivery text reports attempts and status codes without detail', () => {
  const read = (changes: Record<string, unknown>) => readNotificationPage(page({ items: [item(changes)] }), ORG)!.items[0];
  assert.equal(deliveryText(read({})), 'Retrying (1 attempt, HTTP 503)');
  assert.equal(deliveryText(read({ attempts: 0, lastStatusCode: null })), 'Queued');
  assert.equal(deliveryText(read({ lastStatusCode: null })), 'Retrying (1 attempt, no response)');
  assert.equal(deliveryText(read({ status: 'delivered', lastStatusCode: 204, deliveredAt: TIME, nextAttemptAt: null })), 'Delivered after 1 attempt');
  assert.equal(deliveryText(read({ status: 'failed', attempts: 6, lastStatusCode: 401, nextAttemptAt: null })), 'Failed after 6 attempts (HTTP 401)');
});

test('settings expose a notifications section', () => {
  assert.equal(readSection('notifications'), 'notifications');
  assert.equal(SECTION_TEXT.notifications.label, 'Notifications');
});

test('proxy admits only the outbox read and the test send', async () => {
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };
  const seen: string[] = [];
  const fetcher = (async (input: RequestInfo | URL) => { seen.push(String(input)); return Response.json({}); }) as typeof fetch;
  const request = (path: string, init: RequestInit = {}) => new Request(`http://web.local/api/browse/${path}`, init);
  const post = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-vulnweave-user': 'local-admin' } });
  assert.equal((await proxyGet(request('notifications'), ['notifications'], config, fetcher)).status, 200);
  assert.equal((await proxyChange(post(['notifications', 'test']), ['notifications', 'test'], config, fetcher)).status, 200);
  assert.deepEqual(seen.map(url => new URL(url).pathname), ['/api/v1/notifications', '/api/v1/notifications/test']);
  for (const path of [['notifications', 'test', 'extra'], ['notifications', ROW], ['notifications', 'settings'], ['notifications', 'deliver']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
  }
  assert.equal((await proxyChange(post(['notifications']), ['notifications'], config, fetcher)).status, 400);
  assert.equal((await proxyGet(request('notifications/test'), ['notifications', 'test'], config, fetcher)).status, 400);
});
