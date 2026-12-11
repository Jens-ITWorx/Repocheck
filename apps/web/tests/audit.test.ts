import assert from 'node:assert/strict';
import { test } from 'node:test';
import { auditApiPath, auditDrilldownHref, auditFilterParams, auditPageExport, auditPageParams, auditRecordHistoryHref, auditRefreshParams, auditTargetHref, auditTokenIssuanceHref, canReadAudit, readAuditPage, readAuditSearch } from '../lib/audit.ts';
import { COMMANDS, NAV_ITEMS, navigationAllowed } from '../lib/navigation.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const ID = '0199e5a0-0000-7000-8000-000000000005';
const OTHER = '0199e5a0-0000-7000-8000-000000000004';
const TIME = '2026-10-24T12:00:00.000000Z';

function item(changes: Record<string, unknown> = {}) {
  return { eventId: ID, occurredAt: TIME, actorType: 'user', actorId: ID, action: 'release.evaluated', targetType: 'release_evaluation', targetId: OTHER, requestId: null, ...changes };
}

function page(items = [item()], changes: Record<string, unknown> = {}) {
  return { schemaVersion: 'audit-log-v1', assessedAt: TIME, filters: { action: null, actorId: null, targetId: null, requestId: null, since: null }, items, nextCursor: null, ...changes };
}

test('audit export is one admitted page with the exact filters and no cursor or raw payload', () => {
  const search = readAuditSearch(`targetId=${OTHER}&asOf=${TIME}&limit=25&cursor=private-input-cursor`);
  const filters = { action: null, actorId: null, targetId: OTHER, requestId: null, since: null };
  const raw = page([item()], { filters, nextCursor: 'private-output-cursor' });
  const exported = auditPageExport(raw, search, ID);
  assert.deepEqual(exported, {
    schemaVersion: 'audit-log-page-export-v1', organisationId: ID, assessedAt: TIME, filters, limit: 25,
    continuedPage: true, hasMore: true, items: [item()],
  });
  assert.ok(!JSON.stringify(exported).includes('private-'));
  assert.equal(auditPageExport({ ...raw, items: [item({ payload: {} })] }, search, ID), null);
  assert.equal(auditPageExport(raw, readAuditSearch(''), ID), null);
  assert.equal(auditPageExport(raw, search, 'unverified'), null);
});

test('audit query input is bounded and disables unsupported or duplicate links', () => {
  const search = readAuditSearch(`action=release.evaluated&actorId=${ID}&since=2026-10-24&limit=25`);
  assert.equal(search.valid, true);
  const url = new URL(auditApiPath(search)!, 'http://local');
  assert.equal(url.pathname, '/api/v1/admin/audit-events');
  assert.equal(url.searchParams.get('since'), '2026-10-24T00:00:00.000000Z');
  assert.equal(url.searchParams.get('actorId'), ID);
  for (const bad of [
    'limit=0', 'limit=101', 'limit=01', 'limit=1&limit=2', 'token=private', 'since=2026-02-30',
    'since=2026-10-24T00:00:00Z', 'actorId=x', 'targetId=x', 'requestId=x', 'action=Bad%20action',
    'action=', 'action=release.evaluated%0A', `actorId=${ID}%0A`, 'cursor=', 'cursor=' + 'x'.repeat(4097), 'asOf=not-a-time',
    'asOf=2026-10-24T12:00:00.000000Z&since=2026-10-25',
  ]) {
    const invalid = readAuditSearch(bad);
    assert.equal(invalid.valid, false, bad);
    assert.equal(auditApiPath(invalid), null);
  }
});

test('pagination binds assessment time while filter changes and refresh reset its boundary', () => {
  const selected = `action=release.evaluated&actorId=${ID}&limit=25`;
  const next = auditPageParams(selected, TIME, 'next-cursor');
  assert.equal(next.get('action'), 'release.evaluated');
  assert.equal(next.get('actorId'), ID);
  assert.equal(next.get('asOf'), TIME);
  assert.equal(next.get('cursor'), 'next-cursor');
  const first = auditPageParams(next.toString(), TIME, null);
  assert.equal(first.has('cursor'), false);
  assert.equal(first.get('asOf'), TIME);
  const refresh = auditRefreshParams(next.toString());
  assert.equal(refresh.has('cursor'), false);
  assert.equal(refresh.has('asOf'), false);
  assert.equal(refresh.get('limit'), '25');
  const changed = auditFilterParams({ action: ' service_identity.rotated ', actorId: '', targetId: OTHER, requestId: '', since: '' }, 100);
  assert.equal(changed.get('action'), 'service_identity.rotated');
  assert.equal(changed.has('cursor'), false);
  assert.equal(changed.has('asOf'), false);
});

test('audit projections reject payloads, wrong filters, ordering, duplicate ids and malformed references', () => {
  const search = readAuditSearch('');
  assert.equal(readAuditPage(page(), search)?.items[0].action, 'release.evaluated');
  for (const bad of [
    page([item({ payload: { secret: 'must not render' } })]), page([item({ actorId: 'private-reference' })]),
    page([item({ action: '<script>' })]), page([item({ requestId: { secret: true } })]),
    page([item({ occurredAt: '2026-10-25T00:00:00.000000Z' })]), page([item({ occurredAt: '2026-02-30T00:00:00.000000Z' })]),
    page([item(), item()]), page([item({ eventId: OTHER }), item()]),
    page([], { nextCursor: 'next' }), page([item()], { nextCursor: '' }),
    page([item()], { filters: { action: 'different', actorId: null, targetId: null, requestId: null, since: null } }),
  ]) assert.equal(readAuditPage(bad, search), null);
  assert.equal(readAuditPage(page([item({ eventId: ID }), item({ eventId: OTHER })]), search)?.items.length, 2);
  assert.equal(readAuditPage(page([item()], { assessedAt: '2026-10-23T12:00:00.000000Z' }), readAuditSearch(`asOf=${TIME}`)), null);
  const scoped = readAuditSearch(`targetId=${OTHER}`);
  assert.equal(readAuditPage(page([item()], { filters: { action: null, actorId: null, targetId: OTHER, requestId: null, since: null } }), scoped)?.items.length, 1);
});

test('links are limited to known UUID-bound detail routes and human-admin navigation', () => {
  const targetAudit = new URL(auditDrilldownHref('targetId', ID, TIME, 25), 'https://fixture.invalid');
  assert.equal(targetAudit.pathname, '/audit');
  assert.deepEqual(Object.fromEntries(targetAudit.searchParams), { targetId: ID, asOf: TIME, limit: '25' });
  assert.equal(readAuditSearch(targetAudit.search).targetId, ID);
  assert.equal(auditRecordHistoryHref(ID, 'administrator', 'user'), `/audit?targetId=${ID}`);
  assert.equal(auditRecordHistoryHref(ID, 'security_analyst', 'user'), null);
  assert.equal(auditRecordHistoryHref(ID, 'administrator', 'service'), null);
  assert.equal(auditRecordHistoryHref(undefined, 'administrator', 'user'), null);
  assert.equal(auditRecordHistoryHref(ID + '\n', 'administrator', 'user'), null);
  assert.equal(auditTargetHref({ targetType: 'nexus_capture', targetId: ID }), `/nexus/time?captureId=${ID}`);
  assert.equal(auditTargetHref({ targetType: 'runtime_scan_job', targetId: ID }), `/runtime/scan-jobs/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'runtime_scan_attempt', targetId: ID }), `/runtime/scan-attempts/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'runtime_inventory_retirement', targetId: ID }), `/runtime/retirements/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'estate_evaluation', targetId: ID }), `/runtime/estate-evaluations/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'release_evaluation', targetId: ID }), `/releases/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'finding', targetId: ID }), `/findings/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'finding_remediation', targetId: ID }), `/remediations/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'collector_enrollment', targetId: ID }), `/runtime?enrollmentId=${ID}`);
  assert.equal(auditTargetHref({ targetType: 'organisation_membership', targetId: ID }), `/settings?section=human-access&memberId=${ID}`);
  assert.equal(auditTargetHref({ targetType: 'service_identity', targetId: ID }), `/settings?section=access&identityId=${ID}`);
  assert.equal(auditTokenIssuanceHref({ targetType: 'service_identity', targetId: ID, eventId: ID, action: 'service_identity.rotated' }), `/settings?section=access&identityId=${ID}&issuanceEventId=${ID}`);
  assert.equal(auditTokenIssuanceHref({ targetType: 'service_identity', targetId: ID, eventId: ID, action: 'service_identity.revoked' }), null);
  assert.equal(auditTargetHref({ targetType: 'collector_enrollment', targetId: ID + '\n' }), null);
  assert.equal(auditTargetHref({ targetType: 'collector', targetId: ID }), `/runtime/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'evidence_object', targetId: ID }), `/evidence/${ID}`);
  assert.equal(auditTargetHref({ targetType: 'https://evil.example', targetId: ID }), null);
  assert.equal(auditTargetHref({ targetType: 'scan', targetId: '../../escape' }), null);
  for (const role of ['viewer', 'developer', 'security_analyst', 'project_owner', null]) assert.equal(canReadAudit(role, 'user'), false);
  assert.equal(canReadAudit('administrator', 'user'), true);
  assert.equal(canReadAudit('administrator', 'service'), false);
  const nav = NAV_ITEMS.find(value => value.key === 'audit')!;
  const command = COMMANDS.find(value => value.id === 'nav:audit')!;
  assert.equal(nav.href, '/audit');
  for (const entry of [nav, command]) {
    assert.equal(navigationAllowed(entry, false), false);
    assert.equal(navigationAllowed(entry, true), true);
  }
});

test('audit proxy is one exact read-only route; writes and adjacent routes are refused', async () => {
  let calls = 0;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };
  const fetcher = (async () => { calls += 1; return Response.json({}); }) as typeof fetch;
  const get = (path: string[]) => proxyGet(new Request(`http://web.local/api/browse/${path.join('/')}`, { headers: { 'x-repocheck-user': 'local-admin' } }), path, config, fetcher);
  assert.equal((await get(['admin', 'audit-events'])).status, 200);
  for (const path of [['audit-events'], ['admin', 'audit-events', ID], ['admin', 'audit-events', 'export']]) assert.equal((await get(path)).status, 400);
  const write = new Request('http://web.local/api/browse/admin/audit-events', { method: 'POST', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' }, body: '{}' });
  assert.equal((await proxyChange(write, ['admin', 'audit-events'], config, fetcher)).status, 400);
  assert.equal(calls, 1);
});

test('retirement inspection and estate references expose only exact browser reads', async () => {
  let calls = 0;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };
  const fetcher = (async () => { calls += 1; return Response.json({}); }) as typeof fetch;
  const paths = [['runtime', 'inventory-retirements', ID], ['runtime', 'estate-evaluations', ID, 'reference']];
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (parts: string[]) => proxyGet(new Request(`http://web.local/api/browse/${parts.join('/')}`, { headers }), parts, config, fetcher);
  for (const path of paths) {
    assert.equal((await get(path)).status, 200);
    assert.equal((await get(path.slice(0, -1))).status, 400);
    assert.equal((await get([...path, 'apply'])).status, 400);
    const write = new Request(`http://web.local/api/browse/${path.join('/')}`, { method: 'POST',
      headers: { ...headers, origin: 'http://web.local', 'content-type': 'application/json' }, body: '{}' });
    assert.equal((await proxyChange(write, path, config, fetcher)).status, 400);
  }
  assert.equal(calls, 2);
});
