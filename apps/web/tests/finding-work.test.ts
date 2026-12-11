import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canChangeWork, describeWorkEvent, nextStatuses, readFindingWork, readWorkAssignees, readWorkChangeConfirmation, readWorkTimeline, workChangeBody,
} from '../lib/finding-work.ts';
import { proxyGet, proxyChange } from '../lib/proxy.ts';

const API = 'http://api.internal:8000';
const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const USER = 'b1234567-b123-4123-8123-a123456789ab';
const CSRF = 'f'.repeat(64);
const ORIGIN = 'http://web.local';
const BODY = JSON.stringify({ schemaVersion: 'finding-work-change-v1', expectedVersion: 0, action: 'set_status', status: 'triaged' });

function work(changes: Record<string, unknown> = {}) {
  return {
    findingId: FINDING, status: 'triaged', assignee: { userId: USER, displayName: 'Ada', member: true },
    dueOn: '2026-11-01', version: 3, lifecycleState: 'active', updatedAt: '2026-10-24T10:00:00+00:00', ...changes,
  };
}

function post(path: string, init: RequestInit & { headers?: Record<string, string> } = {}): Request {
  return new Request(`${ORIGIN}/api/browse/${path}`, {
    method: 'POST',
    body: BODY,
    ...init,
    headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin', ...init.headers },
  });
}

const devConfig = { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' as const };

test('transitions mirror the API: one step, steps back, nothing manual into untriaged or closed', () => {
  assert.deepEqual(nextStatuses('untriaged'), ['triaged']);
  assert.deepEqual(nextStatuses('remediating'), ['triaged', 'verifying']);
  assert.deepEqual(nextStatuses('closed'), []);
  for (const status of ['untriaged', 'triaged', 'fix_planned', 'remediating', 'verifying', 'closed'] as const) {
    assert.ok(!nextStatuses(status).some((target) => ['untriaged', 'closed'].includes(target as string)));
  }
  assert.equal(canChangeWork('security_analyst', 'user'), true);
  assert.equal(canChangeWork('administrator', 'user'), true);
  for (const role of ['viewer', 'developer', 'project_owner', null]) assert.equal(canChangeWork(role, 'user'), false);
  assert.equal(canChangeWork('administrator', 'service'), false);
});

test('work and timeline readers reject foreign, malformed or unknown values', () => {
  assert.deepEqual(readFindingWork(work(), FINDING)?.assignee, { userId: USER, displayName: 'Ada', member: true });
  assert.equal(readFindingWork(work({ assignee: null, dueOn: null }), FINDING)?.assignee, null);
  for (const bad of [
    work({ findingId: USER }), work({ status: 'resolved' }), work({ version: -1 }), work({ version: 1.5 }),
    work({ dueOn: '01-11-2026' }), work({ assignee: { userId: 'nope', displayName: null, member: true } }),
  ]) {
    assert.equal(readFindingWork(bad, FINDING), null);
  }
  const snapshot = { status: 'triaged', assigneeUserId: null, dueOn: null };
  const item = { sequence: 1, kind: 'status_changed', actorType: 'user', actorId: USER, previous: { ...snapshot, status: 'untriaged' }, current: snapshot, note: null, occurredAt: 'now' };
  const timeline = readWorkTimeline({ findingId: FINDING, items: [item], truncated: false }, FINDING);
  assert.equal(timeline?.items.length, 1);
  assert.equal(describeWorkEvent(timeline!.items[0], new Map()), 'Untriaged → Triaged');
  assert.equal(readWorkTimeline({ findingId: FINDING, items: [{ ...item, kind: 'deleted' }], truncated: false }, FINDING), null);
  assert.equal(readWorkTimeline({ findingId: FINDING, items: [{ ...item, actorType: 'agent' }], truncated: false }, FINDING), null);
  assert.equal(readWorkTimeline({ findingId: FINDING, items: [item], truncated: false }, FINDING, 2)?.items.length, 1);
  assert.equal(readWorkTimeline({ findingId: FINDING, items: [item], truncated: false }, FINDING, 1), null);
  assert.equal(readWorkTimeline({ findingId: FINDING, items: [item, item], truncated: false }, FINDING), null);
});

test('change bodies carry the expected version and omit an empty note', () => {
  assert.deepEqual(workChangeBody({ action: 'assign', assigneeUserId: null }, 4, '   '), {
    schemaVersion: 'finding-work-change-v1', expectedVersion: 4, action: 'assign', assigneeUserId: null,
  });
  assert.equal(workChangeBody({ action: 'plan', dueOn: '2026-11-01' }, 0, ' x '.repeat(400)).note?.toString().length, 500);
});

test('work change confirmation binds Finding, next version and each submitted action', () => {
  const status = { action: 'set_status', status: 'fix_planned' } as const;
  const plan = { action: 'plan', dueOn: '2026-12-01' } as const;
  const assignment = { action: 'assign', assigneeUserId: null } as const;
  for (const [change, data] of [
    [status, work({ status: 'fix_planned', version: 4 })],
    [plan, work({ dueOn: '2026-12-01', version: 4 })],
    [assignment, work({ assignee: null, version: 4 })],
  ] as const) {
    assert.ok(readWorkChangeConfirmation(data, FINDING, 3, change));
    assert.equal(readWorkChangeConfirmation(data, USER, 3, change), null);
    assert.equal(readWorkChangeConfirmation(data, FINDING, 2, change), null);
    assert.equal(readWorkChangeConfirmation(work({ version: 4 }), FINDING, 3, change), null);
  }
  assert.ok(readWorkChangeConfirmation(work({ dueOn: null, version: 4 }), FINDING, 3, { action: 'plan', dueOn: null }));
});

test('assignment choices bind the Finding, tenant, query and cursor', () => {
  const page = { organisationId: USER, findingId: FINDING, search: 'Ada', after: null, items: [{ userId: USER, displayName: 'Ada' }], nextAfter: null };
  assert.deepEqual(readWorkAssignees(page, USER, FINDING, 'Ada', null)?.items, page.items);
  assert.equal(readWorkAssignees(page, FINDING, FINDING, 'Ada', null), null);
  assert.equal(readWorkAssignees(page, USER, FINDING, 'Bob', null), null);
  assert.equal(readWorkAssignees({ ...page, after: USER }, USER, FINDING, 'Ada', USER), null);
  assert.equal(readWorkAssignees({ ...page, nextAfter: USER }, USER, FINDING, 'Ada', null), null);
});

test('proxy reads work, timeline and assignment choices on their exact routes', async () => {
  let calls = 0;
  const queries: string[] = [];
  const fetcher = (async (input, init) => {
    calls += 1;
    assert.equal(init?.method, 'GET');
    const target = new URL(String(input));
    queries.push(target.search);
    assert.match(target.pathname, /^\/api\/v1\/findings\/[^/]+\/work(\/(timeline|assignees))?$/);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: false };
  for (const path of [['findings', FINDING, 'work'], ['findings', FINDING, 'work', 'timeline'], ['findings', FINDING, 'work', 'assignees']]) {
    assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`), path, config, fetcher)).status, 200);
  }
  for (const path of [['findings', FINDING, 'work', 'events'], ['findings', 'x', 'work'], ['findings', FINDING, 'timeline']]) {
    assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`), path, config, fetcher)).status, 400);
  }
  const timeline = ['findings', FINDING, 'work', 'timeline'];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${timeline.join('/')}?before=42`), timeline, config, fetcher)).status, 200);
  assert.equal(calls, 4);
  assert.deepEqual(queries, ['', '', '', '?before=42']);
});

test('the only POST is one exact work route, same-origin, JSON and bounded', async () => {
  const seen: { url?: string; init?: RequestInit } = {};
  const fetcher = (async (input, init) => {
    seen.url = String(input);
    seen.init = init;
    return Response.json(work({ version: 1 }));
  }) as typeof fetch;
  const path = ['findings', FINDING, 'work'];
  const ok = await proxyChange(post(path.join('/')), path, devConfig, fetcher);
  assert.equal(ok.status, 200);
  assert.equal(seen.url, `${API}/api/v1/findings/${FINDING}/work`);
  assert.equal(seen.init?.method, 'POST');
  assert.equal(seen.init?.redirect, 'error');
  const sent = new Headers(seen.init?.headers);
  assert.equal(sent.get('x-repocheck-user'), 'local-admin');
  assert.equal(sent.get('content-type'), 'application/json');
  assert.equal(new TextDecoder().decode(seen.init?.body as Uint8Array), BODY);

  seen.url = undefined;
  const rejected: Array<[Request, string[], number]> = [
    [post(path.join('/'), { method: 'PUT' }), path, 405],
    [post('findings/' + FINDING + '/work?force=1'), path, 400],
    [post('findings/' + FINDING + '/risk'), ['findings', FINDING, 'risk'], 400],
    [post('findings/' + FINDING + '/work/timeline'), ['findings', FINDING, 'work', 'timeline'], 400],
    [post('findings/' + FINDING + '/work/assignees'), ['findings', FINDING, 'work', 'assignees'], 400],
    [post('admin/service-identities'), ['admin', 'service-identities'], 400],
    [post('exceptions/' + FINDING + '/approve'), ['exceptions', FINDING, 'approve'], 400],
    [post('findings/' + FINDING + '/exceptions/x'), ['findings', FINDING, 'exceptions', 'x'], 400],
    [post(path.join('/'), { headers: { origin: 'https://evil.example' } }), path, 403],
    [post(path.join('/'), { headers: { origin: '' } }), path, 403],
    [post(path.join('/'), { headers: { 'content-type': 'text/plain' } }), path, 400],
    [post(path.join('/'), { body: 'x'.repeat(8193) }), path, 400],
    [post(path.join('/'), { body: '' }), path, 400],
  ];
  for (const [incoming, segments, status] of rejected) {
    assert.equal((await proxyChange(incoming, segments, devConfig, fetcher)).status, status, incoming.url);
  }
  assert.equal(seen.url, undefined);
  // Development subjects still need the explicit development gate.
  const gated = await proxyChange(post(path.join('/')), path, { ...devConfig, allowDevelopment: false }, fetcher);
  assert.equal(gated.status, 401);
});

test('OIDC work changes need a CSRF token and forward it with the browser origin and session cookie', async () => {
  const seen: { headers?: Headers } = {};
  const fetcher = (async (_input, init) => {
    seen.headers = new Headers(init?.headers);
    return Response.json(work());
  }) as typeof fetch;
  const path = ['findings', FINDING, 'work'];
  const config = { apiBaseUrl: API, allowDevelopment: false, authMode: 'oidc' as const };
  const cookie = `__Host-repocheck_session=${'a'.repeat(43)}`;
  const missing = await proxyChange(post(path.join('/'), { headers: { cookie } }), path, config, fetcher);
  assert.equal(missing.status, 403);
  const malformed = await proxyChange(post(path.join('/'), { headers: { cookie, 'x-csrf-token': 'nope' } }), path, config, fetcher);
  assert.equal(malformed.status, 403);
  assert.equal(seen.headers, undefined);
  const ok = await proxyChange(post(path.join('/'), { headers: { cookie, 'x-csrf-token': CSRF } }), path, config, fetcher);
  assert.equal(ok.status, 200);
  const forwarded = seen.headers as Headers | undefined;
  assert.equal(forwarded?.get('x-csrf-token'), CSRF);
  assert.equal(forwarded?.get('origin'), ORIGIN);
  assert.equal(forwarded?.get('cookie'), cookie);
  assert.equal(forwarded?.get('x-repocheck-user'), null);
});

test('only allowlisted work error codes cross the proxy, with local messages', async () => {
  const path = ['findings', FINDING, 'work'];
  const reply = (status: number, code: string, message = 'upstream text with secret') =>
    (async () => Response.json({ error: { code, message } }, { status })) as typeof fetch;
  const conflict = await proxyChange(post(path.join('/')), path, devConfig, reply(409, 'WORK_VERSION_CONFLICT'));
  assert.equal(conflict.status, 409);
  const body = await conflict.json() as { error: { code: string; message: string } };
  assert.equal(body.error.code, 'WORK_VERSION_CONFLICT');
  assert.ok(!body.error.message.includes('secret'));
  const unknown = await proxyChange(post(path.join('/')), path, devConfig, reply(409, 'SOMETHING_ELSE'));
  assert.equal(((await unknown.json()) as { error: { code: string } }).error.code, 'RESOURCE_CONFLICT');
  const inherited = await proxyChange(post(path.join('/')), path, devConfig, reply(400, 'toString'));
  assert.equal(((await inherited.json()) as { error: { code: string } }).error.code, 'INVALID_REQUEST');
});
