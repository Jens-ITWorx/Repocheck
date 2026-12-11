import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectorPagePath, collectorSetupCommands, enrollmentBody, readCollector, readCollectorEnrollmentSelection, readCollectorHostFilter, readCollectorPage, readCollectors, readEnrollment, readEnrollmentHeartbeat, readEnrollmentStatus } from '../lib/runtime.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-11-07T18:00:00.000000Z';
const item = () => ({ schemaVersion: 'collector-v1', collectorId: ID, displayName: 'Production host', hostIdentity: 'host-01', collectorVersion: '0.1.0-dev',
  protocolVersion: 1, capabilities: ['heartbeat'], status: 'healthy', lastSeenAt: TIME, lastSequence: 1, createdAt: TIME, revokedAt: null, assessedAt: TIME,
  heartbeatIntervalSeconds: 60, staleAfterSeconds: 180, offlineAfterSeconds: 900 });

test('Collector metadata rejects fabricated capabilities, status types and incompatible healthy states', () => {
  assert.equal(readCollector(item())?.status, 'healthy');
  for (const change of [{ status: ['healthy'] }, { status: {} }, { capabilities: ['inventory'] }, { protocolVersion: 2 },
    { protocolVersion: 0 }, { lastSeenAt: null }, { revokedAt: TIME }, { hostIdentity: '-host' }, { lastSequence: -1 }, { assessedAt: 'today' }, { staleAfterSeconds: 900 }]) {
    assert.equal(readCollector({ ...item(), ...change }), null, JSON.stringify(change));
  }
  assert.equal(readCollector({ ...item(), protocolVersion: 2, status: 'incompatible' })?.status, 'incompatible');
  const list = { schemaVersion: 'collector-list-v1', assessedAt: TIME, items: [item()], nextOffset: null };
  assert.equal(readCollectors(list)?.items.length, 1);
  assert.equal(readCollectors(list, 'host-01')?.items.length, 1);
  assert.equal(readCollectors(list, 'host-02'), null);
  assert.equal(readCollectors({ ...list, items: [item(), item()] }), null);
  assert.equal(readCollectors({ ...list, assessedAt: '2026-11-07T18:01:00Z' }), null);
});

test('Collector host filters preserve exact valid identifiers and reject malformed or repeated values', () => {
  assert.deepEqual(readCollectorHostFilter('offset=25'), { host: null, invalid: false });
  assert.deepEqual(readCollectorHostFilter('hostIdentity=Host%3A01'), { host: 'Host:01', invalid: false });
  for (const search of ['hostIdentity=', 'hostIdentity=host%0A', 'hostIdentity=one&hostIdentity=two']) {
    assert.deepEqual(readCollectorHostFilter(search), { host: null, invalid: true });
  }
});

test('Collector picker pages retain bounds and require the next exact offset', () => {
  const items = Array.from({ length: 25 }, (_, index) => ({
    ...item(), collectorId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  }));
  const raw = { schemaVersion: 'collector-list-v1', assessedAt: TIME, items, nextOffset: 125 };
  assert.equal(collectorPagePath(100), '/api/v1/collectors?limit=25&offset=100');
  assert.equal(collectorPagePath(0, 'Host:01'), '/api/v1/collectors?limit=25&offset=0&hostIdentity=Host%3A01');
  assert.equal(readCollectorPage(raw, 100)?.nextOffset, 125);
  assert.equal(readCollectorPage(raw, 125), null);
  assert.equal(readCollectorPage({ ...raw, items: [items[0]] }, 100), null);
  assert.equal(readCollectorPage({ ...raw, items: [items[0]], nextOffset: null }, 100)?.items.length, 1);
});

test('Enrollment response is bound to the reviewed host and uses only enrollment tokens', () => {
  const body = enrollmentBody('Production host', 'host-01');
  assert.equal(body.schemaVersion, 'collector-enrollment-request-v1');
  assert.throws(() => enrollmentBody('Production host', '../host'));
  assert.throws(() => enrollmentBody('Production host', '-host'));
  assert.throws(() => enrollmentBody('Production host', 'host-01\n'));
  const response = { schemaVersion: 'collector-enrollment-v1', enrollmentId: ID, displayName: body.displayName, hostIdentity: body.hostIdentity, enrollmentToken: `vwce_${'a'.repeat(43)}`, expiresAt: TIME };
  assert.ok(readEnrollment(response, body.displayName, body.hostIdentity));
  assert.equal(readEnrollment(response, body.displayName, 'another-host'), null);
  assert.equal(readEnrollment({ ...response, enrollmentToken: `vwcc_${'a'.repeat(43)}` }, body.displayName, body.hostIdentity), null);
  assert.equal(readEnrollment({ ...response, enrollmentToken: `${response.enrollmentToken}\n` }, body.displayName, body.hostIdentity), null);
  const receipt = { enrollmentId: ID, hostIdentity: body.hostIdentity, expiresAt: TIME };
  const state = { schemaVersion: 'collector-enrollment-status-v1', ...receipt, state: 'exchanged' };
  assert.deepEqual(readEnrollmentStatus(state, ID, receipt), { ...receipt, state: 'exchanged' });
  assert.deepEqual(readEnrollmentStatus(state, ID), { ...receipt, state: 'exchanged' });
  assert.equal(readEnrollmentStatus({ ...state, enrollmentToken: 'unexpected' }, ID), null);
  assert.equal(readEnrollmentStatus({ ...state, enrollmentId: 'another-id' }, ID), null);
  assert.equal(readEnrollmentStatus({ ...state, hostIdentity: 'another-host' }, ID, receipt), null);
  assert.equal(readEnrollmentStatus({ ...state, state: 'healthy' }, ID), null);
  assert.equal(readEnrollmentStatus({ ...state, expiresAt: 'invalid' }, ID), null);
});

test('Saved enrollment links accept one canonical record ID', () => {
  assert.equal(readCollectorEnrollmentSelection('hostIdentity=other'), undefined);
  assert.equal(readCollectorEnrollmentSelection(`enrollmentId=${ID}`), ID);
  for (const query of ['enrollmentId=', 'enrollmentId=wrong', `enrollmentId=${ID}%0A`, `enrollmentId=${ID}&enrollmentId=${ID}`]) {
    assert.equal(readCollectorEnrollmentSelection(query), null);
  }
});

test('setup commands use one reviewed origin and the selected profile without putting a token in a command', () => {
  const cli = 'python -m repocheck_collector.main';
  assert.deepEqual(collectorSetupCommands(' https://COLLECTOR.example:443/ ', false), {
    version: `${cli} --version`,
    localStatus: `${cli} status --expected-server "https://collector.example"`,
    probe: `${cli} probe --server "https://collector.example"`,
    socketProbe: null,
    enroll: `${cli} enroll --server "https://collector.example" --token-stdin`,
    heartbeat: `${cli} run --once --expected-server "https://collector.example"`,
    inventoryCheck: null,
    start: `${cli} run --expected-server "https://collector.example"`,
  });
  const withInventory = collectorSetupCommands('https://[2001:db8::1]:8443/', true);
  assert.deepEqual(withInventory, {
    version: `${cli} --version`,
    localStatus: `${cli} status --expected-server "https://[2001:db8::1]:8443"`,
    probe: `${cli} probe --server "https://[2001:db8::1]:8443" --inventory`,
    socketProbe: `${cli} probe-inventory-socket --docker-socket /operator/provisioned/socket`,
    enroll: `${cli} enroll --server "https://[2001:db8::1]:8443" --token-stdin --inventory`,
    heartbeat: `${cli} run --once --expected-server "https://[2001:db8::1]:8443"`,
    inventoryCheck: `${cli} run --once --expected-server "https://[2001:db8::1]:8443" --docker-socket /operator/provisioned/socket`,
    start: `${cli} run --expected-server "https://[2001:db8::1]:8443" --docker-socket /operator/provisioned/socket`,
  });
  for (const origin of ['', 'http://collector.example', 'https://user@collector.example', 'https://collector.example:0',
    'https://collector.example:99999', 'https://collector.example/path', 'https://collector.example?',
    'https://collector.example/#fragment', 'https://collector.example" && other', 'https://collector.example/%2f']) {
    assert.equal(collectorSetupCommands(origin, false), null, origin);
  }
});

test('Enrollment heartbeat matches the exact receipt and hides replaced registration metadata', () => {
  const receipt = { enrollmentId: ID, hostIdentity: 'host-01', expiresAt: TIME };
  const body = { schemaVersion: 'collector-enrollment-heartbeat-v1', enrollmentId: ID, hostIdentity: receipt.hostIdentity, state: 'current', collector: item() };
  assert.equal(readEnrollmentHeartbeat(body, receipt)?.collector?.lastSequence, 1);
  assert.equal(readEnrollmentHeartbeat({ ...body, collector: { ...item(), hostIdentity: 'host-02' } }, receipt), null);
  assert.equal(readEnrollmentHeartbeat({ ...body, enrollmentId: ID.slice(0, -1) + 'c' }, receipt), null);
  assert.equal(readEnrollmentHeartbeat({ ...body, state: 'superseded' }, receipt), null);
  assert.deepEqual(readEnrollmentHeartbeat({ ...body, state: 'superseded', collector: null }, receipt), { state: 'superseded', collector: null });
});

test('Browser proxy exposes human Collector operations and denies machine writes', async () => {
  const config = { apiBaseUrl: 'https://api.example', allowDevelopment: true };
  const origin = 'https://web.example';
  const request = (path: string, method = 'GET') => new Request(`${origin}/api/browse/${path}`, {
    method, headers: { origin, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' }, ...(method === 'POST' ? { body: '{}' } : {}),
  });
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  for (const path of ['collectors', `collectors/${ID}`, `collectors/enrollments/${ID}`]) assert.equal((await proxyGet(request(path), path.split('/'), config, fetcher)).status, 200);
  for (const path of ['collectors/enrollments', `collectors/${ID}/revoke`]) assert.equal((await proxyChange(request(path, 'POST'), path.split('/'), config, fetcher)).status, 200);
  const status = `collectors/enrollments/${ID}`;
  const heartbeat = `${status}/heartbeat`;
  assert.equal((await proxyGet(request(heartbeat), heartbeat.split('/'), config, fetcher)).status, 200);
  assert.equal((await proxyChange(request(heartbeat, 'POST'), heartbeat.split('/'), config, fetcher)).status, 400);
  const enrollmentInventory = `${status}/inventory`;
  assert.equal((await proxyGet(request(enrollmentInventory), enrollmentInventory.split('/'), config, fetcher)).status, 200);
  assert.equal((await proxyChange(request(enrollmentInventory, 'POST'), enrollmentInventory.split('/'), config, fetcher)).status, 400);
  assert.equal((await proxyChange(request(status, 'POST'), status.split('/'), config, fetcher)).status, 400);
  const cancel = `${status}/cancel`;
  assert.equal((await proxyChange(request(cancel, 'POST'), cancel.split('/'), config, fetcher)).status, 200);
  assert.equal((await proxyGet(request(cancel), cancel.split('/'), config, fetcher)).status, 400);
  const malformedStatus = 'collectors/enrollments/not-an-id';
  assert.equal((await proxyGet(request(malformedStatus), malformedStatus.split('/'), config, fetcher)).status, 400);
  for (const path of ['collectors/enroll', `collectors/${ID}/heartbeat`]) {
    assert.equal((await proxyChange(request(path, 'POST'), path.split('/'), config, fetcher)).status, 400);
    assert.equal((await proxyGet(request(path), path.split('/'), config, fetcher)).status, 400);
  }
  const inventory = `collectors/${ID}/inventory`;
  assert.equal((await proxyGet(request(inventory), inventory.split('/'), config, fetcher)).status, 200);
  assert.equal((await proxyChange(request(inventory, 'POST'), inventory.split('/'), config, fetcher)).status, 400);
  const scanJob = `collectors/${ID}/scans/${ID}`;
  assert.equal((await proxyGet(request(scanJob), scanJob.split('/'), config, fetcher)).status, 200);
  assert.equal((await proxyChange(request(scanJob, 'POST'), scanJob.split('/'), config, fetcher)).status, 400);
  assert.equal((await proxyGet(request(`${scanJob}/cancel`), [...scanJob.split('/'), 'cancel'], config, fetcher)).status, 400);
  assert.equal(calls, 10);
});
