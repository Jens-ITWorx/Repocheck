import assert from 'node:assert/strict';
import test from 'node:test';
import { bridgeCollectorContact } from '../lib/collector-bridge.ts';

const base = 'https://collector.example';
const api = 'http://api:8000';
const enroll = '/api/v1/collectors/enroll';
const heartbeat = '/api/v1/collectors/00000000-0000-4000-8000-000000000001/heartbeat';
const inventory = heartbeat.replace('/heartbeat', '/inventory');
const config = { REPOCHECK_WEB_COLLECTOR_CONTACT: 'true', REPOCHECK_API_BASE_URL: api };
const credential = 'vwcc_' + 'A'.repeat(43);
const inventoryCredential = 'vwci_' + 'B'.repeat(43);

function contact(path: string, schemaVersion: string, headers?: HeadersInit): Request {
  const requestHeaders = new Headers(headers);
  requestHeaders.set('content-type', 'application/json');
  return new Request(base + path, { method: 'POST', headers: requestHeaders, body: JSON.stringify({ schemaVersion }) });
}

test('Collector bridge relays enrollment and bearer heartbeat to fixed API paths', async () => {
  for (const [path, input, output, status, authorization] of [
    [enroll, 'collector-enroll-v1', 'collector-enrolled-v1', 201, null],
    [heartbeat, 'collector-heartbeat-v1', 'collector-v1', 200, `Bearer ${credential}`],
  ] as const) {
    const request = contact(path, input, authorization ? { authorization } : undefined);
    const upstreamBody = { schemaVersion: output, ...(authorization ? {} : { credential }) };
    const response = await bridgeCollectorContact(request, config, async (url, options) => {
      assert.equal(String(url), api + path);
      const forwarded = new Headers(options?.headers);
      assert.equal(forwarded.get('authorization'), authorization);
      assert.equal(options?.redirect, 'manual');
      assert.deepEqual(JSON.parse(new TextDecoder().decode(options?.body as Uint8Array)), { schemaVersion: input });
      return Response.json(upstreamBody, { status, headers: { 'set-cookie': 'test=upstream' } });
    });
    assert.equal(response.status, status);
    assert.equal(response.headers.get('set-cookie'), null);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await response.json(), upstreamBody);
  }
});

test('Collector bridge refuses alternate paths, browser access and unsupported enrollment before forwarding', async () => {
  const noFetch: typeof fetch = async () => assert.fail('forbidden request reached upstream');
  const enrollment = () => contact(enroll, 'collector-enroll-v1');
  assert.equal((await bridgeCollectorContact(enrollment(), {}, noFetch)).status, 503);
  const inventoryDisabled = await bridgeCollectorContact(contact(enroll, 'collector-enroll-v2'), config, noFetch);
  assert.equal(inventoryDisabled.status, 503);
  assert.equal((await inventoryDisabled.json()).error.code, 'COLLECTOR_INVENTORY_BRIDGE_DISABLED');
  for (const [request, status] of [
    [contact(enroll + '?token=example', 'collector-enroll-v1'), 400],
    [contact(enroll, 'collector-enroll-v1', { cookie: 'session=fixture' }), 400],
    [contact(enroll, 'collector-enroll-v1', { origin: base }), 400],
    [contact(heartbeat, 'collector-heartbeat-v1'), 401],
    [contact('/api/v1/collectors/enrollments', 'collector-enroll-v1'), 404],
    [contact(inventory, 'collector-inventory-v1'), 404],
    [contact(enroll, 'collector-enroll-v1', { 'content-length': '8193' }), 413],
  ] as const) {
    assert.equal((await bridgeCollectorContact(request, config, noFetch)).status, status);
  }
});

test('inventory opt-in admits v2 enrollment and inventory-only credentials', async () => {
  const enabled = { ...config, REPOCHECK_WEB_COLLECTOR_INVENTORY: 'true' };
  const noFetch: typeof fetch = async () => assert.fail('forbidden request reached upstream');
  const enrollment = await bridgeCollectorContact(contact(enroll, 'collector-enroll-v2'), enabled, async (target) => {
    assert.equal(String(target), api + enroll);
    return Response.json({ schemaVersion: 'collector-enrolled-v2', credential: inventoryCredential }, { status: 201 });
  });
  assert.equal(enrollment.status, 201);

  const request = (token: string, headers?: Record<string, string>) => contact(inventory, 'collector-inventory-v1', {
    authorization: `Bearer ${token}`, ...headers,
  });
  assert.equal((await bridgeCollectorContact(request(credential), enabled, noFetch)).status, 401);
  assert.equal((await bridgeCollectorContact(request(inventoryCredential, { 'content-length': '1048577' }), enabled, noFetch)).status, 413);
  assert.equal((await bridgeCollectorContact(request(inventoryCredential), { REPOCHECK_WEB_COLLECTOR_INVENTORY: 'true' }, noFetch)).status, 503);
  const ack = { schemaVersion: 'collector-inventory-ack-v1' };
  const accepted = await bridgeCollectorContact(request(inventoryCredential), enabled, async (target, options) => {
    assert.equal(String(target), api + inventory);
    assert.equal(new Headers(options?.headers).get('authorization'), `Bearer ${inventoryCredential}`);
    return Response.json(ack);
  });
  assert.deepEqual(await accepted.json(), ack);

  for (const [status, code, expected] of [
    [400, 'COLLECTOR_INVENTORY_TIME_INVALID', 'COLLECTOR_INVENTORY_TIME_INVALID'],
    [409, 'COLLECTOR_INVENTORY_OUT_OF_ORDER', 'COLLECTOR_INVENTORY_OUT_OF_ORDER'],
    [409, 'COLLECTOR_INVENTORY_CONFLICT', 'COLLECTOR_INVENTORY_CONFLICT'],
    [409, 'SOME_INTERNAL_ERROR', 'COLLECTOR_CONTACT_CONFLICT'],
  ] as const) {
    const response = await bridgeCollectorContact(request(inventoryCredential), enabled, async () =>
      Response.json({ error: { code, details: { diagnostic: 'fixture data' } } }, { status }));
    assert.equal(response.status, status);
    const result = await response.json();
    assert.equal(result.error.code, expected);
    assert.deepEqual(result.error.details, {});
  }
});

test('Collector bridge replaces upstream errors, forbids redirects and rejects oversized success', async () => {
  for (const [upstream, status] of [
    [Response.json({ detail: 'private diagnostic' }, { status: 401 }), 401],
    [Response.redirect('https://separate.example', 307), 502],
    [Response.json({ schemaVersion: 'collector-enrolled-v1', value: 'a'.repeat(65536) }, { status: 201 }), 502],
  ] as const) {
    const response = await bridgeCollectorContact(contact(enroll, 'collector-enroll-v1'), config, async () => upstream);
    assert.equal(response.status, status);
    assert.equal(response.headers.has('location'), false);
    assert.doesNotMatch(await response.text(), /private diagnostic/);
  }
});
