import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bridgeAgentMcp, readAgentMcpBridgeConfig } from '../lib/agent-mcp-bridge.ts';

const PUBLIC = 'https://vulnweave.example';
const API = 'http://api.internal:8000';
const TOKEN = `vw_${'a'.repeat(43)}`;
const AUTH = `Bearer ${TOKEN}`;
const CONFIG = { enabled: true, apiBaseUrl: API, publicOrigin: PUBLIC };
const RPC = { jsonrpc: '2.0', id: 1, result: { tools: [] } };

function request(body = '{}', extra: Record<string, string> = {}, options: RequestInit = {}): Request {
  return new Request(`${PUBLIC}/api/agents/mcp`, {
    method: 'POST', body, ...options,
    headers: { authorization: AUTH, 'content-type': 'application/json', ...extra },
  });
}

function fetcher(reply: () => Response): typeof fetch {
  return (async () => reply()) as typeof fetch;
}

test('bridge is separately opt-in; it never enables cookie, development or query credentials', async () => {
  let calls = 0;
  const upstream = fetcher(() => { calls++; return Response.json(RPC); });
  assert.equal(readAgentMcpBridgeConfig({}).enabled, false);
  assert.equal((await bridgeAgentMcp(request(), { ...CONFIG, enabled: false }, upstream)).status, 503);
  for (const key of ['cookie', 'x-repocheck-user', 'x-csrf-token', 'mcp-session-id', 'last-event-id']) {
    assert.equal((await bridgeAgentMcp(request('{}', { [key]: TOKEN }), CONFIG, upstream)).status, 400);
  }
  const query = new Request(`${PUBLIC}/api/agents/mcp?access_token=${TOKEN}`, { method: 'POST', headers: { authorization: AUTH, 'content-type': 'application/json' }, body: '{}' });
  assert.equal((await bridgeAgentMcp(query, CONFIG, upstream)).status, 400);
  for (const value of ['', 'Basic private', `Bearer ${TOKEN}, Bearer another`]) {
    const denied = await bridgeAgentMcp(request('{}', { authorization: value }), CONFIG, upstream);
    assert.equal(denied.status, 401);
    assert.equal(denied.headers.get('www-authenticate'), 'Bearer realm="vulnweave"');
  }
  for (const config of [{ ...CONFIG, publicOrigin: 'http://web.local' }, { ...CONFIG, apiBaseUrl: 'http://user:password@api.internal' }]) {
    assert.equal((await bridgeAgentMcp(request(), config, upstream)).status, 503);
  }
  assert.equal(calls, 0);
  assert.equal((await bridgeAgentMcp(request('{}', { accept: 'text/event-stream' }), CONFIG, upstream)).status, 406);
  assert.equal(calls, 0);
});

test('fixed machine route forwards only bearer/protocol/origin and never exposes cookies or redirects', async () => {
  let seen = 0;
  const upstream = (async (input, init) => {
    seen++;
    assert.equal(String(input), `${API}/api/v1/agents/mcp`);
    assert.equal(init?.redirect, 'manual');
    assert.equal(init?.credentials, 'omit');
    assert.equal(init?.cache, 'no-store');
    assert.deepEqual([...new Headers(init?.headers).keys()].sort(), ['accept', 'authorization', 'content-type', 'mcp-protocol-version', 'origin']);
    assert.equal(new Headers(init?.headers).get('authorization'), AUTH);
    assert.equal(new Headers(init?.headers).get('origin'), PUBLIC);
    return Response.json(RPC, { headers: { 'set-cookie': 'private-cookie', location: 'https://private.example', 'mcp-session-id': 'unexpected-session' } });
  }) as typeof fetch;
  const response = await bridgeAgentMcp(request('{}', { origin: PUBLIC, 'mcp-protocol-version': '2025-06-18', 'x-private-header': 'do-not-forward' }), CONFIG, upstream);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), RPC);
  for (const header of ['set-cookie', 'location', 'mcp-session-id', 'access-control-allow-origin']) assert.equal(response.headers.get(header), null);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(seen, 1);
  assert.equal((await bridgeAgentMcp(request('{}', { origin: 'https://attacker.example' }), CONFIG, upstream)).status, 403);
  assert.equal(seen, 1);
});

test('request and complete response enforce exactly 64 KiB by bytes without truncation', async () => {
  const shell = JSON.stringify({ jsonrpc: '2.0', id: 1, result: '' });
  const exact = JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'x'.repeat(65536 - new TextEncoder().encode(shell).length) });
  let calls = 0;
  const upstream = (async (_input, init) => {
    calls++;
    assert.equal((init?.body as Uint8Array).byteLength, 65536);
    return new Response(exact, { headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const accepted = await bridgeAgentMcp(request(exact), CONFIG, upstream);
  assert.equal(accepted.status, 200);
  assert.equal(new TextEncoder().encode(await accepted.text()).byteLength, 65536);
  assert.equal((await bridgeAgentMcp(request(`${exact} `), CONFIG, upstream)).status, 413);
  assert.equal((await bridgeAgentMcp(request('é'.repeat(32769)), CONFIG, upstream)).status, 413);
  assert.equal(calls, 1);
  let cancelled = false;
  const tooLarge = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new Uint8Array(65536)); controller.enqueue(new Uint8Array(1)); },
    cancel() { cancelled = true; },
  });
  const rejected = await bridgeAgentMcp(request(), CONFIG, fetcher(() => new Response(tooLarge, { headers: { 'content-type': 'application/json' } })));
  assert.equal(rejected.status, 502);
  assert.ok((await rejected.text()).includes('RESPONSE_TOO_LARGE'));
  assert.equal(cancelled, true);
});

test('only JSON RPC replies or empty notifications pass; diagnostic text and credential reflections fail closed', async () => {
  const notification = await bridgeAgentMcp(request(), CONFIG, fetcher(() => new Response(null, { status: 202 })));
  assert.equal(notification.status, 202);
  assert.equal(await notification.text(), '');
  for (const response of [
    new Response('private HTML stack', { status: 500 }),
    Response.json({ error: { message: 'private database password' } }, { status: 503 }),
    Response.json({ ...RPC, result: { text: TOKEN } }),
    new Response(JSON.stringify({ ...RPC, result: TOKEN }).replace('vw_', '\\u0076w_'), { headers: { 'content-type': 'application/json' } }),
    new Response('{}', { status: 202, headers: { 'content-type': 'application/json' } }),
    new Response('{bad-json', { headers: { 'content-type': 'application/json' } }),
    new Response('data: private stream', { headers: { 'content-type': 'text/event-stream' } }),
  ]) {
    const rejected = await bridgeAgentMcp(request(), CONFIG, fetcher(() => response));
    assert.ok(rejected.status >= 400);
    const text = await rejected.text();
    for (const forbidden of [TOKEN, 'private', 'database password', 'bad-json']) assert.equal(text.includes(forbidden), false);
  }
  const parseError = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  assert.deepEqual(await (await bridgeAgentMcp(request(), CONFIG, fetcher(() => Response.json(parseError, { status: 400 })))).json(), parseError);
  const unauthorized = await bridgeAgentMcp(request(), CONFIG, fetcher(() => Response.json({ error: { code: 'AGENT_ACCESS_DENIED', message: 'private' } }, { status: 401 })));
  assert.equal(unauthorized.status, 401);
  assert.equal(unauthorized.headers.get('www-authenticate'), 'Bearer realm="vulnweave"');
});

test('redirects, transport exceptions and unsupported methods never become a second API surface', async () => {
  const redirect = await bridgeAgentMcp(request(), CONFIG, fetcher(() => Response.redirect('https://attacker.example', 307)));
  assert.equal(redirect.status, 502);
  const error = await bridgeAgentMcp(request(), CONFIG, (async () => { throw new Error(`private ${AUTH}`); }) as typeof fetch);
  assert.equal(error.status, 502);
  assert.equal((await error.text()).includes(TOKEN), false);
  let calls = 0;
  for (const method of ['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']) {
    const response = await bridgeAgentMcp(new Request(`${PUBLIC}/api/agents/mcp`, { method }), CONFIG, fetcher(() => { calls++; return Response.json(RPC); }));
    assert.equal(response.status, 405);
    assert.equal(response.headers.get('allow'), 'POST');
  }
  assert.equal(calls, 0);
});

test('upstream RPC error codes survive while diagnostic messages and data stay private', async () => {
  for (const [status, id, code, message] of [
    [400, null, -32700, 'Parse error'],
    [200, 'request-1', -32602, 'Invalid parameters'],
  ] as const) {
    const upstream = { jsonrpc: '2.0', id, error: { code, message: 'private detail', data: { hint: 'private' } } };
    const response = await bridgeAgentMcp(request(), CONFIG, fetcher(() => Response.json(upstream, { status })));
    assert.equal(response.status, status);
    assert.deepEqual(await response.json(), { jsonrpc: '2.0', id, error: { code, message } });
    assert.equal(response.headers.get('cache-control'), 'no-store');
  }
  for (const payload of [
    { jsonrpc: '2.0', id: null, error: { code: -32602, message: 'private' } },
    { jsonrpc: '2.0', id: 1, error: { code: 123, message: 'private' } },
    { ...RPC, error: { code: -32600, message: 'private' } },
  ]) {
    const response = await bridgeAgentMcp(request(), CONFIG, fetcher(() => Response.json(payload)));
    assert.equal(response.status, 502);
    assert.equal((await response.text()).includes('private'), false);
  }
});

test('client cancellation reaches an in-flight upstream operation without retry', async () => {
  const controller = new AbortController();
  let calls = 0;
  let observedSignal: AbortSignal | undefined;
  const pending = bridgeAgentMcp(request('{}', {}, { signal: controller.signal }), CONFIG, (async (_input, init) => {
    calls++;
    observedSignal = init?.signal ?? undefined;
    controller.abort();
    return await new Promise<Response>(() => {});
  }) as typeof fetch);
  const cancelled = await pending;
  assert.equal(cancelled.status, 499);
  assert.equal(observedSignal?.aborted, true);
  assert.equal(calls, 1);
});

test('deadline aborts a blocked response body and drops all partial bytes', async (context) => {
  let fireDeadline: (() => void) | undefined;
  context.mock.method(globalThis, 'setTimeout', (callback: () => void) => {
    fireDeadline = callback;
    return { ref() {}, unref() {} } as unknown as ReturnType<typeof setTimeout>;
  });
  let cancelled = false;
  const pending = bridgeAgentMcp(request(), CONFIG, (async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode('{"private":')); },
      pull() { fireDeadline?.(); },
      cancel() { cancelled = true; },
    });
    return new Response(body, { headers: { 'content-type': 'application/json' } });
  }) as typeof fetch);
  const response = await pending;
  assert.equal(response.status, 504);
  assert.equal((await response.text()).includes('private'), false);
  assert.equal(cancelled, true);
});
