import assert from 'node:assert/strict';
import { test } from 'node:test';
import { NextRequest } from 'next/server.js';
import { fetchApi, postApi } from '../lib/api.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

test('only the two inventory creation POSTs reach the V2 upstream', async () => {
  const calls: string[] = [];
  const fetcher = (async (url: URL | RequestInfo, options?: RequestInit) => {
    calls.push(`${options?.method} ${url}`);
    return Response.json({ accepted: true });
  }) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };
  for (const resource of ['projects', 'repositories']) {
    const path = ['v2', resource];
    const request = new NextRequest(`http://web.local/api/browse/v2/${resource}`, { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
    assert.equal((await proxyChange(request, path, config, fetcher)).status, 200);
    assert.equal((await proxyGet(new NextRequest(request.url), path, config, fetcher)).status, 400);
  }
  for (const path of [['v2', 'scans'], ['v2', 'repositories', 'verifiers'], ['v2', 'projects', 'extra']]) {
    const request = new NextRequest(`http://web.local/api/browse/${path.join('/')}`, { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
    assert.equal((await proxyChange(request, path, config, fetcher)).status, 400);
  }
  assert.deepEqual(calls, ['POST http://api.internal:8000/api/v2/projects', 'POST http://api.internal:8000/api/v2/repositories']);
});

test('client V2 forwarding is exact and never opens GET or alternate paths', async () => {
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = (async (url: RequestInfo | URL) => { calls.push(String(url)); return Response.json({ accepted: true }); }) as typeof fetch;
  try {
    const credentials = { kind: 'token', token: 'test-inventory-token' } as const;
    for (const path of ['/api/v2/projects', '/api/v2/repositories']) {
      assert.deepEqual(await postApi(path, {}, credentials, null), { accepted: true });
      await assert.rejects(fetchApi(path, credentials), { code: 'INVALID_API_PATH' });
    }
    for (const path of ['/api/v2/projects/', '/api/v2/projects?raw=true', '/api/v2/projects\n', '/api/v2/scan-runs', '/api/v2/repositories/extra']) await assert.rejects(postApi(path, {}, credentials, null), { code: 'INVALID_API_PATH' });
    assert.deepEqual(calls, ['http://localhost/api/browse/v2/projects', 'http://localhost/api/browse/v2/repositories']);
  } finally { globalThis.fetch = original; }
});
