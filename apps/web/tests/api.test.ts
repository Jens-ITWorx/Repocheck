import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { ApiError, fetchApi, fetchPassportExport, fetchPassportEvidenceExport, fetchNexusCaptureExport, fetchLabRunReceipt, postApi } from '../lib/api.ts';

const originalFetch = globalThis.fetch;
test('Passport evidence export admits only the exact metadata snapshot path', async () => {
  const uuid = 'a1234567-b123-4123-8123-a123456789ab';
  const path = `/api/v1/passports/${uuid}/evidence-snapshots/${uuid}/export`;
  const bytes = new TextEncoder().encode('{"schemaVersion":"fixture","text":"é"}');
  let calls = 0;
  globalThis.fetch = (async (_input, init) => { calls++; assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer test-snapshot-token'); return new Response(bytes, { headers: { 'content-type': 'application/json' } }); }) as typeof fetch;
  assert.deepEqual(await fetchPassportEvidenceExport(path, { kind: 'token', token: 'test-snapshot-token' }), bytes);
  for (const invalid of [path + '\n', path + '?raw=1', path.replace('/export', '/raw'), path.replace('/evidence-snapshots/', '/evidence/'), `/api/v1/passports/${uuid}/export`]) {
    await assert.rejects(fetchPassportEvidenceExport(invalid, { kind: 'token', token: 'test-snapshot-token' }), (error: unknown) => error instanceof ApiError && error.code === 'INVALID_API_PATH');
  }
  assert.equal(calls, 1);
});
after(() => {
  globalThis.fetch = originalFetch;
});

test('Lab receipt fetch accepts only the exact UUID route before issuing authenticated requests', async () => {
  const path = '/api/v1/lab/runs/a1234567-b123-4123-8123-a123456789ab/receipt';
  let calls = 0;
  const bytes = new TextEncoder().encode('{"receipt":"beïnvloed","n":1}\n');
  const seen: { url?: URL; init?: RequestInit } = {};
  globalThis.fetch = (async (input, init) => { calls++; seen.url = new URL(String(input)); seen.init = init; return new Response(bytes, { headers: { 'content-type': 'application/json' } }); }) as typeof fetch;
  for (const invalid of [
    '/api/v1/lab/runs/other/receipt', path + '?target=https://outside.invalid', path + '#fragment', path + '\n',
    path.replace('/receipt', '/candidate'), path.replace('/runs/', '/executor/'),
    '/api/v1/passports/a1234567-b123-4123-8123-a123456789ab/export',
    '/api/v1/nexus/captures/a1234567-b123-4123-8123-a123456789ab/export',
    'https://outside.invalid' + path,
  ]) await assert.rejects(fetchLabRunReceipt(invalid, { kind: 'token', token: 'lab-private-token' }), (error: unknown) => error instanceof ApiError && error.code === 'INVALID_API_PATH');
  assert.equal(calls, 0);
  assert.deepEqual(await fetchLabRunReceipt(path, { kind: 'token', token: 'lab-private-token' }), bytes);
  assert.equal(seen.url?.pathname, path.replace('/api/v1/', '/api/browse/'));
  assert.equal(seen.url?.search, '');
  assert.equal(seen.url?.href.includes('lab-private-token'), false);
  assert.equal(new Headers(seen.init?.headers).get('authorization'), 'Bearer lab-private-token');
  assert.equal(seen.init?.method, 'GET');
  assert.equal(seen.init?.credentials, 'omit');
  assert.equal(seen.init?.cache, 'no-store');
  assert.equal(seen.init?.redirect, 'error');
  assert.deepEqual(await fetchLabRunReceipt(path, { kind: 'session' }), bytes);
  assert.equal(seen.init?.credentials, 'same-origin');
  assert.equal(new Headers(seen.init?.headers).get('authorization'), null);
  assert.equal(new Headers(seen.init?.headers).get('x-repocheck-user'), null);
});

test('Lab receipt fetch enforces a 64 KiB byte budget even for streamed responses without Content-Length', async () => {
  const path = '/api/v1/lab/runs/a1234567-b123-4123-8123-a123456789ab/receipt';
  const bytes = new TextEncoder().encode('{"value":"' + 'x'.repeat(65536 - 12) + '"}');
  assert.equal(bytes.length, 65536);
  globalThis.fetch = (async () => new Response(bytes, { headers: { 'content-type': 'application/json' } })) as typeof fetch;
  assert.deepEqual(await fetchLabRunReceipt(path, { kind: 'session' }), bytes);
  let cancelled = false;
  globalThis.fetch = (async () => new Response(new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(bytes); controller.enqueue(new Uint8Array([32])); }, cancel() { cancelled = true; } }), { headers: { 'content-type': 'application/json' } })) as typeof fetch;
  await assert.rejects(fetchLabRunReceipt(path, { kind: 'session' }), (error: unknown) => error instanceof ApiError && error.code === 'RESPONSE_TOO_LARGE');
  assert.equal(cancelled, true);
});

test('Lab receipt fetch preserves safe authentication failures and propagates caller cancellation', async () => {
  const path = '/api/v1/lab/runs/a1234567-b123-4123-8123-a123456789ab/receipt';
  globalThis.fetch = (async () => Response.json({ error: { message: 'PRIVATE_WORKER_DIAGNOSTIC' } }, { status: 401 })) as typeof fetch;
  await assert.rejects(fetchLabRunReceipt(path, { kind: 'session' }), (error: unknown) => error instanceof ApiError && error.status === 401 && !error.message.includes('PRIVATE'));
  globalThis.fetch = (async () => new Response('not json', { headers: { 'content-type': 'text/html' } })) as typeof fetch;
  await assert.rejects(fetchLabRunReceipt(path, { kind: 'session' }), (error: unknown) => error instanceof ApiError && error.code === 'INVALID_RESPONSE');
  const controller = new AbortController();
  globalThis.fetch = (async (_input, init) => {
    const signal = init?.signal;
    assert.ok(signal);
    return new Promise<Response>((_resolve, reject) => {
      if (signal.aborted) reject(new DOMException('PRIVATE_ABORT_DETAIL', 'AbortError'));
      else signal.addEventListener('abort', () => reject(new DOMException('PRIVATE_ABORT_DETAIL', 'AbortError')), { once: true });
    });
  }) as typeof fetch;
  const pending = fetchLabRunReceipt(path, { kind: 'session' }, controller.signal);
  controller.abort();
  await assert.rejects(pending, (error: unknown) => error instanceof ApiError && error.code === 'REQUEST_ABORTED' && error.status === 0 && !error.message.includes('PRIVATE'));
});

test('Lab receipt caller cancellation also fences a response-body stream', async () => {
  const path = '/api/v1/lab/runs/a1234567-b123-4123-8123-a123456789ab/receipt';
  const controller = new AbortController();
  globalThis.fetch = (async (_input, init) => new Response(new ReadableStream<Uint8Array>({ start(source) { init?.signal?.addEventListener('abort', () => source.error(new DOMException('private stream detail', 'AbortError')), { once: true }); } }), { headers: { 'content-type': 'application/json' } })) as typeof fetch;
  const pending = fetchLabRunReceipt(path, { kind: 'session' }, controller.signal);
  await Promise.resolve();
  controller.abort();
  await assert.rejects(pending, (error: unknown) => error instanceof ApiError && error.code === 'REQUEST_ABORTED' && !error.message.includes('private'));
});

test('fetchApi maps API paths to same-origin proxy paths and sends token only as a header', async () => {
  const observed: { url?: URL; init?: RequestInit } = {};
  globalThis.fetch = (async (input, init) => {
    observed.url = new URL(String(input));
    observed.init = init;
    return Response.json({ items: [], nextCursor: null });
  }) as typeof fetch;

  const token = 'vw_private_token_123';
  const result = await fetchApi<{ items: unknown[]; nextCursor: string | null }>(
    '/api/v1/findings?state=active&state=resolved&limit=40',
    { kind: 'token', token },
  );

  assert.deepEqual(result, { items: [], nextCursor: null });
  assert.ok(observed.url);
  assert.equal(observed.url.origin, 'http://localhost');
  assert.equal(observed.url.pathname, '/api/browse/findings');
  assert.deepEqual(observed.url.searchParams.getAll('state'), ['active', 'resolved']);
  assert.equal(observed.url.searchParams.get('limit'), '40');
  assert.equal(observed.url.href.includes(token), false);
  const headers = new Headers(observed.init?.headers);
  assert.equal(headers.get('authorization'), `Bearer ${token}`);
  assert.equal(headers.get('cookie'), null);
  assert.equal(observed.init?.method, 'GET');
  assert.equal(observed.init?.cache, 'no-store');
  assert.equal(observed.init?.credentials, 'omit');
  assert.equal(observed.init?.redirect, 'error');
});

test('fetchApi supports the gated development credential header without putting it in the URL', async () => {
  let observedUrl = '';
  let observedHeaders = new Headers();
  globalThis.fetch = (async (input, init) => {
    observedUrl = String(input);
    observedHeaders = new Headers(init?.headers);
    return Response.json({ actor_type: 'user' });
  }) as typeof fetch;

  await fetchApi('/api/v1/me', { kind: 'development', subject: 'local-admin' });

  assert.equal(observedHeaders.get('x-repocheck-user'), 'local-admin');
  assert.equal(observedHeaders.get('authorization'), null);
  assert.equal(observedUrl.includes('local-admin'), false);
});

test('fetchApi uses the same-origin session without adding browser-visible credentials', async () => {
  let observedInit: RequestInit | undefined;
  globalThis.fetch = (async (_input, init) => {
    observedInit = init;
    return Response.json({ actor_type: 'user' });
  }) as typeof fetch;

  await fetchApi('/api/v1/me', { kind: 'session' });

  const headers = new Headers(observedInit?.headers);
  assert.equal(observedInit?.credentials, 'same-origin');
  assert.equal(headers.get('authorization'), null);
  assert.equal(headers.get('x-repocheck-user'), null);
  assert.equal(headers.get('cookie'), null);
});

test('fetchApi returns a fixed error message without exposing echoed credentials', async () => {
  const token = 'VW_SECRET_MUST_NOT_LEAK';
  globalThis.fetch = (async () =>
    Response.json(
      {
        error: {
          code: token,
          message: `Credential was ${token}`,
          requestId: 'a1234567-b123-4123-8123-a123456789ab',
          details: { token },
        },
      },
      {
        status: 403,
        headers: { 'x-request-id': 'a1234567-b123-4123-8123-a123456789ab' },
      },
    )) as typeof fetch;

  await assert.rejects(
    fetchApi('/api/v1/projects', { kind: 'token', token }),
    (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.status, 403);
      assert.equal(error.code, 'ACCESS_DENIED');
      assert.equal(error.requestId, 'a1234567-b123-4123-8123-a123456789ab');
      assert.equal(error.message.includes(token), false);
      return true;
    },
  );
});

test('fetchApi preserves confirmed retirement only for exact inventory snapshots', async (t) => {
  const id = 'a1234567-b123-4123-8123-a123456789ab';
  const path = `/api/v1/collectors/${id}/inventory/snapshots/${id}`;
  let code = 'COLLECTOR_INVENTORY_RETIRED';
  let status = 410;
  t.mock.method(globalThis, 'fetch', async () => Response.json(
    { error: { code, message: 'PRIVATE_UPSTREAM_MESSAGE' } }, { status },
  ));
  const read = (route: string) => fetchApi(route, { kind: 'session' });
  await assert.rejects(read(path), (error: unknown) =>
    error instanceof ApiError && error.status === 410 && error.code === code
      && !error.message.includes('PRIVATE_UPSTREAM_MESSAGE'));
  await assert.rejects(read(`/api/v1/collectors/${id}/inventory`), { code: 'RESOURCE_EXPIRED' });
  status = 503;
  await assert.rejects(read(path), { code: 'UPSTREAM_ERROR' });
  status = 410;
  code = 'OTHER_ERROR';
  await assert.rejects(read(path), { code: 'RESOURCE_EXPIRED' });
});

test('fetchApi drops a request id that exactly echoes the bearer token', async () => {
  const token = 'a1234567-b123-4123-8123-a123456789ab';
  globalThis.fetch = (async () =>
    Response.json(
      { error: { requestId: token } },
      { status: 401, headers: { 'x-request-id': token } },
    )) as typeof fetch;

  await assert.rejects(
    fetchApi('/api/v1/me', { kind: 'token', token }),
    (error: unknown) => error instanceof ApiError && error.requestId === null,
  );
});

test('fetchApi rejects invalid paths before issuing a request', async () => {
  let called = false;
  globalThis.fetch = (async () => {
    called = true;
    return Response.json({});
  }) as typeof fetch;

  await assert.rejects(
    fetchApi('https://attacker.invalid/api/v1/me', { kind: 'token', token: 'secret' }),
    (error: unknown) => error instanceof ApiError && error.code === 'INVALID_API_PATH',
  );
  assert.equal(called, false);
});

test('fetchApi converts malformed JSON into a recoverable API error', async () => {
  globalThis.fetch = (async () =>
    new Response('{', { headers: { 'content-type': 'application/json' } })) as typeof fetch;

  await assert.rejects(
    fetchApi('/api/v1/me', { kind: 'token', token: 'secret' }),
    (error: unknown) =>
      error instanceof ApiError && error.code === 'INVALID_RESPONSE' && error.status === 200,
  );
});

test('fetchApi translates caller cancellation into a stable API error', async () => {
  const controller = new AbortController();
  controller.abort();
  globalThis.fetch = (async (_input, init) => {
    if (init?.signal?.aborted) throw new DOMException('aborted', 'AbortError');
    return Response.json({});
  }) as typeof fetch;

  await assert.rejects(
    fetchApi('/api/v1/me', { kind: 'token', token: 'secret' }, controller.signal),
    (error: unknown) =>
      error instanceof ApiError && error.code === 'REQUEST_ABORTED' && error.status === 0,
  );
});

test('postApi shows proxy-allowlisted messages for every change family', async () => {
  for (const code of ['WORK_NO_CHANGE', 'POLICY_ACTIVATION_CONFLICT', 'LESSON_SELF_REVIEW', 'AGENT_NOT_FOUND', 'TASK_OPEN']) {
    globalThis.fetch = (async () => Response.json({ error: { code, message: `local text for ${code}` } }, { status: 409 })) as typeof fetch;
    await assert.rejects(postApi('/api/v1/agent-tasks', {}, { kind: 'development', subject: 'local-admin' }, null), (error: unknown) =>
      error instanceof ApiError && error.code === code && error.message === `local text for ${code}`);
  }
  globalThis.fetch = (async () => Response.json({ error: { code: 'DATABASE_DOWN', message: 'driver detail' } }, { status: 500 })) as typeof fetch;
  await assert.rejects(postApi('/api/v1/agent-tasks', {}, { kind: 'development', subject: 'local-admin' }, null), (error: unknown) =>
    error instanceof ApiError && !error.message.includes('driver'));
});

test('passport export preserves exact bounded JSON bytes and keeps credentials out of URLs', async () => {
  const bytes = new TextEncoder().encode('{"unicode":"beïnvloed","n":1}\n');
  const seen: { url?: URL; init?: RequestInit } = {};
  globalThis.fetch = (async (input, init) => {
    seen.url = new URL(String(input)); seen.init = init;
    return new Response(bytes, { headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  const path = '/api/v1/passports/a1234567-b123-4123-8123-a123456789ab/export';
  const result = await fetchPassportExport(path, { kind: 'token', token: 'passport-private-token' });
  assert.deepEqual(result, bytes);
  assert.equal(seen.url?.pathname, path.replace('/api/v1/', '/api/browse/'));
  assert.equal(seen.url?.search, '');
  assert.equal(new Headers(seen.init?.headers).get('authorization'), 'Bearer passport-private-token');
  assert.equal(seen.init?.redirect, 'error');
  await assert.rejects(fetchPassportExport('/api/v1/evidence/anything', { kind: 'session' }), ApiError);
  globalThis.fetch = (async () => new Response('{"bad":true}', { status: 401, headers: { 'content-type': 'application/json' } })) as typeof fetch;
  await assert.rejects(fetchPassportExport(path, { kind: 'session' }), (error: unknown) => error instanceof ApiError && error.status === 401);
  globalThis.fetch = (async () => new Response('x'.repeat(2 * 1024 * 1024 + 1), { headers: { 'content-type': 'application/json' } })) as typeof fetch;
  await assert.rejects(fetchPassportExport(path, { kind: 'session' }), (error: unknown) => error instanceof ApiError && error.code === 'RESPONSE_TOO_LARGE');
});

test('capture export preserves exact manifest bytes with a separate fixed route boundary', async () => {
  const bytes=new TextEncoder().encode('{"schemaVersion":"nexus-capture-manifest-v1","text":"beïnvloed"}');
  let seenUrl='',seenHeaders=new Headers();
  globalThis.fetch=(async (input,init)=>{seenUrl=String(input);seenHeaders=new Headers(init?.headers);return new Response(bytes,{headers:{'content-type':'application/json'}});}) as typeof fetch;
  const path='/api/v1/nexus/captures/a1234567-b123-4123-8123-a123456789ab/export';
  assert.deepEqual(await fetchNexusCaptureExport(path,{kind:'token',token:'capture-private-token'}),bytes);
  assert.equal(new URL(seenUrl).pathname,path.replace('/api/v1/','/api/browse/'));
  assert.equal(new URL(seenUrl).search,'');assert.equal(seenHeaders.get('authorization'),'Bearer capture-private-token');
  for(const invalid of ['/api/v1/nexus/captures/select/export',`${path}?redirect=https://outside.invalid`,'/api/v1/passports/a1234567-b123-4123-8123-a123456789ab/export']) await assert.rejects(fetchNexusCaptureExport(invalid,{kind:'session'}),ApiError);
  await assert.rejects(fetchPassportExport(path,{kind:'session'}),ApiError);
  globalThis.fetch=(async()=>new Response('{"private":"must-not-render"}',{status:410,headers:{'content-type':'application/json'}})) as typeof fetch;
  await assert.rejects(fetchNexusCaptureExport(path,{kind:'session'}),(error:unknown)=>error instanceof ApiError&&error.status===410&&error.code==='RESOURCE_EXPIRED'&&error.message.includes('expired')&&!error.message.includes('must-not-render'));
});
