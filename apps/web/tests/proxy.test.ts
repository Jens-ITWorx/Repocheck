import assert from 'node:assert/strict';
import { test } from 'node:test';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import { NextRequest } from 'next/server.js';

const API_BASE_URL = 'http://api.internal:8000';
const FINDING_ID = 'a1234567-b123-4123-8123-a123456789ab';

test('runtime content proof uses only its bounded exact POST and safe errors', async () => {
  const path = ['collectors', FINDING_ID, 'inventory', 'snapshots', FINDING_ID, 'artifact-links', 'query'];
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let calls = 0;
  const fetcher = (async (input, init) => {
    calls++;
    assert.equal(new URL(String(input)).pathname, '/api/v1/' + path.join('/'));
    assert.equal(init?.method, 'POST');
    assert.equal(init?.redirect, 'error');
    return Response.json({});
  }) as typeof fetch;
  const post = (p: string[], body = '{}', origin = 'http://web.local') => request(p.join('/'), { method: 'POST', body, headers: { origin, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyChange(post(path, JSON.stringify({ manifests: ['a'.repeat(9000)] })), path, config, fetcher)).status, 200);
  assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  for (const p of [path.slice(0, -1), [...path, 'raw'], [...path.slice(0, -1), 'register'], [...path.slice(0, -1), 'fetch']]) assert.equal((await proxyChange(post(p), p, config, fetcher)).status, 400);
  assert.equal((await proxyChange(post(path, '{}', 'https://foreign.example'), path, config, fetcher)).status, 403);
  assert.equal((await proxyChange(post(path, 'a'.repeat(8 * 1024 * 1024 + 16385)), path, config, fetcher)).status, 400);
  assert.equal(calls, 1);
  const refused = (async () => Response.json({ error: { code: 'RUNTIME_ARTIFACT_PROOF_INVALID', message: 'PRIVATE_MANIFEST', details: { token: 'PRIVATE_TOKEN' } } }, { status: 400 })) as typeof fetch;
  const response = await proxyChange(post(path), path, config, refused);
  const result = await response.json();
  assert.equal(result.error.code, 'RUNTIME_ARTIFACT_PROOF_INVALID');
  assert.equal(JSON.stringify(result).includes('PRIVATE_'), false);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('verified inventory retirement crosses only the exact snapshot and artifact query routes', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const snapshot = ['collectors', FINDING_ID, 'inventory', 'snapshots', FINDING_ID];
  const proof = [...snapshot, 'artifact-links', 'query'];
  const get = (path: string[], fetcher: typeof fetch) => proxyGet(request(path.join('/')), path, config, fetcher);
  const post = (fetcher: typeof fetch) => proxyChange(request(proof.join('/'), {
    method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  }), proof, config, fetcher);
  const failure = (code: string, status: number, message = 'PRIVATE_INVENTORY') =>
    (async () => Response.json({ error: { code, message } }, { status })) as typeof fetch;
  const retired = failure('COLLECTOR_INVENTORY_RETIRED', 410);

  for (const response of [await get(snapshot, retired), await post(retired)]) {
    assert.equal(response.status, 410);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(body.error.code, 'COLLECTOR_INVENTORY_RETIRED');
    assert.equal(JSON.stringify(body).includes('PRIVATE_INVENTORY'), false);
  }
  const wrongCode = failure('UNRELATED_RETIREMENT', 410);
  const oversized = failure('COLLECTOR_INVENTORY_RETIRED', 410, 'x'.repeat(8192));
  for (const response of [await get(snapshot, wrongCode), await post(wrongCode), await post(oversized), await get(['collectors', FINDING_ID], retired)]) {
    assert.equal((await response.json()).error.code, 'RESOURCE_EXPIRED');
  }
  const unverified = failure('COLLECTOR_INVENTORY_RETIRED', 503);
  assert.equal((await (await get(snapshot, unverified)).json()).error.code, 'UPSTREAM_ERROR');
  assert.equal((await (await post(unverified)).json()).error.code, 'UPSTREAM_ERROR');
});

test('raw availability is a fixed metadata read and retired mutation errors stay safe', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const path = ['evidence', FINDING_ID, 'availability'];
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const post = (p: string[]) => request(p.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
  for (const suffix of ['raw', 'retire', 'prepare', 'cancel']) assert.equal((await proxyGet(request(`evidence/${FINDING_ID}/${suffix}`), ['evidence', FINDING_ID, suffix], config, fetcher)).status, 400);
  assert.equal(calls, 1);
  const denied = (async () => Response.json({ error: { code: 'EVIDENCE_RAW_RETIRED', message: 'PRIVATE_OBJECT_KEY', details: { key: 'PRIVATE_OBJECT_KEY' } } }, { status: 410 })) as typeof fetch;
  const response = await proxyChange(post(['passports']), ['passports'], config, denied);
  assert.equal(response.status, 410);
  const body = await response.json();
  assert.equal(body.error.code, 'EVIDENCE_RAW_RETIRED');
  assert.equal(JSON.stringify(body).includes('PRIVATE_OBJECT_KEY'), false);
});

test('artifact claim upload is purpose-bound, sized and never a general evidence proxy', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const path = ['artifact-evidence', 'uploads'];
  let calls = 0;
  const fetcher = (async (input, init) => {
    calls++;
    assert.equal(new URL(String(input)).pathname, '/api/v1/artifact-evidence/uploads');
    assert.equal(new Headers(init?.headers).has('x-evidence-class'), false);
    return Response.json({});
  }) as typeof fetch;
  const post = (p: string[], body = '{}') => request(p.join('/'), { method: 'POST', body, headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin', 'x-evidence-class': 'raw_scan_report' } });
  assert.equal((await proxyChange(post(path, JSON.stringify({ statementUTF8: 'a'.repeat(9000) })), path, config, fetcher)).status, 200);
  assert.equal((await proxyChange(post(path, 'a'.repeat(2 * 1024 * 1024 + 8193)), path, config, fetcher)).status, 400);
  assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  for (const p of [['evidence'], [...path, 'raw'], [...path, FINDING_ID]]) assert.equal((await proxyChange(post(p), p, config, fetcher)).status, 400);
  assert.equal(calls, 1);
});

test('candidate plans expose only bounded create and metadata list/detail routes', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const base = ['lab', 'candidate-plans'];
  const post = (path: string[], body = '{}') => request(path.join('/'), { method: 'POST', body, headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const path of [base, [...base, FINDING_ID]]) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  assert.equal((await proxyChange(post(base), base, config, fetcher)).status, 200);
  assert.equal((await proxyChange(post(base, JSON.stringify({ content: 'a'.repeat(8192) })), base, config, fetcher)).status, 400);
  for (const path of [[...base, FINDING_ID], [...base, FINDING_ID, 'attach'], [...base, FINDING_ID, 'execute'], [...base, FINDING_ID, 'stop'], [...base, FINDING_ID, 'slots', FINDING_ID]]) assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
  assert.equal(calls, 3);
});

test('normalized inventory history permits only an exact metadata read', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const path = ['collectors', FINDING_ID, 'inventory', 'history', FINDING_ID];
  let calls = 0;
  const fetcher = (async input => {
    calls++;
    assert.equal(new URL(String(input)).pathname, '/api/v1/' + path.join('/'));
    return Response.json({});
  }) as typeof fetch;
  assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  const post = request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyChange(post, path, config, fetcher)).status, 400);
  for (const invalid of [path.slice(0, -1), [...path, 'raw'], [...path, 'delete']]) assert.equal((await proxyGet(request(invalid.join('/')), invalid, config, fetcher)).status, 400);
  assert.equal(calls, 1);
});

test('Lab comparison is a fixed read route with repeated run selectors and no write capability', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const path = ['lab', 'run-comparison'];
  const second = 'b1234567-b123-4123-8123-a123456789ab';
  let calls = 0;
  const fetcher = (async input => {
    calls++;
    const url = new URL(String(input));
    assert.equal(url.pathname, '/api/v1/lab/run-comparison');
    assert.deepEqual(url.searchParams.getAll('runId'), [FINDING_ID, second]);
    return Response.json({});
  }) as typeof fetch;
  assert.equal((await proxyGet(request(`lab/run-comparison?runId=${FINDING_ID}&runId=${second}`), path, config, fetcher)).status, 200);
  const post = request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyChange(post, path, config, fetcher)).status, 400);
  assert.equal((await proxyGet(request('lab/run-comparison/export'), [...path, 'export'], config, fetcher)).status, 400);
  assert.equal(calls, 1);
});

test('human access browser transport exposes only local membership edits and scoped metadata', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const post = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const path of [['admin', 'human-access'], ['admin', 'human-access', 'projects'], ['findings', FINDING_ID, 'access']]) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  const change = ['admin', 'human-access', FINDING_ID];
  assert.equal((await proxyChange(post(change), change, config, fetcher)).status, 200);
  for (const path of [['admin', 'human-access', FINDING_ID, 'disable'], ['admin', 'human-access', FINDING_ID, 'identity'], ['admin', 'human-access', 'provision'], ['admin', 'federation'], ['findings', FINDING_ID, 'access']]) assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
  assert.equal((await proxyGet(request(change.join('/')), change, config, fetcher)).status, 200);
  for (const path of [['admin', 'human-access', 'identity'], [...change, 'identity']]) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  assert.equal(calls, 5);
});

test('Passport evidence snapshot routes relay metadata and exclude raw object exports', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const base = ['passports', FINDING_ID, 'evidence-snapshots'];
  const make = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const path of [base, [...base, FINDING_ID], [...base, FINDING_ID, 'export']]) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  assert.equal((await proxyChange(make(base), base, config, fetcher)).status, 200);
  assert.equal(calls, 4);
  for (const path of [[...base, FINDING_ID, 'raw'], [...base, FINDING_ID, 'download'], [...base, 'prune'], ['passports', FINDING_ID, 'objects', FINDING_ID]]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
  }
  assert.equal((await proxyChange(make([...base, FINDING_ID]), [...base, FINDING_ID], config, fetcher)).status, 400);
  assert.equal(calls, 4);
});

test('B02 proxy admits only fixed human Lab routes and denies all machine executor paths', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const seen: string[] = [];
  const fetcher = (async input => { seen.push(new URL(String(input)).pathname); return Response.json({}); }) as typeof fetch;
  const post = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const path of [['lab', 'execution-profiles'], ['lab', 'execution-qualifications'], ['lab', 'runs'], ['lab', 'runs', FINDING_ID], ['lab', 'runs', FINDING_ID, 'receipt']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
    assert.equal(seen.at(-1), '/api/v1/' + path.join('/'));
  }
  for (const path of [['lab', 'execution-profiles'], ['lab', 'execution-qualifications'], ['lab', 'runs'], ['lab', 'runs', FINDING_ID, 'cancel'], ['lab', 'execution-qualifications', FINDING_ID, 'revoke']]) {
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 200);
    assert.equal(seen.at(-1), '/api/v1/' + path.join('/'));
  }
  const count = seen.length;
  for (const path of [
    ['lab', 'executor'], ['lab', 'executor', 'connect'], ['lab', 'executor', 'claim'],
    ['lab', 'executor', 'runs', FINDING_ID, 'renew'], ['lab', 'executor', 'runs', FINDING_ID, 'report'], ['lab', 'executor', 'runs', FINDING_ID, 'fail'],
    ['lab', 'executor', FINDING_ID, 'renew'], ['lab', 'executor', FINDING_ID, 'report'], ['lab', 'executor', FINDING_ID, 'fail'],
    ['lab-executor', 'claim'], ['lab', 'runs', 'other'], ['lab', 'runs', FINDING_ID, 'candidate'], ['lab', 'runs', FINDING_ID, 'execute'],
    ['lab', 'execution-profiles', FINDING_ID, 'enable'], ['lab', 'execution-qualifications', FINDING_ID, 'credential'],
  ]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
  }
  assert.equal(seen.length, count);
  // Human reads and mutations remain distinct, even for valid UUID records.
  for (const path of [['lab', 'runs', FINDING_ID, 'cancel'], ['lab', 'execution-qualifications', FINDING_ID, 'revoke']]) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  for (const path of [['lab', 'runs', FINDING_ID], ['lab', 'runs', FINDING_ID, 'receipt']]) assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400);
});

test('B02 mutation budgets allow exactly 2 MiB run requests and 64 KiB profile or qualification requests', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const bodyAt = (size: number) => { const shell = JSON.stringify({ data: '' }); return JSON.stringify({ data: 'x'.repeat(size - new TextEncoder().encode(shell).length) }); };
  const post = (path: string[], body: string) => request(path.join('/'), { method: 'POST', body, headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const [path, maximum] of [[['lab', 'runs'], 2 * 1024 * 1024], [['lab', 'execution-profiles'], 65536], [['lab', 'execution-qualifications'], 65536]] as const) {
    const route = [...path];
    assert.equal((await proxyChange(post(route, bodyAt(maximum)), route, config, fetcher)).status, 200);
    const before = calls;
    assert.equal((await proxyChange(post(route, bodyAt(maximum + 1)), route, config, fetcher)).status, 400);
    assert.equal(calls, before);
  }
  // The larger collection allowances do not widen small cancel/revoke writes.
  for (const path of [['lab', 'runs', FINDING_ID, 'cancel'], ['lab', 'execution-qualifications', FINDING_ID, 'revoke']]) assert.equal((await proxyChange(post(path, bodyAt(65536)), path, config, fetcher)).status, 400);
});

test('B02 receipt relay preserves exact JSON bytes and enforces its own 64 KiB streaming bound', async () => {
  const path = ['lab', 'runs', FINDING_ID, 'receipt'];
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const bytes = new TextEncoder().encode('{"receipt":"beïnvloed","value":1}\n');
  const response = await proxyGet(request(path.join('/')), path, config, (async () => new Response(bytes, { headers: { 'content-type': 'application/json', 'set-cookie': 'private=value', 'x-private-worker': 'not-forwarded' } })) as typeof fetch);
  assert.equal(response.status, 200);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), bytes);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(response.headers.get('x-private-worker'), null);
  const full = new TextEncoder().encode('{"value":"' + 'x'.repeat(65536 - 12) + '"}');
  assert.equal(full.length, 65536);
  assert.equal((await proxyGet(request(path.join('/')), path, config, (async () => new Response(full, { headers: { 'content-type': 'application/json' } })) as typeof fetch)).status, 200);
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(full); controller.enqueue(new Uint8Array([32])); }, cancel() { cancelled = true; } });
  const oversized = await proxyGet(request(path.join('/')), path, config, (async () => new Response(stream, { headers: { 'content-type': 'application/json' } })) as typeof fetch);
  assert.equal(oversized.status, 502);
  assert.match(await oversized.text(), /INVALID_UPSTREAM_RESPONSE/);
  assert.equal(cancelled, true);
});

test('B02 profile and qualification request streams cannot bypass 64 KiB with a smaller declared length', async () => {
  for (const resource of ['execution-profiles', 'execution-qualifications']) {
    let cancelled = false, forwarded = false;
    const stream = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new Uint8Array(65536)); controller.enqueue(new Uint8Array([32])); }, cancel() { cancelled = true; } });
    const path = ['lab', resource];
    const incoming = request(path.join('/'), { method: 'POST', body: stream, duplex: 'half', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'content-length': '1', 'x-repocheck-user': 'local-admin' } } as RequestInit & { duplex: 'half' });
    const response = await proxyChange(incoming, path, { apiBaseUrl: API_BASE_URL, allowDevelopment: true }, (async () => { forwarded = true; return Response.json({}); }) as typeof fetch);
    assert.equal(response.status, 400);
    assert.equal(cancelled, true);
    assert.equal(forwarded, false);
  }
});

test('capture browser routes admit only canonical history reads and bounded capture requests',async()=>{
  const config={apiBaseUrl:API_BASE_URL,allowDevelopment:true}, fetcher=(async()=>Response.json({})) as typeof fetch;
  for(const path of [['nexus','captures'],['nexus','captures',FINDING_ID],['nexus','captures',FINDING_ID,'export'],['nexus','captures','select'],['nexus','captures','diff']]) assert.equal((await proxyGet(request(path.join('/')),path,config,fetcher)).status,200);
  const post=(path:string[])=>request(path.join('/'),{method:'POST',body:'{}',headers:{origin:'http://web.local','content-type':'application/json','x-repocheck-user':'local-admin'}});
  assert.equal((await proxyChange(post(['nexus','captures']),['nexus','captures'],config,fetcher)).status,200);
  for(const path of [['nexus','captures','prune'],['nexus','captures',FINDING_ID,'delete'],['nexus','capture-executor','claim']]) {assert.equal((await proxyGet(request(path.join('/')),path,config,fetcher)).status,400);assert.equal((await proxyChange(post(path),path,config,fetcher)).status,400);}
  assert.equal((await proxyChange(post(['nexus','captures',FINDING_ID]),['nexus','captures',FINDING_ID],config,fetcher)).status,400);
});

test('Lab challenge import has its own bounded body allowance and no execution surface', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const make = (path: string[],body: string) => request(path.join('/'),{method:'POST',body,headers:{origin:'http://web.local','content-type':'application/json','x-repocheck-user':'local-admin'}});
  const path=['lab','challenges'];
  const body=JSON.stringify({sourceBundle:{files:[{path:'app.py',contentUTF8:'x'.repeat(70000)}]}});
  assert.equal((await proxyChange(make(path,body),path,config,fetcher)).status,200);
  const withdraw=['lab','challenges',FINDING_ID,'withdraw'];
  assert.equal((await proxyChange(make(withdraw,body),withdraw,config,fetcher)).status,400);
  assert.equal((await proxyChange(make(path,'x'.repeat(2*1024*1024+1)),path,config,fetcher)).status,400);
  for(const denied of [['lab','execute'],['lab','scores'],['lab-executor','claim'],['lab','challenges',FINDING_ID,'run']]) {
    assert.equal((await proxyGet(request(denied.join('/')),denied,config,fetcher)).status,400);
    assert.equal((await proxyChange(make(denied,'{}'),denied,config,fetcher)).status,400);
  }
});

test('Nexus exposes only bounded human runtime reads through the browser proxy', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  let upstream = '';
  const fetcher = (async (input: string | URL | Request) => { upstream = String(input); return Response.json({}); }) as typeof fetch;
  const path = ['nexus', 'runtime'];
  assert.equal((await proxyGet(request(`nexus/runtime?collectorId=${FINDING_ID}`), path, config, fetcher)).status, 200);
  assert.ok(upstream.includes(`collectorId=${FINDING_ID}`));
  for (const denied of [['nexus', 'execute'], ['nexus', 'runtime', FINDING_ID]]) assert.equal((await proxyGet(request(denied.join('/')), denied, config, fetcher)).status, 400);
  const write = request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyChange(write, path, config, fetcher)).status, 400);
});

test('repository assessments expose human requests and metadata without executor leases', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const make = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  const read = [['external-assessments'], ['external-assessments', 'profiles'], ['external-assessments', 'qualifications'], ['external-assessments', FINDING_ID], ['external-assessments', FINDING_ID, 'findings']];
  const write = [['external-assessments'], ['external-assessments', 'profiles'], ['external-assessments', 'qualifications'], ['external-assessments', FINDING_ID, 'cancel'], ['external-assessments', FINDING_ID, 'retry'], ['external-assessments', 'profiles', FINDING_ID, 'revoke'], ['external-assessments', 'qualifications', FINDING_ID, 'revoke']];
  for (const path of read) assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  for (const path of write) assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 200);
  for (const path of [['external-assessment-executor', 'connect'], ['external-assessment-executor', 'claim'], ['external-assessment-executor', 'jobs', FINDING_ID, 'resolve'], ['external-assessment-executor', 'jobs', FINDING_ID, 'report'], ['external-assessments', FINDING_ID, 'execute']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
  }
});

test('runtime browser routes keep machine leases private and bound large selections to one endpoint', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const make = (path: string[], body = '{}') => request(path.join('/'), { method: 'POST', body, headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  const largeSelection = JSON.stringify({ schemaVersion: 'runtime-scan-request-v1', profileId: FINDING_ID, snapshotId: FINDING_ID, selection: 'selected', configDigests: Array.from({ length: 512 }, (_, i) => `sha256:${i.toString(16).padStart(64, '0')}`) });
  assert.ok(largeSelection.length > 8192 && largeSelection.length < 65536);
  const scanPath = ['collectors', FINDING_ID, 'scans'];
  assert.equal((await proxyChange(make(scanPath, largeSelection), scanPath, config, fetcher)).status, 200);
  assert.equal((await proxyChange(make(scanPath, 'x'.repeat(65537)), scanPath, config, fetcher)).status, 400);
  for (const path of [['runtime', 'scan-profiles'], ['collectors', FINDING_ID, 'scan-grants']]) {
    assert.equal((await proxyChange(make(path, largeSelection), path, config, fetcher)).status, 400);
  }
  for (const path of [['collectors', FINDING_ID, 'scan-connect'], ['collectors', FINDING_ID, 'scan-jobs', 'claim'], ['collectors', FINDING_ID, 'scan-jobs', FINDING_ID, 'report']]) {
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  }
  for (const path of [['runtime', 'scan-profiles'], ['collectors', FINDING_ID, 'scan-grants'], scanPath, ['collectors', FINDING_ID, 'runtime-findings']]) {
    assert.equal((await proxyGet(request(`${path.join('/')}?limit=25&offset=0`), path, config, fetcher)).status, 200);
  }
});

test('estate browse routes expose only host preview, immutable decisions, replay and bounded actions', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  for (const suffix of [['estate-readiness'], ['estate-actions'], ['estate-schedule'], ['estate-jobs'], ['estate-evaluations'], ['estate-evaluations', FINDING_ID], ['estate-evaluations', FINDING_ID, 'replay']]) {
    const path = ['collectors', FINDING_ID, ...suffix];
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
    const incoming = request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
    assert.equal((await proxyChange(incoming, path, config, fetcher)).status, suffix.length === 1 && ['estate-evaluations', 'estate-schedule'].includes(suffix[0]) ? 200 : 400);
  }
  for (const suffix of [['estate-actions', 'execute'], ['estate-evaluations', 'other'], ['estate-evaluations', FINDING_ID, 'delete'], ['estate-jobs', 'claim'], ['estate-jobs', FINDING_ID, 'complete'], ['estate-schedule', 'dispatch']]) {
    const path = ['collectors', FINDING_ID, ...suffix];
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  }
});

test('synthetic story index is read-only and exposes no seed, reset or dispatch path', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const make = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  for (const path of [['demo', 'metadata'], ['demo', 'stories']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
  }
  for (const path of [['demo', 'seed'], ['demo', 'reset'], ['demo', 'stories', 'execute']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
  }
});

test('intelligence configuration allows only fixed-provider changes and no HTTP refresh producer', async () => {
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const make = (path: string[]) => request(path.join('/'), { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' } });
  assert.equal((await proxyGet(request('intelligence/providers'), ['intelligence', 'providers'], config, fetcher)).status, 200);
  for (const provider of ['cisa-kev', 'first-epss']) {
    const path = ['intelligence', 'providers', provider, 'configuration'];
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 200);
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    const snapshot = ['intelligence', 'providers', provider, 'snapshots', '00000000-0000-4000-8000-000000000001'];
    assert.equal((await proxyGet(request(snapshot.join('/')), snapshot, config, fetcher)).status, 200);
    assert.equal((await proxyChange(make(snapshot), snapshot, config, fetcher)).status, 400);
    const invalidSnapshot = [...snapshot.slice(0, 4), 'latest'];
    assert.equal((await proxyGet(request(invalidSnapshot.join('/')), invalidSnapshot, config, fetcher)).status, 400);
  }
  for (const path of [['intelligence', 'refresh'], ['intelligence', 'providers', 'cisa-kev', 'refresh'], ['intelligence', 'providers', 'arbitrary', 'configuration'], ['intelligence', 'providers', 'https:', 'configuration']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(make(path), path, config, fetcher)).status, 400);
  }
});

test('mutation origin follows the real Host when Next normalizes a loopback URL', async () => {
  const origin = 'http://127.0.0.1:34127';
  const path = ['releases', 'evaluations'];
  const incoming = new NextRequest(`${origin}/api/browse/releases/evaluations`, {
    method: 'POST', body: '{}', headers: { host: '127.0.0.1:34127', origin, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
  assert.equal(new URL(incoming.url).hostname, 'localhost', 'exercise the actual NextRequest normalization');
  let calls = 0;
  const fetcher = (async () => { calls += 1; return Response.json({}); }) as typeof fetch;
  assert.equal((await proxyChange(incoming, path, { apiBaseUrl: API_BASE_URL, allowDevelopment: true }, fetcher)).status, 200);
  assert.equal(calls, 1);
});

test('canonical mutation origin survives internal URLs without accepting spoofed forwarded origins', async () => {
  const publicOrigin = 'https://security.example';
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true, publicOrigin };
  const path = ['releases', 'evaluations'];
  const make = (headers: Record<string, string> = {}) => new Request('http://internal:3000/api/browse/releases/evaluations', {
    method: 'POST', body: '{}', headers: { origin: publicOrigin, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin', ...headers },
  });
  let calls = 0;
  const fetcher = (async () => { calls += 1; return Response.json({}); }) as typeof fetch;
  assert.equal((await proxyChange(make(), path, config, fetcher)).status, 200);
  const rejected: Record<string, string>[] = [
    { origin: 'https://evil.example', host: 'security.example', 'x-forwarded-host': 'evil.example' },
    { origin: 'http://internal:3000' }, { origin: '' },
    { origin: 'https://security.example.evil.example' }, { origin: 'https://security.example/' },
  ];
  for (const headers of rejected) assert.equal((await proxyChange(make(headers), path, config, fetcher)).status, 403);
  for (const configured of ['https://security.example/', 'https://user:secret@security.example', 'https://security.example/path', 'https://security.example?other=1', 'invalid']) {
    assert.equal((await proxyChange(make(), path, { ...config, publicOrigin: configured }, fetcher)).status, 500);
  }
  assert.equal((await proxyChange(make(), path, { ...config, authMode: 'oidc', publicOrigin: 'http://security.example' }, fetcher)).status, 500);
  assert.equal(calls, 1, 'invalid origins must never reach the API');
  const direct = { apiBaseUrl: API_BASE_URL, allowDevelopment: true };
  assert.equal((await proxyChange(make({ origin: 'https://evil.example', host: 'internal:3000', 'x-forwarded-host': 'evil.example' }), path, direct, fetcher)).status, 403);
  assert.equal((await proxyChange(make({ host: 'user:pass@internal' }), path, direct, fetcher)).status, 500);
});

test('proxy exposes only read-only demo metadata, never reset or seed operations', async () => {
  let calls = 0;
  const fetcher = (async (input) => {
    calls += 1;
    assert.equal(new URL(String(input)).pathname, '/api/v1/demo/metadata');
    return Response.json({ version: 'demo-v1' });
  }) as typeof fetch;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const allowed = await proxyGet(request('demo/metadata'), ['demo', 'metadata'], config, fetcher);
  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('cache-control'), 'no-store');
  for (const path of [['demo'], ['demo', 'reset'], ['demo', 'seed'], ['demo', 'metadata', 'reset']]) {
    const denied = await proxyGet(request(path.join('/')), path, config, fetcher);
    assert.equal(denied.status, 400);
  }
  assert.equal(calls, 1);
});

test('SLA proxy admits only scoped read endpoints and keeps admin mutations unavailable', async () => {
  let calls = 0;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const fetcher = (async (input, init) => {
    calls += 1;
    assert.equal(init?.method, 'GET');
    assert.equal(init?.cache, 'no-store');
    assert.equal(init?.redirect, 'error');
    assert.ok(String(input).startsWith(`${API_BASE_URL}/api/v1/`));
    return Response.json({ status: 'not_configured' });
  }) as typeof fetch;
  const paths = [['action-queue'], ['findings', FINDING_ID, 'sla'], ['projects', FINDING_ID, 'sla-policy']];
  for (const path of paths) {
    const allowed = await proxyGet(request(`${path.join('/')}?limit=5&cursor=opaque`), path, config, fetcher);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get('cache-control'), 'no-store');
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      assert.equal((await proxyGet(request(path.join('/'), { method }), path, config, fetcher)).status, 405);
    }
  }
  for (const path of [['admin', 'projects', FINDING_ID, 'sla-policy'], ['findings', 'invalid', 'sla'], ['projects', FINDING_ID, 'sla-policy', 'activate'], ['action-queue', FINDING_ID]]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  }
  assert.equal(calls, 3);
});

test('intelligence proxy is an exact read-only finding UUID route with an optional retained snapshot query', async () => {
  let calls = 0;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const fetcher = (async (input, init) => {
    calls += 1;
    assert.equal(String(input), `${API_BASE_URL}/api/v1/findings/${FINDING_ID}/intelligence?snapshotId=${FINDING_ID}`);
    assert.equal(init?.method, 'GET');
    assert.equal(init?.cache, 'no-store');
    assert.equal(init?.redirect, 'error');
    return Response.json({ schemaVersion: 'intel-lookup-v1' });
  }) as typeof fetch;
  const path = ['findings', FINDING_ID, 'intelligence'];
  const allowed = await proxyGet(request(`${path.join('/')}?snapshotId=${FINDING_ID}`), path, config, fetcher);
  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('cache-control'), 'no-store');
  for (const deniedPath of [
    ['intelligence'], ['intelligence', FINDING_ID], ['findings', 'not-a-uuid', 'intelligence'],
    [...path, 'refresh'], ['findings', FINDING_ID, 'intelligence%2frefresh'],
    ['findings', FINDING_ID, 'https://external.invalid'],
  ]) assert.equal((await proxyGet(request(deniedPath.join('/')), deniedPath, config, fetcher)).status, 400);
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']) {
    assert.equal((await proxyGet(request(path.join('/'), { method }), path, config, fetcher)).status, 405);
  }
  assert.equal(calls, 1);
});

test('posture proxy admits only the read-only portfolio, project posture and overview attention routes', async () => {
  const targets: string[] = [];
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const fetcher = (async (input, init) => {
    targets.push(String(input));
    assert.equal(init?.method, 'GET');
    return Response.json({ schemaVersion: 'security-posture-v1' });
  }) as typeof fetch;
  for (const path of [['posture'], ['projects', FINDING_ID, 'posture'], ['posture', 'attention']]) {
    const allowed = await proxyGet(request(`${path.join('/')}?windowDays=7`), path, config, fetcher);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get('cache-control'), 'no-store');
  }
  assert.deepEqual(targets, [
    `${API_BASE_URL}/api/v1/posture?windowDays=7`,
    `${API_BASE_URL}/api/v1/projects/${FINDING_ID}/posture?windowDays=7`,
    `${API_BASE_URL}/api/v1/posture/attention?windowDays=7`,
  ]);
  for (const path of [['posture', FINDING_ID], ['posture', 'attention', 'export'], ['posture', 'attentions'], ['projects', 'invalid', 'posture'],
    ['projects', FINDING_ID, 'posture', 'export'], ['projects', FINDING_ID, 'posture', 'attention']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
  }
  assert.equal((await proxyGet(request('posture', { method: 'POST' }), ['posture'], config, fetcher)).status, 405);
  assert.equal((await proxyGet(request('posture/attention', { method: 'POST' }), ['posture', 'attention'], config, fetcher)).status, 405);
  assert.equal(targets.length, 3);
});

test('proxy allows only the exact GET scan-comparisons collection and leaves query validation to the API', async () => {
  const query = `baselineScanId=${FINDING_ID}&targetScanId=b1234567-b123-4123-8123-a123456789ab&limit=25&cursor=opaque%2Bvalue`;
  let calls = 0;
  let target = '';
  const fetcher = (async (input) => {
    calls += 1;
    target = String(input);
    return Response.json({ items: [], nextCursor: null });
  }) as typeof fetch;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const allowed = await proxyGet(request(`scan-comparisons?${query}`), ['scan-comparisons'], config, fetcher);
  assert.equal(allowed.status, 200);
  assert.equal(target, `${API_BASE_URL}/api/v1/scan-comparisons?${query}`);
  assert.equal(allowed.headers.get('cache-control'), 'no-store');
  for (const path of [
    ['scan-comparisons', FINDING_ID], ['scan-comparisons', 'evidence'],
    ['scans', 'compare'], ['scan-comparisons-extra'],
  ]) {
    const denied = await proxyGet(request(path.join('/')), path, config, fetcher);
    assert.equal(denied.status, 400);
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']) {
    const denied = await proxyGet(request('scan-comparisons', { method }), ['scan-comparisons'], config, fetcher);
    assert.equal(denied.status, 405);
  }
  assert.equal(calls, 1);
});

function request(
  path: string,
  init: RequestInit = {},
): Request {
  return new Request(`http://web.local/api/browse/${path}`, init);
}

test('proxy allows the read surface, preserves duplicate query values, and disables caching', async () => {
  const observed: { target?: URL; init?: RequestInit } = {};
  const response = await proxyGet(
    request(`findings?state=active&state=resolved&limit=25`),
    ['findings'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async (input, requestInit) => {
      observed.target = new URL(String(input));
      observed.init = requestInit;
      return Response.json({ items: [], nextCursor: null });
    }) as typeof fetch,
  );

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { items: [], nextCursor: null });
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.ok(observed.target);
  assert.equal(observed.target.origin, API_BASE_URL);
  assert.equal(observed.target.pathname, '/api/v1/findings');
  assert.deepEqual(observed.target.searchParams.getAll('state'), ['active', 'resolved']);
  assert.equal(observed.target.searchParams.get('limit'), '25');
  assert.equal(observed.init?.method, 'GET');
  assert.equal(observed.init?.cache, 'no-store');
  assert.equal(observed.init?.redirect, 'error');
});

test('proxy forwards only a Bearer header and never forwards cookies or unrelated headers', async () => {
  const token = 'vw_proxy_secret';
  let headers = new Headers();
  await proxyGet(
    request(`findings/${FINDING_ID}`, {
      headers: {
        authorization: `Bearer ${token}`,
        cookie: 'session=secret-cookie',
        'x-repocheck-user': 'local-admin',
        'x-forwarded-host': 'attacker.invalid',
      },
    }),
    ['findings', FINDING_ID],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: true },
    (async (_input, init) => {
      headers = new Headers(init?.headers);
      return Response.json({ findingId: FINDING_ID });
    }) as typeof fetch,
  );

  assert.equal(headers.get('authorization'), `Bearer ${token}`);
  assert.equal(headers.get('x-repocheck-user'), null);
  assert.equal(headers.get('cookie'), null);
  assert.equal(headers.get('x-forwarded-host'), null);
});

test('OIDC proxy ignores browser credentials and forwards only one canonical session cookie', async () => {
  let observedHeaders = new Headers();
  const session = 'A'.repeat(43);
  const response = await proxyGet(
    request('me', {
      headers: {
        authorization: 'Bearer browser-token-must-not-forward',
        'x-repocheck-user': 'browser-admin-must-not-forward',
        cookie: `__Host-repocheck_session=${session}; __Host-repocheck_oidc=${'B'.repeat(43)}; unrelated=secret`,
      },
    }),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: true, authMode: 'oidc' },
    (async (_input, init) => {
      observedHeaders = new Headers(init?.headers);
      return Response.json({ actor_type: 'user' });
    }) as typeof fetch,
  );

  assert.equal(response.status, 200);
  assert.equal(observedHeaders.get('cookie'), `__Host-repocheck_session=${session}`);
  assert.equal(observedHeaders.get('authorization'), null);
  assert.equal(observedHeaders.get('x-repocheck-user'), null);
});

test('OIDC proxy rejects duplicate or malformed session cookies before upstream access', async () => {
  let calls = 0;
  const fetcher = (async () => {
    calls += 1;
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: true, authMode: 'oidc' as const };

  const duplicate = await proxyGet(
    request('me', {
      headers: {
        cookie: `__Host-repocheck_session=${'A'.repeat(43)}; __Host-repocheck_session=${'B'.repeat(43)}`,
      },
    }),
    ['me'],
    config,
    fetcher,
  );
  const malformed = await proxyGet(
    request('me', { headers: { cookie: '__Host-repocheck_session=short' } }),
    ['me'],
    config,
    fetcher,
  );

  assert.equal(duplicate.status, 401);
  assert.equal(malformed.status, 401);
  assert.equal(calls, 0);
});

test('proxy gates development authentication and forwards it only when enabled', async () => {
  let called = false;
  const denied = await proxyGet(
    request('me', { headers: { 'x-repocheck-user': 'local-admin' } }),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () => {
      called = true;
      return Response.json({});
    }) as typeof fetch,
  );
  assert.equal(denied.status, 401);
  assert.equal(called, false);

  let headers = new Headers();
  const allowed = await proxyGet(
    request('me', { headers: { 'x-repocheck-user': 'local-admin' } }),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: true },
    (async (_input, init) => {
      headers = new Headers(init?.headers);
      return Response.json({ actor_type: 'user' });
    }) as typeof fetch,
  );
  assert.equal(allowed.status, 200);
  assert.equal(headers.get('x-repocheck-user'), 'local-admin');
  assert.equal(headers.get('authorization'), null);
});

test('proxy rejects encoded separators, traversal, unsupported methods, and non-allowlisted routes', async () => {
  let calls = 0;
  const fetcher = (async () => {
    calls += 1;
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };

  const encodedSeparator = await proxyGet(
    request(`findings%2f${FINDING_ID}`),
    ['findings', FINDING_ID],
    config,
    fetcher,
  );
  const traversal = await proxyGet(
    request('../admin'),
    ['..', 'admin'],
    config,
    fetcher,
  );
  const unsupportedMethod = await proxyGet(
    request('projects', { method: 'POST' }),
    ['projects'],
    config,
    fetcher,
  );
  const unsupportedRoute = await proxyGet(
    request('evidence'),
    ['evidence'],
    config,
    fetcher,
  );
  const rawEvidence = await proxyGet(
    request(`evidence/${FINDING_ID}`),
    ['evidence', FINDING_ID],
    config,
    fetcher,
  );

  assert.equal(encodedSeparator.status, 400);
  assert.equal(traversal.status, 400);
  assert.equal(unsupportedMethod.status, 405);
  assert.equal(unsupportedRoute.status, 400);
  assert.equal(rawEvidence.status, 400);
  assert.equal(calls, 0);
});

test('proxy sanitizes upstream errors so credential text cannot be echoed', async () => {
  const token = 'VW_SECRET_MUST_NOT_LEAK';
  const response = await proxyGet(
    request('me', { headers: { authorization: `Bearer ${token}` } }),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () =>
      Response.json(
        {
          error: {
            code: token,
            message: `Echo ${token}`,
            requestId: 'a1234567-b123-4123-8123-a123456789ab',
            details: { authorization: token },
          },
        },
        {
          status: 403,
          headers: { 'x-request-id': 'a1234567-b123-4123-8123-a123456789ab' },
        },
      )) as typeof fetch,
  );

  const text = await response.text();
  assert.equal(response.status, 403);
  assert.equal(text.includes(token), false);
  assert.equal(text.includes('Echo'), false);
  assert.match(text, /ACCESS_DENIED/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('x-request-id'), 'a1234567-b123-4123-8123-a123456789ab');
});

test('proxy drops an upstream request id that exactly echoes the bearer token', async () => {
  const token = 'a1234567-b123-4123-8123-a123456789ab';
  const response = await proxyGet(
    request('me', { headers: { authorization: `Bearer ${token}` } }),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () =>
      Response.json(
        { message: 'unauthorized' },
        { status: 401, headers: { 'x-request-id': token } },
      )) as typeof fetch,
  );

  assert.equal(response.headers.get('x-request-id'), null);
  assert.equal((await response.text()).includes(token), false);
});

test('proxy rejects configured redirects and detects unexpected response origins', async () => {
  let redirectMode: RequestRedirect | undefined;
  const redirected = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async (_input, init) => {
      redirectMode = init?.redirect;
      const response = Response.json({ actor_type: 'user' });
      Object.defineProperty(response, 'redirected', { value: true });
      return response;
    }) as typeof fetch,
  );
  assert.equal(redirectMode, 'error');
  assert.equal(redirected.status, 502);

  const wrongOrigin = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () => {
      const response = Response.json({ actor_type: 'user' });
      Object.defineProperty(response, 'url', { value: 'https://other.invalid/api/v1/me' });
      return response;
    }) as typeof fetch,
  );
  assert.equal(wrongOrigin.status, 502);
  assert.match(await wrongOrigin.text(), /UPSTREAM_ORIGIN_REJECTED/);
});

test('proxy converts a late upstream body-stream failure into a safe JSON error', async () => {
  const response = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"partial":'));
          controller.error(new Error('upstream included a private token'));
        },
      });
      return new Response(body, { headers: { 'content-type': 'application/json' } });
    }) as typeof fetch,
  );

  assert.equal(response.status, 502);
  assert.equal(response.headers.get('content-type')?.startsWith('application/json'), true);
  const body = await response.text();
  assert.match(body, /UPSTREAM_UNAVAILABLE/);
  assert.equal(body.includes('private token'), false);
});

test('proxy turns an aborted response-body read into a safe cancellation response', async () => {
  const controller = new AbortController();
  const incoming = new Request('http://web.local/api/browse/me', {
    signal: controller.signal,
  });
  const responsePromise = proxyGet(
    incoming,
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async (_input, init) => {
      const signal = init?.signal;
      const body = new ReadableStream<Uint8Array>({
        pull() {
          return new Promise<void>((_resolve, reject) => {
            signal?.addEventListener(
              'abort',
              () => reject(signal.reason),
              { once: true },
            );
          });
        },
      });
      setTimeout(() => controller.abort(), 0);
      return new Response(body, { headers: { 'content-type': 'application/json' } });
    }) as typeof fetch,
  );
  const response = await responsePromise;

  assert.equal(response.status, 499);
  assert.match(await response.text(), /REQUEST_CANCELED/);
});

test('proxy cancels an upstream response with an unsupported content type', async () => {
  let canceled = false;
  const response = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () => {
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          canceled = true;
        },
      });
      return new Response(body, { headers: { 'content-type': 'text/html' } });
    }) as typeof fetch,
  );

  assert.equal(response.status, 502);
  assert.equal(canceled, true);
});

test('proxy rejects unsafe API base URLs and oversized responses', async () => {
  let called = false;
  const unsafeBase = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: 'https://user:pass@api.internal', allowDevelopment: false },
    (async () => {
      called = true;
      return Response.json({});
    }) as typeof fetch,
  );
  assert.equal(unsafeBase.status, 500);
  assert.equal(called, false);

  const oversized = await proxyGet(
    request('me'),
    ['me'],
    { apiBaseUrl: API_BASE_URL, allowDevelopment: false },
    (async () =>
      new Response('{"data":"x"}', {
        headers: {
          'content-type': 'application/json',
          'content-length': String(2 * 1024 * 1024 + 1),
        },
      })) as typeof fetch,
  );
  assert.equal(oversized.status, 502);
  assert.match(await oversized.text(), /INVALID_UPSTREAM_RESPONSE/);
});

test('finding export is one fixed GET-only route without sub-paths', async () => {
  let calls = 0;
  const config = { apiBaseUrl: API_BASE_URL, allowDevelopment: false };
  const fetcher = (async (input, init) => {
    calls += 1;
    assert.equal(init?.method, 'GET');
    assert.equal(new URL(String(input)).pathname, '/api/v1/findings/export');
    return Response.json({ schemaVersion: 'findings-export-v1' });
  }) as typeof fetch;
  const path = ['findings', 'export'];
  const allowed = await proxyGet(request('findings/export?type=secret'), path, config, fetcher);
  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('cache-control'), 'no-store');
  assert.equal((await proxyGet(request('findings/export', { method: 'POST' }), path, config, fetcher)).status, 405);
  for (const denied of [['findings', 'export', 'csv'], ['findings', 'exports'], ['findings', 'EXPORT']]) {
    assert.equal((await proxyGet(request(denied.join('/')), denied, config, fetcher)).status, 400);
  }
  assert.equal(calls, 1);
});
