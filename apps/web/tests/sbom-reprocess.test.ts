import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canReprocessSbom, readSbomDetail, readSbomReprocessResponse, sbomReprocessBody, sbomReprocessPath, type SbomDetail } from '../lib/sboms.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import { ApiError, postApi } from '../lib/api.ts';

const OLD = 'a1234567-b123-4123-8123-a123456789ab';
const NEW = 'b1234567-b123-4123-8123-a123456789ab';
const EVIDENCE = 'c1234567-b123-4123-8123-a123456789ab';
const REPO = 'd1234567-b123-4123-8123-a123456789ab';
const ORIGIN = 'http://web.local';
const CONFIG = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };

function detail(changes: Record<string, unknown> = {}): SbomDetail {
  return { sbomId: OLD, evidenceId: EVIDENCE, repositoryId: null,
    subjectKind: 'artifact', subjectIdentity: `sha256:${'a'.repeat(64)}`,
    format: 'cyclonedx-json', specVersion: '1.6', adapterVersion: 'cyclonedx-json-v1',
    componentCount: 4, dependencyCount: 3, skippedCount: 0, ignoredCount: 0, cycleCount: 0,
    supersedesSbomId: null, supersededBySbomId: null, warnings: [], ecosystems: { pypi: 4 }, serialNumber: null,
    createdAt: '2026-11-16T10:00:00.000000Z', ...changes } as SbomDetail;
}
function successor(changes: Record<string, unknown> = {}): SbomDetail {
  return detail({ sbomId: NEW, supersedesSbomId: OLD, adapterVersion: 'cyclonedx-json-v2',
    createdAt: '2026-11-17T10:00:00.000000Z', ...changes });
}
function post(path: string[], options: { origin?: string; query?: string; body?: string } = {}): Request {
  return new Request(`${ORIGIN}/api/browse/${path.join('/')}${options.query ?? ''}`, {
    method: 'POST', body: options.body ?? JSON.stringify(sbomReprocessBody()),
    headers: { origin: options.origin ?? ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
}

test('fixed reprocess command grants only existing human curator roles', () => {
  assert.deepEqual(sbomReprocessBody(), { schemaVersion: 'sbom-reprocess-v1' });
  assert.equal(sbomReprocessPath(OLD), `/api/v1/sboms/${OLD}/reprocess`);
  assert.throws(() => sbomReprocessPath('../evidence'), TypeError);
  for (const role of ['administrator', 'security_analyst']) assert.equal(canReprocessSbom(role, 'user'), true);
  for (const role of ['viewer', 'developer', 'project_owner', undefined]) assert.equal(canReprocessSbom(role, 'user'), false);
  assert.equal(canReprocessSbom('administrator', 'agent'), false);
  assert.equal(canReprocessSbom('administrator', 'service'), false);
});

test('new reading binds exact reviewed document and server adapter without guessing latest', () => {
  const previous = detail();
  const original = JSON.stringify(previous);
  assert.equal(readSbomReprocessResponse(successor(), previous)?.sbomId, NEW);
  assert.equal(readSbomReprocessResponse(successor({ adapterVersion: 'cyclonedx-json-v9' }), previous)?.adapterVersion, 'cyclonedx-json-v9');
  assert.equal(JSON.stringify(previous), original);
  for (const changed of [
    { sbomId: OLD }, { supersedesSbomId: EVIDENCE }, { evidenceId: NEW },
    { subjectKind: 'repository_revision' }, { subjectIdentity: `sha256:${'b'.repeat(64)}` },
    { format: 'spdx-json', specVersion: 'SPDX-2.3' }, { specVersion: '1.5' },
    { adapterVersion: 'cyclonedx-json-v1' }, { adapterVersion: 'BAD adapter' }, { adapterVersion: 'spdx-json-v1' },
    { supersededBySbomId: EVIDENCE }, { repositoryId: REPO },
    { createdAt: 'invalid' }, { createdAt: '2020-01-01T00:00:00Z' },
  ]) assert.equal(readSbomReprocessResponse(successor(changed), previous), null, JSON.stringify(changed));
  const missing = { ...successor() }; delete missing.repositoryId;
  assert.equal(readSbomReprocessResponse(missing, previous), null);
  assert.equal(readSbomReprocessResponse(successor(), detail({ supersededBySbomId: NEW })), null);
});

test('repository binding is mandatory for reprocessing but old read-only DTOs remain readable', () => {
  const identity = `git:sha1:${'c'.repeat(40)}`;
  const previous = detail({ repositoryId: REPO, subjectKind: 'repository_revision', subjectIdentity: identity });
  const next = successor({ repositoryId: REPO, subjectKind: 'repository_revision', subjectIdentity: identity });
  assert.equal(readSbomReprocessResponse(next, previous)?.repositoryId, REPO);
  assert.equal(readSbomReprocessResponse({ ...next, repositoryId: NEW }, previous), null);
  assert.equal(readSbomReprocessResponse(next, { ...previous, repositoryId: null }), null);
  const legacy = { ...previous }; delete legacy.repositoryId;
  assert.ok(readSbomDetail(legacy, OLD));
  assert.equal(readSbomReprocessResponse(next, legacy), null);
  assert.equal(readSbomDetail({ ...previous, repositoryId: 'invalid' }, OLD), null);
});

test('new command and result bindings reject control-suffixed identities and invalid UTC dates', () => {
  for (const suffix of ['\n', '\r', '\r\n']) {
    assert.throws(() => sbomReprocessPath(OLD + suffix), TypeError);
    assert.equal(readSbomReprocessResponse(successor({ sbomId: NEW + suffix }), detail()), null);
    assert.equal(readSbomReprocessResponse(successor({ evidenceId: EVIDENCE + suffix }), detail({ evidenceId: EVIDENCE + suffix })), null);
    const subject = `sha256:${'a'.repeat(64)}${suffix}`;
    assert.equal(readSbomReprocessResponse(successor({ subjectIdentity: subject }), detail({ subjectIdentity: subject })), null);
    const repository = { repositoryId: REPO + suffix, subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'c'.repeat(40)}` };
    assert.equal(readSbomReprocessResponse(successor(repository), detail(repository)), null);
    const revision = { repositoryId: REPO, subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'c'.repeat(40)}${suffix}` };
    assert.equal(readSbomReprocessResponse(successor(revision), detail(revision)), null);
    assert.equal(readSbomReprocessResponse(successor({ adapterVersion: `cyclonedx-json-v2${suffix}` }), detail()), null);
    assert.equal(readSbomReprocessResponse(successor({ createdAt: `2026-11-17T10:00:00.000000Z${suffix}` }), detail()), null);
  }
  assert.ok(readSbomReprocessResponse(successor({ createdAt: '2026-11-17T10:00:00+00:00' }), detail({ createdAt: '2026-11-16T10:00:00.123456+00:00' })));
  assert.equal(readSbomReprocessResponse(successor({ createdAt: '2026-02-30T10:00:00+00:00' }), detail()), null);
});

test('proxy forwards only the exact UUID POST without opening registration, reads or raw routes', async () => {
  const path = ['sboms', OLD, 'reprocess'];
  let calls = 0;
  const fetcher = (async (input, init) => {
    calls++;
    assert.equal(new URL(String(input)).pathname, `/api/v1/sboms/${OLD}/reprocess`);
    assert.equal(init?.method, 'POST');
    assert.equal(init?.redirect, 'error');
    assert.equal(init?.cache, 'no-store');
    assert.ok(init?.body instanceof Uint8Array);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(init.body)), sbomReprocessBody());
    return Response.json(successor(), { status: 201 });
  }) as typeof fetch;
  assert.equal((await proxyChange(post(path), path, CONFIG, fetcher)).status, 201);
  for (const rejected of [['sboms'], ['sboms', OLD], ['sboms', OLD, 'evidence'], ['sboms', OLD, 'raw'],
    ['sboms', 'invalid', 'reprocess'], [...path, 'extra']]) {
    assert.equal((await proxyChange(post(rejected), rejected, CONFIG, fetcher)).status, 400);
  }
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`), path, CONFIG, fetcher)).status, 400);
  assert.equal((await proxyChange(post(path, { query: '?adapter=cyclonedx-json-v9' }), path, CONFIG, fetcher)).status, 400);
  assert.equal((await proxyChange(post(path, { origin: 'https://foreign.example' }), path, CONFIG, fetcher)).status, 403);
  assert.equal((await proxyChange(post(path, { body: 'a'.repeat(8193) }), path, CONFIG, fetcher)).status, 400);
  assert.equal(calls, 1);
});

test('proxy retains actionable SBOM errors and never relays private storage diagnostics', async () => {
  const path = ['sboms', OLD, 'reprocess'];
  for (const [status, code] of [[409, 'SBOM_ALREADY_CURRENT'], [409, 'SBOM_SUPERSEDED'], [503, 'SBOM_INGEST_PAUSED'],
    [503, 'SBOM_EVIDENCE_UNAVAILABLE'], [503, 'SBOM_ADAPTER_UNAVAILABLE']] as const) {
    const fetcher = (async () => Response.json({ error: { code, message: 'PRIVATE_OBJECT_KEY', details: { key: 'PRIVATE_OBJECT_KEY' } } }, { status })) as typeof fetch;
    const response = await proxyChange(post(path), path, CONFIG, fetcher);
    assert.equal(response.status, status);
    const body = await response.json();
    assert.equal(body.error.code, code);
    assert.equal(JSON.stringify(body).includes('PRIVATE_'), false);
    assert.equal(response.headers.get('cache-control'), 'no-store');
  }
});

test('normal browser mutation client preserves sanitized SBOM outcomes through the proxy', async () => {
  const original = globalThis.fetch, path = ['sboms', OLD, 'reprocess'];
  try {
    for (const [status, code] of [[409, 'SBOM_ALREADY_CURRENT'], [409, 'SBOM_SUPERSEDED'], [503, 'SBOM_EVIDENCE_UNAVAILABLE']] as const) {
      const upstream = (async () => Response.json({ error: { code, message: 'PRIVATE_STORAGE_DETAIL' } }, { status })) as typeof fetch;
      globalThis.fetch = (async () => proxyChange(post(path), path, CONFIG, upstream)) as typeof fetch;
      await assert.rejects(postApi(sbomReprocessPath(OLD), sbomReprocessBody(), { kind: 'development', subject: 'local-admin' }, null), (error: unknown) => error instanceof ApiError && error.code === code && error.status === status && !error.message.includes('PRIVATE_'));
    }
  } finally { globalThis.fetch = original; }
});
