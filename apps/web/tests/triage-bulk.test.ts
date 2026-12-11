import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BULK_LIMIT, bulkBody, bulkSummary, readBulkResult, refusalText } from '../lib/triage-bulk.ts';
import { proxyChange } from '../lib/proxy.ts';
import type { FindingDTO } from '../lib/types.ts';

const ORIGIN = 'http://web.local';
const API = 'http://api.internal:8000';

function id(n: number): string {
  return `a1234567-b123-4123-8123-${String(n).padStart(12, '0')}`;
}

function row(n: number, version = n): FindingDTO {
  return { findingId: id(n), title: `Finding ${n}`, work: { status: 'triaged', assigneeUserId: null, dueOn: null, version, overdue: false } } as FindingDTO;
}

test('bulk bodies send the on-screen version of each selected row, in page order', () => {
  const rows = [row(1, 3), row(2, 0), row(3, 7)];
  const member = id(90);
  const body = bulkBody({ action: 'assign', assigneeUserId: member }, rows, new Set([id(3), id(1)]));
  assert.deepEqual(body, {
    schemaVersion: 'finding-work-bulk-v1', action: 'assign', assigneeUserId: member,
    items: [{ findingId: id(1), expectedVersion: 3 }, { findingId: id(3), expectedVersion: 7 }],
  });
  // Selections of rows no longer on the page are not sent.
  assert.equal(bulkBody({ action: 'plan', dueOn: '2026-12-01' }, rows, new Set([id(9)])), null);
  const many = Array.from({ length: BULK_LIMIT + 1 }, (_, index) => row(index));
  assert.equal(bulkBody({ action: 'plan', dueOn: null }, many, new Set(many.map((item) => item.findingId))), null);
});

test('bulk results must answer exactly the sent items and their counts', () => {
  const sent = [id(1), id(2)];
  const good = {
    action: 'assign', applied: 1, refused: 1,
    results: [
      { findingId: id(1), outcome: 'applied', code: null, version: 4 },
      { findingId: id(2), outcome: 'refused', code: 'WORK_VERSION_CONFLICT', version: null },
    ],
  };
  const result = readBulkResult(good, sent);
  assert.equal(result?.refused, 1);
  assert.match(bulkSummary(result!), /1 of 2 findings\. 1 was refused/);
  assert.equal(refusalText('WORK_VERSION_CONFLICT'), 'changed since you loaded the list');
  assert.equal(refusalText('SOMETHING_NEW'), 'refused');
  for (const bad of [
    { ...good, applied: 2 },
    { ...good, results: good.results.slice(0, 1) },
    { ...good, results: [...good.results].reverse() },
    { ...good, results: [{ ...good.results[0] }, { ...good.results[1], code: null }] },
    { ...good, action: 'set_status' },
  ]) {
    assert.equal(readBulkResult(bad, sent), null);
  }
});

test('proxy admits the one bulk route and nothing near it', async () => {
  const seen: string[] = [];
  const fetcher = (async (input) => {
    seen.push(new URL(String(input)).pathname);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' as const };
  const post = (path: string[]) => new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
  assert.equal((await proxyChange(post(['finding-work', 'bulk']), ['finding-work', 'bulk'], config, fetcher)).status, 200);
  for (const path of [['finding-work'], ['finding-work', 'delete'], ['finding-work', 'bulk', 'x'], ['findings', 'bulk'], ['work', 'bulk']]) {
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400, path.join('/'));
  }
  assert.deepEqual(seen, ['/api/v1/finding-work/bulk']);
});
