import assert from 'node:assert/strict';
import test from 'node:test';
import { lessonCataloguePath, readLessonCatalogue } from '../lib/lesson-catalogue.ts';
import { createBody, searchBody } from '../lib/lessons.ts';
import { proxyGet, proxyChange } from '../lib/proxy.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const organisation = id(1), project = id(2), selection = { scope: 'project' as const, projectId: project };
const summary = (n: number) => ({ lessonId: id(n + 10), key: `SEC-LESSON-${String(n).padStart(3, '0')}`, scope: 'project', projectId: project, title: 'Recommendation', appliesTo: ['docker'], activeVersion: null, latestVersion: 1, latestStatus: 'proposed', pendingReview: true });
const page = () => ({ schemaVersion: 'lesson-catalogue-page-v1', organisationId: organisation, ...selection, items: Array.from({ length: 25 }, (_, n) => summary(n)), nextCursor: 'opaque.cursor' });

test('catalogue binds tenant/project, reports continuation and refuses misleading summaries', () => {
  const value = page(); assert.equal(readLessonCatalogue(value, organisation, selection, null)?.items.length, 25);
  assert.equal(readLessonCatalogue(value, organisation, selection, null)?.nextCursor, 'opaque.cursor');
  for (const changed of [
    { ...value, organisationId: id(3) }, { ...value, projectId: id(3) }, { ...value, scope: 'all' }, { ...value, nextCursor: '\n' },
    { ...value, items: value.items.slice(0, 1) }, { ...value, items: [...value.items, summary(26)] },
    { ...value, items: [summary(1), summary(1)], nextCursor: null },
    { ...value, items: [{ ...summary(1), projectId: id(3) }], nextCursor: null },
    { ...value, items: [{ ...summary(1), scope: 'organisation' }], nextCursor: null },
    { ...value, items: [{ ...summary(1), key: 'SEC-A-1\n' }], nextCursor: null },
    { ...value, items: [{ ...summary(1), activeVersion: 3 }], nextCursor: null },
  ]) assert.equal(readLessonCatalogue(changed, organisation, selection, null), null);
  assert.equal(readLessonCatalogue(value, organisation, selection, value.nextCursor), null);
  const org = { scope: 'organisation' as const, projectId: null };
  assert.equal(readLessonCatalogue({ ...value, ...org }, organisation, org, null), null);
  assert.ok(readLessonCatalogue({ ...value, items: [{ ...summary(1), scope: 'organisation', projectId: null }], nextCursor: null }, organisation, selection, null));
});

test('catalogue paths preserve exact cursor bytes and scoped lesson bodies keep old defaults', () => {
  const path = lessonCataloguePath(selection, '+/cursor='); assert.ok(path);
  assert.equal(new URL(path, 'http://local').searchParams.get('cursor'), '+/cursor=');
  assert.equal(new URL(path, 'http://local').searchParams.get('limit'), '25');
  assert.equal(lessonCataloguePath({ scope: 'all', projectId: project }, null), null);
  assert.equal(lessonCataloguePath({ scope: 'project', projectId: project + '\n' }, null), null);
  assert.equal(lessonCataloguePath(selection, ''), null);
  const draft = { title: 'T', problem: 'P', instruction: 'I', appliesTo: ['docker'], findingId: null, confidence: 'low' as const };
  assert.equal(createBody('SEC-A-1', draft, project).projectId, project);
  assert.equal(searchBody(['docker'], null, project).projectId, project);
  assert.equal('projectId' in createBody('SEC-A-1', draft), false);
  assert.equal('projectId' in searchBody(['docker']), false);
});

test('browser proxy admits only the fixed catalogue read and keeps mutation paths closed', async () => {
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' }; let upstream = '';
  const fetcher = (async (input: RequestInfo | URL) => { upstream = String(input); return Response.json(page()); }) as typeof fetch;
  const url = 'http://web.local/api/browse/lessons/catalogue?scope=project&projectId=' + project;
  assert.equal((await proxyGet(new Request(url, { headers }), ['lessons', 'catalogue'], config, fetcher)).status, 200);
  assert.equal(new URL(upstream).pathname, '/api/v1/lessons/catalogue');
  assert.equal((await proxyGet(new Request(url, { headers }), ['lessons', 'catalogue', 'export'], config, fetcher)).status, 400);
  assert.equal((await proxyChange(new Request(url, { method: 'POST', headers: { ...headers, origin: 'http://web.local', 'content-type': 'application/json' }, body: '{}' }), ['lessons', 'catalogue'], config, fetcher)).status, 400);
});
