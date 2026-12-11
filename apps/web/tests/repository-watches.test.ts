import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalSourceUrl, readAssessmentJob } from '../lib/assessments.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import {
  canManageWatches, intervalText, readRepositoryWatch, readRepositoryWatches, validBranch, watchActionPath, watchCreateBody, watchesPath, watchUpdateBody, WATCH_INTERVALS,
} from '../lib/repository-watches.ts';

const PROJECT = '00000000-0000-4000-8000-000000000001';
const WATCH = '00000000-0000-4000-8000-000000000002';
const REPOSITORY = '00000000-0000-4000-8000-000000000003';
const PROFILE = '00000000-0000-4000-8000-000000000004';
const JOB = '00000000-0000-4000-8000-000000000005';
const USER = '00000000-0000-4000-8000-000000000006';
const TIME = '2026-12-09T12:00:00.000001Z';
const SHA = 'a'.repeat(40);

function watch(changes: Record<string, unknown> = {}) {
  return {
    schemaVersion: 'repository-watch-v1', watchId: WATCH, projectId: PROJECT, repositoryId: REPOSITORY, profileId: PROFILE, provider: 'github',
    repositoryUrl: 'https://github.com/example/project', branch: 'main', intervalSeconds: 86400, enabled: true, state: 'scheduled', revision: 1,
    nextDueAt: TIME, lastCheckedAt: TIME, lastDecision: 'enqueued', lastResolvedSha: SHA, lastCompletedSha: null, lastCompletedAt: null,
    lastAssessment: { jobId: JOB, status: 'queued', resolvedSha: null, scanId: null, errorCode: null, createdAt: TIME },
    createdBy: { actorType: 'user', actorId: USER }, createdAt: TIME, updatedAt: TIME, ...changes,
  };
}

test('source URLs accept github.com and Gitea-shaped origins in canonical form only', () => {
  assert.equal(canonicalSourceUrl('https://github.com/Acme/Widget.git'), 'https://github.com/acme/widget');
  assert.equal(canonicalSourceUrl('https://Git.Example.org:3000/Team/App.git'), 'https://git.example.org:3000/team/app');
  assert.equal(canonicalSourceUrl('https://git.example.org:443/team/app/'), 'https://git.example.org/team/app');
  for (const value of [
    'http://git.example.org/team/app', 'https://127.0.0.1/team/app', 'https://user:pw@git.example.org/team/app', 'https://git.example.org/team/app?x=1',
    'https://git.example.org/team/app#x', 'https://git.example.org/team/app/src', 'https://git.example.org/team/..', 'https://localhost/team/app',
    'https://github.com:443/a/b', 'https://api.github.com/a/b', 'https://git.example.org:70000/a/b', 'https://git.example.org/a%2Fb/c',
  ]) assert.equal(canonicalSourceUrl(value), null, value);
});

test('assessment history accepts Gitea repositories that the API admitted', () => {
  const job = {
    schemaVersion: 'external-assessment-v1', jobId: JOB, profileId: PROFILE, profileDigest: `sha256:${'b'.repeat(64)}`, manifestDigest: `sha256:${'c'.repeat(64)}`, status: 'queued',
    repositoryUrl: 'https://git.example.org/team/app', requestedRef: 'branch:main', resolvedSha: null, providerRepositoryId: null, subjectDigest: null, treeDigest: null, archiveDigest: null,
    sourceBinding: null, createdAt: TIME, updatedAt: TIME, expiresAt: TIME, attempt: 0, scanId: null, errorCode: null, assessmentScope: 'quick', overallClean: null,
  };
  assert.ok(readAssessmentJob(job));
  assert.equal(readAssessmentJob({ ...job, repositoryUrl: 'https://Git.Example.org/team/app' }), null);
});

test('watch DTOs are strict about state, schedule and last assessment', () => {
  const value = readRepositoryWatch(watch(), WATCH);
  assert.ok(value);
  assert.equal(value.lastAssessment?.jobId, JOB);
  assert.ok(readRepositoryWatch(watch({ enabled: false, state: 'paused', nextDueAt: null })));
  assert.ok(readRepositoryWatch(watch({ provider: 'gitea', repositoryUrl: 'https://git.example.org/team/app', lastAssessment: null })));
  assert.ok(readRepositoryWatch(watch({ lastCompletedSha: SHA, lastCompletedAt: TIME, lastAssessment: { jobId: JOB, status: 'completed', resolvedSha: SHA, scanId: REPOSITORY, errorCode: null, createdAt: TIME } })));
  for (const changes of [
    { schemaVersion: 'repository-watch-v2' }, { watchId: 'x' }, { enabled: false }, { state: 'paused' }, { nextDueAt: null }, { intervalSeconds: 3600 },
    { intervalSeconds: 8 * 86400 }, { branch: '../main' }, { provider: 'gitlab' }, { provider: 'gitea' }, { repositoryUrl: 'https://GitHub.com/example/project' },
    { lastDecision: 'deleted' }, { lastCompletedSha: SHA }, { lastResolvedSha: 'A'.repeat(40) }, { createdBy: { actorType: 'service', actorId: USER } },
    { lastAssessment: { jobId: JOB, status: 'queued' } }, { lastAssessment: { jobId: JOB, status: 'exploded', resolvedSha: null, scanId: null, errorCode: null, createdAt: TIME } },
  ]) assert.equal(readRepositoryWatch(watch(changes)), null, JSON.stringify(changes));
  assert.equal(readRepositoryWatch(watch(), REPOSITORY), null);
});

test('watch lists are bounded, unique and scoped to the requested project', () => {
  const page = { schemaVersion: 'repository-watch-list-v1', items: [watch()], nextOffset: null };
  assert.equal(readRepositoryWatches(page, PROJECT)?.items.length, 1);
  assert.equal(readRepositoryWatches(page, REPOSITORY), null);
  assert.equal(readRepositoryWatches({ ...page, items: [watch(), watch()] }), null);
  assert.equal(readRepositoryWatches({ ...page, nextOffset: -1 }), null);
  assert.equal(watchesPath(PROJECT), `/api/v1/external-assessments/watches?limit=25&offset=0&projectId=${PROJECT}`);
  assert.equal(watchesPath(), '/api/v1/external-assessments/watches?limit=25&offset=0');
});

test('create and update bodies are validated before sending', () => {
  assert.deepEqual(watchCreateBody({ projectId: PROJECT, repositoryUrl: ' https://github.com/Example/Project.git ', branch: 'release/1', intervalSeconds: 21600, profileId: PROFILE }), {
    schemaVersion: 'repository-watch-create-v1', projectId: PROJECT, repositoryUrl: 'https://github.com/example/project', branch: 'release/1', intervalSeconds: 21600, profileId: PROFILE,
  });
  for (const input of [
    { repositoryUrl: 'https://gitlab.com', branch: 'main', intervalSeconds: 86400 },
    { repositoryUrl: 'https://github.com/a/b', branch: 'a..b', intervalSeconds: 86400 },
    { repositoryUrl: 'https://github.com/a/b', branch: 'main', intervalSeconds: 3600 },
  ]) assert.equal(watchCreateBody({ projectId: PROJECT, profileId: PROFILE, ...input }), null);
  assert.equal(watchCreateBody({ projectId: 'project', repositoryUrl: 'https://github.com/a/b', branch: 'main', intervalSeconds: 86400, profileId: PROFILE }), null);
  assert.deepEqual(watchUpdateBody({ enabled: false }), { schemaVersion: 'repository-watch-update-v1', enabled: false });
  assert.equal(watchUpdateBody({}), null);
  assert.equal(watchUpdateBody({ intervalSeconds: 60 }), null);
  assert.equal(watchUpdateBody({ branch: '' }), null);
  assert.ok(validBranch('feature/x') && !validBranch('.hidden') && !validBranch('a b'));
  assert.equal(watchActionPath(WATCH, 'scan'), `/api/v1/external-assessments/watches/${WATCH}/scan`);
  assert.equal(watchActionPath('../x', 'remove'), null);
  assert.deepEqual(WATCH_INTERVALS.map(item => intervalText(item.seconds)), WATCH_INTERVALS.map(item => item.label));
  assert.equal(intervalText(172800), 'Every 2 days');
});

test('only administrators and security analysts manage watches', () => {
  assert.ok(canManageWatches({ actor_type: 'user', role: 'administrator' }));
  assert.ok(canManageWatches({ actor_type: 'user', role: 'security_analyst' }));
  for (const actor of [{ actor_type: 'user', role: 'project_owner' }, { actor_type: 'user', role: 'viewer' }, { actor_type: 'service', role: 'administrator' }, null]) assert.equal(canManageWatches(actor), false);
});

test('the browser proxy allows only the fixed watch routes', async () => {
  const config = { apiBaseUrl: 'http://api.local', allowDevelopment: true };
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const request = (path: string) => new Request(`http://web.local/api/browse/${path}`, { headers: { 'x-vulnweave-user': 'local-admin' } });
  const change = (path: string) => new Request(`http://web.local/api/browse/${path}`, { method: 'POST', body: '{}', headers: { origin: 'http://web.local', 'content-type': 'application/json', 'x-vulnweave-user': 'local-admin' } });
  for (const path of [['external-assessments', 'watches'], ['external-assessments', 'watches', WATCH]]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 200);
  }
  for (const path of [['external-assessments', 'watches'], ...['settings', 'scan', 'remove'].map(action => ['external-assessments', 'watches', WATCH, action])]) {
    assert.equal((await proxyChange(change(path.join('/')), path, config, fetcher)).status, 200, path.join('/'));
  }
  for (const path of [['external-assessments', 'watches', 'x'], ['external-assessments', 'watches', WATCH, 'resolve'], ['external-assessments', 'watches', WATCH, 'scan', 'now']]) {
    assert.equal((await proxyGet(request(path.join('/')), path, config, fetcher)).status, 400);
    assert.equal((await proxyChange(change(path.join('/')), path, config, fetcher)).status, 400);
  }
});
