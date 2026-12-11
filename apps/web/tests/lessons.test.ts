import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createBody, lessonVersionPage, parseTags, readLesson, readLessonList, readLessonVersionDetail, readLessonVersionSelection, readLessonVersionTaskPage, readRetrieval, reviewBody, searchBody, validKey } from '../lib/lessons.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const LESSON = 'a1234567-b123-4123-8123-a123456789ab';
const AUTHOR = 'b1234567-b123-4123-8123-a123456789ab';
const REVIEWER = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-24T12:00:00.000000Z';
const ORIGIN = 'http://web.local';

function version(changes: Record<string, unknown> = {}) {
  return {
    version: 1, status: 'active', title: 'Run containers as non-root', problem: 'Root widens impact.', instruction: 'Use an unprivileged user.',
    appliesTo: ['docker'], exceptions: [], evidence: [{ kind: 'finding', id: LESSON }], contradicts: [], confidence: 'high',
    contentDigest: `sha256:${'a'.repeat(64)}`, authorUserId: AUTHOR, createdAt: TIME, reviewedByUserId: REVIEWER, reviewedAt: TIME, statusChangedAt: TIME, uses: 3,
    ...changes,
  };
}

test('retained lesson URLs admit one canonical version', () => {
  const url = new URL(lessonVersionPage(LESSON, 2)!, ORIGIN);
  assert.equal(url.pathname, `/lessons/${LESSON}`);
  assert.deepEqual(readLessonVersionSelection(url.searchParams), { version: 2, invalid: false });
  for (const search of ['version=02', 'version=0', 'version=2&version=2', 'version=2147483648']) {
    assert.deepEqual(readLessonVersionSelection(new URLSearchParams(search)), { version: null, invalid: true });
  }
  assert.equal(lessonVersionPage(`../${LESSON}`, 2), null);
});

test('retained lesson detail binds the version and parent lesson', () => {
  const detail = { schemaVersion: 'lesson-version-detail-v1', lessonId: LESSON, key: 'SEC-CONTAINER-004', projectId: null, scope: 'organisation', version: version({ status: 'superseded' }) };
  assert.equal(readLessonVersionDetail(detail, LESSON, 1)?.version.status, 'superseded');
  assert.equal(readLessonVersionDetail(detail, LESSON, 2), null);
  assert.equal(readLessonVersionDetail(detail, AUTHOR, 1), null);
  assert.equal(readLessonVersionDetail({ ...detail, scope: 'project' }, LESSON, 1), null);
  assert.equal(readLessonVersionDetail({ ...detail, schemaVersion: 'legacy' }, LESSON, 1), null);
});

test('retained lesson task pages bind version, anchor, order and retrieval purposes', () => {
  const items = [
    { taskId: REVIEWER, findingId: LESSON, createdAt: TIME, purposes: ['task_preparation', 'agent_request'] },
    { taskId: AUTHOR, findingId: LESSON, createdAt: TIME, purposes: ['task_preparation'] },
  ];
  const page = { schemaVersion: 'lesson-version-tasks-v1', lessonId: LESSON, version: 2, before: null, items, nextBefore: null };
  assert.deepEqual(readLessonVersionTaskPage(page, LESSON, 2, null), { items, nextBefore: null });
  assert.equal(readLessonVersionTaskPage(page, LESSON, 1, null), null);
  assert.equal(readLessonVersionTaskPage(page, LESSON, 2, AUTHOR), null);
  assert.equal(readLessonVersionTaskPage({ ...page, items: [...items].reverse() }, LESSON, 2, null), null);
  assert.equal(readLessonVersionTaskPage({ ...page, nextBefore: AUTHOR }, LESSON, 2, null), null);
  assert.equal(readLessonVersionTaskPage({ ...page, items: [{ ...items[0], purposes: ['agent_request', 'agent_request'] }] }, LESSON, 2, null), null);
});

test('lesson detail enforces review separation and a single active version', () => {
  const detail = { lessonId: LESSON, key: 'SEC-CONTAINER-004', projectId: null, scope: 'organisation', createdAt: TIME, activeVersion: 1, versions: [version()] };
  assert.equal(readLesson(detail, LESSON)?.activeVersion, 1);
  for (const bad of [
    { ...detail, versions: [version({ reviewedByUserId: AUTHOR })] },
    { ...detail, versions: [version({ status: 'proposed' })] },
    { ...detail, versions: [version(), version({ version: 2 })], activeVersion: 2 },
    { ...detail, activeVersion: null },
    { ...detail, key: 'sec-lowercase' },
  ]) {
    assert.equal(readLesson(bad, LESSON), null);
  }
});

test('retrieval is a recommendation with evidence and visible conflicts', () => {
  const lesson = { key: 'SEC-A-1', version: 2, title: 'T', scope: 'project', appliesTo: ['docker'], matchedTags: ['docker'], instruction: 'Do X.', exceptions: [], evidenceCount: 1, confidence: 'medium', conflictsWith: ['SEC-B-1'] };
  const answer = { schemaVersion: 'lesson-context-v1', category: 'recommended_lesson', notice: 'n', retrievalId: LESSON, lessons: [lesson], truncated: false };
  assert.deepEqual(readRetrieval(answer)?.lessons[0].conflictsWith, ['SEC-B-1']);
  assert.equal(readRetrieval({ ...answer, category: 'required_policy' }), null);
  assert.equal(readRetrieval({ ...answer, lessons: [{ ...lesson, evidenceCount: 0 }] }), null);
  const listed = [{ lessonId: LESSON, key: 'SEC-A-1', scope: 'organisation', projectId: null, title: 'T', appliesTo: ['docker'], activeVersion: null, latestVersion: 1, latestStatus: 'proposed', pendingReview: true }];
  assert.equal(readLessonList({ items: listed, truncated: false })?.[0].pendingReview, true);
  assert.equal(readLessonList({ items: [{ ...listed[0], pendingReview: false }], truncated: false }), null);
});

test('input helpers', () => {
  assert.deepEqual(parseTags('Python, docker docker'), ['docker', 'python']);
  assert.equal(parseTags('Docker Compose!'), null);
  assert.equal(validKey('SEC-CONTAINER-004'), true);
  assert.equal(validKey('container'), false);
  assert.deepEqual(reviewBody(2, false), { schemaVersion: 'lesson-review-v1', version: 2, decision: 'reject' });
  const body = createBody('SEC-A-1', { title: ' T ', problem: 'P', instruction: 'I', appliesTo: ['docker'], findingId: null, confidence: 'low' });
  assert.deepEqual((body.content as { evidence: unknown[] }).evidence, []);
});

test('proxy admits lesson reads and the fixed lesson changes', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  assert.equal((await get(['lessons'])).status, 200);
  assert.equal((await get(['lessons', LESSON])).status, 200);
  assert.equal((await get(['lessons', 'search'])).status, 400);
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  for (const path of [['lessons'], ['lessons', 'search'], ['lessons', LESSON, 'versions'], ['lessons', LESSON, 'review'], ['lessons', LESSON, 'deprecate']]) {
    assert.equal((await post(path)).status, 200, path.join('/'));
  }
  for (const path of [['lessons', LESSON, 'delete'], ['lessons', 'x', 'review'], ['lessons', 'promote']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});

test('candidates: proven, bounded and never confident when flagged', async () => {
  const { readCandidates, promoteBody, dismissBody } = await import('../lib/lessons.ts');
  const candidate = (changes: Record<string, unknown> = {}) => ({
    candidateId: LESSON, patternKey: 'vulnerability:GHSA-8x2x-7p9g-9q4x', status: 'open', confidence: 'medium', flags: [],
    signals: { findings: 2, repositories: 1, verifiedFixes: 2, agentVerifiedFixes: 0, regressedAfterFix: 0, falsePositiveExceptions: 0 },
    suggestion: { title: 'Recurring vulnerability GHSA', problem: 'p', instruction: 'i', suggestedTags: ['python'] },
    evidence: [{ kind: 'remediation', id: LESSON }], ...changes,
  });
  assert.equal(readCandidates({ items: [candidate()] })?.[0].suggestion.suggestedTags[0], 'python');
  for (const bad of [
    candidate({ flags: ['regressed_after_fix'] }),
    candidate({ signals: { findings: 2, repositories: 1, verifiedFixes: 0, agentVerifiedFixes: 0, regressedAfterFix: 0, falsePositiveExceptions: 0 } }),
    candidate({ evidence: [] }),
    candidate({ status: 'promoted' }),
  ]) {
    assert.equal(readCandidates({ items: [bad] }), null);
  }
  assert.equal(readCandidates({ items: [candidate({ flags: ['regressed_after_fix'], confidence: 'low' })] })?.length, 1);
  assert.deepEqual(promoteBody('SEC-A-1', ['python']), { schemaVersion: 'lesson-candidate-promote-v1', key: 'SEC-A-1', appliesTo: ['python'] });
  assert.deepEqual(dismissBody('duplicate'), { schemaVersion: 'lesson-candidate-dismiss-v1', reason: 'duplicate' });
});

test('proxy admits candidate review and feedback, nothing else', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/lesson-candidates`, { headers }), ['lesson-candidates'], config, fetcher)).status, 200);
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  for (const path of [['lesson-candidates', 'generate'], ['lesson-candidates', LESSON, 'promote'], ['lesson-candidates', LESSON, 'dismiss'], ['lessons', 'feedback']]) {
    assert.equal((await post(path)).status, 200, path.join('/'));
  }
  for (const path of [['lesson-candidates', LESSON, 'activate'], ['lesson-candidates', 'x', 'promote']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});

test('outcomes are descriptive, consistent and never claim prevention', async () => {
  const { readOutcomes } = await import('../lib/lessons.ts');
  const TASK = 'd1234567-b123-4123-8123-a123456789ab';
  const outcomes = (changes: Record<string, unknown> = {}) => ({
    schemaVersion: 'lesson-outcomes-v1', lessonId: LESSON, key: 'SEC-DEPS-001', asOf: TIME, interpretation: 'descriptive',
    notice: 'Descriptive figures.', patterns: [{ patternKey: 'vulnerability:GHSA-1', source: 'evidence' }],
    versions: [{
      version: 1, status: 'active', activatedAt: TIME,
      uses: { total: 3, taskPreparation: 1, agentRequest: 1, unattributedUser: 1, unattributedService: 0 },
      tasks: { total: 1, notStarted: 0, fixed: 1, notFixed: 0, inconclusive: 0, noOutcome: 0, patternReintroduced: 0, smallSample: true },
      byAttribution: [{ provider: 'OpenAI', model: 'gpt-5-codex', harness: 'codex-cli', tasks: 1, fixed: 1, notFixed: 0, inconclusive: 0, noOutcome: 0, smallSample: true }],
      groupsTruncated: false, feedback: {},
    }],
    recurrence: { status: 'measured', activatedAt: TIME, windowDays: 10, windowStart: TIME, windowEnd: TIME, before: { newFindings: 1, regressions: 0 }, after: { newFindings: 1, regressions: 0 }, smallSample: true },
    prevented: null,
    tasks: [{ taskId: TASK, findingId: LESSON, version: 1, purpose: 'task_preparation', createdAt: TIME, result: 'fixed', reason: null, patternReintroduced: false,
      attribution: { provider: 'OpenAI', model: 'gpt-5-codex', harness: 'codex-cli', harnessVersion: null } }],
    tasksTruncated: false, caveats: ['not_causal', 'selection_not_randomised', 'small_sample'], ...changes,
  });
  const read = readOutcomes(outcomes(), LESSON);
  assert.equal(read?.versions[0].byAttribution[0].model, 'gpt-5-codex');
  assert.equal(read?.tasks[0].patternReintroduced, false);
  const base = outcomes();
  const version = base.versions[0];
  for (const bad of [
    outcomes({ prevented: 3 }),
    outcomes({ interpretation: 'causal' }),
    outcomes({ caveats: ['small_sample'] }),
    outcomes({ caveats: ['not_causal', 'selection_not_randomised', 'proven'] }),
    outcomes({ patterns: [] }),
    outcomes({ recurrence: { status: 'measured', activatedAt: TIME, windowDays: 400, windowStart: TIME, windowEnd: TIME, before: { newFindings: 0, regressions: 0 }, after: { newFindings: 0, regressions: 0 }, smallSample: true } }),
    outcomes({ versions: [{ ...version, uses: { ...version.uses, total: 9 } }] }),
    outcomes({ versions: [{ ...version, tasks: { ...version.tasks, patternReintroduced: 2 } }] }),
    outcomes({ versions: [{ ...version, byAttribution: [{ ...version.byAttribution[0], smallSample: false }] }] }),
    outcomes({ tasks: [{ ...base.tasks[0], result: 'inconclusive', patternReintroduced: true }] }),
    outcomes({ lessonId: TASK }),
  ]) {
    assert.equal(readOutcomes(bad, LESSON), null);
  }
  assert.equal(readOutcomes(outcomes({ patterns: [], recurrence: { status: 'not_measurable', reason: 'no_pattern' } }), LESSON)?.recurrence.status, 'not_measurable');
  assert.equal(readOutcomes(outcomes({ recurrence: { status: 'not_measurable', reason: 'no_pattern' } }), LESSON), null);
});

test('convergence scenes only link verified, in-app relationships', async () => {
  const { readConvergence } = await import('../lib/lessons.ts');
  const node = (id: string, kind: string, cluster: string, changes: Record<string, unknown> = {}) => ({
    id, entityRef: { type: kind, id: LESSON }, kind, label: id, clusterId: cluster, semanticState: 'active', riskBand: null,
    detailHref: null, metrics: {}, flags: [], ...changes,
  });
  const scene = (changes: Record<string, unknown> = {}) => {
    const nodes = [node('f', 'finding', 'cluster:history', { detailHref: `/findings/${LESSON}` }), node('l', 'lesson', 'cluster:knowledge'), node('t', 'agent_run', 'cluster:uses', { semanticState: 'verified' })];
    const edges = [{ id: 'e1', source: 'l', target: 'f', kind: 'derived_from' }, { id: 'e2', source: 'l', target: 't', kind: 'supplied_to' }];
    return {
      schemaVersion: '1', sceneType: 'learning_convergence', sceneId: `learning_convergence:${LESSON}`, nodes, edges, clusters: [], events: [],
      summary: { loadedNodeCount: nodes.length, loadedEdgeCount: edges.length, partial: false }, ...changes,
    };
  };
  assert.equal(readConvergence(scene(), LESSON)?.edges.length, 2);
  for (const bad of [
    scene({ sceneType: 'security_universe' }),
    scene({ edges: [{ id: 'e', source: 'l', target: 'missing', kind: 'derived_from' }], summary: { loadedNodeCount: 3, loadedEdgeCount: 1, partial: false } }),
    scene({ nodes: [node('f', 'finding', 'cluster:history', { detailHref: 'https://evil.example/' })], edges: [], summary: { loadedNodeCount: 1, loadedEdgeCount: 0, partial: false } }),
    scene({ nodes: [node('x', 'shader', 'cluster:history')], edges: [], summary: { loadedNodeCount: 1, loadedEdgeCount: 0, partial: false } }),
    scene({ summary: { loadedNodeCount: 99, loadedEdgeCount: 2, partial: false } }),
  ]) {
    assert.equal(readConvergence(bad, LESSON), null);
  }
});

test('proxy admits lesson outcomes and convergence reads only', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  assert.equal((await get(['lessons', LESSON, 'outcomes'])).status, 200);
  assert.equal((await get(['lessons', LESSON, 'convergence'])).status, 200);
  for (const path of [['lessons', LESSON, 'uses'], ['lessons', 'x', 'outcomes'], ['lessons', LESSON, 'outcomes', 'raw']]) {
    assert.equal((await get(path)).status, 400, path.join('/'));
  }
  const post = proxyChange(new Request(`${ORIGIN}/api/browse/lessons/${LESSON}/outcomes`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), ['lessons', LESSON, 'outcomes'], config, fetcher);
  assert.equal((await post).status, 400);
});

test('semantic retrieval explains every match and never claims meaning without the embedder', () => {
  const lesson = { key: 'SEC-A-1', version: 1, title: 'T', scope: 'organisation', appliesTo: ['docker'], matchedTags: [], matchedBy: ['meaning'], similarity: 0.74,
    instruction: 'Do X.', exceptions: [], evidenceCount: 1, confidence: 'medium', conflictsWith: [] };
  const answer = { schemaVersion: 'lesson-context-v1', category: 'recommended_lesson', notice: 'n', retrievalId: LESSON, semantic: { status: 'used', model: 'm' }, lessons: [lesson], truncated: false };
  assert.equal(readRetrieval(answer)?.lessons[0].similarity, 0.74);
  assert.equal(readRetrieval(answer)?.semantic, 'used');
  assert.equal(readRetrieval({ ...answer, semantic: { status: 'unavailable', model: null } }), null);
  assert.equal(readRetrieval({ ...answer, lessons: [{ ...lesson, matchedTags: ['docker'] }] }), null);
  assert.equal(readRetrieval({ ...answer, lessons: [{ ...lesson, similarity: null }] }), null);
  assert.equal(readRetrieval({ ...answer, lessons: [{ ...lesson, matchedBy: [] }] }), null);
  // Responses from before L02 (no matchedBy) still read as tag matches.
  const legacy = { ...answer, semantic: undefined, lessons: [{ ...lesson, matchedTags: ['docker'], matchedBy: undefined, similarity: undefined }] };
  assert.deepEqual(readRetrieval(legacy)?.lessons[0].matchedBy, ['tags']);
});

test('search bodies carry free text only when given', () => {
  assert.deepEqual(searchBody(['docker'], '  root   image '), { schemaVersion: 'lesson-search-v1', tags: ['docker'], query: 'root image', limit: 10 });
  assert.deepEqual(searchBody(['docker'], '   '), { schemaVersion: 'lesson-search-v1', tags: ['docker'], limit: 10 });
});
