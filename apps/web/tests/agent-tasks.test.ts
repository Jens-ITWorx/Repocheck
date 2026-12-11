import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cancelBody, findingAgentTaskPage, newIdempotencyKey, prepareBody, readTaskSelection, readTasks, verifyBody } from '../lib/agent-tasks.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const TASK = 'b1234567-b123-4123-8123-a123456789ab';
const AGENT = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-24T12:00:00.000000Z';
const ORIGIN = 'http://web.local';

function task(changes: Record<string, unknown> = {}) {
  return {
    taskId: TASK, findingId: FINDING, repositoryId: AGENT, baseRevision: 'a'.repeat(40), agentIdentityId: AGENT,
    capabilities: ['read_repository'], status: 'prepared', createdAt: TIME, expiresAt: TIME, attribution: null, branchName: null,
    pullRequest: null, cancelledAt: null, contextDigest: `sha256:${'b'.repeat(64)}`, lessonCount: 1, latestOutcome: null, version: 1, ...changes,
  };
}

const attribution = { provider: 'OpenAI', model: 'gpt-5-codex', harness: 'codex-cli', harnessVersion: null, startedAt: TIME };

test('a lesson task link identifies one retained task and its parent Finding', () => {
  const url = new URL(findingAgentTaskPage(FINDING, TASK)!, ORIGIN);
  assert.equal(url.pathname, `/findings/${FINDING}`);
  assert.equal(url.hash, `#agent-tasks-${FINDING}`);
  assert.deepEqual(readTaskSelection(url.searchParams), { id: TASK, invalid: false });
  url.searchParams.append('agentTaskId', TASK);
  assert.deepEqual(readTaskSelection(url.searchParams), { id: null, invalid: true });
  assert.equal(findingAgentTaskPage(FINDING, `${TASK}\n`), null);
  assert.equal(readTasks({ items: [task()] }, FINDING, TASK)?.[0].taskId, TASK);
  assert.equal(readTasks({ items: [task()] }, FINDING, AGENT), null);
  assert.equal(readTasks({ items: [task(), task()] }, FINDING, TASK), null);
  assert.equal(readTasks({ items: [task({ findingId: AGENT })] }, FINDING, TASK), null);
});

test('task lesson references preserve version and purpose without duplicate claims', () => {
  const reference = { lessonId: AGENT, version: 2, purpose: 'task_preparation' };
  const requested = { ...reference, purpose: 'agent_request' };
  assert.deepEqual(readTasks({ items: [task({ lessonReferences: [reference, requested] })] }, FINDING, TASK)?.[0].lessonReferences, [reference, requested]);
  assert.equal(readTasks({ items: [task()] }, FINDING, TASK)?.[0].lessonReferences, null);
  assert.equal(readTasks({ items: [task({ lessonReferences: [reference, reference] })] }, FINDING, TASK), null);
  assert.equal(readTasks({ items: [task({ lessonReferences: [{ ...reference, version: 0 }] })] }, FINDING, TASK), null);
});

test('tasks never grant forbidden capabilities and started tasks are attributed', () => {
  assert.equal(readTasks({ items: [task()] }, FINDING)?.length, 1);
  assert.equal(readTasks({ items: [task({ status: 'started', attribution, pullRequest: { fullName: 'team/service', number: 7, headSha: 'c'.repeat(40) } })] }, FINDING)?.[0].pullRequest?.number, 7);
  for (const bad of [
    task({ capabilities: ['merge'] }),
    task({ status: 'started' }),
    task({ attribution }),
    task({ findingId: TASK }),
    task({ baseRevision: 'HEAD' }),
  ]) {
    assert.equal(readTasks({ items: [bad] }, FINDING), null);
  }
  assert.deepEqual(prepareBody(FINDING, AGENT, ['read_repository'], [], 'ui-1'), {
    schemaVersion: 'agent-task-prepare-v1', findingId: FINDING, agentIdentityId: AGENT, capabilities: ['read_repository'], tags: [], ttlHours: 72, idempotencyKey: 'ui-1',
  });
  assert.deepEqual(cancelBody(3), { schemaVersion: 'agent-task-cancel-v1', expectedVersion: 3 });
  assert.equal(newIdempotencyKey(() => 'x'), 'ui-x');
});

test('proxy admits task list, prepare and cancel only', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/agent-tasks?findingId=${FINDING}`, { headers }), ['agent-tasks'], config, fetcher)).status, 200);
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  assert.equal((await post(['agent-tasks'])).status, 200);
  assert.equal((await post(['agent-tasks', TASK, 'cancel'])).status, 200);
  assert.equal((await post(['agent-tasks', TASK, 'outcomes'])).status, 200);
  for (const path of [['agent-tasks', TASK, 'start'], ['agent-tasks', TASK, 'link'], ['agents', 'mcp']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});

test('outcomes: only inconclusive carries a reason; verify bodies carry no claim', () => {
  const outcome = (changes: Record<string, unknown>) => task({ status: 'started', attribution, latestOutcome: { result: 'fixed', reason: null, headSha: 'e'.repeat(40), recordedAt: TIME, ...changes } });
  assert.equal(readTasks({ items: [outcome({})] }, FINDING)?.[0].latestOutcome?.result, 'fixed');
  assert.equal(readTasks({ items: [outcome({ result: 'inconclusive', reason: 'head_not_scanned' })] }, FINDING)?.[0].latestOutcome?.reason, 'head_not_scanned');
  assert.equal(readTasks({ items: [outcome({ reason: 'head_not_scanned' })] }, FINDING), null);
  assert.equal(readTasks({ items: [outcome({ result: 'inconclusive' })] }, FINDING), null);
  assert.equal(readTasks({ items: [outcome({ result: 'resolved' })] }, FINDING), null);
  assert.deepEqual(verifyBody(), { schemaVersion: 'agent-task-verify-v1' });
});
