import assert from 'node:assert/strict';
import { test } from 'node:test';
import { agentOutcomeComparisonPage, agentTaskOutcomesPath, canReadAgentTaskOutcomes, readAgentTaskOutcomes } from '../lib/agent-task-outcomes.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const TASK = 'a1234567-b123-4123-8123-a123456789ab';
const FINDING = 'f1234567-b123-4123-8123-a123456789ab';
const OUTCOME = 'b1234567-b123-4123-8123-a123456789ab';
const TARGET = 'c1234567-b123-4123-8123-a123456789ab';
const BASELINE = 'd1234567-b123-4123-8123-a123456789ab';
const ACTOR = 'e1234567-b123-4123-8123-a123456789ab';
const ORIGIN = 'http://web.local';
const CONFIG = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };

function attempt(changes: Record<string, unknown> = {}) {
  return { outcomeId: OUTCOME, taskId: TASK, sequence: 1, result: 'fixed', reason: null,
    headSha: 'a'.repeat(40), targetScanId: TARGET, baselineScanId: BASELINE, policyCheckId: null,
    recordedBy: { actorType: 'user', actorId: ACTOR }, recordedAt: '2026-11-17T12:00:00.123456Z',
    delta: { schemaVersion: 'agent-outcome-delta-v1', policyCheck: null,
      comparisonStatus: 'authoritative', comparisonReasons: [], taskFinding: 'resolved',
      resolved: [FINDING], resolvedCount: 1, introduced: [], introducedCount: 0, remainingCount: 0, unprovenCount: 0 },
    ...changes };
}
function early(reason: string) {
  const unlinked = reason === 'pull_request_not_linked';
  return attempt({ result: 'inconclusive', reason, headSha: unlinked ? null : 'b'.repeat(64),
    targetScanId: unlinked || reason === 'head_not_scanned' ? null : TARGET, baselineScanId: null,
    delta: unlinked ? { schemaVersion: 'agent-outcome-delta-v1' } : { schemaVersion: 'agent-outcome-delta-v1', policyCheck: null } });
}
const read = (items: unknown[]) => readAgentTaskOutcomes({ taskId: TASK, items }, TASK, FINDING);

test('recorded history preserves all three producer delta shapes, nulls and earlier heads', () => {
  const result = read([
    attempt({ sequence: 3 }),
    early('head_not_scanned') && { ...early('head_not_scanned'), sequence: 2, outcomeId: TARGET },
    { ...early('pull_request_not_linked'), outcomeId: BASELINE },
  ]);
  assert.ok(result);
  assert.deepEqual(result.items.map(item => item.sequence), [3, 2, 1]);
  assert.equal(result.items[0].headSha, 'a'.repeat(40));
  assert.equal(result.items[1].headSha, 'b'.repeat(64));
  assert.deepEqual(result.items[1].delta, { schemaVersion: 'agent-outcome-delta-v1', policyCheck: null });
  assert.deepEqual(result.items[2].delta, { schemaVersion: 'agent-outcome-delta-v1' });
  assert.equal(result.items[2].headSha, null);
  assert.deepEqual(read([]), { taskId: TASK, items: [] });
  for (const reason of ['head_scan_failed', 'evidence_not_independent', 'baseline_not_scanned']) assert.ok(read([early(reason)]));
});

test('typed comparison counts preserve truncated lists and per-Finding results within partial coverage', () => {
  const fixed = attempt();
  assert.ok(read([attempt({ delta: { ...fixed.delta, comparisonStatus: 'observed_only', comparisonReasons: ['coverage_not_authoritative'], unprovenCount: 1 } })]));
  assert.ok(read([attempt({ result: 'not_fixed', delta: { ...fixed.delta, taskFinding: 'changed', resolved: [], resolvedCount: 0, remainingCount: 1 } })]));
  assert.ok(read([attempt({ result: 'inconclusive', reason: 'finding_not_in_baseline', delta: { ...fixed.delta, taskFinding: null, resolved: [], resolvedCount: 0 } })]));
  assert.ok(read([attempt({ result: 'inconclusive', reason: 'comparison_not_authoritative', delta: { ...fixed.delta,
    comparisonStatus: 'observed_only', comparisonReasons: ['scope_mismatch'], taskFinding: 'observed_only', resolved: [], resolvedCount: 0, unprovenCount: 1 } })]));
  const ids = Array.from({ length: 100 }, (_, index) => `${index.toString(16).padStart(8, '0')}-0000-4000-8000-000000000001`);
  const partial = read([attempt({ delta: { ...fixed.delta, resolved: ids, resolvedCount: 101 } })]);
  assert.ok(partial);
  assert.equal(partial.items[0].delta.resolvedCount, 101);
  assert.equal(partial.items[0].delta.resolved?.length, 100);
});

test('authoritative pair coverage preserves unproven individual transitions', () => {
  const fixed = attempt();
  const inconclusive = read([attempt({ result: 'inconclusive', reason: 'comparison_not_authoritative',
    delta: { ...fixed.delta, taskFinding: 'observed_only', resolved: [], resolvedCount: 0, unprovenCount: 1 } })]);
  assert.ok(inconclusive);
  assert.equal(inconclusive.items[0].delta.comparisonStatus, 'authoritative');
  assert.equal(inconclusive.items[0].delta.taskFinding, 'observed_only');
  const mixed = read([attempt({ delta: { ...fixed.delta, unprovenCount: 1 } })]);
  assert.ok(mixed);
  assert.equal(mixed.items[0].result, 'fixed');
  assert.equal(mixed.items[0].delta.unprovenCount, 1);
});

test('history links only the recorded scan pair when comparison was reached', () => {
  const fixed = attempt();
  const observed = attempt({
    result: 'inconclusive', reason: 'comparison_not_authoritative',
    delta: { ...fixed.delta, comparisonStatus: 'observed_only', comparisonReasons: ['scope_mismatch'],
      taskFinding: 'observed_only', resolved: [], resolvedCount: 0, unprovenCount: 1 },
  });
  for (const value of [fixed, observed]) {
    const history = read([value]);
    assert.ok(history);
    assert.equal(agentOutcomeComparisonPage(history.items[0]),
      `/scans/compare?baselineScanId=${BASELINE}&targetScanId=${TARGET}`);
  }
  const incomplete = read([early('baseline_not_scanned')]);
  assert.ok(incomplete);
  assert.equal(agentOutcomeComparisonPage(incomplete.items[0]), null);
});

test('policy snapshots preserve pending, evaluated, missing-evidence and superseded states', () => {
  const source = early('head_not_scanned');
  for (const [status, decision] of [['waiting', null], ['evaluated', 'pass'], ['evidence_missing', 'block'], ['superseded', null]]) {
    assert.ok(read([attempt({ ...source, policyCheckId: ACTOR, recordedBy: { actorType: 'service', actorId: ACTOR },
      delta: { schemaVersion: 'agent-outcome-delta-v1', policyCheck: { status, decision } } })]));
  }
  assert.equal(read([attempt({ ...source, policyCheckId: ACTOR })]), null);
  assert.equal(read([attempt({ ...source, delta: { schemaVersion: 'agent-outcome-delta-v1', policyCheck: { status: 'waiting', decision: 'pass' } } })]), null);
});

test('malformed, misbound, duplicate, unordered or inconsistent history is refused', () => {
  const valid = attempt();
  assert.equal(readAgentTaskOutcomes({ taskId: TARGET, items: [] }, TASK, FINDING), null);
  assert.equal(readAgentTaskOutcomes({ taskId: TASK, items: [], extra: true }, TASK, FINDING), null);
  assert.equal(readAgentTaskOutcomes({ taskId: TASK, items: [] }, TASK, 'invalid'), null);
  for (const changes of [{ taskId: TARGET }, { sequence: 0 }, { result: 'fixed', reason: 'head_not_scanned' },
    { result: 'inconclusive', reason: null }, { headSha: null }, { targetScanId: null },
    { baselineScanId: TARGET }, { recordedAt: '2026-02-30T12:00:00.123456Z' },
    { recordedBy: { actorType: 'agent', actorId: ACTOR } }, { extra: 'private' }]) assert.equal(read([attempt(changes)]), null);
  for (const changed of [{ resolved: [FINDING, FINDING], resolvedCount: 2 }, { resolved: [], resolvedCount: 1 },
    { resolved: [TARGET] }, { introduced: [FINDING], introducedCount: 1 }, { comparisonReasons: ['scope_mismatch'] },
    { comparisonStatus: 'unknown' }, { taskFinding: 'changed' }, { remainingCount: -1 },
    { unprovenCount: 20001 }, { unknown: 0 }]) assert.equal(read([attempt({ delta: { ...valid.delta, ...changed } })]), null);
  assert.equal(read([attempt({ sequence: 2 }), attempt()]), null);
  assert.equal(read([attempt(), attempt({ outcomeId: TARGET, sequence: 2 })]), null);
  assert.equal(read(Array.from({ length: 51 }, (_, index) => attempt({ outcomeId: `${index.toString(16).padStart(8, '0')}-0000-4000-8000-000000000001`, sequence: 51 - index }))), null);
});

test('canonical identities, fixed timestamps and read roles reject control suffixes and machine authority', () => {
  assert.equal(agentTaskOutcomesPath(TASK), `/api/v1/agent-tasks/${TASK}/outcomes`);
  for (const suffix of ['\n', '\r', '\r\n']) {
    assert.throws(() => agentTaskOutcomesPath(TASK + suffix), TypeError);
    assert.equal(readAgentTaskOutcomes({ taskId: TASK, items: [] }, TASK + suffix, FINDING), null);
    for (const changes of [{ outcomeId: OUTCOME + suffix }, { targetScanId: TARGET + suffix }, { headSha: 'a'.repeat(40) + suffix }, { recordedAt: '2026-11-17T12:00:00.123456Z' + suffix }]) assert.equal(read([attempt(changes)]), null);
  }
  for (const role of ['viewer', 'developer', 'security_analyst', 'project_owner', 'administrator']) assert.equal(canReadAgentTaskOutcomes(role, 'user'), true);
  for (const kind of ['agent', 'service', undefined]) assert.equal(canReadAgentTaskOutcomes('administrator', kind), false);
});

test('proxy exposes exact human history read without opening task context or changing writes', async () => {
  const path = ['agent-tasks', TASK, 'outcomes'];
  let calls = 0;
  const fetcher = (async (input, init) => {
    calls++;
    assert.equal(new URL(String(input)).pathname, `/api/v1/agent-tasks/${TASK}/outcomes`);
    assert.equal(init?.redirect, 'error');
    assert.equal(init?.cache, 'no-store');
    return Response.json({ taskId: TASK, items: [] });
  }) as typeof fetch;
  const get = (parts: string[], query = '') => new Request(`${ORIGIN}/api/browse/${parts.join('/')}${query}`, { headers: { 'x-repocheck-user': 'local-reader' } });
  const response = await proxyGet(get(path), path, CONFIG, fetcher);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  for (const denied of [['agent-tasks', TASK], ['agent-tasks', TASK, 'context'], ['agent-tasks', TASK, 'raw'], ['agent-tasks', 'invalid', 'outcomes'], [...path, 'extra']]) assert.equal((await proxyGet(get(denied), denied, CONFIG, fetcher)).status, 400);
  assert.equal((await proxyGet(get(path, '?currentHead=true'), path, CONFIG, fetcher)).status, 400);
  assert.equal(calls, 1);
  const post = new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { method: 'POST', body: '{"schemaVersion":"agent-task-verify-v1"}', headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-reader' } });
  assert.equal((await proxyChange(post, path, CONFIG, fetcher)).status, 200);
  assert.equal(calls, 2);
});
