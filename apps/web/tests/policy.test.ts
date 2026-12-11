import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  RULE_KEYS, activationBody, canActivate, canEvaluate, evaluateBody, evaluationsPath, readActivations, readEvaluation,
  policyEvaluationPage, readEvaluationList, readPolicies, readPolicyEvaluationSelector, readReplay, readVerifiedEvaluation,
} from '../lib/policy.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const EVALUATION = 'a1234567-b123-4123-8123-a123456789ab';
const VERSION = 'b1234567-b123-4123-8123-a123456789ab';
const TARGET = 'c1234567-b123-4123-8123-a123456789ab';
const BASELINE = 'd1234567-b123-4123-8123-a123456789ab';
const FINDING = 'e1234567-b123-4123-8123-a123456789ab';
const EXCEPTION = 'f1234567-b123-4123-8123-a123456789ab';
const DIGEST = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-10-24T12:00:00.000000Z';
const ORIGIN = 'http://web.local';
const API = 'http://api.internal:8000';

const policy = { policyVersionId: VERSION, version: 'pull-request-v1', title: 'Baseline pull request policy', origin: 'builtin', definitionDigest: DIGEST };

function rule(key: string, changes: Record<string, unknown> = {}) {
  return {
    rule: key, effect: 'block', waivable: key !== 'evidence' && key !== 'newSecrets', preExceptionOutcome: 'pass', outcome: 'pass',
    violationCount: 0, waivedCount: 0, violations: [], violationsTruncated: false, ...changes,
  };
}

function evaluation(rules: Record<string, Record<string, unknown>> = {}, changes: Record<string, unknown> = {}) {
  return {
    evaluationId: EVALUATION, kind: 'pull_request', policy, activationSequence: 0, targetScanId: TARGET, baselineScanId: BASELINE,
    repositoryId: null, decision: 'pass', preExceptionDecision: 'pass', evaluatedAt: TIME, evaluatedBy: { actorType: 'user', actorId: FINDING },
    inputDigest: DIGEST, evaluationDigest: DIGEST,
    input: {
      schemaVersion: 'policy-input-v1', asOf: TIME, targetScanId: TARGET, baselineScanId: BASELINE, comparison: { status: 'authoritative', reasons: [] },
      introduced: [{ findingId: FINDING, type: 'vulnerability', classification: 'new', severity: 'critical', riskBand: 'high', riskEvaluationId: null, knownExploited: false, exception: { exceptionId: EXCEPTION, expiresAt: TIME } }],
      introducedTruncated: false,
    },
    result: { schemaVersion: 'policy-result-v1', decision: changes.decision ?? 'pass', preExceptionDecision: changes.preExceptionDecision ?? 'pass', rules: RULE_KEYS.map((key) => rule(key, rules[key])) },
    ...changes,
  };
}

const waivedCritical = {
  preExceptionOutcome: 'block', outcome: 'pass', violationCount: 1, waivedCount: 1,
  violations: [{ findingId: FINDING, reason: 'critical_severity', waivedByExceptionId: EXCEPTION }],
};

function ordered(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(ordered);
  if (value && typeof value === 'object') {
    const entries = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(entries).sort().map(key => [key, ordered(entries[key])]));
  }
  return value;
}

function sha(value: unknown) {
  return createHash('sha256').update(JSON.stringify(ordered(value))).digest('hex');
}

function retainedEvaluation() {
  const raw = evaluation();
  const definition = {
    schemaVersion: 'vulnweave-policy-v1', kind: 'pull_request', version: policy.version, title: 'Beleid voor wijzigingen en bewijs 🔒',
    rules: Object.fromEntries(RULE_KEYS.map(key => [key, key === 'evidence' ? { effect: 'block', maxAgeHours: 168 } : { effect: 'block', waivable: rule(key).waivable }])),
  };
  const definitionDigest = sha(definition);
  const inputDigest = sha(raw.input);
  return {
    ...raw, definition, policy: { ...policy, title: definition.title, definitionDigest: `sha256:${definitionDigest}` },
    inputDigest: `sha256:${inputDigest}`, evaluationDigest: `sha256:${sha({ definitionDigest, inputDigest, result: raw.result })}`,
  };
}

test('retained decision verifies definition, input and result before accepting a digest link', async () => {
  const raw = retainedEvaluation();
  assert.equal((await readVerifiedEvaluation(raw, EVALUATION, raw.evaluationDigest))?.policy.title, raw.policy.title);
  assert.equal((await readVerifiedEvaluation(raw))?.evaluationId, EVALUATION);
  assert.equal(await readVerifiedEvaluation(raw, TARGET), null);
  assert.equal(await readVerifiedEvaluation(raw, EVALUATION, DIGEST), null);
  for (const changed of [
    { ...raw, definition: { ...raw.definition, rules: { ...raw.definition.rules, evidence: { effect: 'block', maxAgeHours: 36 } } } },
    { ...raw, input: { ...raw.input, asOf: '2026-10-24T11:00:00.000000Z' } },
    { ...raw, result: { ...raw.result, rules: raw.result.rules.map(item => ({ ...item, effect: 'warn' })) } },
    { ...raw, policy: { ...raw.policy, title: 'Changed title' } },
  ]) {
    assert.ok(readEvaluation(changed, EVALUATION));
    assert.equal(await readVerifiedEvaluation(changed, EVALUATION, raw.evaluationDigest), null);
  }
  const link = new URL(policyEvaluationPage(raw), ORIGIN);
  assert.equal(link.pathname, `/policy-evaluations/${EVALUATION}`);
  assert.equal(readPolicyEvaluationSelector(link.searchParams.get('evaluationDigest') ?? undefined), raw.evaluationDigest);
  assert.equal(readPolicyEvaluationSelector([raw.evaluationDigest, raw.evaluationDigest]), null);
  assert.equal(readPolicyEvaluationSelector('sha256:bad'), null);
  assert.equal(readPolicyEvaluationSelector(`${raw.evaluationDigest}\n`), null);
  assert.equal(readPolicyEvaluationSelector(undefined), undefined);
});

test('a decision is shown only when it follows from its rule outcomes', () => {
  assert.equal(readEvaluation(evaluation(), EVALUATION)?.decision, 'pass');
  const waived = readEvaluation(evaluation({ newCritical: waivedCritical }, { preExceptionDecision: 'block' }), EVALUATION);
  assert.equal(waived?.preExceptionDecision, 'block');
  assert.equal(waived?.rules.find((item) => item.key === 'newCritical')?.violations[0].waivedByExceptionId, EXCEPTION);
  assert.equal(waived?.introduced[0].exceptionId, EXCEPTION);
  for (const bad of [
    evaluation({}, { decision: 'block' }),
    evaluation({ newCritical: waivedCritical }),
    evaluation({ newCritical: { ...waivedCritical, outcome: 'block' } }, { preExceptionDecision: 'block' }),
    evaluation({ newSecrets: { ...waivedCritical, violations: [{ findingId: FINDING, reason: 'new_secret', waivedByExceptionId: EXCEPTION }] } }, { preExceptionDecision: 'block' }),
    evaluation({ evidence: { preExceptionOutcome: 'block', outcome: 'block', violationCount: 1, violations: [{ findingId: FINDING, reason: 'input_truncated', waivedByExceptionId: null }] } }, { decision: 'block', preExceptionDecision: 'block' }),
    evaluation({ newHigh: { effect: 'off', outcome: 'pass' } }),
    { ...evaluation(), policy: { ...policy, definitionDigest: 'sha256:abc' } },
    { ...evaluation(), evaluationId: TARGET },
  ]) {
    assert.equal(readEvaluation(bad, EVALUATION), null);
  }
});

test('policy input exposes only canonical retained risk evaluation references', () => {
  const original = evaluation();
  const input = original.input;
  assert.equal(readEvaluation(original, EVALUATION)?.introduced[0].riskEvaluationId, null);
  const withReference = (riskEvaluationId: unknown) => ({
    ...original,
    input: { ...input, introduced: [{ ...input.introduced[0], riskEvaluationId }] },
  });
  assert.equal(readEvaluation(withReference(VERSION), EVALUATION)?.introduced[0].riskEvaluationId, VERSION);
  assert.equal(readEvaluation(withReference('not-an-id'), EVALUATION), null);
});

test('evidence-only blocks, lists and replay are read strictly', () => {
  const evidence = { preExceptionOutcome: 'block', outcome: 'block', violationCount: 1, violations: [{ findingId: null, reason: 'target_evidence_stale', waivedByExceptionId: null }] };
  assert.equal(readEvaluation(evaluation({ evidence }, { decision: 'block', preExceptionDecision: 'block' }), EVALUATION)?.decision, 'block');
  const summary = { ...evaluation(), input: undefined, result: undefined };
  assert.equal(readEvaluationList({ items: [summary], offset: 0, nextOffset: null })?.items.length, 1);
  assert.equal(readEvaluationList({ items: [{ ...summary, decision: 'allow' }], offset: 0, nextOffset: null }), null);
  const replay = { evaluationId: EVALUATION, reproducible: true, decision: 'warn', replayedDecision: 'warn', storedEvaluationDigest: DIGEST, replayedEvaluationDigest: DIGEST };
  assert.equal(readReplay(replay, EVALUATION)?.reproducible, true);
  assert.equal(readReplay({ ...replay, reproducible: false }, EVALUATION), null);
});

test('scan pair history checks the requested pair and page', () => {
  const requested = { targetScanId: TARGET, baselineScanId: BASELINE, offset: 25 };
  const response = { items: [evaluation()], offset: 25, nextOffset: null };
  assert.equal(evaluationsPath(TARGET, 25, BASELINE), `/api/v1/policy-evaluations?offset=25&limit=25&targetScanId=${TARGET}&baselineScanId=${BASELINE}`);
  assert.equal(readEvaluationList(response, requested)?.items[0]?.evaluationId, EVALUATION);
  assert.equal(readEvaluationList({ ...response, offset: 0 }, requested), null);
  assert.equal(readEvaluationList({ ...response, nextOffset: 50 }, requested), null);
  assert.equal(readEvaluationList({ ...response, items: [evaluation({}, { baselineScanId: FINDING })] }, requested), null);
});

test('policies and activation history', () => {
  const rules = Object.fromEntries(RULE_KEYS.map((key) => [key, key === 'evidence' ? { effect: 'block', maxAgeHours: 168 } : { effect: 'warn', waivable: true }]));
  const version = { ...policy, kind: 'pull_request', createdAt: TIME, definition: { schemaVersion: 'vulnweave-policy-v1', kind: 'pull_request', version: 'pull-request-v1', title: policy.title, rules } };
  const policies = { kind: 'pull_request', active: { ...version, activationSequence: 0, activatedAt: null }, versions: [version], truncated: false };
  assert.equal(readPolicies(policies)?.active.maxEvidenceAgeHours, 168);
  assert.equal(readPolicies({ ...policies, active: { ...policies.active, activatedAt: TIME } }), null);
  assert.equal(readPolicies({ ...policies, versions: [{ ...version, definition: { ...version.definition, rules: { ...rules, evidence: { effect: 'off', maxAgeHours: 1 } } } }] }), null);
  const activation = { activationId: EVALUATION, sequence: 2, policyVersionId: VERSION, version: 'pull-request-v1', previousPolicyVersionId: VERSION, previousVersion: 'pull-request-observe-v1', actorId: FINDING, activatedAt: TIME };
  assert.equal(readActivations({ items: [activation], truncated: false })?.[0].previousVersion, 'pull-request-observe-v1');
  assert.equal(readActivations({ items: [{ ...activation, sequence: 0 }], truncated: false }), null);
  assert.deepEqual(activationBody(VERSION, 2), { schemaVersion: 'policy-activation-v1', policyVersionId: VERSION, expectedSequence: 2 });
  assert.deepEqual(evaluateBody(TARGET, BASELINE), { schemaVersion: 'policy-evaluation-request-v1', targetScanId: TARGET, baselineScanId: BASELINE });
  assert.equal(evaluationsPath(TARGET, 25), `/api/v1/policy-evaluations?offset=25&limit=25&targetScanId=${TARGET}`);
  assert.equal(evaluationsPath('nope', 0), '/api/v1/policy-evaluations?offset=0&limit=25');
  assert.equal(canEvaluate('security_analyst', 'user'), true);
  assert.equal(canEvaluate('developer', 'user'), false);
  assert.equal(canActivate('security_analyst', 'user'), false);
  assert.equal(canActivate('administrator', 'service'), false);
});

test('proxy admits the policy reads, evaluation and activation and administrator registration', async () => {
  const seen: string[] = [];
  const fetcher = (async (input, init) => {
    seen.push(`${init?.method} ${new URL(String(input)).pathname}`);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' as const };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers: { 'x-repocheck-user': 'local-admin' } }), path, config, fetcher);
  for (const path of [['policies'], ['policies', 'activations'], ['policy-evaluations'], ['policy-evaluations', EVALUATION], ['policy-evaluations', EVALUATION, 'replay']]) {
    assert.equal((await get(path)).status, 200, path.join('/'));
  }
  for (const path of [['policies', 'versions'], ['policy-evaluations', 'x'], ['policy-evaluations', EVALUATION, 'result']]) {
    assert.equal((await get(path)).status, 400, path.join('/'));
  }
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  }), path, config, fetcher);
  assert.equal((await post(['policy-evaluations'])).status, 200);
  assert.equal((await post(['policies', 'activations'])).status, 200);
  // Registering a version is an administrator setting; the API enforces the role.
  assert.equal((await post(['policies', 'versions'])).status, 200);
  for (const path of [['policies'], ['policy-evaluations', EVALUATION, 'replay']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
  assert.equal(seen.filter((line) => line.startsWith('POST')).length, 3);
});
