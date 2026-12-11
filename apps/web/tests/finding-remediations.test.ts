import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  cancelBody, canManageRemediations, createBody, fixBody, normaliseRevision, pullRequestProblem, readFindingRemediations, readRemediationChangeConfirmation, readRemediationReference, readRemediationSelection, remediationAttemptPage, remediationReferencePath, verifyBody,
} from '../lib/finding-remediations.ts';
import { scanComparisonPage } from '../lib/scan-comparison.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const REMEDIATION = 'c1234567-b123-4123-8123-a123456789ab';
const USER = 'b1234567-b123-4123-8123-a123456789ab';
const SCAN = 'd1234567-b123-4123-8123-a123456789ab';
const BASELINE = 'e1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-24T12:00:00+00:00';
const SHA = 'f'.repeat(40);
const ORIGIN = 'http://web.local';
const API = 'http://api.internal:8000';

function item(changes: Record<string, unknown> = {}) {
  return {
    remediationId: REMEDIATION, findingId: FINDING, status: 'verified', strategy: 'Upgrade', fixVersions: ['2.0.0'],
    baselineAssessmentId: SCAN, baselineObservedAt: TIME, fixRevision: SHA, pullRequestUrl: 'https://gitea.example/o/r/pulls/1',
    createdBy: { userId: USER, displayName: 'Ada', member: true }, createdAt: TIME, closedAt: TIME, version: 3,
    regressedSinceVerification: false,
    verifications: [{ sequence: 1, result: 'verified', reason: 'finding_absent_at_fix_revision', fixRevision: SHA, assessmentId: SCAN, scanId: SCAN, evidence: {}, requestedBy: USER, createdAt: TIME }],
    history: [{ sequence: 1, kind: 'created', actorId: USER, note: null, occurredAt: TIME }],
    ...changes,
  };
}

function list(items: unknown[]) {
  return { findingId: FINDING, supported: true, findingState: 'active', items, truncated: false };
}

test('exact attempt links preserve Finding context and verify the requested row', () => {
  const url = new URL(remediationAttemptPage(FINDING, REMEDIATION, 'riskEvaluationId=retained')!, ORIGIN);
  assert.equal(url.pathname, `/findings/${FINDING}`);
  assert.equal(url.hash, '#finding-remediation-title');
  assert.equal(url.searchParams.get('riskEvaluationId'), 'retained');
  assert.deepEqual(readRemediationSelection(url.searchParams), { id: REMEDIATION, invalid: false });
  url.searchParams.append('remediationId', REMEDIATION);
  assert.deepEqual(readRemediationSelection(url.searchParams), { id: null, invalid: true });
  assert.equal(remediationAttemptPage(FINDING, `${REMEDIATION}\n`), null);
  assert.equal(readFindingRemediations(list([item()]), FINDING, REMEDIATION)?.items[0].remediationId, REMEDIATION);
  assert.equal(readFindingRemediations(list([item()]), FINDING, USER), null);
  assert.equal(readFindingRemediations(list([item(), item()]), FINDING, REMEDIATION), null);
  assert.equal(readFindingRemediations({ ...list([item()]), truncated: true }, FINDING, REMEDIATION), null);
});

test('audit target resolution allows only a matching minimal reference', () => {
  const reference = { findingId: FINDING, remediationId: REMEDIATION };
  assert.equal(remediationReferencePath(REMEDIATION), `/api/v1/remediations/${REMEDIATION}/reference`);
  assert.equal(remediationReferencePath('../outside'), null);
  assert.equal(readRemediationReference(reference, REMEDIATION), remediationAttemptPage(FINDING, REMEDIATION));
  assert.equal(readRemediationReference(reference, USER), null);
  assert.equal(readRemediationReference({ ...reference, findingId: '//outside' }, REMEDIATION), null);
  assert.equal(readRemediationReference({ ...reference, payload: {} }, REMEDIATION), null);
});

test('reader accepts the API shape and rejects claims without scan evidence', () => {
  assert.equal(readFindingRemediations(list([item()]), FINDING)?.items[0].status, 'verified');
  assert.equal(readFindingRemediations({ ...list([]), findingState: 'deleted' }, FINDING), null);
  for (const bad of [
    item({ findingId: USER }),
    item({ status: 'resolved' }),
    item({ fixRevision: 'HEAD' }),
    // A "verified" status whose last decision is not "verified" is a contract break.
    item({ verifications: [] }),
    item({ verifications: [{ ...item().verifications[0], result: 'inconclusive', scanId: null }] }),
    // A conclusive decision must name its scan.
    item({ verifications: [{ ...item().verifications[0], scanId: null }] }),
    // Only safe https links are ever rendered.
    item({ pullRequestUrl: 'javascript:alert(1)' }),
    item({ pullRequestUrl: 'http://gitea.example/o/r/pulls/1' }),
  ]) {
    assert.equal(readFindingRemediations(list([bad]), FINDING), null);
  }
  const pending = item({ status: 'verification_pending', closedAt: null, verifications: [{ ...item().verifications[0], result: 'inconclusive', reason: 'no_attributable_rescan', scanId: null, assessmentId: null }] });
  assert.equal(readFindingRemediations(list([pending]), FINDING)?.items[0].verifications[0].result, 'inconclusive');
});

test('remediation writes bind attempt, actor, version, revision and newly recorded decision', () => {
  const history = (kind: string, sequence: number) => [{ kind, sequence, actorId: USER, note: null, occurredAt: TIME }];
  const planned = item({ status: 'planned', version: 1, fixRevision: null, pullRequestUrl: null, verifications: [] });
  const pending = item({ status: 'verification_pending', version: 2, verifications: [], history: history('fix_submitted', 2) });
  const confirm = (response: unknown, change: Parameters<typeof readRemediationChangeConfirmation>[3]) =>
    readRemediationChangeConfirmation(response, FINDING, USER, change);
  const [beforeFix, beforeCheck] = readFindingRemediations(list([planned, pending]), FINDING)!.items;
  assert.ok(confirm(planned, { action: 'created', strategy: ' Upgrade ' }));
  assert.ok(confirm(pending, { action: 'fix_submitted', previous: beforeFix, revision: SHA, pullRequestUrl: pending.pullRequestUrl }));
  assert.equal(confirm(pending, { action: 'fix_submitted', previous: beforeFix, revision: '1'.repeat(40), pullRequestUrl: pending.pullRequestUrl }), null);
  const verified = item({ history: history('verification_recorded', 3) });
  const change = { action: 'verification_recorded', previous: beforeCheck } as const;
  assert.ok(confirm(verified, change));
  assert.equal(confirm({ ...verified, remediationId: SCAN }, change), null);
  assert.equal(confirm({ ...verified, version: 4 }, change), null);
  assert.equal(readRemediationChangeConfirmation(verified, FINDING, SCAN, change), null);
  assert.equal(confirm({ ...verified, verifications: [{ ...verified.verifications[0], fixRevision: '1'.repeat(40) }] }, change), null);
  const inconclusive = { ...verified, status: 'verification_pending', verifications: [{ ...verified.verifications[0], result: 'inconclusive', scanId: null }] };
  const confirmed = confirm(inconclusive, change);
  assert.ok(confirmed);
  assert.equal(confirm(inconclusive, { ...change, previous: { ...beforeCheck, verifications: confirmed.verifications } }), null);
  assert.ok(confirm({ ...pending, status: 'cancelled', version: 3, history: history('cancelled', 3) }, { action: 'cancelled', previous: beforeCheck }));
});

test('remediation comparison uses only distinct retained baseline and verification scan IDs', () => {
  const row = readFindingRemediations(list([item({ baselineScanId: BASELINE })]), FINDING)?.items[0];
  assert.ok(row);
  assert.equal(scanComparisonPage(row.baselineScanId, row.verifications[0].scanId),
    `/scans/compare?baselineScanId=${BASELINE}&targetScanId=${SCAN}`);
  assert.equal(readFindingRemediations(list([item()]), FINDING)?.items[0].baselineScanId, null);
  assert.equal(readFindingRemediations(list([item({ baselineScanId: 'invalid' })]), FINDING), null);
  assert.equal(scanComparisonPage(SCAN, SCAN), null);
  assert.equal(scanComparisonPage(null, SCAN), null);
});

test('incomplete coverage links the reviewed scan separately from the verification result', () => {
  const retained = {
    schemaVersion: 'remediation-verification-evidence-v1', baselineAssessmentId: BASELINE,
    fixRevision: SHA, assessmentId: REMEDIATION, scanId: SCAN, coverage: { authoritative: false },
  };
  const read = (evidence: unknown, reason = 'coverage_incomplete') => readFindingRemediations(list([item({
    status: 'verification_pending', baselineAssessmentId: BASELINE, baselineScanId: USER, closedAt: null,
    verifications: [{ ...item().verifications[0], result: 'inconclusive', reason, scanId: null, assessmentId: null, evidence }],
  })]), FINDING)?.items[0].verifications[0];
  const reviewed = read(retained);
  assert.equal(reviewed?.result, 'inconclusive');
  assert.equal(reviewed?.scanId, null);
  assert.equal(reviewed?.incompleteScanId, SCAN);
  assert.equal(read({ ...retained, coverage: null })?.incompleteScanId, SCAN);
  assert.equal(read(retained, 'no_attributable_rescan')?.incompleteScanId, null);
  for (const unbound of [null, { ...retained, baselineAssessmentId: USER }, { ...retained, fixRevision: 'a'.repeat(40) },
    { ...retained, scanId: `${SCAN}\n` }, { ...retained, assessmentId: BASELINE }, { ...retained, scanId: USER },
    { ...retained, coverage: { authoritative: true } }, { ...retained, coverage: undefined }]) {
    assert.equal(read(unbound)?.incompleteScanId, null);
  }
});

test('the first retained regression preserves the verified decision and accepts legacy warnings', () => {
  const regression = { eventId: USER, scanId: BASELINE };
  const read = (changes: Record<string, unknown>) => readFindingRemediations(list([item(changes)]), FINDING)?.items[0];
  const attempt = read({ regressedSinceVerification: true, regressionEvent: regression });
  assert.deepEqual(attempt?.regressionEvent, regression);
  assert.equal(attempt?.status, 'verified');
  assert.equal(attempt?.verifications[0].scanId, SCAN);
  assert.equal(scanComparisonPage(attempt!.verifications[0].scanId, attempt!.regressionEvent!.scanId),
    `/scans/compare?baselineScanId=${SCAN}&targetScanId=${BASELINE}`);
  assert.equal(read({ regressedSinceVerification: true })?.regressionEvent, null);
  assert.deepEqual(read({ regressedSinceVerification: true, regressionEvent: { ...regression, scanId: null } })?.regressionEvent,
    { ...regression, scanId: null });
  assert.equal(read({ regressionEvent: regression }), undefined);
  assert.equal(read({ regressedSinceVerification: true, regressionEvent: { ...regression, scanId: 'foreign' } }), undefined);
});

test('bodies never carry a result; commits are normalised and links checked', () => {
  assert.deepEqual(verifyBody(2), { schemaVersion: 'finding-remediation-verify-v1', expectedVersion: 2 });
  assert.equal(normaliseRevision(` ${'F'.repeat(40)} `), SHA);
  assert.equal(normaliseRevision('f'.repeat(39)), null);
  assert.equal(normaliseRevision('main'), null);
  assert.deepEqual(fixBody(1, SHA, ' '), { schemaVersion: 'finding-remediation-fix-v1', expectedVersion: 1, revision: SHA });
  assert.equal(fixBody(1, SHA, 'https://gitea.example/o/r/pulls/2').pullRequestUrl, 'https://gitea.example/o/r/pulls/2');
  assert.equal(pullRequestProblem(''), null);
  assert.match(pullRequestProblem('javascript:alert(1)') ?? '', /https/);
  assert.deepEqual(createBody(' Upgrade '), { schemaVersion: 'finding-remediation-create-v1', strategy: 'Upgrade' });
  assert.deepEqual(cancelBody(3, ''), { schemaVersion: 'finding-remediation-cancel-v1', expectedVersion: 3 });
  assert.equal(canManageRemediations('security_analyst', 'user'), true);
  assert.equal(canManageRemediations('developer', 'user'), false);
  assert.equal(canManageRemediations('administrator', 'service'), false);
});

test('proxy admits the remediation list and reference reads and four change routes', async () => {
  const seen: string[] = [];
  const fetcher = (async (input, init) => {
    const target = new URL(String(input));
    seen.push(`${init?.method} ${target.pathname}${target.search}`);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' as const };
  const read = ['findings', FINDING, 'remediations'];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${read.join('/')}`), read, config, fetcher)).status, 200);
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${read.join('/')}?before=${REMEDIATION}`), read, config, fetcher)).status, 200);
  const reference = ['remediations', REMEDIATION, 'reference'];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${reference.join('/')}`), reference, config, fetcher)).status, 200);
  const post = (path: string[]) => new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}',
    headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
  for (const action of ['fix', 'verify', 'cancel']) {
    const path = ['remediations', REMEDIATION, action];
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 200, action);
  }
  assert.equal((await proxyChange(post(read), read, config, fetcher)).status, 200);
  for (const path of [
    ['remediations', REMEDIATION, 'verified'], ['remediations', REMEDIATION, 'resolve'], ['remediations', 'x', 'verify'],
    ['remediations', REMEDIATION], ['findings', FINDING, 'remediations', REMEDIATION], reference,
  ]) {
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400, path.join('/'));
  }
  assert.deepEqual(seen, [
    `GET /api/v1/findings/${FINDING}/remediations`,
    `GET /api/v1/findings/${FINDING}/remediations?before=${REMEDIATION}`,
    `GET /api/v1/remediations/${REMEDIATION}/reference`,
    `POST /api/v1/remediations/${REMEDIATION}/fix`,
    `POST /api/v1/remediations/${REMEDIATION}/verify`,
    `POST /api/v1/remediations/${REMEDIATION}/cancel`,
    `POST /api/v1/findings/${FINDING}/remediations`,
  ]);
});
