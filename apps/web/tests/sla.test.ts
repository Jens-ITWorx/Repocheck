import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evidenceHash } from '../lib/artifact-evidence.ts';
import {
  actionQueueApiPath, actionQueueCursorParams, actionQueueFindingsPage, actionQueuePage, actionQueuePageCsv, actionQueuePostureReturnPath, actionQueueSelectionParams, findingSlaQueuePage, formatSlaAge,
  readActionQueue, readActionQueueSearch, readFindingSla, readProjectSlaPolicy, readSlaProjectPage, slaStatusDescription, verifyRetainedSlaPolicy,
} from '../lib/sla.ts';
import type { ActionQueueDTO, FindingSlaDTO, ProjectSlaPolicyDTO } from '../lib/types.ts';

const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'b1234567-b123-4123-8123-a123456789ab';
const OTHER = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-14T12:00:00Z';
const FIRST = '2026-10-10T12:00:00Z';

function finding(changes: Partial<FindingSlaDTO> = {}): FindingSlaDTO {
  return { schemaVersion: 'finding-sla-v1', findingId: FINDING, projectId: PROJECT, assessedAt: TIME,
    firstSeenAt: FIRST, ageSeconds: 345600, operationalState: 'active',
    risk: { status: 'evaluated', evaluationId: OTHER, band: 'severe', score: 73 },
    policy: { versionId: OTHER, version: 'sla-v1', contentDigest: 'a'.repeat(64), criticality: 'high' },
    deadlineAt: '2026-10-15T12:00:00Z', status: 'due', ...changes };
}

function queue(changes: Partial<ActionQueueDTO> = {}): ActionQueueDTO {
  return { schemaVersion: 'action-queue-v1', assessedAt: TIME, items: [finding()], nextCursor: null, ...changes };
}

function policy(changes: Partial<ProjectSlaPolicyDTO> = {}): ProjectSlaPolicyDTO {
  return { schemaVersion: 'project-sla-policy-v1', projectId: PROJECT, status: 'active', activatedAt: TIME,
    policy: { versionId: OTHER, version: 'sla-v1', contentDigest: 'a'.repeat(64), criticality: 'high',
      bandDays: { low: 3650, moderate: 60, high: 30, severe: 7, immediate: 1 } }, ...changes };
}

test('recorded SLA targets must reproduce the exact policy digest from the assessment', async () => {
  const { versionId, version, criticality, bandDays } = policy().policy!;
  const contentDigest = (await evidenceHash({ schemaVersion: 'sla-policy-v1', version, criticality, bandDays })).slice(7);
  const expected = { versionId, version, criticality, contentDigest };
  const response = { schemaVersion: 'project-sla-policy-version-v1', organisationId: OTHER, projectId: PROJECT,
    policy: { ...expected, bandDays } };
  assert.deepEqual(await verifyRetainedSlaPolicy(response, OTHER, PROJECT, expected), bandDays);
  assert.equal(await verifyRetainedSlaPolicy({ ...response, organisationId: FINDING }, OTHER, PROJECT, expected), null);
  const changed = { ...response, policy: { ...response.policy, bandDays: { ...bandDays, severe: 2 } } };
  assert.equal(await verifyRetainedSlaPolicy(changed, OTHER, PROJECT, expected), null);
});

test('SLA project pages are bounded, tenant scoped and reject a repeated continuation', () => {
  const item = { projectId: PROJECT, organisationId: OTHER, slug: 'fixture-project', name: 'Fixture project', createdAt: TIME };
  const page = { items: [item], nextCursor: null };
  assert.deepEqual(readSlaProjectPage(page, OTHER, null), page);
  const full = { items: Array.from({ length: 25 }, (_, index) => ({ ...item, projectId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}` })), nextCursor: 'next+/=' };
  assert.deepEqual(readSlaProjectPage(full, OTHER, null), full);
  assert.equal(readSlaProjectPage(full, OTHER, full.nextCursor), null);
  for (const raw of [
    { ...page, items: [{ ...item, organisationId: FINDING }] }, { ...page, items: [item, item] },
    { ...page, nextCursor: 'short-page' }, { ...full, items: [...full.items, item] },
    { ...full, nextCursor: 'newline\n' }, { ...page, items: [{ ...item, projectId: PROJECT + '\n' }] },
  ]) assert.equal(readSlaProjectPage(raw, OTHER, null), null);
});

test('CSV preserves queue row order, server time and null values without exporting the cursor', () => {
  const raw = queue({ nextCursor: 'cursor-not-for-export', items: [finding(), finding({
    findingId: OTHER, projectId: null, status: 'unscoped', deadlineAt: null, policy: null,
    risk: { status: 'not_evaluated', evaluationId: null, band: null, score: null },
  })] });
  const page = readActionQueue(raw, readActionQueueSearch(''));
  assert.ok(page);
  const [header, first, second, end] = actionQueuePageCsv(page).split('\r\n');
  assert.equal(header, 'assessedAt,findingId,projectId,firstSeenAt,ageSeconds,slaStatus,deadlineAt,riskStatus,riskEvaluationId,riskBand,riskScore,policyVersionId,policyVersion,policyContentDigest,policyCriticality');
  assert.equal(first, [TIME, FINDING, PROJECT, FIRST, 345600, 'due', '2026-10-15T12:00:00Z', 'evaluated', OTHER, 'severe', 73, OTHER, 'sla-v1', 'a'.repeat(64), 'high'].join(','));
  assert.equal(second, [TIME, OTHER, '', FIRST, 345600, 'unscoped', '', 'not_evaluated', '', '', '', '', '', '', ''].join(','));
  assert.equal(end, '');
});

test('SLA navigation keeps the validated project without carrying a cursor into another view', () => {
  for (const status of ['overdue', 'due', 'not_configured'] as const) {
    const href = actionQueuePage(PROJECT, status);
    assert.equal(href, `/actions?projectId=${PROJECT}&status=${status}`);
    assert.equal(actionQueueApiPath(href.split('?')[1]), `/api/v1/action-queue?projectId=${PROJECT}&status=${status}&limit=50`);
  }
  assert.equal(findingSlaQueuePage(finding()), `/actions?projectId=${PROJECT}&status=due`);
  assert.equal(findingSlaQueuePage(finding({ status: 'inactive' })), `/actions?projectId=${PROJECT}`);
  assert.equal(findingSlaQueuePage(finding({ projectId: null, status: 'unscoped' })), '/actions?status=unscoped');
  const queueSearch = readActionQueueSearch(`projectId=${PROJECT}&status=overdue&cursor=cursor-value`);
  assert.equal(actionQueueFindingsPage(queueSearch), `/findings?projectId=${PROJECT}`);
  assert.equal(actionQueueFindingsPage(readActionQueueSearch('status=overdue')), '/findings');
  for (const input of [`projectId=${PROJECT}%0A`, 'limit=25%0A', `projectId=${PROJECT}&projectId=${OTHER}`]) {
    assert.equal(actionQueueApiPath(input), null);
    assert.equal(actionQueueFindingsPage(readActionQueueSearch(input)), '/findings');
  }
});

test('finding SLA preserves the server assessment, age, risk and captured policy without mutation', () => {
  const input = finding();
  const before = structuredClone(input);
  const data = readFindingSla(input, FINDING);
  assert.deepEqual(data, before);
  assert.deepEqual(input, before);
  assert.equal(data?.ageSeconds, 345600);
  assert.equal(data?.risk.score, 73);
  assert.equal(data?.policy?.contentDigest, 'a'.repeat(64));
  assert.equal(readFindingSla(input, OTHER), null);
});

test('unconfigured, unevaluated, unscoped and inactive remain explicit with no fabricated deadline or score', () => {
  const noRisk: FindingSlaDTO['risk'] = { status: 'not_evaluated', evaluationId: null, band: null, score: null };
  for (const input of [
    finding({ status: 'not_configured', policy: null, deadlineAt: null }),
    finding({ status: 'not_evaluated', risk: noRisk, deadlineAt: null }),
    finding({ status: 'unscoped', projectId: null, policy: null, deadlineAt: null }),
    finding({ status: 'inactive', operationalState: 'historical', deadlineAt: null }),
    finding({ status: 'inactive', operationalState: 'resolved', risk: noRisk, deadlineAt: null }),
  ]) {
    assert.deepEqual(readFindingSla(input), input);
    assert.equal(readFindingSla(input)?.deadlineAt, null);
  }
  assert.match(slaStatusDescription('not_configured'), /No default deadline/);
  assert.match(slaStatusDescription('not_evaluated'), /No risk band, score or deadline/);
});

test('statuses are retained server decisions, never re-derived with the browser clock', () => {
  for (const status of ['on_track', 'due', 'overdue'] as const) {
    const input = finding({ status, deadlineAt: '2026-10-14T12:00:00Z' });
    assert.equal(readFindingSla(input)?.status, status);
  }
  const future = finding({ firstSeenAt: '2026-10-15T00:00:00Z', ageSeconds: 0 });
  assert.equal(readFindingSla(future)?.ageSeconds, 0);
});

test('strict schema, references and UTC dates reject malformed or unbounded data', () => {
  for (const input of [null, [], {}, { ...finding(), schemaVersion: 'future' }, { ...finding(), extra: 'text' },
    { ...finding(), findingId: FINDING.toUpperCase() }, { ...finding(), projectId: 'https://invalid' },
    { ...finding(), findingId: FINDING + '\n' },
    { ...finding(), assessedAt: '2026-02-30T12:00:00Z' }, { ...finding(), firstSeenAt: '0000-01-01T00:00:00Z' },
    { ...finding(), deadlineAt: '2026-10-15T12:00:00+01:00' }, { ...finding(), firstSeenAt: '2026-10-10T24:00:00Z' },
    { ...finding(), ageSeconds: -1 }, { ...finding(), ageSeconds: 0.5 }, { ...finding(), ageSeconds: Number.MAX_SAFE_INTEGER + 1 },
    { ...finding(), ageSeconds: null }, { ...finding(), ageSeconds: '0' }, { ...finding(), operationalState: '<script>' },
    { ...finding(), status: 'safe' }, { ...finding(), risk: null }, { ...finding(), policy: {} },
  ]) assert.equal(readFindingSla(input), null);
  for (const changes of [{ score: null }, { score: -1 }, { score: 101 }, { score: 1.2 }, { score: true }, { score: '73' },
    { evaluationId: null }, { band: 'critical' }, { status: 'unknown' }, { status: 'not_evaluated' }, { extra: true }]) {
    assert.equal(readFindingSla({ ...finding(), risk: { ...finding().risk, ...changes } }), null, JSON.stringify(changes));
  }
  for (const changes of [{ version: '<script>' }, { version: 'A' }, { version: 'a'.repeat(65) }, { contentDigest: `sha256:${'a'.repeat(64)}` },
    { criticality: 'urgent' }, { versionId: OTHER.toUpperCase() }, { extra: true }]) {
    assert.equal(readFindingSla({ ...finding(), policy: { ...finding().policy, ...changes } }), null);
  }
  for (const assessedAt of ['2026-10-14T12:00:00+00:00', '2026-10-14T12:00:00.123456Z']) {
    assert.ok(readFindingSla(finding({ assessedAt })));
  }
});

test('contradictory nullability cannot establish a deadline or verified risk', () => {
  for (const input of [
    finding({ deadlineAt: null }), finding({ policy: null }), finding({ projectId: null }),
    finding({ status: 'not_configured' }), finding({ status: 'not_evaluated', deadlineAt: null }),
    finding({ status: 'unscoped', deadlineAt: null }),
    finding({ status: 'inactive', deadlineAt: null }), finding({ operationalState: 'resolved' }),
    finding({ status: 'not_configured', projectId: null, policy: null, deadlineAt: null }),
    finding({ status: 'not_evaluated', projectId: PROJECT, policy: null, deadlineAt: null,
      risk: { status: 'not_evaluated', evaluationId: null, band: null, score: null } }),
    finding({ status: 'not_evaluated', deadlineAt: null, risk: { status: 'not_evaluated', evaluationId: null, band: null, score: 0 } }),
  ]) assert.equal(readFindingSla(input), null);
});

test('explicit project policy bounds validate without inventing defaults for inactive selection', () => {
  assert.deepEqual(readProjectSlaPolicy(policy(), PROJECT), policy());
  assert.equal(readProjectSlaPolicy(policy(), OTHER), null);
  const absent = policy({ status: 'not_configured', policy: null, activatedAt: null });
  assert.deepEqual(readProjectSlaPolicy(absent), absent);
  for (const change of [{ low: 0 }, { low: 3651 }, { low: true }, { low: 1.5 }, { low: null }, { extra: 1 }]) {
    const current = policy();
    assert.equal(readProjectSlaPolicy({ ...current, policy: { ...current.policy, bandDays: { ...current.policy?.bandDays, ...change } } }), null);
  }
  const { low: omitted, ...incomplete } = policy().policy!.bandDays;
  assert.equal(omitted, 3650);
  assert.equal(readProjectSlaPolicy({ ...policy(), policy: { ...policy().policy, bandDays: incomplete } }), null);
  assert.equal(readProjectSlaPolicy(policy({ status: 'not_configured' })), null);
});

test('queue response rejects foreign filter rows, mixed assessments, duplicates and oversize pages', () => {
  const search = readActionQueueSearch(`projectId=${PROJECT}&status=due&limit=1`);
  assert.deepEqual(readActionQueue(queue(), search), queue());
  for (const input of [null, {}, { ...queue(), schemaVersion: 'future' }, { ...queue(), extra: true },
    queue({ items: [finding({ projectId: OTHER })] }), queue({ items: [finding({ status: 'overdue' })] }),
    queue({ items: [finding({ assessedAt: '2026-10-14T13:00:00Z' })] }), queue({ items: [finding(), finding()] }),
    queue({ items: [finding({ status: 'inactive', deadlineAt: null })] }), queue({ nextCursor: '' }),
    queue({ nextCursor: 'x'.repeat(4097) }), queue({ nextCursor: 'bad\n' }),
  ]) assert.equal(readActionQueue(input, search), null);
  assert.equal(readActionQueue(queue({ items: [finding(), finding()] }), readActionQueueSearch('limit=50')), null);
  const progress = queue({ items: [], nextCursor: 'opaque-progress' });
  assert.deepEqual(readActionQueue(progress, search), progress);
});

test('queue URLs retain conjunctive filters with bounded canonical limit and opaque cursor', () => {
  assert.equal(actionQueueApiPath(''), '/api/v1/action-queue?limit=50');
  const input = `projectId=${PROJECT}&status=due&limit=25&cursor=opaque%2B%2F%3D%3F%26`;
  const search = readActionQueueSearch(input);
  assert.equal(search.error, null);
  const url = new URL(actionQueueApiPath(input)!, 'https://web.local');
  assert.equal(url.searchParams.get('projectId'), PROJECT);
  assert.equal(url.searchParams.get('status'), 'due');
  assert.equal(url.searchParams.get('cursor'), 'opaque+/=?&');
  for (const limit of ['1', '250']) assert.ok(actionQueueApiPath(`limit=${limit}`));
  for (const query of ['limit=0', 'limit=251', 'limit=01', 'limit=1.5', 'limit=1e2', 'limit=Infinity', 'limit=',
    'cursor=', `cursor=${'x'.repeat(4097)}`, 'cursor=bad%0A', 'status=inactive', 'status=safe', 'status=due&status=due',
    `projectId=${PROJECT.toUpperCase()}`, `projectId=${PROJECT}&projectId=${PROJECT}`, 'token=credential', 'organisationId=foreign']) {
    assert.ok(readActionQueueSearch(query).error, query);
    assert.equal(actionQueueApiPath(query), null, query);
  }
});

test('filter and page-size changes reset the frozen cursor; pagination preserves its exact filter binding', () => {
  const search = readActionQueueSearch(`projectId=${PROJECT}&status=overdue&limit=25&cursor=old`);
  const selected = actionQueueSelectionParams({ ...search, status: 'due', limit: 50 });
  assert.equal(selected.has('cursor'), false);
  assert.equal(selected.get('status'), 'due');
  assert.equal(selected.get('projectId'), PROJECT);
  assert.equal(selected.get('limit'), '50');
  const next = actionQueueCursorParams(search, 'opaque+/=?&');
  assert.equal(next.get('cursor'), 'opaque+/=?&');
  assert.equal(next.get('status'), 'overdue');
  assert.equal(next.get('projectId'), PROJECT);
  assert.equal(next.get('limit'), '25');
  assert.equal(actionQueueCursorParams(search, null).has('cursor'), false);
});

test('risk drill-down keeps project and band through the queue and rejects a different band', () => {
  const href = actionQueuePage(PROJECT, '', 'severe');
  assert.equal(href, `/actions?projectId=${PROJECT}&riskBand=severe`);
  const search = readActionQueueSearch(href.split('?')[1]);
  assert.equal(actionQueueCursorParams(search, 'next').get('riskBand'), 'severe');
  assert.ok(readActionQueue(queue(), search));
  assert.equal(readActionQueue(queue(), readActionQueueSearch('riskBand=immediate')), null);
  assert.equal(readActionQueue(queue(), readActionQueueSearch('riskBand=not_evaluated')), null);
  for (const invalid of ['riskBand=', 'riskBand=unknown', 'riskBand=severe&riskBand=immediate']) {
    assert.equal(actionQueueApiPath(invalid), null);
  }
});

test('posture return retains the original window and scope without changing the queue request', () => {
  const href = actionQueuePage(PROJECT, 'overdue', '', { projectId: PROJECT, windowDays: 90 });
  const url = new URL(href, 'https://web.local');
  const search = readActionQueueSearch(url.search);
  assert.equal(actionQueuePostureReturnPath(search.posture), `/projects/${PROJECT}?window=90`);
  assert.equal(actionQueueApiPath(url.search), `/api/v1/action-queue?projectId=${PROJECT}&status=overdue&limit=50`);
  const afterClear = actionQueueSelectionParams({ ...search, projectId: '' });
  assert.equal(afterClear.get('posture'), `${PROJECT}/90`);
  assert.equal(afterClear.has('projectId'), false);
  for (const input of ['posture=portfolio%2F8', 'posture=portfolio%2F07', 'posture=%2F%2Felsewhere',
    'posture=portfolio%2F7&posture=portfolio%2F30', 'posture=']) {
    assert.equal(actionQueueApiPath(input), null, input);
  }
});

test('display age uses server seconds and preserves zero without becoming an implicit deadline', () => {
  for (const [seconds, expected] of [[0, '0 seconds'], [1, '1 second'], [59, '59 seconds'], [60, '1 minute'],
    [3600, '1 hour'], [3660, '1 hour, 1 minute'], [86400, '1 day'], [176400, '2 days, 1 hour']] as const) {
    assert.equal(formatSlaAge(seconds), expected);
  }
  for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) assert.equal(formatSlaAge(value), 'Unknown');
});
