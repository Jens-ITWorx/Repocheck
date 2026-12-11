import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatProbability } from '../lib/intelligence.ts';
import { matchesRiskEvaluation, readRiskEvaluationSelection, readRiskHistory, riskEvaluationPage, riskHistoryPath } from '../lib/risk-evaluation.ts';
import type { RiskDTO } from '../lib/types.ts';
import {
  readCapturedIntelligence, readRiskContextSources, riskContextProviderRows,
  type RiskContextProviderDTO, type RiskContextSourcesDTO,
} from '../lib/risk-context-sources.ts';

const TIME = '2026-10-14T12:00:00Z';
const CONTEXT = 'a1234567-b123-4123-8123-a123456789ab';
const SNAPSHOT = 'b1234567-b123-4123-8123-a123456789ab';
const DIGEST = 'a'.repeat(64);

test('a captured snapshot read validates the exact provider fact and finding scope', () => {
  const captured = provider('first-epss');
  const expected = { findingId: CONTEXT, organisationId: SNAPSHOT };
  const cve = 'CVE-2026-12345';
  const snapshot = { ...captured, status: 'stale', nextAttemptAt: null };
  const missing = { provider: 'cisa-kev', status: 'missing', snapshotId: null, contentDigest: null,
    sourceTime: null, fetchedAt: null, lastSuccessfulRefreshAt: null, nextAttemptAt: null,
    knownExploited: null, epss: null, percentile: null };
  const payload = { ...expected, schemaVersion: 'intel-lookup-v1', cveId: cve, asOf: TIME, providers: [missing, snapshot] };
  assert.equal(readCapturedIntelligence(payload, expected, cve, captured)?.source.snapshotId, SNAPSHOT);
  assert.equal(readCapturedIntelligence({ ...payload, findingId: SNAPSHOT }, expected, cve, captured), null);
  assert.equal(readCapturedIntelligence({ ...payload, cveId: 'CVE-2026-12346' }, expected, cve, captured), null);
  assert.equal(readCapturedIntelligence({ ...payload, providers: [missing, { ...snapshot, epss: '0.1' }] }, expected, cve, captured), null);
  assert.equal(readCapturedIntelligence({ ...payload, providers: [missing, { ...snapshot, contentDigest: `sha256:${DIGEST}` }] }, expected, cve, captured), null);
});

test('risk history binds the finding, organisation and page position', () => {
  const item = { evaluationId: SNAPSHOT, evaluatedAt: TIME, modelVersion: 'risk-v1', score: 20, band: 'low' };
  const page = { schemaVersion: 'finding-risk-history-v1', findingId: CONTEXT, organisationId: SNAPSHOT, offset: 0, items: [item], nextOffset: null };
  assert.equal(riskHistoryPath(CONTEXT, 10), `/api/v1/findings/${CONTEXT}/risk/history?limit=10&offset=10`);
  assert.equal(readRiskHistory(page, CONTEXT, SNAPSHOT, 0)?.items[0].evaluationId, SNAPSHOT);
  assert.equal(readRiskHistory(page, SNAPSHOT, SNAPSHOT, 0), null);
  assert.equal(readRiskHistory(page, CONTEXT, CONTEXT, 0), null);
  assert.equal(readRiskHistory(page, CONTEXT, SNAPSHOT, 10), null);
  assert.equal(readRiskHistory({ ...page, nextOffset: 10 }, CONTEXT, SNAPSHOT, 0), null);
  assert.equal(readRiskHistory({ ...page, items: [item, item] }, CONTEXT, SNAPSHOT, 0), null);
});

test('a recorded explanation requires one evaluation ID and an exact response binding', () => {
  const href = riskEvaluationPage(CONTEXT, SNAPSHOT);
  assert.equal(href, `/findings/${CONTEXT}?riskEvaluationId=${SNAPSHOT}`);
  assert.equal(riskEvaluationPage(CONTEXT, null), null);
  assert.equal(riskEvaluationPage('../actions', SNAPSHOT), null);
  assert.equal(riskEvaluationPage(CONTEXT, SNAPSHOT + '\n'), null);
  const selection = new URLSearchParams({ riskEvaluationId: SNAPSHOT });
  assert.deepEqual(readRiskEvaluationSelection(selection), { evaluationId: SNAPSHOT, evaluationDigest: null, invalid: false });
  assert.deepEqual(readRiskEvaluationSelection(new URLSearchParams()), { evaluationId: null, evaluationDigest: null, invalid: false });
  assert.equal(readRiskEvaluationSelection(new URLSearchParams('riskEvaluationId=')).invalid, true);
  selection.append('riskEvaluationId', CONTEXT);
  assert.equal(readRiskEvaluationSelection(selection).invalid, true);
  const pin = `sha256:${'a'.repeat(64)}`;
  const pinnedHref = riskEvaluationPage(CONTEXT, SNAPSHOT, pin);
  assert.ok(pinnedHref);
  const pinned = new URL(pinnedHref, 'https://fixture.invalid').searchParams;
  assert.deepEqual(readRiskEvaluationSelection(pinned), { evaluationId: SNAPSHOT, evaluationDigest: pin, invalid: false });
  assert.equal(readRiskEvaluationSelection(new URLSearchParams({ riskEvaluationDigest: pin })).invalid, true);
  pinned.append('riskEvaluationDigest', pin);
  assert.equal(readRiskEvaluationSelection(pinned).invalid, true);
  assert.equal(riskEvaluationPage(CONTEXT, SNAPSHOT, pin + '\n'), null);

  const queueContext = 'status=overdue&riskBand=severe&limit=25&cursor=page_2';
  const origin = new URLSearchParams({ actionQueue: queueContext, riskEvaluationId: CONTEXT, eventCursor: 'other' });
  const next = new URL(riskEvaluationPage(CONTEXT, SNAPSHOT, pin, origin)!, 'https://fixture.invalid').searchParams;
  assert.equal(next.get('actionQueue'), queueContext);
  assert.deepEqual(readRiskEvaluationSelection(next), { evaluationId: SNAPSHOT, evaluationDigest: pin, invalid: false });
  assert.equal(next.has('eventCursor'), false);
  origin.append('actionQueue', queueContext);
  assert.equal(riskEvaluationPage(CONTEXT, SNAPSHOT, null, origin), href);
  const explorer = new URLSearchParams({ queue: `projectId=${CONTEXT}` });
  const fromExplorer = new URL(riskEvaluationPage(CONTEXT, SNAPSHOT, null, explorer)!, 'https://fixture.invalid');
  assert.equal(fromExplorer.searchParams.get('queue'), `projectId=${CONTEXT}`);

  const stored: RiskDTO = {
    evaluationId: SNAPSHOT, findingId: CONTEXT, organisationId: SNAPSHOT,
    modelVersion: 'risk-v1', modelDefinitionDigest: DIGEST, inputDigest: DIGEST, evaluationDigest: DIGEST,
    score: 20, band: 'low', inputSnapshot: {}, contributions: [], evaluatedAt: TIME, isCurrent: false,
  };
  assert.equal(matchesRiskEvaluation(stored, CONTEXT, SNAPSHOT, SNAPSHOT), true);
  assert.equal(matchesRiskEvaluation({ ...stored, evaluationDigest: pin }, CONTEXT, SNAPSHOT, SNAPSHOT, pin), true);
  assert.equal(matchesRiskEvaluation({ ...stored, evaluationDigest: `sha256:${'b'.repeat(64)}` }, CONTEXT, SNAPSHOT, SNAPSHOT, pin), false);
  assert.equal(matchesRiskEvaluation(stored, CONTEXT, SNAPSHOT, CONTEXT), false);
  assert.equal(matchesRiskEvaluation(stored, SNAPSHOT, SNAPSHOT, SNAPSHOT), false);
  assert.equal(matchesRiskEvaluation(stored, CONTEXT, CONTEXT, SNAPSHOT), false);
  assert.equal(matchesRiskEvaluation(stored, CONTEXT, SNAPSHOT, null), false);
  assert.equal(matchesRiskEvaluation({ ...stored, isCurrent: true }, CONTEXT, SNAPSHOT, null), true);
});

function provider(name: 'cisa-kev' | 'first-epss', changes: Partial<RiskContextProviderDTO> = {}): RiskContextProviderDTO {
  return {
    provider: name, snapshotId: SNAPSHOT, contentDigest: `sha256:${'b'.repeat(64)}`,
    sourceTime: TIME, fetchedAt: TIME, lastSuccessfulRefreshAt: TIME, statusAtSelection: 'fresh',
    knownExploited: name === 'cisa-kev' ? true : null,
    epss: name === 'first-epss' ? '0.10001' : null,
    percentile: name === 'first-epss' ? '0.90001' : null, ...changes,
  };
}

function sources(changes: Partial<RiskContextSourcesDTO> = {}): RiskContextSourcesDTO {
  return {
    schemaVersion: 'risk-context-sources-v1', contextId: CONTEXT, contentDigest: `sha256:${DIGEST}`,
    createdAt: TIME, cveId: 'CVE-2026-12345', baseSourceDigest: null,
    providers: [provider('cisa-kev'), provider('first-epss')], ...changes,
  };
}

function risk(contextSources: unknown = sources(), contextChanges: Record<string, unknown> = {}) {
  return {
    inputSnapshot: { schemaVersion: 'risk-input-v1', context: {
      schemaVersion: 'risk-context-v2', intelligenceContextId: CONTEXT, sourceDigest: DIGEST,
      ...contextChanges,
    } },
    contextSources, score: 56, contributions: [{ key: 'known_exploited', value: 25 }], isCurrent: true,
  };
}

test('a matching retained context displays exact captured references and selection labels', () => {
  const input = risk(sources({ baseSourceDigest: `sha256:${'c'.repeat(64)}` }));
  const before = structuredClone(input);
  const result = readRiskContextSources(input);
  assert.equal(result.status, 'bound');
  if (result.status !== 'bound') return;
  assert.equal(result.sources.contextId, CONTEXT);
  assert.equal(result.sources.contentDigest, `sha256:${DIGEST}`);
  assert.equal(result.sources.cveId, 'CVE-2026-12345');
  assert.equal(result.sources.baseSourceDigest, `sha256:${'c'.repeat(64)}`);
  const rows = riskContextProviderRows(result.sources);
  assert.deepEqual(rows.map((row) => row.statusLabel), ['Fresh when selected', 'Fresh when selected']);
  assert.equal(rows[0].value, 'Known exploited');
  assert.equal(rows[1].value, '10.001%');
  assert.equal(rows[1].percentile, '90.001%');
  assert.equal(rows[1].source.snapshotId, SNAPSHOT);
  assert.deepEqual(input, before, 'reading sources must not change scores, contributions or provenance');
  assert.equal('score' in rows[0], false);
});

test('historical responses preserve freshness at selection without current-feed coercion', () => {
  const captured = sources({ providers: [provider('cisa-kev', { statusAtSelection: 'stale_retained' }), provider('first-epss')] });
  const result = readRiskContextSources({ ...risk(captured), isCurrent: false });
  assert.equal(result.status, 'bound');
  if (result.status !== 'bound') return;
  const rows = riskContextProviderRows(result.sources);
  assert.equal(rows[0].statusLabel, 'Stale retained input');
  assert.equal(rows[0].value, 'Known exploited');
  assert.equal(rows[1].statusLabel, 'Fresh when selected');
  assert.equal(rows[0].source.sourceTime, TIME);
});

test('legacy input contexts accept absent or null provenance without inventing sources', () => {
  const legacy = risk(null, { schemaVersion: 'risk-context-v1' });
  assert.deepEqual(readRiskContextSources(legacy), { status: 'legacy' });
  const { contextSources: omitted, ...withoutSources } = legacy;
  assert.equal(omitted, null);
  assert.deepEqual(readRiskContextSources(withoutSources), { status: 'legacy' });
  assert.deepEqual(readRiskContextSources({ ...legacy, contextSources: sources() }), { status: 'invalid' });
  assert.equal(readRiskContextSources(risk(null)).status, 'invalid');
  assert.equal(readRiskContextSources({ ...risk(), contextSources: undefined }).status, 'invalid');
});

test('single provider contexts stay bounded and do not fabricate missing provider facts', () => {
  for (const providers of [[provider('cisa-kev')], [provider('first-epss')]]) {
    const result = readRiskContextSources(risk(sources({ providers })));
    assert.equal(result.status, 'bound');
    if (result.status === 'bound') assert.equal(riskContextProviderRows(result.sources).length, providers.length);
  }
  for (const providers of [
    [],
    [provider('cisa-kev'), provider('cisa-kev')],
    [provider('first-epss'), provider('cisa-kev')],
    [provider('cisa-kev'), provider('first-epss'), provider('first-epss')],
  ]) assert.equal(readRiskContextSources(risk(sources({ providers }))).status, 'invalid');
});

test('missing or impossible selected facts never establish a verified bound source', () => {
  for (const selected of [
    provider('cisa-kev', { knownExploited: null }), provider('cisa-kev', { knownExploited: false }),
    provider('first-epss', { epss: null }), provider('first-epss', { percentile: null }),
  ]) assert.deepEqual(readRiskContextSources(risk(sources({ providers: [selected] }))), { status: 'invalid' });
  // Defensive formatting still does not turn an unknown probability into zero.
  const row = riskContextProviderRows(sources({ providers: [provider('first-epss', { epss: null, percentile: null })] }))[0];
  assert.equal(row.value, 'Unknown');
  assert.equal(row.percentile, 'Unknown');
});

test('captured EPSS uses the shared exact decimal formatter at boundaries and small values', () => {
  for (const probability of ['0', '1.0000', '0.00001', '0.99999999999999999999999999999999']) {
    const result = readRiskContextSources(risk(sources({ providers: [provider('first-epss', { epss: probability, percentile: probability })] })));
    assert.equal(result.status, 'bound');
    if (result.status !== 'bound') continue;
    const row = riskContextProviderRows(result.sources)[0];
    assert.equal(row.value, formatProbability(probability));
    assert.equal(row.percentile, formatProbability(probability));
  }
});

test('context identifier and digest mismatches hide all provenance', () => {
  for (const input of [
    risk(sources({ contextId: SNAPSHOT })), risk(sources({ contentDigest: `sha256:${'b'.repeat(64)}` })),
    risk(sources(), { intelligenceContextId: SNAPSHOT }), risk(sources(), { sourceDigest: 'b'.repeat(64) }),
    risk(sources(), { sourceDigest: `sha256:${DIGEST}` }), risk(sources(), { intelligenceContextId: CONTEXT.toUpperCase() }),
    risk(sources(), { schemaVersion: 'risk-context-future' }),
  ]) assert.deepEqual(readRiskContextSources(input), { status: 'invalid' });
});

test('malformed source shapes and identifiers fail closed before display', () => {
  for (const value of [null, undefined, [], {}, 'unsafe',
    { ...sources(), schemaVersion: 'future' }, { ...sources(), contextId: CONTEXT.toUpperCase() },
    { ...sources(), contentDigest: DIGEST }, { ...sources(), contentDigest: `sha256:${'A'.repeat(64)}` },
    { ...sources(), cveId: null }, { ...sources(), cveId: 'cve-2026-12345' }, { ...sources(), cveId: '<script>' },
    { ...sources(), baseSourceDigest: DIGEST }, { ...sources(), baseSourceDigest: undefined },
    { ...sources(), providers: {} }, { ...sources(), unexpected: '<script>' },
  ]) assert.deepEqual(readRiskContextSources({ ...risk(), contextSources: value }), { status: 'invalid' });
  for (const value of [null, {}, [], { inputSnapshot: null }, { inputSnapshot: { context: {} } },
    { ...risk(), inputSnapshot: { ...risk().inputSnapshot, schemaVersion: 'future' } },
  ]) assert.deepEqual(readRiskContextSources(value), { status: 'invalid' });
});

test('provider types, canonical probabilities and fixed identities are enforced', () => {
  for (const changes of [
    { provider: 'attacker' }, { statusAtSelection: 'stale' }, { snapshotId: 'https://external.invalid' },
    { snapshotId: SNAPSHOT.toUpperCase() }, { contentDigest: 'b'.repeat(64) }, { contentDigest: null },
    { knownExploited: false }, { epss: 0 }, { epss: '-0.1' }, { epss: '1.0001' }, { epss: '1e-3' },
    { epss: Infinity }, { epss: 'NaN' }, { epss: `0.${'1'.repeat(33)}` }, { percentile: '2' },
    { fetchedAt: undefined }, { lastSuccessfulRefreshAt: null }, { unexpected: 'text' },
  ]) {
    const bad = { ...provider('first-epss'), ...changes };
    assert.equal(readRiskContextSources(risk({ ...sources(), providers: [bad] })).status, 'invalid', JSON.stringify(changes));
  }
  for (const changes of [{ epss: '0.1' }, { percentile: '0.9' }, { knownExploited: 'true' }]) {
    assert.equal(readRiskContextSources(risk({ ...sources(), providers: [{ ...provider('cisa-kev'), ...changes }] })).status, 'invalid');
  }
});

test('captured timestamps require real UTC dates and bounded subsecond precision', () => {
  for (const timestamp of [TIME, '2026-10-14T12:00:00+00:00', '2026-10-14T12:00:00.123456Z', '2024-02-29T00:00:00Z']) {
    assert.equal(readRiskContextSources(risk(sources({ createdAt: timestamp }))).status, 'bound', timestamp);
  }
  for (const timestamp of ['', 'yesterday', '2026-10-14', '2026-10-14T12:00:00+02:00', '2026-10-14T12:00:00-00:00',
    '2026-02-30T12:00:00Z', '2026-02-29T12:00:00Z', '2026-10-14T24:00:00Z', '2026-10-14T12:00:60Z',
    '2026-10-14T12:00:00.1234567Z', 0, null]) {
    assert.equal(readRiskContextSources(risk({ ...sources(), createdAt: timestamp })).status, 'invalid', String(timestamp));
    for (const key of ['sourceTime', 'fetchedAt', 'lastSuccessfulRefreshAt']) {
      assert.equal(readRiskContextSources(risk({ ...sources(), providers: [{ ...provider('first-epss'), [key]: timestamp }] })).status, 'invalid');
    }
  }
});
