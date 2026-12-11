import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  formatProbability, intelligenceProviderRows, readFindingIntelligence,
  type FindingIntelligenceDTO, type IntelligenceProviderDTO,
} from '../lib/intelligence.ts';

const TIME = '2026-10-14T12:00:00Z';
const SNAPSHOT = 'a1234567-b123-4123-8123-a123456789ab';

function provider(provider: 'cisa-kev' | 'first-epss', changes: Partial<IntelligenceProviderDTO> = {}): IntelligenceProviderDTO {
  return {
    provider, status: 'fresh', snapshotId: SNAPSHOT, contentDigest: `sha256:${'a'.repeat(64)}`,
    sourceTime: TIME, fetchedAt: TIME, lastSuccessfulRefreshAt: TIME, nextAttemptAt: null,
    knownExploited: provider === 'cisa-kev' ? true : null,
    epss: provider === 'first-epss' ? '0.10001' : null,
    percentile: provider === 'first-epss' ? '0.90001' : null,
    ...changes,
  };
}

function lookup(changes: Partial<FindingIntelligenceDTO> = {}): FindingIntelligenceDTO {
  return { schemaVersion: 'intel-lookup-v1', cveId: 'CVE-2026-12345', asOf: TIME,
    providers: [provider('cisa-kev'), provider('first-epss')], ...changes };
}

function missing(name: 'cisa-kev' | 'first-epss'): IntelligenceProviderDTO {
  return provider(name, { status: 'missing', snapshotId: null, contentDigest: null,
    sourceTime: null, fetchedAt: null, lastSuccessfulRefreshAt: null,
    knownExploited: null, epss: null, percentile: null });
}

test('exact probability percentages preserve zero, bounds and small decimal precision', () => {
  for (const [input, expected] of [
    ['0', '0%'], ['0.00000', '0%'], ['1', '100%'], ['1.0000', '100%'],
    ['0.00001', '0.001%'], ['0.10001', '10.001%'], ['0.290000', '29%'],
    ['0.99999999999999999999999999999999', '99.999999999999999999999999999999%'],
  ]) assert.equal(formatProbability(input), expected, input);
});

test('missing, negative, nonfinite, numeric and noncanonical probabilities remain unknown', () => {
  for (const value of [null, undefined, '', -1, 0, 1, NaN, Infinity, {}, [], '-0', '-0.1',
    'NaN', 'Infinity', '-Infinity', '1.00001', '2', '00.1', '.1', '0.', '1e-3', ' 0.1 ',
    `0.${'1'.repeat(33)}`, '<script>0.1</script>']) {
    assert.equal(formatProbability(value), 'Unknown', String(value));
  }
});

test('fresh provider values retain provenance without changing a risk score', () => {
  const data = readFindingIntelligence({ ...lookup(), findingId: SNAPSHOT, organisationId: SNAPSHOT });
  assert.ok(data);
  const rows = intelligenceProviderRows(data);
  assert.equal(rows[0].value, 'Known exploited');
  assert.equal(rows[1].value, '10.001%');
  assert.equal(rows[1].percentile, '90.001%');
  assert.equal(rows[1].source?.contentDigest, `sha256:${'a'.repeat(64)}`);
  assert.equal(rows[0].status, 'fresh');
  assert.equal('score' in rows[0], false);
});

test('a retained KEV absence is not presented as proof of safety', () => {
  const data = lookup({ providers: [provider('cisa-kev', { knownExploited: false }), provider('first-epss')] });
  assert.equal(intelligenceProviderRows(data)[0].value, 'Not listed in this snapshot');
});

test('missing CVE observations show Unknown, including misleading values in a missing row', () => {
  const data = readFindingIntelligence(lookup({ providers: [missing('cisa-kev'),
    { ...missing('first-epss'), epss: '0', percentile: '0' }] }));
  assert.ok(data);
  const rows = intelligenceProviderRows(data);
  assert.deepEqual(rows.map((row) => row.value), ['Unknown', 'Unknown']);
  assert.equal(rows[1].percentile, 'Unknown');
  assert.deepEqual(rows.map((row) => row.status), ['missing', 'missing']);
});

test('a non-CVE finding is explicitly not applicable, with no zero or safety claim', () => {
  const data = readFindingIntelligence(lookup({ cveId: null, providers: [missing('cisa-kev'), missing('first-epss')] }));
  assert.ok(data);
  assert.deepEqual(intelligenceProviderRows(data).map((row) => row.value), ['Not applicable', 'Not applicable']);
});

test('stale retained values and failed refresh metadata remain distinguishable', () => {
  const stale = provider('first-epss', { status: 'stale', lastErrorCode: 'FETCH_FAILED',
    nextAttemptAt: '2026-10-14T13:00:00+00:00' });
  const data = readFindingIntelligence(lookup({ providers: [missing('cisa-kev'), stale] }));
  assert.ok(data);
  const row = intelligenceProviderRows(data)[1];
  assert.equal(row.status, 'stale');
  assert.equal(row.value, '10.001%');
  assert.equal(row.source?.lastErrorCode, 'FETCH_FAILED');
  assert.equal(row.source?.nextAttemptAt, '2026-10-14T13:00:00+00:00');
});

test('malformed DTOs fail closed before any intelligence is rendered', () => {
  for (const value of [null, {}, [], { ...lookup(), schemaVersion: 'future' },
    { ...lookup(), asOf: 'not a timestamp' }, { ...lookup(), cveId: 'CVE-anything' },
    { ...lookup(), providers: [] }, { ...lookup(), providers: [provider('cisa-kev'), provider('cisa-kev')] },
    { ...lookup(), providers: [provider('cisa-kev'), provider('first-epss'), provider('first-epss')] },
    { ...lookup(), cveId: null },
  ]) assert.equal(readFindingIntelligence(value), null);
  for (const changes of [
    { epss: '-0.1' }, { epss: 'Infinity' }, { epss: NaN }, { epss: 0.2 }, { percentile: '1.1' },
    { sourceTime: 'yesterday' }, { lastSuccessfulRefreshAt: null }, { contentDigest: 'a'.repeat(64) },
    { snapshotId: 'https://external.invalid' }, { knownExploited: 'false' }, { lastErrorCode: '<script>' },
    { provider: 'attacker' }, { status: 'safe' }, { fetchedAt: undefined },
  ]) {
    const value = { ...lookup(), providers: [provider('cisa-kev'), { ...provider('first-epss'), ...changes }] };
    assert.equal(readFindingIntelligence(value), null, JSON.stringify(changes));
  }
});
