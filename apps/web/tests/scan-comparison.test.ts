import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  baselinePickerPage,
  comparisonApiPath,
  comparisonCursorParams,
  comparisonEventPath,
  comparisonFindingPage,
  comparisonSelectionParams,
  readBaselinePickerTarget,
  readComparisonEvent,
  readComparisonSearch,
  readFindingComparison,
  readScanComparison,
  scanComparisonPage,
} from '../lib/scan-comparison.ts';

const BASELINE = 'a1234567-b123-4123-8123-a123456789ab';
const TARGET = 'b1234567-b123-4123-8123-a123456789ab';
const PAIR = `baselineScanId=${BASELINE}&targetScanId=${TARGET}`;

test('Finding investigation returns to the exact comparison page without accepting arbitrary return URLs', () => {
  const finding = '00000000-0000-4000-8000-000000000001';
  const eventId = '00000000-0000-4000-8000-000000000002';
  const cursor = 'opaque+/=cursor';
  const pair = new URLSearchParams(PAIR);
  pair.set('limit', '25');
  pair.set('cursor', cursor);
  const search = readComparisonSearch(pair);
  const findingUrl = new URL(comparisonFindingPage(finding, eventId, search)!, 'https://vulnweave.example');
  assert.equal(findingUrl.pathname, `/findings/${finding}`);
  assert.deepEqual(readFindingComparison(findingUrl.searchParams), {
    baselineScanId: BASELINE, targetScanId: TARGET, eventId, href: `/scans/compare?${pair}`,
  });
  assert.equal(readFindingComparison(new URLSearchParams({ comparison: pair.toString() }))?.eventId, null);
  assert.equal(readFindingComparison(new URLSearchParams({ comparison: 'https://other.example' })), null);
  assert.equal(readFindingComparison(new URLSearchParams({ comparison: `${pair}&targetScanId=${TARGET}` })), null);
  findingUrl.searchParams.append('comparisonEventId', eventId);
  assert.equal(readFindingComparison(findingUrl.searchParams), null);
  assert.equal(comparisonFindingPage(finding, eventId, readComparisonSearch('')), null);
});

test('a lifecycle event read binds one response to the Finding, event and target scan', () => {
  const scope = { findingId: '00000000-0000-4000-8000-000000000001', eventId: '00000000-0000-4000-8000-000000000002', scanId: TARGET };
  const event = { ...scope, assessmentId: '00000000-0000-4000-8000-000000000003', kind: 'resolved', sequence: 2, createdAt: '2026-11-18T10:00:00Z' };
  assert.equal(comparisonEventPath(scope), `/api/v1/findings/${scope.findingId}/events?eventId=${scope.eventId}&scanId=${TARGET}`);
  assert.equal(comparisonEventPath({ ...scope, scanId: 'invalid' }), null);
  assert.deepEqual(readComparisonEvent({ items: [event], nextCursor: null }, scope), event);
  for (const other of [{ ...event, scanId: BASELINE }, { ...event, findingId: BASELINE }, { ...event, eventId: BASELINE }]) {
    assert.equal(readComparisonEvent({ items: [other], nextCursor: null }, scope), null);
  }
  assert.equal(readComparisonEvent({ items: [event], nextCursor: 'unexpected' }, scope), null);
});

test('scan history binds a completed target before choosing a distinct baseline', () => {
  const source = { scanId: TARGET, state: 'completed', projectId: BASELINE, repositoryId: 'invalid' };
  const picker = new URL(baselinePickerPage(source)!, 'https://vulnweave.example');
  assert.equal(picker.pathname, '/scans');
  assert.equal(picker.searchParams.get('projectId'), BASELINE);
  assert.equal(picker.searchParams.has('repositoryId'), false);
  assert.equal(picker.searchParams.get('state'), 'completed');
  picker.searchParams.set('cursor', 'scan-history-page');
  const target = readBaselinePickerTarget(picker.searchParams);
  assert.equal(target, TARGET);
  assert.equal(scanComparisonPage(BASELINE, target), `/scans/compare?${PAIR}`);
  assert.equal(scanComparisonPage(TARGET, target), null);
  picker.searchParams.append('targetScanId', TARGET);
  assert.equal(readBaselinePickerTarget(picker.searchParams), null);
  assert.equal(readBaselinePickerTarget(new URLSearchParams({ targetScanId: `${TARGET}\n` })), null);
  assert.equal(baselinePickerPage({ ...source, state: 'processing' }), null);
});

function comparisonFixture() {
  const side = { status: 'complete_candidate', authoritative: true, reasons: [] };
  return {
    baselineScanId: BASELINE,
    targetScanId: TARGET,
    status: 'authoritative',
    reasons: [],
    coverage: ['vulnerability', 'misconfiguration', 'secret', 'license'].map(type =>
      ({ type, baseline: side, target: side, comparable: true })),
    items: [{
      findingId: '00000000-0000-4000-8000-000000000001',
      type: 'vulnerability',
      classification: 'new',
      reasons: [],
      baseline: null,
      target: {
        scanId: TARGET, evidenceId: '00000000-0000-4000-8000-000000000002',
        observationIds: ['00000000-0000-4000-8000-000000000003'], observationCount: 1,
        observationIdsTruncated: false, scannerSeverity: 'low',
        ruleId: 'fixture-rule', componentIdentity: null, installedVersion: null,
      },
      eventId: '00000000-0000-4000-8000-000000000004',
    }],
    nextCursor: null,
  };
}

test('comparison responses bind the selected scans, distinct rows and paginated proof', () => {
  const search = readComparisonSearch(PAIR);
  const value = comparisonFixture();
  const row = value.items[0];
  assert.deepEqual(readScanComparison(value, search), value);
  assert.equal(readScanComparison({ ...value, targetScanId: BASELINE }, search), null);
  assert.equal(readScanComparison({ ...value, items: [row, row] }, search), null);
  assert.equal(readScanComparison({ ...value, items: [{ ...row, target: { ...row.target, scanId: BASELINE } }] }, search), null);
  assert.equal(readScanComparison({ ...value, nextCursor: 'extra-page' }, search), null);
  assert.ok(readScanComparison({ ...value, nextCursor: 'extra-page' }, readComparisonSearch(PAIR + '&limit=1')));
});

test('mixed coverage permits supported lifecycle rows for its comparable types only', () => {
  const search = readComparisonSearch(PAIR);
  const value = comparisonFixture();
  const coverage = value.coverage.map(row => row.type === 'secret' ? { ...row, comparable: false } : row);
  const mixed = { ...value, coverage, status: 'observed_only', reasons: ['coverage_not_authoritative'] };
  assert.ok(readScanComparison(mixed, search));
  assert.equal(readScanComparison({ ...mixed, items: [{ ...mixed.items[0], type: 'secret' }] }, search), null);
  assert.ok(readScanComparison({ ...mixed, items: [{ ...mixed.items[0], type: 'secret',
    classification: 'observed_only', reasons: ['coverage_not_authoritative'] }] }, search));
});

test('comparison requires a distinct canonical UUID pair and defaults to 50 rows', () => {
  const search = readComparisonSearch(PAIR);
  assert.equal(search.ready, true);
  assert.equal(search.limit, 50);
  assert.equal(search.error, null);
  assert.equal(comparisonApiPath(PAIR), `/api/v1/scan-comparisons?${PAIR}&limit=50`);
  for (const input of ['', `targetScanId=${TARGET}`, `baselineScanId=${BASELINE}`]) {
    assert.equal(readComparisonSearch(input).ready, false);
    assert.equal(comparisonApiPath(input), null);
  }
  for (const input of [
    `baselineScanId=${BASELINE}&targetScanId=${BASELINE}`,
    `baselineScanId=${BASELINE.toUpperCase()}&targetScanId=${TARGET}`,
    `baselineScanId=invalid&targetScanId=${TARGET}`,
    `baselineScanId=${BASELINE.replaceAll('-', '')}&targetScanId=${TARGET}`,
  ]) {
    assert.ok(readComparisonSearch(input).error);
    assert.equal(comparisonApiPath(input), null);
  }
});

test('ambiguous, duplicate and unsupported query parameters do not request a comparison', () => {
  for (const suffix of [
    `&baselineScanId=${BASELINE}`, `&targetScanId=${TARGET}`, '&limit=50&limit=50',
    '&cursor=first&cursor=second', '&state=resolved', '&unexpected=',
  ]) {
    assert.ok(readComparisonSearch(PAIR + suffix).error, suffix);
    assert.equal(comparisonApiPath(PAIR + suffix), null);
  }
});

test('page size bounds are explicit and invalid values are not silently sent as defaults', () => {
  for (const limit of ['1', '25', '50', '250']) {
    const input = `${PAIR}&limit=${limit}`;
    assert.equal(readComparisonSearch(input).limit, Number(limit));
    assert.ok(comparisonApiPath(input));
  }
  for (const limit of ['', '0', '01', '050', '251', '-1', '1.5', '1e2', 'NaN', 'Infinity', '99999999999999999999']) {
    const input = `${PAIR}&limit=${limit}`;
    assert.ok(readComparisonSearch(input).error, limit);
    assert.equal(comparisonApiPath(input), null);
  }
});

test('applying a pair or page size resets the old cursor and preserves direction', () => {
  const search = readComparisonSearch(`${PAIR}&limit=100&cursor=bound-to-old-selection`);
  const resized = comparisonSelectionParams({ ...search, limit: 25 });
  assert.equal(resized.has('cursor'), false);
  assert.equal(resized.get('limit'), '25');
  const swapped = comparisonSelectionParams({ ...search, baselineScanId: TARGET, targetScanId: BASELINE });
  assert.equal(swapped.has('cursor'), false);
  assert.equal(swapped.get('baselineScanId'), TARGET);
  assert.equal(swapped.get('targetScanId'), BASELINE);
});

test('pagination preserves the selected pair and opaque cursor without interpretation', () => {
  const search = readComparisonSearch(`${PAIR}&limit=25`);
  const cursor = 'opaque+/=?&next=not-a-parameter';
  const next = comparisonCursorParams(search, cursor);
  assert.equal(next.get('cursor'), cursor);
  assert.equal(next.get('baselineScanId'), BASELINE);
  assert.equal(next.get('targetScanId'), TARGET);
  assert.equal(next.get('limit'), '25');
  const path = comparisonApiPath(next);
  assert.ok(path);
  const parsed = new URL(path, 'https://web.local').searchParams;
  assert.equal(parsed.get('cursor'), cursor);
  assert.equal(parsed.has('next'), false);
  const reset = comparisonCursorParams(readComparisonSearch(next), null);
  assert.equal(reset.has('cursor'), false);
  assert.equal(reset.get('limit'), '25');
});

test('empty, oversized and control-bearing cursors cannot generate a request', () => {
  for (const cursor of ['', 'x'.repeat(4097), 'abc\n', 'abc\u0000', 'abc\u007f']) {
    const params = new URLSearchParams(PAIR);
    params.set('cursor', cursor);
    assert.ok(readComparisonSearch(params).error);
    assert.equal(comparisonApiPath(params), null);
  }
  const boundary = new URLSearchParams(PAIR);
  boundary.set('cursor', 'x'.repeat(4096));
  assert.equal(readComparisonSearch(boundary).ready, true);
});
