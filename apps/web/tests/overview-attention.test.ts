import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  ATTENTION_COPY, ATTENTION_SECTIONS, attentionApiPath, attentionItemHref, attentionTone, formatUtc,
  readOverviewAttention, summarizeAttention,
} from '../lib/overview-attention.ts';

const ORG = 'a1234567-b123-4123-8123-a123456789ab';
const ID = 'b1234567-b123-4123-8123-a123456789ab';
const OTHER = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-12-11T12:00:00.000000Z';
const OLD = '2026-11-30T08:05:00.000000Z';

function unknown() {
  return { count: null, freshness: 'unknown', sourceAt: null, items: [] };
}

function body(changes: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaVersion: 'overview-attention-v1',
    organisationId: ORG,
    assessedAt: TIME,
    windowDays: 30,
    windowStart: '2026-11-12T00:00:00.000000Z',
    staleAfterDays: 7,
    expiredExceptions: {
      count: 1, freshness: 'current', sourceAt: TIME,
      items: [{ exceptionId: ID, findingId: OTHER, kind: 'accepted_risk', expiresAt: OLD }],
    },
    failedGates: {
      count: 0, freshness: 'current', sourceAt: TIME, items: [],
    },
    failedScans: {
      count: 7, freshness: 'stale', sourceAt: OLD,
      items: Array.from({ length: 5 }, () => ({ scanId: ID, projectId: null, repositoryId: OTHER, stage: 'normalization', createdAt: OLD })),
    },
    verifiedFixes: unknown(),
    ...changes,
  };
}

test('a complete attention response is accepted for the connected organisation and window', () => {
  const data = readOverviewAttention(body(), ORG, 30);
  assert.ok(data);
  assert.equal(data.failedScans.count, 7);
  assert.equal(readOverviewAttention(body(), OTHER, 30), null);
  assert.equal(readOverviewAttention(body(), ORG, 7), null);
  assert.equal(attentionApiPath(90), '/api/v1/posture/attention?windowDays=90');
});

test('unknown, extra keys and inconsistent sample rows are rejected rather than shown', () => {
  const rejected: Record<string, unknown>[] = [
    body({ schemaVersion: 'overview-attention-v2' }),
    body({ windowDays: 14 }),
    body({ staleAfterDays: 0 }),
    body({ extra: true }),
    body({ verifiedFixes: { ...unknown(), count: 0 } }),
    body({ verifiedFixes: { ...unknown(), sourceAt: TIME } }),
    body({ failedGates: { count: null, freshness: 'current', sourceAt: TIME, items: [] } }),
    body({ failedGates: { count: 1, freshness: 'current', sourceAt: TIME, items: [] } }),
    body({ failedGates: { count: 0, freshness: 'fresh', sourceAt: TIME, items: [] } }),
    body({ failedGates: { count: 0, freshness: 'current', sourceAt: '2026-12-11T12:00:00Z', items: [] } }),
    body({ failedScans: { count: 7, freshness: 'stale', sourceAt: OLD, items: [] } }),
    body({ expiredExceptions: { count: 1, freshness: 'current', sourceAt: TIME,
      items: [{ exceptionId: ID, findingId: OTHER, kind: 'waiver', expiresAt: OLD }] } }),
    body({ expiredExceptions: { count: 1, freshness: 'current', sourceAt: TIME,
      items: [{ exceptionId: ID, findingId: OTHER, kind: 'accepted_risk', expiresAt: OLD, note: 'x' }] } }),
  ];
  for (const value of rejected) assert.equal(readOverviewAttention(value), null);
  const missing = body();
  delete missing.failedGates;
  assert.equal(readOverviewAttention(missing), null);
  assert.equal(readOverviewAttention(null), null);
  assert.equal(readOverviewAttention([]), null);
});

test('zero, unknown, stale and populated sections are told apart in text, not only colour', () => {
  const data = readOverviewAttention(body());
  assert.ok(data);

  const zero = summarizeAttention('failedGates', data.failedGates, data.staleAfterDays);
  assert.deepEqual(zero, { status: 'zero', value: '0', label: 'None', detail: ATTENTION_COPY.failedGates.zero });

  const missing = summarizeAttention('verifiedFixes', data.verifiedFixes, data.staleAfterDays);
  assert.equal(missing.status, 'unknown');
  assert.equal(missing.value, '—');
  assert.equal(missing.label, 'Unknown');
  assert.match(missing.detail, /No completed repository scan/);

  const stale = summarizeAttention('failedScans', data.failedScans, data.staleAfterDays);
  assert.equal(stale.status, 'stale');
  assert.equal(stale.value, '7');
  assert.equal(stale.label, 'Stale');
  assert.equal(stale.detail, 'Newest scan record is older than 7 days (2026-11-30 08:05 UTC); this count may be out of date.');

  const present = summarizeAttention('expiredExceptions', data.expiredExceptions, data.staleAfterDays);
  assert.deepEqual(present, { status: 'present', value: '1', label: 'Needs attention', detail: 'Showing all 1.' });
  const many = summarizeAttention('failedScans', { ...data.failedScans, freshness: 'current' }, 7);
  assert.equal(many.detail, 'Showing the newest 5 of 7.');
  const fixes = summarizeAttention('verifiedFixes', { count: 2, freshness: 'current', sourceAt: TIME, items: [{}, {}] }, 7);
  assert.equal(fixes.label, 'Verified');

  for (const name of ATTENTION_SECTIONS) {
    for (const status of ['unknown', 'stale', 'zero', 'present'] as const) {
      assert.ok(['neutral', 'stale', 'verified', 'severe'].includes(attentionTone(name, status)));
    }
  }
  assert.equal(attentionTone('failedScans', 'present'), 'severe');
  assert.equal(attentionTone('failedScans', 'zero'), 'verified');
  assert.equal(attentionTone('verifiedFixes', 'present'), 'verified');
  assert.equal(attentionTone('verifiedFixes', 'zero'), 'neutral');
  assert.equal(attentionTone('failedGates', 'unknown'), 'neutral');
  assert.equal(attentionTone('failedGates', 'stale'), 'stale');
});

test('times are shown in UTC with an explicit label regardless of locale', () => {
  assert.equal(formatUtc(TIME), '2026-12-11 12:00 UTC');
  assert.equal(formatUtc('2026-12-31T23:59:59.999999Z'), '2026-12-31 23:59 UTC');
  assert.equal(formatUtc('not a time'), 'Unknown time');
});

test('rows and section links open the exact records and the filtered lists', () => {
  assert.equal(attentionItemHref('expiredExceptions', { findingId: OTHER, exceptionId: ID }), `/findings/${OTHER}/exceptions/${ID}`);
  assert.equal(attentionItemHref('failedGates', { checkId: ID }), `/checks/${ID}`);
  assert.equal(attentionItemHref('failedScans', { scanId: ID }), `/scans/${ID}`);
  assert.equal(attentionItemHref('verifiedFixes', { remediationId: ID }), `/remediations/${ID}`);
  assert.equal(ATTENTION_COPY.failedScans.listHref, '/scans?state=failed');
  assert.equal(ATTENTION_COPY.failedGates.listHref, '/checks');
  assert.equal(ATTENTION_COPY.expiredExceptions.listHref, '/findings?state=active&exception=none');
  assert.equal(ATTENTION_COPY.verifiedFixes.listHref, '/findings?state=resolved');
  assert.match(ATTENTION_COPY.failedScans.scope(90), /last 90 days \(UTC\)/);
});
