import assert from 'node:assert/strict';
import test from 'node:test';

import { formatTimestamp, formatUtc } from '../lib/time.ts';
import * as attention from '../lib/overview-attention.ts';
import * as views from '../lib/view-models.ts';

test('instants render in UTC with an explicit label, independent of the host zone and locale', () => {
  assert.equal(formatUtc('2026-12-11T04:58:00Z'), '2026-12-11 04:58 UTC');
  assert.equal(formatUtc('2026-12-11T05:58:00+01:00'), '2026-12-11 04:58 UTC');
  assert.equal(formatUtc('2026-12-31T23:59:59.999999Z'), '2026-12-31 23:59 UTC');
  assert.equal(formatUtc('not a time'), 'Unknown time');
});

test('optional instants use an em dash when missing', () => {
  assert.equal(formatTimestamp(null), '—');
  assert.equal(formatTimestamp(undefined), '—');
  assert.equal(formatTimestamp(''), '—');
  assert.equal(formatTimestamp('2026-10-02T12:00:00Z'), '2026-10-02 12:00 UTC');
});

test('every screen formatter is the same shared function', () => {
  assert.equal(views.formatTimestamp, formatTimestamp);
  assert.equal(attention.formatUtc, formatUtc);
});
