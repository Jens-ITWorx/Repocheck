import assert from 'node:assert/strict';
import { test } from 'node:test';

import { elapsedText } from '../lib/durations.ts';

test('elapsed time is readable and refuses missing or reversed timestamps', () => {
  assert.equal(elapsedText(null, '2026-11-05T10:00:00Z'), null);
  assert.equal(elapsedText('2026-11-05T10:00:00Z', 'not a time'), null);
  assert.equal(elapsedText('2026-11-05T10:00:05Z', '2026-11-05T10:00:00Z'), null);
  assert.equal(elapsedText('2026-11-05T10:00:00Z', '2026-11-05T10:00:00.200Z'), 'under 1 s');
  assert.equal(elapsedText('2026-11-05T10:00:00Z', '2026-11-05T10:00:42Z'), '42 s');
  assert.equal(elapsedText('2026-11-05T10:00:00Z', '2026-11-05T10:03:07Z'), '3 min 7 s');
  assert.equal(elapsedText('2026-11-05T10:00:00Z', '2026-11-05T12:30:00Z'), '2 h 30 min');
  assert.equal(elapsedText('2026-11-01T10:00:00Z', '2026-11-05T13:00:00Z'), '4 d 3 h');
});
