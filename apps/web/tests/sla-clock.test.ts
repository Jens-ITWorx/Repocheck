import assert from 'node:assert/strict';
import { test } from 'node:test';

import { slaClock, slaRemainingText } from '../lib/sla.ts';

test('SLA clock is measured at the server assessment time', () => {
  const clock = slaClock('2026-10-10T12:00:00Z', '2026-10-14T12:00:00Z', '2026-10-12T12:00:00Z');
  assert.deepEqual(clock, { used: 0.5, remainingSeconds: 172800 });
  assert.equal(slaRemainingText(clock!), '2 days left');
});

test('overdue clocks run past the window and say how far', () => {
  const clock = slaClock('2026-10-10T12:00:00Z', '2026-10-13T12:00:00Z', '2026-10-14T15:00:00Z');
  assert.ok(clock && clock.used > 1);
  assert.equal(slaRemainingText(clock!), '1 day, 3 hours over');
});

test('missing or inverted windows produce no clock', () => {
  assert.equal(slaClock('2026-10-10T12:00:00Z', null, '2026-10-12T12:00:00Z'), null);
  assert.equal(slaClock('2026-10-10T12:00:00Z', '2026-10-09T12:00:00Z', '2026-10-12T12:00:00Z'), null);
  assert.equal(slaClock('garbage', '2026-10-14T12:00:00Z', '2026-10-12T12:00:00Z'), null);
});
