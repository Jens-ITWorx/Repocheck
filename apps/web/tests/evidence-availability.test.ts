import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evidenceAvailabilityPath, readEvidenceAvailability } from '../lib/evidence-availability.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const fixture = (rawAvailability: string) => ({ schemaVersion: 'evidence-raw-availability-v1', organisationId: id(1), evidenceId: id(2), rawAvailability });

test('ledger states remain distinct and not_checked never becomes a positive byte assertion', () => {
  for (const state of ['not_checked', 'retiring', 'retired']) {
    const value = readEvidenceAvailability(fixture(state), id(1), id(2)); assert.ok(value);
    assert.equal(value.rawAvailability, state); assert.deepEqual(Object.keys(value).sort(), ['evidenceId', 'organisationId', 'rawAvailability', 'schemaVersion']);
  }
});
test('availability is bound to exact tenant and evidence identity', () => {
  const raw = fixture('retired');
  assert.equal(readEvidenceAvailability(raw, id(3), id(2)), null); assert.equal(readEvidenceAvailability(raw, id(1), id(3)), null);
  assert.equal(readEvidenceAvailability({ ...raw, evidenceId: id(2) + '\n' }, id(1), id(2)), null);
  assert.equal(readEvidenceAvailability(raw, 'tenant', id(2)), null);
  assert.equal(evidenceAvailabilityPath(id(2)), `/api/v1/evidence/${id(2)}/availability`);
  for (const bad of ['../metadata', id(2) + '\n', id(2).replace('4000', 'ABCD'), null]) assert.equal(evidenceAvailabilityPath(bad), null);
});
test('unknown or expanded byte claims and private object fields fail closed', () => {
  const raw = fixture('not_checked');
  for (const bad of [
    null, [], 'retired', { ...raw, rawAvailability: true }, { ...raw, rawAvailability: 'available' }, { ...raw, rawAvailability: 'verified' },
    { ...raw, available: true }, { ...raw, integrityVerified: true }, { ...raw, rawObjectKey: 'private' },
    { ...raw, schemaVersion: 'evidence-raw-availability-v2' }, { organisationId: id(1), evidenceId: id(2), rawAvailability: 'retired' },
  ]) assert.equal(readEvidenceAvailability(bad, id(1), id(2)), null);
});
