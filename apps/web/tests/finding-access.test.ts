import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FINDING_PERMISSIONS, NO_FINDING_PERMISSIONS, readFindingAccess } from '../lib/finding-access.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const ORG = 'a1234567-b123-4123-8123-a123456789ac';
const fixture = () => ({ schemaVersion: 'finding-access-v1', findingId: ID, organisationId: ORG, permissions: { ...NO_FINDING_PERMISSIONS, canTriage: true } });

test('Finding permissions bind the exact tenant and subject without granting missing actions', () => {
  const permissions = readFindingAccess(fixture(), ID, ORG);
  assert.ok(permissions?.canTriage);
  assert.equal(permissions.canVerifyRemediation, false);
  assert.equal(readFindingAccess(fixture(), ORG, ORG), null);
  assert.equal(readFindingAccess(fixture(), ID, ID), null);
  assert.deepEqual(readFindingAccess({ ...fixture(), permissions: { ...NO_FINDING_PERMISSIONS } }, ID, ORG), NO_FINDING_PERMISSIONS);
});

test('Malformed, extra, missing and nonboolean permission facts fail closed', () => {
  for (const key of FINDING_PERMISSIONS) {
    const missing: Record<string, unknown> = { ...fixture().permissions }; delete missing[key];
    assert.equal(readFindingAccess({ ...fixture(), permissions: missing }, ID, ORG), null);
    for (const value of [1, 'true', null]) assert.equal(readFindingAccess({ ...fixture(), permissions: { ...fixture().permissions, [key]: value } }, ID, ORG), null);
  }
  assert.equal(readFindingAccess({ ...fixture(), permissions: { ...fixture().permissions, override: true } }, ID, ORG), null);
  assert.equal(readFindingAccess({ ...fixture(), actorRole: 'administrator' }, ID, ORG), null);
});
