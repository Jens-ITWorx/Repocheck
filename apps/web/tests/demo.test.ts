import assert from 'node:assert/strict';
import test from 'node:test';

import { validateDemoMetadata } from '../lib/demo.ts';

const organisationId = 'a02b4ae8-7c13-5213-8f32-bc123a4446b1';
const otherOrganisationId = 'b42e5958-2aaf-44c8-a265-21ea7c50ee56';

function payload() {
  return {
    version: 'demo-v1',
    definitionDigest: `sha256:${'a'.repeat(64)}`,
    organisationId,
    source: 'synthetic_placeholder',
    observed: false,
    runtimePlaceholders: [
      { host: 'nova-01', workloads: ['atlas-api', 'beacon-gateway'] },
    ],
  };
}

test('accepts the bounded synthetic metadata contract for the active organisation', () => {
  assert.deepEqual(validateDemoMetadata(payload(), organisationId), payload());
});

test('rejects metadata belonging to another organisation', () => {
  assert.equal(validateDemoMetadata(payload(), otherOrganisationId), null);
});

test('rejects observed or non-placeholder sources', () => {
  assert.equal(
    validateDemoMetadata({ ...payload(), observed: true }, organisationId),
    null,
  );
  assert.equal(
    validateDemoMetadata({ ...payload(), source: 'collector' }, organisationId),
    null,
  );
});

test('rejects malformed definition digests', () => {
  for (const definitionDigest of [
    'sha256:ABCDEF',
    `sha256:${'a'.repeat(63)}`,
    `sha256:${'g'.repeat(64)}`,
  ]) {
    assert.equal(
      validateDemoMetadata({ ...payload(), definitionDigest }, organisationId),
      null,
    );
  }
});

test('rejects host, workload, and name sizes beyond the contract bounds', () => {
  const tooManyHosts = {
    ...payload(),
    runtimePlaceholders: Array.from({ length: 11 }, (_, index) => ({
      host: `nova-${index}`,
      workloads: [],
    })),
  };
  const tooManyWorkloads = {
    ...payload(),
    runtimePlaceholders: [{
      host: 'nova-01',
      workloads: Array.from({ length: 21 }, (_, index) => `workload-${index}`),
    }],
  };
  const longHostName = {
    ...payload(),
    runtimePlaceholders: [{ host: 'n'.repeat(81), workloads: [] }],
  };
  const longWorkloadName = {
    ...payload(),
    runtimePlaceholders: [{ host: 'nova-01', workloads: ['w'.repeat(81)] }],
  };

  for (const oversized of [tooManyHosts, tooManyWorkloads, longHostName, longWorkloadName]) {
    assert.equal(validateDemoMetadata(oversized, organisationId), null);
  }
});

test('rejects extra payload fields instead of passing them through', () => {
  assert.equal(
    validateDemoMetadata({ ...payload(), inventoryId: 'fabricated' }, organisationId),
    null,
  );
});
