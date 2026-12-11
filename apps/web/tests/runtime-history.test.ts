import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { encodeRuntimeHistoryReceipt, encodeRuntimeRetirementBundle, readRuntimeHistory, readRuntimeInventoryRetirement, readRuntimeRetirementBundle, readRuntimeRetirementRecord, runtimeHistoryConfiguration, runtimeHistoryPath, runtimeRetirementPath, verifyRuntimeHistory, type RuntimeHistoryReceipt } from '../lib/runtime-history.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const SHA = `sha256:${'a'.repeat(64)}`, OTHER = `sha256:${'b'.repeat(64)}`;
const hex = (n: number) => n.toString(16).padStart(64, '0');
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}` : JSON.stringify(v);
const hash = (v: unknown) => `sha256:${createHash('sha256').update(canonical(v)).digest('hex')}`;
function fixture(): RuntimeHistoryReceipt {
  const value: RuntimeHistoryReceipt = { schemaVersion: 'collector-normalized-history-receipt-v1', organisationId: id(1), collectorId: id(2), snapshotId: id(3), projectionDigest: SHA, createdAt: '2026-11-08T12:00:00.000001Z', minimumRetentionUntil: '2025-02-28T23:59:59.123456Z', projection: { schemaVersion: 'collector-normalized-history-v1', scope: { organisationId: id(1), collectorId: id(2), hostId: id(4), credentialGeneration: id(5) }, source: { snapshotId: id(3), manifestDigest: SHA, metadataDigest: OTHER }, sequence: 7, revision: 12, collectionStartedAt: '2024-02-29T23:59:00.123456Z', observedAt: '2024-02-29T23:59:59.123456Z', receivedAt: '2024-02-29T23:59:59.123456Z', complete: true, gaps: [], previousCompleteSnapshotId: id(6), workloads: [{ containerId: hex(1), imageConfigDigest: SHA, state: 'running', recordDigest: OTHER }], images: [{ configDigest: SHA, recordDigest: OTHER }], eventCount: 3, eventSetDigest: SHA } };
  value.projectionDigest = hash(value.projection); return value;
}
const read = (v: unknown) => readRuntimeHistory(v, id(1), id(2), id(3), SHA);

test('configuration focus filters only retained image and workload identities in that snapshot', async () => {
  const value = fixture();
  value.projection.images.push({ configDigest: OTHER, recordDigest: SHA });
  value.projection.workloads.push({ containerId: hex(2), imageConfigDigest: OTHER, state: 'exited', recordDigest: SHA });
  value.projectionDigest = hash(value.projection);
  const receipt = read(value);
  assert.ok(receipt && await verifyRuntimeHistory(receipt));
  assert.deepEqual(runtimeHistoryConfiguration(receipt.projection, OTHER), {
    images: [receipt.projection.images[1]], workloads: [receipt.projection.workloads[1]],
  });
  assert.deepEqual(runtimeHistoryConfiguration(receipt.projection, null), {
    images: receipt.projection.images, workloads: receipt.projection.workloads,
  });
  assert.deepEqual(runtimeHistoryConfiguration(receipt.projection, `sha256:${'c'.repeat(64)}`), { images: [], workloads: [] });
});

test('retirement metadata binds the admitted normalized receipt and preserves unknown physical erasure', () => {
  const receipt = fixture();
  const raw = {
    schemaVersion: 'collector-inventory-retirement-read-v1', organisationId: receipt.organisationId,
    collectorId: receipt.collectorId, snapshotId: receipt.snapshotId, retirementId: id(7), requestId: id(8),
    manifestDigest: SHA, sourceMetadataDigest: OTHER, projectionDigest: receipt.projectionDigest,
    policyVersion: 'complete-inventory-v1', logicalBytesRetired: 2, physicalStorageReclaimed: null,
    retiredAt: '2024-04-01T00:00:00.000000Z',
  };
  const expected = readRuntimeRetirementRecord(raw, receipt.organisationId, id(7));
  assert.ok(expected && expected.snapshotId === receipt.snapshotId && expected.manifestDigest === SHA);
  assert.deepEqual(readRuntimeInventoryRetirement(raw, receipt), expected);
  assert.equal(runtimeRetirementPath(id(7)), `/api/v1/runtime/inventory-retirements/${id(7)}`);
  assert.equal(runtimeRetirementPath(id(7) + '\n'), null);
  assert.equal(readRuntimeRetirementRecord(raw, receipt.organisationId, id(8)), null);
  assert.equal(readRuntimeRetirementRecord(raw, id(8), id(7)), null);
  const bundle = JSON.parse(new TextDecoder().decode(encodeRuntimeRetirementBundle(receipt, expected)));
  const readBundle = (value: unknown, retirementId = id(7)) => readRuntimeRetirementBundle(value, id(1), id(2), id(3), SHA, retirementId);
  assert.deepEqual(readBundle(bundle), { receipt, retirement: expected });
  assert.equal(readBundle(bundle, id(8)), null);
  assert.equal(readBundle({ ...bundle, retirement: { ...raw, snapshotId: id(9) } }), null);
  assert.equal(readBundle({ ...bundle, retirement: { ...raw, projectionDigest: OTHER } }), null);
  for (const change of [
    { snapshotId: id(9) }, { collectorId: id(9) }, { organisationId: id(9) }, { manifestDigest: OTHER },
    { projectionDigest: OTHER }, { sourceMetadataDigest: SHA }, { policyVersion: 'incomplete-inventory-v1' },
    { retiredAt: '2024-03-29T00:00:00.000000Z' }, { physicalStorageReclaimed: true }, { manifest: {} },
  ]) assert.equal(readRuntimeInventoryRetirement({ ...raw, ...change }, receipt), null);
});

test('retained projection binds tenant, Collector, source and canonical digest without raw availability fields', async () => {
  const value = read(fixture()); assert.ok(value); assert.equal(await verifyRuntimeHistory(value), true);
  assert.equal(value.projection.complete, true); assert.equal(value.projection.workloads[0].state, 'running');
  assert.equal(value.minimumRetentionUntil, '2025-02-28T23:59:59.123456Z');
  assert.equal(readRuntimeHistory(value, id(9), id(2), id(3)), null);
  assert.equal(readRuntimeHistory(value, id(1), id(9), id(3)), null);
  assert.equal(readRuntimeHistory(value, id(1), id(2), id(9)), null);
  assert.equal(readRuntimeHistory(value, id(1), id(2), id(3), OTHER), null);
  assert.equal(readRuntimeHistory(value, id(1), id(2), id(3), ''), null);
  assert.equal(runtimeHistoryPath(id(2), id(3)), `/api/v1/collectors/${id(2)}/inventory/history/${id(3)}`);
  assert.equal(runtimeHistoryPath(id(2) + '\n', id(3)), null); assert.equal(runtimeHistoryPath(id(2), '../raw'), null);
  const exported = new TextDecoder().decode(encodeRuntimeHistoryReceipt(value));
  assert.equal(exported, canonical(value));
  const restored = read(JSON.parse(exported));
  assert.ok(restored && await verifyRuntimeHistory(restored));
});

test('projection and every scope, subject and source object reject undeclared or private fields', () => {
  const v = fixture();
  for (const bad of [
    { ...v, rawAvailable: true }, { ...v, projection: { ...v.projection, names: ['private'] } },
    { ...v, projection: { ...v.projection, scope: { ...v.projection.scope, hostIdentity: 'private' } } },
    { ...v, projection: { ...v.projection, source: { ...v.projection.source, rawUrl: '/raw' } } },
    { ...v, projection: { ...v.projection, workloads: [{ ...v.projection.workloads[0], name: 'private', ports: [] }] } },
    { ...v, projection: { ...v.projection, images: [{ ...v.projection.images[0], repoTags: ['private'] }] } },
    { ...v, projection: { ...v.projection, source: { ...v.projection.source, snapshotId: id(9) } } },
    { ...v, projection: { ...v.projection, scope: { ...v.projection.scope, collectorId: id(9) } } },
    { ...v, projection: { ...v.projection, scope: { ...v.projection.scope, credentialGeneration: id(5).toUpperCase() + '\n' } } },
  ]) assert.equal(read(bad), null);
});

test('historical retention is exact original receipt plus 365 days at microsecond precision, never issuance plus one year', () => {
  const v = fixture(); assert.ok(read(v)); // A passed minimum is not an expiry.
  assert.ok(read({ ...v, createdAt: '2024-02-29T23:59:59.123455Z' })); // Issuance clock is not the retention anchor.
  for (const minimumRetentionUntil of ['2025-03-01T23:59:59.123456Z', '2025-02-28T23:59:59.123455Z', '2025-02-28T23:59:59.123457Z', '2027-11-08T12:00:00.000001Z', '2025-02-28T23:59:59Z']) assert.equal(read({ ...v, minimumRetentionUntil }), null);
  for (const bad of [
    { ...v, projection: { ...v.projection, collectionStartedAt: '2024-03-01T00:00:00.123456Z' } },
    { ...v, projection: { ...v.projection, collectionStartedAt: '2024-02-29T23:54:59.123455Z' } },
    { ...v, projection: { ...v.projection, observedAt: '2024-02-30T23:59:59.123456Z' } },
    { ...v, projection: { ...v.projection, observedAt: '2024-02-29T23:59:59.123456+00:00' } },
  ]) assert.equal(read(bad), null);
  const skew = fixture(); skew.projection.collectionStartedAt = '2024-03-01T00:04:59.123456Z'; skew.projection.observedAt = skew.projection.collectionStartedAt; assert.ok(read(skew));
  skew.projection.observedAt = '2024-03-01T00:04:59.123457Z'; assert.equal(read(skew), null);
});

test('complete coverage requires sorted unique images; partial observations retain declared gaps and unknown configuration coverage', async () => {
  const v = fixture();
  const missing = structuredClone(v); missing.projection.images = []; assert.equal(read(missing), null);
  missing.projection.complete = false; missing.projection.gaps = ['docker_unavailable']; missing.projectionDigest = hash(missing.projection);
  const partial = read(missing); assert.ok(partial); assert.equal(await verifyRuntimeHistory(partial), true);
  const bad = [
    { ...v.projection, complete: false }, { ...v.projection, gaps: ['docker_unavailable'] },
    { ...v.projection, complete: false, gaps: ['docker_unavailable', 'docker_unavailable'] },
    { ...v.projection, complete: false, gaps: ['invalid_docker_metadata', 'docker_unavailable'] },
    { ...v.projection, complete: false, gaps: ['invented'] },
    { ...v.projection, previousCompleteSnapshotId: id(3) },
    { ...v.projection, images: [...v.projection.images, ...v.projection.images] },
    { ...v.projection, workloads: [...v.projection.workloads, ...v.projection.workloads] },
    { ...v.projection, workloads: [{ ...v.projection.workloads[0], state: 'clean' }] },
  ];
  for (const projection of bad) assert.equal(read({ ...v, projection }), null);
});

test('workload/image/event/sequence bounds are strict and admit the documented maximum', async () => {
  const v = fixture(); v.projection.images = Array.from({ length: 1024 }, (_, i) => ({ configDigest: `sha256:${hex(i)}`, recordDigest: OTHER }));
  v.projection.workloads = Array.from({ length: 512 }, (_, i) => ({ containerId: hex(i), imageConfigDigest: `sha256:${hex(i)}`, recordDigest: OTHER, state: 'unknown' }));
  v.projection.sequence = Number.MAX_SAFE_INTEGER; v.projection.eventCount = 3072; v.projectionDigest = hash(v.projection);
  assert.ok(read(v)); assert.equal(await verifyRuntimeHistory(v), true);
  for (const projection of [
    { ...v.projection, images: [...v.projection.images, { configDigest: `sha256:${hex(1024)}`, recordDigest: SHA }] },
    { ...v.projection, workloads: [...v.projection.workloads, { containerId: hex(512), imageConfigDigest: `sha256:${hex(512)}`, state: 'running', recordDigest: SHA }] },
    ...[0, -1, Number.MAX_SAFE_INTEGER + 1, 1.5, true].map(sequence => ({ ...v.projection, sequence })),
    ...[3073, -1, 1.5, true].map(eventCount => ({ ...v.projection, eventCount })),
    { ...v.projection, revision: 0 },
  ]) assert.equal(read({ ...v, projection }), null);
  assert.equal(read({ ...v, projection: { ...v.projection, workloads: [{ ...v.projection.workloads[0], recordDigest: 'x'.repeat(1024 * 1024) }] } }), null);
});

test('valid-looking changes to historical state or full-record/event bindings fail canonical digest validation', async () => {
  for (const alter of [
    (v: RuntimeHistoryReceipt) => { v.projection.workloads[0].state = 'exited'; },
    (v: RuntimeHistoryReceipt) => { v.projection.workloads[0].recordDigest = SHA; },
    (v: RuntimeHistoryReceipt) => { v.projection.images[0].recordDigest = SHA; },
    (v: RuntimeHistoryReceipt) => { v.projection.eventCount = 4; },
    (v: RuntimeHistoryReceipt) => { v.projection.eventSetDigest = OTHER; },
    (v: RuntimeHistoryReceipt) => { v.projection.source.metadataDigest = SHA; },
  ]) { const v = fixture(); alter(v); assert.ok(read(v)); assert.equal(await verifyRuntimeHistory(v), false); }
});
