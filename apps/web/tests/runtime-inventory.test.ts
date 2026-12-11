import assert from 'node:assert/strict';
import { test } from 'node:test';
import { enrollmentBody, readEnrollment } from '../lib/runtime.ts';
import { inventoryEventImageSnapshots, inventoryPageHref, inventorySelection, inventoryWasRetired, readCompleteInventoryReceipt, readInventoryDetail, readInventoryEvents, readInventoryHistory, readInventoryStatus, readObservationScanOffset, readRuntimeImage, readRuntimeWorkload, readRuntimeWorkloads } from '../lib/runtime-inventory.ts';
import { observationScanDetailHref, readEnrollmentInventory, readObservationScanReturn } from '../lib/runtime-inventory.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const TIME = '2026-11-07T18:00:00.000000Z';
const CONFIG = `sha256:${'b'.repeat(64)}`;
const HASH = `sha256:${'f'.repeat(64)}`;

test('Complete Collector CLI receipt admits only the exact bounded one-shot output', () => {
  const lines = ['Collector heartbeat: healthy', 'Collector inventory: complete', `Inventory snapshot ID: ${ID}`, `Inventory manifest SHA-256: ${HASH}`];
  const receipt = lines.join('\n');
  assert.deepEqual(readCompleteInventoryReceipt(receipt), { snapshotId: ID, manifestDigest: HASH });
  assert.deepEqual(readCompleteInventoryReceipt(lines.join('\r\n') + '\r\n'), { snapshotId: ID, manifestDigest: HASH });
  for (const invalid of [
    lines.slice(2).join('\n'), receipt.replace('complete', 'partial'), receipt.replace('healthy', 'revoked'),
    receipt.replace(ID, ID.toUpperCase()), receipt.replace(HASH, HASH.toUpperCase()),
    receipt.replace(ID, ID + '\u0000'), receipt + '\n\n', receipt + '\n' + lines[3],
    'unrelated output\n' + receipt, receipt + ' '.repeat(512),
  ]) assert.equal(readCompleteInventoryReceipt(invalid), null);
});
const summary = (complete = true) => ({ snapshotId: ID, credentialGeneration: ID, sequence: 1, receivedAt: TIME, collectionStartedAt: TIME, observedAt: TIME,
  complete, gaps: complete ? [] : ['docker_unavailable'], manifestDigest: HASH, workloadCount: 1, imageCount: 1, eventCount: 2 });
const workload = () => ({ containerId: 'a'.repeat(64), name: 'web', imageConfigDigest: CONFIG, state: 'running', createdAt: null, ports: [{ containerPort: 8080, hostPort: 8443, hostIp: '::', protocol: 'tcp' }], compose: { project: 'platform', service: 'web' }, networkNames: ['platform_default'] });
const image = () => ({ configDigest: CONFIG, repoTags: ['registry.example/web:latest'], repoDigests: [`registry.example/web@sha256:${'c'.repeat(64)}`], createdAt: TIME });

test('enrollment inventory binds the exact receipt and one credential generation', () => {
  const receipt = { enrollmentId: ID, hostIdentity: 'host-1', expiresAt: TIME };
  const current = { schemaVersion: 'collector-enrollment-inventory-v1', enrollmentId: ID, hostIdentity: receipt.hostIdentity,
    state: 'current', collectorId: OTHER, lastAttempt: null, lastComplete: null };
  assert.equal(readEnrollmentInventory(current, receipt)?.state, 'current');
  assert.equal(readEnrollmentInventory({ ...current, enrollmentId: OTHER }, receipt), null);
  const partial = { ...summary(false), sequence: 2, snapshotId: OTHER };
  const complete = summary();
  assert.equal(readEnrollmentInventory({ ...current, lastAttempt: partial, lastComplete: complete }, receipt)?.state, 'current');
  assert.equal(readEnrollmentInventory({ ...current, lastAttempt: partial, lastComplete: { ...complete, credentialGeneration: OTHER } }, receipt), null);
  assert.equal(readEnrollmentInventory({ ...current, state: 'superseded', collectorId: null }, receipt)?.state, 'superseded');
  assert.equal(readEnrollmentInventory({ ...current, state: 'superseded', lastAttempt: partial }, receipt), null);
});

test('history navigation leaves live inventory following the newest complete snapshot', () => {
  const current = summary();
  const page = new URL(inventoryPageHref(ID, 'eventOffset=50', 'historyOffset', 25, current), 'https://web.test');
  assert.equal(page.pathname, `/runtime/${ID}`);
  assert.deepEqual(Object.fromEntries(page.searchParams), { eventOffset: '50', historyOffset: '25' });

  const fixed = new URLSearchParams({ snapshotId: OTHER, manifestDigest: HASH, configDigest: CONFIG });
  const histories = new URL(inventoryPageHref(ID, fixed.toString(), 'eventOffset', 25, current), 'https://web.test');
  assert.deepEqual(Object.fromEntries(histories.searchParams), { ...Object.fromEntries(fixed), eventOffset: '25' });

  for (const key of ['workloadOffset', 'imageOffset'] as const) {
    const observations = new URL(inventoryPageHref(ID, 'historyOffset=25', key, 25, current), 'https://web.test');
    assert.deepEqual(Object.fromEntries(observations.searchParams), {
      historyOffset: '25', [key]: '25', snapshotId: ID, manifestDigest: HASH,
    });
  }
});

test('completed scan page links require a bounded canonical offset and retain the admitted snapshot', () => {
  assert.equal(readObservationScanOffset('0'), 0);
  assert.equal(readObservationScanOffset('100000'), 100_000);
  for (const value of [undefined, '10\n', '010', '11', '100010', ['10', '20']]) {
    assert.equal(readObservationScanOffset(value), null);
  }
  const search = new URLSearchParams({ snapshotId: ID, configDigest: CONFIG });
  const page = new URL(inventoryPageHref(ID, search.toString(), 'observationScanOffset', 10, summary()), 'https://web.test');
  assert.equal(page.hash, '#runtime-observation-scans');
  assert.equal(page.searchParams.get('manifestDigest'), HASH);
  assert.equal(inventorySelection(page.search).observationScanOffset, 10);
  assert.equal(inventorySelection(page.search).invalid, false);
  assert.equal(inventorySelection('observationScanOffset=10').invalid, true);
  assert.equal(inventorySelection(`${page.search}&observationScanOffset=20`).invalid, true);
  const focused = `${page.search}&observationScanId=${OTHER}`;
  assert.equal(inventorySelection(focused).observationScanId, OTHER);
  assert.equal(inventorySelection(focused).invalid, false);
  assert.equal(inventorySelection(`${focused}&observationScanId=${ID}`).invalid, true);
  assert.equal(inventorySelection(`${search}&observationScanId=${ID}`).invalid, true);
  assert.equal(new URL(inventoryPageHref(ID, focused, 'observationScanOffset', 20, summary()), 'https://web.test').searchParams.has('observationScanId'), false);

  const context = { componentId: ID, artifactDigest: HASH, sbomId: OTHER };
  const scan = new URL(observationScanDetailHref(OTHER, 10, context), 'https://web.test');
  assert.equal(scan.pathname, `/scans/${OTHER}`);
  const hints = Object.fromEntries(scan.searchParams);
  assert.deepEqual(readObservationScanReturn({ ...hints, snapshotId: OTHER, manifestDigest: CONFIG }), { offset: 10, context });
  assert.deepEqual(readObservationScanReturn({ ...hints, sbomId: [ID, OTHER] }), { offset: 10, context: null });
  assert.deepEqual(readObservationScanReturn({ ...hints, artifactDigest: undefined }), { offset: 10, context: null });
  assert.equal(readObservationScanReturn({ ...hints, observationScanOffset: ['10', '20'] }), null);
});

test('inventory pages preserve full results at the offset ceiling and refuse sparse or skipped continuations', () => {
  const hostIdentity = 'host-1';
  const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
  const base = { collectorId: ID, hostIdentity, nextOffset: 100_025 };
  const history = { ...base, schemaVersion: 'collector-inventory-list-v1', items: Array.from({ length: 25 }, (_, n) => ({ ...summary(), snapshotId: id(n) })) };
  const events = { ...base, schemaVersion: 'collector-inventory-event-list-v1', items: history.items.map(({ snapshotId }, n) => ({
    eventId: id(n + 25), snapshotId, previousSnapshotId: null, kind: 'image_appeared', subjectId: CONFIG, occurredAt: TIME,
  })) };
  const workloads = { ...base, schemaVersion: 'runtime-workload-list-v1', snapshotId: ID, observedAt: TIME, receivedAt: TIME,
    items: history.items.map((_, n) => ({ ...workload(), containerId: String(n).padStart(64, '0') })),
  };
  assert.equal(readInventoryHistory(history, ID, hostIdentity, 100_000)?.items.length, 25);
  assert.equal(readInventoryEvents(events, ID, hostIdentity, 100_000)?.nextOffset, 100_025);
  assert.equal(readRuntimeWorkloads(workloads, ID, hostIdentity, ID, 100_000)?.items.length, 25);
  assert.equal(readInventoryHistory(history, ID, hostIdentity, 99_975), null);
  assert.equal(readInventoryEvents({ ...events, items: events.items.slice(0, 24) }, ID, hostIdentity, 100_000), null);
  assert.equal(readRuntimeWorkloads({ ...workloads, nextOffset: 100_050 }, ID, hostIdentity, ID, 100_000), null);
  assert.equal(inventorySelection('historyOffset=100025').invalid, true);
  assert.equal(inventorySelection('historyOffset=25%0A').invalid, true);
});

test('Inventory enrollment grants are explicit and cannot be substituted for heartbeat enrollment', () => {
  assert.equal(enrollmentBody('Host', 'host-1').schemaVersion, 'collector-enrollment-request-v1');
  const requested = enrollmentBody('Host', 'host-1', true);
  assert.equal(requested.schemaVersion, 'collector-enrollment-request-v2');
  const raw = { schemaVersion: 'collector-enrollment-v2', enrollmentId: ID, displayName: 'Host', hostIdentity: 'host-1', enrollmentToken: `vwce_${'a'.repeat(43)}`, expiresAt: TIME, inventoryProfile: 'docker-list-v1' };
  assert.equal(readEnrollment(raw, 'Host', 'host-1', true)?.inventoryProfile, 'docker-list-v1');
  assert.equal(readEnrollment(raw, 'Host', 'host-1'), null);
  assert.equal(readEnrollment({ ...raw, inventoryProfile: 'full-docker' }, 'Host', 'host-1', true), null);
});

test('Partial attempts retain the last complete enumeration and never become unknown-to-clean', () => {
  const complete = summary();
  const attempt = { ...summary(false), snapshotId: OTHER, sequence: 2 };
  const raw = { schemaVersion: 'collector-inventory-status-v1', collectorId: ID, hostIdentity: 'host-1', inventoryProfile: 'docker-list-v1', assessedAt: TIME,
    freshness: 'fresh', lastAttempt: attempt, lastComplete: complete };
  assert.equal(readInventoryStatus(raw, ID, 'host-1')?.lastComplete?.snapshotId, ID);
  assert.equal(readInventoryStatus({ ...raw, collectorId: OTHER }, ID), null);
  assert.equal(readInventoryStatus({ ...raw, hostIdentity: 'another-host' }, ID, 'host-1'), null);
  assert.equal(readInventoryStatus({ ...raw, freshness: ['fresh'] }, ID), null);
  assert.equal(readInventoryStatus({ ...raw, lastComplete: attempt }, ID), null);
  assert.equal(readInventoryStatus({ ...raw, lastAttempt: { ...attempt, complete: true } }, ID), null);
  assert.equal(readInventoryStatus({ ...raw, lastComplete: null, freshness: 'fresh' }, ID), null);
});

test('Typed runtime observations reject mutable tags as config identities and malformed published ports', () => {
  assert.equal(readRuntimeWorkload(workload())?.ports[0].hostIp, '::');
  assert.equal(readRuntimeImage(image())?.configDigest, CONFIG);
  for (const change of [{ imageConfigDigest: 'registry.example/web:latest' }, { state: ['running'] }, { containerId: CONFIG },
    { ports: [{ containerPort: true, hostPort: 80, hostIp: '127.0.0.1', protocol: 'tcp' }] },
    { ports: [{ containerPort: 80, hostPort: 80, hostIp: '127.1', protocol: 'tcp' }] },
    { ports: [...workload().ports, ...workload().ports] }, { networkNames: ['b', 'a'] }, { compose: { project: ['host'], service: null } }]) {
    assert.equal(readRuntimeWorkload({ ...workload(), ...change }), null);
  }
  assert.equal(readRuntimeImage({ ...image(), repoDigests: [CONFIG] }), null);
  assert.equal(readRuntimeImage({ ...image(), repoTags: ['https://user:secret@registry/repo'] }), null);
});

test('Inventory pagination and retained details bind collector, host, snapshot and manifest summary', () => {
  const page = { schemaVersion: 'runtime-workload-list-v1', collectorId: ID, hostIdentity: 'host-1', snapshotId: ID, observedAt: TIME, receivedAt: TIME, items: [workload()], nextOffset: null };
  assert.equal(readRuntimeWorkloads(page, ID, 'host-1', ID)?.items.length, 1);
  assert.equal(readRuntimeWorkloads(page, ID, 'host-1', OTHER), null);
  assert.equal(readRuntimeWorkloads({ ...page, collectorId: OTHER }, ID, 'host-1', ID), null);
  const manifest = { schemaVersion: 'collector-inventory-v1', snapshotId: ID, credentialGeneration: ID, hostIdentity: 'host-1', sequence: 1,
    collectionStartedAt: TIME, observedAt: TIME, complete: true, gaps: [], docker: { apiVersion: '1.44', engineVersion: '29.5.1' }, workloads: [workload()], images: [image()] };
  const detail = { schemaVersion: 'collector-inventory-snapshot-v1', collectorId: ID, hostIdentity: 'host-1', snapshot: summary(), manifest };
  assert.equal(readInventoryDetail(detail, ID, 'host-1', ID)?.workloads.length, 1);
  assert.equal(readInventoryDetail(detail, ID, 'host-1', ID, detail.snapshot.manifestDigest)?.snapshot.snapshotId, ID);
  assert.equal(readInventoryDetail(detail, ID, 'host-1', ID, CONFIG), null);
  assert.equal(readInventoryDetail({ ...detail, manifest: { ...manifest, credentialGeneration: OTHER } }, ID, 'host-1', ID), null);
  assert.equal(readInventoryDetail({ ...detail, snapshot: { ...summary(), imageCount: 2 } }, ID, 'host-1', ID), null);
  assert.equal(readInventoryDetail({ ...detail, manifest: { ...manifest, images: [{ ...image(), configDigest: HASH }] } }, ID, 'host-1', ID), null);
  assert.equal(readInventoryHistory({ schemaVersion: 'collector-inventory-list-v1', collectorId: OTHER, hostIdentity: 'host-1', items: [], nextOffset: null }, ID, 'host-1'), null);
  assert.equal(readInventoryEvents({ schemaVersion: 'collector-inventory-event-list-v1', collectorId: ID, hostIdentity: 'host-1', items: [{ eventId: ID, snapshotId: ID, previousSnapshotId: null, kind: 'workload_disappeared', subjectId: 'registry.example/web:latest', occurredAt: TIME }], nextOffset: null }, ID, 'host-1'), null);
});

test('inventory drift links each image only where it was observed', () => {
  const base = { eventId: ID, snapshotId: OTHER, previousSnapshotId: ID, subjectId: CONFIG, occurredAt: TIME };
  const read = (item: unknown) => readInventoryEvents({ schemaVersion: 'collector-inventory-event-list-v1', collectorId: ID, hostIdentity: 'host-1', items: [item], nextOffset: null }, ID, 'host-1');
  const changed = read({ ...base, kind: 'image_changed' });
  const appeared = read({ ...base, kind: 'image_appeared', previousSnapshotId: null });
  const disappeared = read({ ...base, kind: 'image_disappeared' });
  const workload = read({ ...base, kind: 'workload_changed', subjectId: 'b'.repeat(64) });
  assert.ok(changed && appeared && disappeared && workload);
  assert.deepEqual(inventoryEventImageSnapshots(changed.items[0]), { before: ID, after: OTHER });
  assert.deepEqual(inventoryEventImageSnapshots(appeared.items[0]), { before: null, after: OTHER });
  assert.deepEqual(inventoryEventImageSnapshots(disappeared.items[0]), { before: ID, after: null });
  assert.deepEqual(inventoryEventImageSnapshots(workload.items[0]), { before: null, after: null });
  assert.equal(read({ ...base, kind: 'image_changed', previousSnapshotId: OTHER }), null);
  assert.equal(read({ ...base, kind: 'image_disappeared', previousSnapshotId: null }), null);
  assert.equal(read({ ...base, kind: 'image_changed', subjectId: CONFIG + '\n' }), null);
  assert.equal(changed.items[0].snapshotManifestDigest, null);
  const previousDigest = `sha256:${'c'.repeat(64)}`;
  const withDigests = read({ ...base, kind: 'image_changed', snapshotManifestDigest: CONFIG, previousSnapshotManifestDigest: previousDigest });
  assert.equal(withDigests?.items[0].snapshotManifestDigest, CONFIG);
  assert.equal(withDigests?.items[0].previousSnapshotManifestDigest, previousDigest);
  assert.equal(read({ ...base, kind: 'image_changed', snapshotManifestDigest: CONFIG + '\n' }), null);
  assert.equal(read({ ...base, kind: 'image_appeared', previousSnapshotId: null, previousSnapshotManifestDigest: CONFIG }), null);
});

test('Only explicit inventory retirement selects normalized history', () => {
  assert.equal(inventoryWasRetired({ status: 410, code: 'COLLECTOR_INVENTORY_RETIRED' }), true);
  assert.equal(inventoryWasRetired({ status: 410, code: 'OTHER_ERROR' }), false);
  assert.equal(inventoryWasRetired({ status: 502, code: 'COLLECTOR_INVENTORY_RETIRED' }), false);
  assert.equal(inventoryWasRetired(null), false);
});

test('Inventory deep links reject duplicate and malformed immutable selections', () => {
  assert.equal(inventorySelection(`snapshotId=${ID}&imageOffset=25`).imageOffset, 25);
  const receipt = `snapshotId=${ID}&manifestDigest=${encodeURIComponent(HASH)}`;
  assert.equal(inventorySelection(receipt).manifestDigest, HASH);
  assert.equal(inventorySelection(receipt).invalid, false);
  assert.equal(inventorySelection(`manifestDigest=${HASH}`).invalid, true);
  assert.equal(inventorySelection(`${receipt}%0A`).invalid, true);
  assert.equal(inventorySelection(`${receipt}&manifestDigest=${HASH}`).invalid, true);
  for (const search of [`snapshotId=${ID}&snapshotId=${OTHER}`, 'snapshotId=latest', 'imageOffset=-1', 'workloadOffset=100001', 'imageOffset=25&imageOffset=0']) assert.equal(inventorySelection(search).invalid, true);
});
