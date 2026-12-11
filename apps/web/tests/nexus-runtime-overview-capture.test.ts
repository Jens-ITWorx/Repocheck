import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { captureRequestBuilder, readNexusCapture, readNexusCaptureDiff, verifyNexusCapture } from '../lib/nexus-history.ts';
import { projectCapturedScene, readCapturedFacts } from '../lib/nexus-history-projection.ts';

const fixture = () => JSON.parse(readFileSync(new URL('../../../fixtures/benchmarks/nexus-capture-v1/runtime-overview.json', import.meta.url), 'utf8'));
const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;

test('overview capture selector requires its own version and explicit canonical inventory scope', () => {
  const selector = { kind: 'runtime_overview', schemaVersion: 'nexus-runtime-overview-selector-v1', collectorIds: [id(2), id(1)], snapshots: [{ collectorId: id(2), snapshotId: id(3) }] };
  assert.deepEqual(captureRequestBuilder('runtime_constellation', selector, id(4))?.selector, { ...selector, collectorIds: [id(1), id(2)] });
  for (const change of [{ snapshots: undefined }, { schemaVersion: 'future' }, { collectorIds: [id(1), id(1)] }, { snapshots: [{ collectorId: id(5), snapshotId: id(3) }] }, { snapshots: [selector.snapshots[0], selector.snapshots[0]] }, { findingId: id(4) }, { collectorIds: [id(1) + '\n'] }]) assert.equal(captureRequestBuilder('runtime_constellation', { ...selector, ...change }, id(4)), null);
  assert.equal(captureRequestBuilder('blast_radius', selector, id(4)), null);
});

test('real API overview capture stays frozen, binds its projection and keeps unknown risk', async () => {
  const raw = fixture(), capture = readNexusCapture(raw, raw.organisationId);
  assert.ok(capture); assert.equal(await verifyNexusCapture(capture), true);
  const facts = readCapturedFacts(capture); assert.equal(facts?.kind, 'runtime_overview');
  const scene = projectCapturedScene(capture); assert.ok(scene);
  assert.equal(scene.nodes.length, 2); assert.equal(scene.edges.length, 1);
  assert.ok(scene.nodes.every(node => node.riskBand === null));
  assert.ok(scene.nodes.some(node => node.metrics.positiveFindingRelations === 1));
  const oldVersion = structuredClone(raw); oldVersion.manifest.projectionVersion = 'nexus-capture-projection-v1';
  assert.equal(readNexusCapture(oldVersion, raw.organisationId), null);
  const wrongScope = structuredClone(raw); wrongScope.manifest.facts.scope.collectorIds = [id(9)];
  assert.equal(readNexusCapture(wrongScope, raw.organisationId), null);
  const changed = structuredClone(capture); changed.manifest.projection.entities[0].ref = { ...changed.manifest.projection.entities[0].ref, id: id(9) };
  assert.equal(projectCapturedScene(changed), null);
  const risk = structuredClone(capture); risk.manifest.projection.entities[0].riskBand = 'high';
  assert.equal(projectCapturedScene(risk), null);
});

test('overview diff uses its new projection version and suppresses absence for partial captures', () => {
  const raw = fixture(), baseline = readNexusCapture(raw, raw.organisationId)!;
  const target = structuredClone(baseline); target.captureId = id(9);
  const complete = baseline.manifest.coverage.complete;
  const diff = { schemaVersion: 'nexus-capture-diff-v1', organisationId: target.organisationId, scopeDigest: target.scopeDigest, sceneType: target.sceneType, projectionVersion: target.manifest.projectionVersion,
    baseline: { captureId: baseline.captureId, manifestDigest: baseline.manifestDigest, capturedAt: baseline.capturedAt }, target: { captureId: target.captureId, manifestDigest: target.manifestDigest, capturedAt: target.capturedAt },
    completeness: { baselineComplete: complete, targetComplete: complete, absenceComparable: complete }, unknownReasons: complete ? [] : ['partial_projection_absence_unknown'], entitiesAdded: [], entitiesAbsent: [], relationsAdded: [], relationsAbsent: [], semanticChanges: [], riskChanges: [] };
  assert.ok(readNexusCaptureDiff(diff, baseline, target));
  assert.equal(readNexusCaptureDiff({ ...diff, projectionVersion: 'nexus-capture-projection-v1' }, baseline, target), null);
  const old = structuredClone(baseline); old.manifest.projectionVersion = 'nexus-capture-projection-v1';
  assert.equal(readNexusCaptureDiff(diff, old, target), null);
});
