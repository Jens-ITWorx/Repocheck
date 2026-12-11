import assert from 'node:assert/strict';
import test from 'node:test';
import { findFocusedNode, nexusFocus } from '../../../packages/nexus/src/selection.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';
import { readRuntimeSelection, runtimeNexusArtifactLinks } from '../lib/nexus-runtime.ts';
import { buildRuntimeOverviewScene, readRuntimeOverview, runtimeOverviewApiPath, runtimeOverviewPagePath, type RuntimeOverview } from '../lib/nexus-runtime-overview.ts';
import { proxyGet } from '../lib/proxy.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const digest = (n: number) => `sha256:${n.toString(16).padStart(64, '0')}`;
const at = '2026-11-16T00:00:00.000000Z';

/** Synthetic contract data: structural scaling, never native execution/FPS proof. */
function fixture(hostCount = 1, configCount = 1): RuntimeOverview {
  const stress = hostCount === 5 && configCount === 60;
  const hosts = Array.from({ length: hostCount }, (_, hostIndex) => {
    const base = hostIndex * 10000, generation = id(base + 4), snapshotId = id(base + 5);
    const configs = Array.from({ length: configCount }, (_, index) => {
      const positive = stress ? index < 20 ? 9 : 8 : 1;
      return { configDigest: digest(base + index + 1), digestKind: 'docker_image_config' as const, workloadCount: stress && index < 40 ? 2 : 1, runningWorkloadCount: stress && index < 40 ? 2 : 1,
        latestAttempt: null,
        scan: { scanId: id(base + 100 + index), runId: id(base + 200 + index), attemptId: id(base + 300 + index), grantId: id(base + 400 + index), credentialGeneration: generation, inventorySnapshotId: snapshotId, profileDigest: digest(8), manifestDigest: digest(9), provenanceDigest: digest(10), evidenceId: id(base + 500 + index), completedAt: at, vulnerabilityCoverage: 'complete' as const },
        assessmentState: 'retained' as const, assessmentReason: null, positiveFindingRelationCount: positive,
        severityCounts: { unknown: 0, info: 0, low: 0, medium: 0, high: positive, critical: 0 } };
    });
    const workloadCount = configs.reduce((sum, config) => sum + config.workloadCount, 0);
    const summary = { snapshotId, credentialGeneration: generation, sequence: 1, receivedAt: at, collectionStartedAt: at, observedAt: at, complete: true, gaps: [], manifestDigest: digest(1), workloadCount, imageCount: configCount, eventCount: 0 };
    return { collectorId: id(base + 2), runtimeHostId: id(base + 3), hostIdentity: `host-${hostIndex}`, credentialGeneration: generation, collectorStatus: 'healthy' as const, inventoryFreshness: 'fresh' as const, lastAttempt: summary, lastComplete: summary, selectedSnapshot: summary, historical: false,
      workloadCount, runningWorkloadCount: workloadCount, imageCount: configCount, assessmentReason: null,
      observedPositiveFindingRelationCount: configs.reduce((sum, config) => sum + config.positiveFindingRelationCount, 0), retainedConfigCount: configCount, unassessedConfigCount: 0, limitedConfigCount: 0, configs };
  });
  const count = hosts.reduce((sum, host) => sum + host.configs.length, 0);
  return { schemaVersion: 'nexus-runtime-overview-v1', organisationId: id(1), assessedAt: at, scope: { collectorIds: hosts.map(host => host.collectorId), snapshots: [] }, aggregationLevel: 'host_config', hosts,
    bounds: { loadedHostCount: hostCount, loadedConfigCount: count, knownWorkloadCount: hosts.reduce((sum, host) => sum + host.workloadCount, 0), knownImageCount: count, unknownInventoryHostCount: 0, observedPositiveFindingRelationCount: hosts.reduce((sum, host) => sum + host.observedPositiveFindingRelationCount, 0), projectedNodeCount: hostCount + count, projectedEdgeCount: count, partialAssessment: false, reasons: [] },
    semantics: { assessmentScope: 'vulnerability_only', overallClean: null, riskBand: null, reachability: 'not_assessed', exposure: 'observed_bindings_only', artifactBinding: 'unavailable' } };
}
function selection(data: RuntimeOverview) { return readRuntimeSelection(data.scope.collectorIds.map(value => `host=${value}`).join('&')); }

test('full structural stress fixture stays at305nodes without reducing its inventory or positive relations', () => {
  const data = fixture(5, 60), selected = selection(data);
  assert.ok(readRuntimeOverview(data, id(1), selected));
  assert.equal(data.bounds.knownWorkloadCount, 500);
  assert.equal(data.bounds.knownImageCount, 300);
  assert.equal(data.bounds.observedPositiveFindingRelationCount, 2500);
  const scene = buildRuntimeOverviewScene(data), layout = layoutSecurityUniverse(scene);
  assert.equal(scene.nodes.length, 305); assert.equal(scene.edges.length, 300);
  assert.ok(scene.nodes.every(node => node.riskBand === null && !['finding', 'runtime_workload'].includes(node.kind)));
  assert.ok(scene.nodes.every(node => layout.positions[node.id]?.every(Number.isFinite)));
  for (const node of scene.nodes) assert.equal(findFocusedNode(scene, nexusFocus(node.entityRef))?.id, node.id);
  const image = scene.nodes.find(node => node.entityRef.id === `${id(2)}/${digest(1)}`)!;
  const selectors = new URLSearchParams({ snapshotId: id(5), configDigest: digest(1), manifestDigest: digest(1) });
  assert.deepEqual(runtimeNexusArtifactLinks(data.hosts, image.entityRef), {
    inventory: `/runtime/${id(2)}?${selectors}`, proof: `/runtime/${id(2)}/artifacts?${selectors}`,
  });
  assert.equal(scene.summary.partial, false);
  assert.ok(scene.summary.unavailableDomains.includes('individual_findings'));
});

test('scope, counts, private fields and forged clean assessment are rejected', () => {
  const data = fixture(), selected = selection(data);
  for (const mutate of [
    (value: RuntimeOverview) => { value.organisationId = id(99); },
    (value: RuntimeOverview) => { value.bounds.knownWorkloadCount++; },
    (value: RuntimeOverview) => { value.hosts[0].configs[0].severityCounts!.high++; },
    (value: RuntimeOverview) => { value.hosts[0].configs[0].scan!.credentialGeneration = id(99); },
    (value: RuntimeOverview) => { value.hosts[0].configs[0].scan!.completedAt = '2026-02-30T00:00:00.000000Z'; },
    (value: RuntimeOverview) => { value.semantics.overallClean = true as never; },
    (value: RuntimeOverview) => { (value.hosts[0] as unknown as Record<string, unknown>).workloads = []; },
    (value: RuntimeOverview) => { (value.hosts[0].configs[0] as unknown as Record<string, unknown>).findings = []; },
    (value: RuntimeOverview) => { value.hosts[0].configs.push(structuredClone(value.hosts[0].configs[0])); },
  ]) {
    const broken = structuredClone(data); mutate(broken); assert.equal(readRuntimeOverview(broken, id(1), selected), null);
  }
  assert.equal(readRuntimeOverview(data, id(1), { ...selected, findingId: id(99) }), null);
});

test('source-budget and host-only aggregation retain unknown assessment instead of zero clean', () => {
  const data = fixture(), config = data.hosts[0].configs[0];
  config.assessmentState = 'limited'; config.assessmentReason = 'source_budget'; config.scan = null; config.severityCounts = null; config.positiveFindingRelationCount = null;
  data.hosts[0].retainedConfigCount = 0; data.hosts[0].limitedConfigCount = 1; data.hosts[0].observedPositiveFindingRelationCount = 0;
  data.bounds.observedPositiveFindingRelationCount = 0; data.bounds.partialAssessment = true; data.bounds.reasons = ['source_budget'];
  assert.ok(readRuntimeOverview(data, id(1), selection(data)));
  assert.equal(buildRuntimeOverviewScene(data).nodes.find(node => node.kind === 'runtime_image')?.metrics.positiveFindingRelations, null);
  config.positiveFindingRelationCount = 0;
  assert.equal(readRuntimeOverview(data, id(1), selection(data)), null);

  const large = fixture(2, 501);
  large.aggregationLevel = 'host';
  for (const host of large.hosts) { host.configs = []; host.assessmentReason = 'detail_budget'; host.retainedConfigCount = 0; host.limitedConfigCount = 501; host.observedPositiveFindingRelationCount = 0; }
  large.bounds.loadedConfigCount = 0; large.bounds.projectedNodeCount = 2; large.bounds.projectedEdgeCount = 0; large.bounds.observedPositiveFindingRelationCount = 0; large.bounds.partialAssessment = true; large.bounds.reasons = ['detail_budget'];
  assert.ok(readRuntimeOverview(large, id(1), selection(large)));
  assert.equal(buildRuntimeOverviewScene(large).nodes.length, 2);
});

test('overview URL and proxy route remain explicit and cannot grant captures or arbitrary subpaths', async () => {
  const data = fixture(), selected = selection(data);
  assert.equal(runtimeOverviewApiPath(selected), `/api/v1/nexus/runtime/overview?collectorId=${id(2)}`);
  assert.equal(runtimeOverviewPagePath(selected), `/nexus/runtime?host=${id(2)}&view=overview`);
  assert.equal(runtimeOverviewApiPath({ ...selected, findingId: id(8) }), null);
  const fetcher = (async () => Response.json(data)) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: false };
  const request = new Request('http://web.local/api/browse/nexus/runtime/overview');
  assert.equal((await proxyGet(request, ['nexus', 'runtime', 'overview'], config, fetcher)).status, 200);
  assert.equal((await proxyGet(request, ['nexus', 'runtime', 'overview', 'captures'], config, fetcher)).status, 400);
});

test('historical overview admits only the manifest selected by the browser link', () => {
  const data = fixture(), host = data.hosts[0], config = host.configs[0];
  const snapshot = host.selectedSnapshot!;
  host.historical = true;
  host.inventoryFreshness = 'stale';
  Object.assign(config, { scan: null, latestAttempt: null, severityCounts: null, positiveFindingRelationCount: null,
    assessmentState: 'unassessed', assessmentReason: 'historical_inventory' });
  Object.assign(host, { retainedConfigCount: 0, unassessedConfigCount: 1, observedPositiveFindingRelationCount: 0 });
  Object.assign(data.bounds, { observedPositiveFindingRelationCount: 0, partialAssessment: true, reasons: ['unassessed'] });
  data.scope.snapshots = [{ collectorId: host.collectorId, snapshotId: snapshot.snapshotId }];
  const legacy = `host=${host.collectorId}&snapshot=${host.collectorId}:${snapshot.snapshotId}`;
  const pinned = readRuntimeSelection(`${legacy}:${snapshot.manifestDigest}`);
  assert.ok(readRuntimeOverview(data, id(1), pinned));
  assert.equal(runtimeOverviewApiPath(pinned), runtimeOverviewApiPath(readRuntimeSelection(legacy)));
  assert.equal(readRuntimeOverview(data, id(1), readRuntimeSelection(`${legacy}:${digest(2)}`)), null);
});
