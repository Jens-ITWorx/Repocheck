import assert from 'node:assert/strict';
import test from 'node:test';
import { buildRuntimeScene, readRuntimeFacts, readRuntimeSelection, runtimeNexusArtifactLinks, runtimeNexusConfigLinks, runtimeNexusObservationPage, runtimeNexusProofReturn, runtimeScenePath, runtimeSnapshotIds, updateRuntimeScope, type RuntimeFacts } from '../lib/nexus-runtime.ts';
import { runtimeOverviewPagePath } from '../lib/nexus-runtime-overview.ts';
import { findFocusedNode, nexusFocus, parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';
import { nexusDetailPath, readNexusFocus } from '../lib/nexus-data.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const digest = `sha256:${'a'.repeat(64)}`, container = 'b'.repeat(64), at = '2026-11-07T12:00:00.000000Z';
const selection = readRuntimeSelection(`host=${id(2)}`);
function fixture(): RuntimeFacts {
  const summary = { snapshotId: id(5), credentialGeneration: id(4), sequence: 1, receivedAt: at, collectionStartedAt: at, observedAt: at, complete: true, gaps: [], manifestDigest: digest, workloadCount: 1, imageCount: 1, eventCount: 0 } as const;
  return { schemaVersion: 'nexus-runtime-facts-v1', organisationId: id(1), assessedAt: at, scope: { collectorIds: [id(2)], findingId: null, snapshots: [] }, hosts: [{ collectorId: id(2), runtimeHostId: id(3), hostIdentity: 'host-a', credentialGeneration: id(4), collectorStatus: 'healthy', inventoryFreshness: 'fresh', lastAttempt: structuredClone(summary) as never, lastComplete: structuredClone(summary) as never, selectedSnapshot: structuredClone(summary) as never, historical: false, findingState: 'current', workloads: [{ containerId: container, name: 'app', imageConfigDigest: digest, state: 'running', createdAt: at, ports: [{ containerPort: 443, hostPort: 8443, hostIp: '0.0.0.0', protocol: 'tcp' }], compose: { project: 'app', service: 'web' }, networkNames: [] }], images: [{ configDigest: digest, repoTags: [], repoDigests: [], createdAt: null }], configs: [{ configDigest: digest, digestKind: 'docker_image_config', workloadIds: [container], runningWorkloadIds: [container], latestAttempt: { jobId: id(6), status: 'failed', createdAt: at, scanId: null }, scan: { scanId: id(7), runId: id(8), attemptId: id(9), grantId: id(10), credentialGeneration: id(4), inventorySnapshotId: id(5), profileDigest: digest, manifestDigest: digest, provenanceDigest: digest, evidenceId: id(11), completedAt: at, vulnerabilityCoverage: 'complete' }, findings: [{ findingId: id(12), type: 'vulnerability', severity: 'critical', operationalState: 'active', riskBand: null }], findingsComplete: true }] }], bounds: { partial: false, reasons: [], loadedHostCount: 1, loadedWorkloadCount: 1, loadedImageCount: 1, loadedFindingCount: 1, projectedNodeCount: 4, projectedEdgeCount: 4 }, semantics: { assessmentScope: 'vulnerability_only', overallClean: null, riskBand: null, reachability: 'not_assessed', exposure: 'observed_bindings_only', artifactBinding: 'unavailable' } };
}

test('runtime URL scope is exact, bounded and distinct from legacy universe focus', () => {
  assert.equal(runtimeScenePath(selection, true), `/api/v1/nexus/runtime?collectorId=${id(2)}`);
  for (const q of [`host=${id(2)}&host=${id(2)}`, `host=${id(2)}&snapshot=${id(3)}:${id(5)}`, 'host=bad', `host=${id(2)}&finding=${id(12)}`, `host=${id(2)}&x=1`, `host=${id(2)}&focus=finding:bad`]) assert.equal(readRuntimeSelection(q).invalid, true, q);
  assert.equal(readRuntimeSelection(`host=${id(2)}&finding=${id(12)}`, true).invalid, false);
  assert.equal(runtimeScenePath({ ...selection, hosts: Array.from({ length: 6 }, (_, i) => id(i + 2)) }, true), null);
  const ref = { type: 'runtime_image' as const, id: `${id(2)}/${digest}` };
  assert.equal(parseNexusFocus(nexusFocus(ref)).requested?.id, ref.id);
  assert.equal(parseNexusFocus(`runtime_image:${digest}`).invalid, true);
  assert.equal(readNexusFocus(`focus=${encodeURIComponent(nexusFocus(ref))}`).invalid, true);
  assert.equal(nexusDetailPath(ref, id(1)), null);
});

test('editing Runtime hosts retains pinned observations until explicitly removed', () => {
  const pinned = readRuntimeSelection(`host=${id(2)}&host=${id(3)}&snapshot=${id(2)}:${id(5)}&snapshot=${id(3)}:${id(6)}`);
  const edited = updateRuntimeScope(pinned, [id(4), id(2)], null);
  assert.deepEqual(edited.hosts, [id(2), id(4)]);
  assert.deepEqual(edited.snapshots, [{ collectorId: id(2), snapshotId: id(5) }]);
  const overview = new URL(runtimeOverviewPagePath(edited)!, 'https://local.example');
  assert.deepEqual(overview.searchParams.getAll('snapshot'), [`${id(2)}:${id(5)}`]);
  assert.equal(overview.searchParams.get('view'), 'overview');
  const blast = updateRuntimeScope(edited, edited.hosts, id(12));
  const blastApi = new URL(runtimeScenePath(blast, true, true)!, 'https://local.example');
  assert.deepEqual(blastApi.searchParams.getAll('snapshot'), [`${id(2)}:${id(5)}`]);
  assert.equal(blastApi.searchParams.get('findingId'), id(12));
  assert.equal(runtimeScenePath(updateRuntimeScope(pinned, [id(2)], id(12)), false, true), null);
});

test('Runtime Nexus returns to an exact artifact proof only for the admitted observation', () => {
  const host = fixture().hosts[0]!;
  const proof = { artifactDigest: `sha256:${'d'.repeat(64)}`, componentId: id(31), sbomId: id(32) };
  const page = runtimeNexusObservationPage({
    collectorId: host.collectorId, snapshotId: id(5), manifestDigest: digest, configDigest: digest, proof,
  });
  assert.ok(page);
  const url = new URL(page, 'https://fixture.invalid');
  const selected = readRuntimeSelection(url.search);
  assert.deepEqual(selected.proof, { ...proof, configDigest: digest });
  const api = new URL(runtimeScenePath(selected, true)!, url.origin);
  assert.deepEqual([...api.searchParams.keys()], ['collectorId', 'snapshot']);
  const overview = new URL(runtimeOverviewPagePath({ ...selected, focus: null })!, url.origin);
  assert.equal(overview.searchParams.get('sbomId'), proof.sbomId);
  assert.equal(updateRuntimeScope(selected, [id(3)], null).proof, undefined);
  const returnUrl = new URL(runtimeNexusProofReturn(selected, [host])!, url.origin);
  assert.equal(returnUrl.pathname, `/runtime/${host.collectorId}/artifacts`);
  assert.deepEqual(Object.fromEntries(returnUrl.searchParams), {
    snapshotId: id(5), configDigest: digest, manifestDigest: digest, ...proof,
  });
  assert.equal(runtimeNexusProofReturn(selected, [{ ...host, configs: [] }]), null);
  assert.equal(runtimeNexusProofReturn(selected, [{
    ...host, selectedSnapshot: { ...host.selectedSnapshot!, manifestDigest: proof.artifactDigest },
  }]), null);
  assert.equal(readRuntimeSelection(url.search, true).invalid, true);
  assert.equal(readRuntimeSelection(`${url.search}&proofConfig=${digest}`).invalid, true);
  for (const key of ['artifactDigest', 'proofConfig', 'snapshot']) {
    const missing = new URLSearchParams(url.search);
    missing.delete(key);
    assert.equal(readRuntimeSelection(missing.toString()).invalid, true, key);
  }
});

test('verified current facts build selectable worker-compatible scenes without inferred risk or exposure', () => {
  const facts = fixture(); assert.ok(readRuntimeFacts(facts, id(1), selection));
  const scene = buildRuntimeScene(facts), layout = layoutSecurityUniverse(scene);
  assert.equal(scene.nodes.length, 4); assert.equal(scene.edges.length, 4);
  assert.ok(scene.nodes.every(n => n.riskBand === null));
  assert.ok(scene.nodes.every(n => layout.positions[n.id]?.every(Number.isFinite)));
  for (const n of scene.nodes) assert.equal(findFocusedNode(scene, nexusFocus(n.entityRef))?.id, n.id);
  assert.equal(scene.nodes.find(n => n.kind === 'runtime_workload')?.metrics.observedPortBindings, 1);
  assert.ok(scene.summary.unavailableDomains.includes('internet_exposure'));
  assert.deepEqual(layout, layoutSecurityUniverse({ ...scene, nodes: [...scene.nodes].reverse(), edges: [...scene.edges].reverse() }));
});

test('Runtime Nexus configuration and workload actions bind the selected snapshot manifest', () => {
  const facts = fixture();
  const { nodes } = buildRuntimeScene(facts);
  const image = nodes.find(node => node.kind === 'runtime_image')!;
  const workload = nodes.find(node => node.kind === 'runtime_workload')!;
  const [host] = facts.hosts;
  const expected = (snapshotId: string, manifestDigest: string) => {
    const selectors = new URLSearchParams({ snapshotId, configDigest: digest, manifestDigest });
    return { inventory: `/runtime/${id(2)}?${selectors}`, proof: `/runtime/${id(2)}/artifacts?${selectors}` };
  };
  assert.deepEqual(runtimeNexusArtifactLinks(facts.hosts, image.entityRef), expected(id(5), digest));
  assert.deepEqual(runtimeNexusArtifactLinks(facts.hosts, workload.entityRef), expected(id(5), digest));
  assert.equal(workload.detailHref, expected(id(5), digest).inventory);
  const historicalManifest = `sha256:${'c'.repeat(64)}`;
  const pinned = { ...host, selectedSnapshot: { ...host.selectedSnapshot!, snapshotId: id(33), manifestDigest: historicalManifest } };
  assert.deepEqual(runtimeNexusArtifactLinks([pinned], image.entityRef), expected(id(33), historicalManifest));
  assert.deepEqual(runtimeNexusArtifactLinks([pinned], workload.entityRef), expected(id(33), historicalManifest));
  assert.equal(runtimeNexusArtifactLinks([{ ...pinned, workloads: undefined }], workload.entityRef), null);
  assert.equal(runtimeNexusArtifactLinks([{ ...pinned, workloads: [{ containerId: container, imageConfigDigest: historicalManifest }] }], workload.entityRef), null);
  assert.equal(runtimeNexusArtifactLinks([pinned], { ...workload.entityRef, id: `${id(3)}/${container}` }), null);
  assert.deepEqual(runtimeNexusConfigLinks(pinned, digest), expected(id(33), historicalManifest));
  assert.equal(runtimeNexusConfigLinks(pinned, historicalManifest), null);
  const observation = { collectorId: host.collectorId, snapshotId: id(33), manifestDigest: historicalManifest, configDigest: digest };
  const nexusPage = new URL(runtimeNexusObservationPage(observation)!, 'https://fixture.invalid');
  assert.equal(nexusPage.pathname, '/nexus/runtime');
  assert.deepEqual(readRuntimeSelection(nexusPage.search), {
    hosts: [host.collectorId],
    snapshots: [{ collectorId: host.collectorId, snapshotId: id(33), manifestDigest: historicalManifest }],
    focus: nexusFocus(image.entityRef), findingId: null, invalid: false,
  });
  const workloadPage = new URL(runtimeNexusObservationPage({
    collectorId: host.collectorId, snapshotId: id(33), manifestDigest: historicalManifest, containerId: container,
  })!, 'https://fixture.invalid');
  assert.equal(workloadPage.pathname, nexusPage.pathname);
  assert.deepEqual(readRuntimeSelection(workloadPage.search), {
    ...readRuntimeSelection(nexusPage.search), focus: nexusFocus(workload.entityRef),
  });
  assert.equal(runtimeNexusObservationPage({
    collectorId: host.collectorId, snapshotId: id(33), manifestDigest: historicalManifest, containerId: `${container}\n`,
  }), null);
  assert.equal(runtimeNexusObservationPage({ ...observation, manifestDigest: '' }), null);
  assert.equal(runtimeNexusObservationPage({ ...observation, configDigest: 'latest' }), null);
  assert.equal(runtimeNexusArtifactLinks([{ ...host, selectedSnapshot: null }], image.entityRef), null);
  assert.equal(runtimeNexusArtifactLinks([{ ...host, selectedSnapshot: { ...host.selectedSnapshot!, complete: false } }], image.entityRef), null);
  assert.equal(runtimeNexusArtifactLinks([{ ...host, configs: [] }], image.entityRef), null);
  assert.equal(runtimeNexusArtifactLinks(facts.hosts, { ...image.entityRef, id: `${id(3)}/${digest}` }), null);
  assert.equal(runtimeNexusArtifactLinks(facts.hosts, { type: 'collector', id: host.collectorId }), null);
});

test('host-scoped config observations prevent another host inheriting findings or scan coverage', () => {
  const facts = fixture(), second = structuredClone(facts.hosts[0]);
  second.collectorId = id(20); second.runtimeHostId = id(21); second.hostIdentity = 'host-b';
  second.configs[0].scan = null; second.configs[0].findings = []; second.configs[0].findingsComplete = false;
  facts.hosts.push(second);
  const scene = buildRuntimeScene(facts), images = scene.nodes.filter(n => n.kind === 'runtime_image');
  assert.equal(images.length, 2);
  const imageB = images.find(n => n.metrics.collectorId === id(20))!;
  assert.equal(imageB.semanticState, 'unassessed');
  const inventoryB = new URL(imageB.detailHref!, 'https://fixture.invalid');
  assert.equal(inventoryB.pathname, `/runtime/${id(20)}`);
  assert.deepEqual(Object.fromEntries(inventoryB.searchParams), {
    snapshotId: second.selectedSnapshot!.snapshotId, configDigest: digest, manifestDigest: digest,
  });
  assert.equal(scene.edges.some(e => e.source === imageB.id && e.kind === 'affected_by'), false);
  facts.scope.findingId = id(12);
  const blast = buildRuntimeScene(facts, true);
  assert.equal(blast.nodes.some(n => n.entityRef.id === id(21)), false);
});

test('shared Finding nodes retain distinct observed scanner severities without choosing one host as authority',()=>{
  const facts=fixture(),other=structuredClone(facts.hosts[0]);other.collectorId=id(20);other.runtimeHostId=id(21);other.hostIdentity='host-b';other.configs[0].findings[0].severity='high';facts.hosts.push(other);
  const scene=buildRuntimeScene(facts),finding=scene.nodes.find(n=>n.kind==='finding')!;
  assert.equal(finding.metrics.observedScannerSeverities,'critical, high');assert.equal(finding.metrics.scannerSeverity,undefined);
});

test('reader rejects foreign tenant/scope, inconsistent crossrefs, coerced enums and fabricated assessment', () => {
  for (const mutate of [
    (f: RuntimeFacts) => { f.organisationId = id(99); },
    (f: RuntimeFacts) => { f.hosts[0].configs[0].scan!.credentialGeneration = id(99); },
    (f: RuntimeFacts) => { f.hosts[0].configs[0].workloadIds = []; },
    (f: RuntimeFacts) => { f.hosts[0].collectorStatus = ['healthy'] as never; },
    (f: RuntimeFacts) => { f.hosts[0].configs[0].findings[0].severity = ['critical'] as never; },
    (f: RuntimeFacts) => { f.hosts[0].configs[0].scan!.vulnerabilityCoverage = ['complete'] as never; },
    (f: RuntimeFacts) => { f.hosts[0].configs[0].scan = null; },
    (f: RuntimeFacts) => { f.bounds.loadedFindingCount = 0; },
    (f: RuntimeFacts) => { f.semantics.overallClean = true as never; },
    (f: RuntimeFacts) => { f.hosts[0].workloads[0].imageConfigDigest = `sha256:${'c'.repeat(64)}`; },
  ]) { const facts = fixture(); mutate(facts); assert.equal(readRuntimeFacts(facts, id(1), selection), null); }
});

test('historical inventory refuses all scan and Finding projections, keeping timestamps and current attempt separate', () => {
  const facts = fixture(), selected = readRuntimeSelection(`host=${id(2)}&snapshot=${id(2)}:${id(5)}`);
  facts.scope.snapshots = selected.snapshots;
  const host = facts.hosts[0]; host.historical = true; host.findingState = 'unassessed'; host.inventoryFreshness = 'stale';
  assert.equal(readRuntimeFacts(facts, id(1), selected), null);
  const c = host.configs[0]; c.scan = null; c.latestAttempt = null; c.findings = []; c.findingsComplete = false;
  facts.bounds.loadedFindingCount = 0; facts.bounds.projectedNodeCount = 3; facts.bounds.projectedEdgeCount = 3;
  assert.ok(readRuntimeFacts(facts, id(1), selected));
  const pinned = { ...selected, snapshots: [{ ...selected.snapshots[0], manifestDigest: digest }] };
  const page = new URL(runtimeScenePath(pinned)!, 'https://fixture.invalid');
  assert.equal(page.searchParams.get('snapshot'), `${id(2)}:${id(5)}:${digest}`);
  assert.deepEqual(readRuntimeSelection(page.search), pinned);
  assert.deepEqual(runtimeSnapshotIds(pinned), selected.snapshots);
  assert.equal(runtimeScenePath(pinned, true), runtimeScenePath(selected, true));
  assert.ok(readRuntimeFacts(facts, id(1), pinned));
  const wrongDigest = { ...pinned, snapshots: [{ ...pinned.snapshots[0], manifestDigest: `sha256:${'c'.repeat(64)}` }] };
  assert.equal(readRuntimeFacts(facts, id(1), wrongDigest), null);
  page.searchParams.set('snapshot', `${id(2)}:${id(5)}:${digest}\n`);
  assert.equal(readRuntimeSelection(page.search).invalid, true);
  const scene = buildRuntimeScene(facts); assert.equal(scene.nodes.some(n => n.kind === 'finding'), false);
  assert.ok(scene.nodes.every(n => n.detailHref?.includes(`snapshotId=${id(5)}`)));
});

test('Collector contact without runtime registration remains an actual Collector identity', () => {
  const facts = fixture(), h = facts.hosts[0]; h.runtimeHostId = null; h.credentialGeneration = null; h.inventoryFreshness = 'never_received'; h.lastAttempt = null; h.lastComplete = null; h.selectedSnapshot = null; h.workloads = []; h.images = []; h.configs = [];
  facts.bounds = { partial: false, reasons: [], loadedHostCount: 1, loadedWorkloadCount: 0, loadedImageCount: 0, loadedFindingCount: 0, projectedNodeCount: 1, projectedEdgeCount: 0 };
  assert.ok(readRuntimeFacts(facts, id(1), selection));
  const scene = buildRuntimeScene(facts); assert.equal(scene.nodes[0].kind, 'collector'); assert.equal(scene.nodes[0].entityRef.id, id(2));
});
