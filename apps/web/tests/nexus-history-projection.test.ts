import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readNexusCapture,verifyNexusCapture} from '../lib/nexus-history.ts';
import {capturedRuntimeArtifactLookup,capturedSourceHref,projectCapturedScene,readCapturedFacts} from '../lib/nexus-history-projection.ts';
import {layoutSecurityUniverse} from '../../../packages/nexus/src/layout.ts';
import {findFocusedNode,nexusFocus} from '../../../packages/nexus/src/selection.ts';

for(const name of ['universe','runtime','runtime-overview','runtime-blast','component','remediation','learning'])test(`retained ${name} API fixture preserves scope, identities and layout without live reads`,async()=>{
  const raw=JSON.parse(readFileSync(new URL(`../../../fixtures/benchmarks/nexus-capture-v1/${name}.json`,import.meta.url),'utf8'));
  const capture=readNexusCapture(raw,raw.organisationId,raw.captureId);assert.ok(capture);assert.equal(await verifyNexusCapture(capture),true);
  const originalFetch=globalThis.fetch;globalThis.fetch=async()=>{throw Error('Historical rendering must not request live state');};
  try {
    assert.ok(readCapturedFacts(capture));const scene=projectCapturedScene(capture);assert.ok(scene);
    assert.equal(scene.generatedAt,capture.capturedAt);assert.equal(scene.scope.organisationId,capture.organisationId);
    assert.equal(scene.nodes.length,capture.manifest.coverage.loadedNodeCount);assert.equal(scene.edges.length,capture.manifest.coverage.loadedEdgeCount);
    for(const node of scene.nodes) {assert.equal(findFocusedNode(scene,nexusFocus(node.entityRef))?.id,node.id);if(node.riskBand!==null)assert.equal(node.metrics.isCurrentAtCapture,true);}
    const layout=layoutSecurityUniverse(scene);assert.deepEqual(layout,layoutSecurityUniverse({...scene,nodes:[...scene.nodes].reverse(),edges:[...scene.edges].reverse()}));
    if(capture.selector.kind==='runtime'||capture.selector.kind==='runtime_blast')for(const node of scene.nodes.filter(n=>n.kind==='runtime_image'||n.kind==='runtime_workload'))assert.ok(capture.selector.collectorIds.includes(node.entityRef.id.split('/')[0]));
    if(capture.selector.kind==='remediation') {
      const attempt = scene.nodes.find(node => node.kind === 'remediation');
      assert.ok(attempt);
      assert.equal(attempt.detailHref, `/findings/${capture.selector.findingId}?remediationId=${attempt.entityRef.id}#finding-remediation-title`);
    }
    const unknown=structuredClone(capture);unknown.manifest.factsSchemaVersion='future-unsupported-v99';assert.equal(projectCapturedScene(unknown),null);
  }finally{globalThis.fetch=originalFetch;}
});

test('baseline capture requires its recorded relationship and pinned scan', () => {
  const raw = JSON.parse(readFileSync(new URL('../../../fixtures/benchmarks/nexus-capture-v1/remediation.json', import.meta.url), 'utf8'));
  raw.selector.kind = raw.manifest.selector.kind = 'remediation_baseline';
  raw.manifest.projectionVersion = 'nexus-remediation-baseline-projection-v1';
  raw.manifest.factsSchemaVersion = raw.manifest.facts.schemaVersion = 'nexus-remediation-baseline-facts-v1';
  const attempt = raw.manifest.facts.items[0];
  const baselineId = '00000000-0000-4000-8000-000000000010';
  attempt.baselineScanId = baselineId;
  const baseline = { type: 'scan', id: baselineId };
  raw.manifest.projection.entities.push({ ref: baseline, label: 'Retained scan', state: 'referenced_scan_evidence', riskBand: null, risk: null });
  raw.manifest.coverage.loadedNodeCount++;
  const relation = { kind: 'uses_baseline', source: { type: 'remediation', id: attempt.remediationId }, target: baseline };
  raw.manifest.projection.relations.push(relation);
  raw.manifest.coverage.loadedEdgeCount++;
  const source = { kind: 'scan', id: baselineId, digest: null, observedAt: null, receivedAt: null, pinUntil: raw.historyAvailableUntil };
  assert.equal(readNexusCapture(raw, raw.organisationId), null);
  raw.manifest.sourceReferences.push(source);
  const capture = readNexusCapture(raw, raw.organisationId);
  assert.ok(capture);
  const scene = projectCapturedScene(capture);
  assert.ok(scene?.edges.some(edge => edge.kind === 'uses_baseline' && edge.target === `node:scan:${baselineId}`));
  assert.equal(scene?.nodes.find(node => node.id === `node:scan:${baselineId}`)?.detailHref, `/scans/${baselineId}`);
  raw.manifest.projection.relations.pop();
  raw.manifest.coverage.loadedEdgeCount--;
  assert.equal(readNexusCapture(raw, raw.organisationId), null);
});

test('captured configuration inventory and proof use only the exact inventory referenced by the capture', async () => {
  for (const name of ['runtime', 'runtime-overview', 'runtime-blast']) {
    const raw = JSON.parse(readFileSync(new URL(`../../../fixtures/benchmarks/nexus-capture-v1/${name}.json`, import.meta.url), 'utf8'));
    const capture = readNexusCapture(raw, raw.organisationId);
    assert.ok(capture && await verifyNexusCapture(capture));
    const facts = readCapturedFacts(capture);
    assert.ok(facts?.kind === 'runtime' || facts?.kind === 'runtime_overview');
    const scene = projectCapturedScene(capture);
    const node = scene?.nodes.find(item => item.kind === 'runtime_image');
    assert.ok(node?.detailHref);
    const [collectorId, configDigest] = node.entityRef.id.split('/');
    const snapshot = facts.value.hosts.find(host => host.collectorId === collectorId)?.selectedSnapshot;
    assert.ok(snapshot);
    assert.equal(node.detailHref, `/runtime/${collectorId}?${new URLSearchParams({
      snapshotId: snapshot.snapshotId, configDigest, manifestDigest: snapshot.manifestDigest,
    })}`);
    const links = capturedRuntimeArtifactLookup(capture, facts);
    assert.equal(links(node.entityRef)?.inventory, node.detailHref);
    const proof = new URL(links(node.entityRef)!.proof, 'http://localhost');
    assert.equal(proof.pathname, `/runtime/${collectorId}/artifacts`);
    assert.deepEqual(Object.fromEntries(proof.searchParams), {
      snapshotId: snapshot.snapshotId, configDigest, manifestDigest: snapshot.manifestDigest,
    });
    const workload = scene?.nodes.find(item => item.kind === 'runtime_workload');
    if (facts.kind === 'runtime') {
      assert.ok(workload);
      assert.equal(workload.detailHref, node.detailHref);
      assert.deepEqual(links(workload.entityRef), links(node.entityRef));
    }
    assert.equal(links({ type: 'runtime_image', id: `${collectorId}/sha256:${'0'.repeat(64)}` }), null);
    const reference = capture.manifest.sourceReferences.find(item => item.kind === 'inventory_snapshot' && item.id === snapshot.snapshotId);
    assert.ok(reference);
    assert.equal(capturedSourceHref(reference, facts), `/runtime/${collectorId}?${new URLSearchParams({
      snapshotId: snapshot.snapshotId, manifestDigest: snapshot.manifestDigest,
    })}`);
    assert.equal(capturedSourceHref(reference, null), null);
    assert.equal(capturedSourceHref({ ...reference, digest: null }, facts), null);

    const withoutSource = structuredClone(capture);
    withoutSource.manifest.sourceReferences = withoutSource.manifest.sourceReferences.filter(item => item.id !== snapshot.snapshotId);
    assert.equal(projectCapturedScene(withoutSource)?.nodes.find(item => item.id === node.id)?.detailHref, null);
    assert.equal(capturedRuntimeArtifactLookup(withoutSource, facts)(node.entityRef), null);
    const wrongDigest = structuredClone(capture);
    const source = wrongDigest.manifest.sourceReferences.find(item => item.kind === 'inventory_snapshot' && item.id === snapshot.snapshotId);
    assert.ok(source);
    source.digest = `sha256:${'0'.repeat(64)}`;
    assert.equal(capturedSourceHref(source, facts), null);
    assert.equal(projectCapturedScene(wrongDigest)?.nodes.find(item => item.id === node.id)?.detailHref, null);
    assert.equal(capturedRuntimeArtifactLookup(wrongDigest, facts)(node.entityRef), null);
    if (workload) {
      assert.equal(projectCapturedScene(wrongDigest)?.nodes.find(item => item.id === workload.id)?.detailHref, null);
      assert.equal(capturedRuntimeArtifactLookup(wrongDigest, facts)(workload.entityRef), null);
    }
  }
});

test('source references open only their supported canonical detail routes', () => {
  const base = { id: '00000000-0000-4000-8000-000000000010', digest: null, observedAt: null, receivedAt: null, pinUntil: '2027-01-01T00:00:00Z' };
  assert.equal(capturedSourceHref({ ...base, kind: 'scan' }, null), `/scans/${base.id}`);
  assert.equal(capturedSourceHref({ ...base, kind: 'sbom' }, null), `/sboms/${base.id}`);
  assert.equal(capturedSourceHref({ ...base, kind: 'evidence' }, null), `/evidence/${base.id}`);
  assert.equal(capturedSourceHref({ ...base, kind: 'lesson_version' }, null), null);
});
