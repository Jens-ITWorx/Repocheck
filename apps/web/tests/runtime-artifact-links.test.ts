import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { buildRuntimeArtifactScene, runtimeArtifactEntityLinks, runtimeArtifactManifestLinks, runtimeArtifactReplayScope } from '../lib/nexus-runtime-artifacts.ts';
import { artifactProvenancePage, artifactRuntimePage, artifactSbomCataloguePage, readArtifactDigestSearch } from '../lib/artifact-digest.ts';
import { sbomArtifactDetailUrl } from '../lib/sboms.ts';
import { DEMO_SHARED_RUNTIME_CONFIG, demoRuntimeArtifactExample } from '../lib/demo-runtime-artifact.ts';
import { ARTIFACT_MANIFEST_MAX_BYTES, preparedRuntimeArtifactRequest, readPreparedRuntimeArtifactRequest, readRuntimeArtifactFocusOffset, readRuntimeArtifactResult, readRuntimeScanObservation, referencedManifestProofPage, referencedManifestReview, reviewRuntimeArtifactProof, runtimeArtifactContext, runtimeArtifactPage, runtimeArtifactRequest, runtimeArtifactSelection, runtimeInventoryPage, runtimeManifestDigest, scopedRuntimeArtifactRequest, type RuntimeArtifactSource } from '../lib/runtime-artifact-links.ts';

test('the synthetic example binds the selected seeded configuration with an exact OCI descriptor', async () => {
  const config = `sha256:${createHash('sha256').update('canonical-estate-v1:config:forge-shared').digest('hex')}`;
  assert.equal(config, DEMO_SHARED_RUNTIME_CONFIG);
  const example = await demoRuntimeArtifactExample(config);
  assert.ok(example);
  assert.equal(example.artifactDigest, 'sha256:c3ae358ad6916a29a0aba8a2adc22c685da6cec499c81e27a2fec90a763adc0d');
  const review = await reviewRuntimeArtifactProof(example.files.map(file => file.bytes), example.artifactDigest, config, null);
  assert.ok(review);
  const [index, leaf] = review.manifests.map(value => JSON.parse(value));
  assert.deepEqual(index.manifests, [{
    mediaType: review.path[1].mediaType, digest: review.path[1].digest, size: example.files[1].bytes.byteLength,
  }]);
  assert.equal(leaf.config.digest, config);
  assert.deepEqual(leaf.layers, []);
  assert.equal(await demoRuntimeArtifactExample(`sha256:${'a'.repeat(64)}`), null);
});

test('linked graph page hints accept only a single canonical bounded page offset', () => {
  assert.equal(readRuntimeArtifactFocusOffset(['25']), 25);
  assert.equal(readRuntimeArtifactFocusOffset(['100000']), 100000);
  for (const values of [[], ['25', '25'], ['025'], ['25\n'], [' 25'], ['-25'], ['26'], ['100025'], ['2.5e1']]) {
    assert.equal(readRuntimeArtifactFocusOffset(values), 0);
  }
});

test('scan navigation binds the configuration and exact inventory digest', () => {
  const config = `sha256:${'a'.repeat(64)}`;
  const manifest = `sha256:${'b'.repeat(64)}`;
  const observation = {
    collectorId: '00000000-0000-4000-8000-000000000001',
    snapshotId: '00000000-0000-4000-8000-000000000002',
    configDigest: config, manifestDigest: manifest,
  };
  assert.deepEqual(readRuntimeScanObservation(observation, config), observation);
  assert.equal(readRuntimeScanObservation(observation, manifest), null);
  assert.equal(readRuntimeScanObservation({ ...observation, manifestDigest: null }, config), null);
  assert.equal(readRuntimeScanObservation({ ...observation, artifactDigest: config }, config), null);
});
import { inventorySelection } from '../lib/runtime-inventory.ts';
import { findFocusedNode, nexusFocus, parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';

const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const at = '2026-11-17T00:00:00.000000Z', config = `sha256:${'a'.repeat(64)}`;
const source: RuntimeArtifactSource = { organisationId: id(1), collectorId: id(2), snapshotId: id(3), sourceInventoryDigest: `sha256:${'b'.repeat(64)}`, observedAt: at, receivedAt: at, configDigest: config, observedWorkloadCount: 2 };
const file = JSON.stringify({ schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json', config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: config, size: 4 }, layers: [], annotations: { private: 'never echoed' } });
async function context() {
  const bytes = new TextEncoder().encode(file), hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const artifact = `sha256:${Array.from(hash, b => b.toString(16).padStart(2, '0')).join('')}`;
  const review = await reviewRuntimeArtifactProof([bytes], artifact, config, id(4)); assert.ok(review);
  const result = { schemaVersion: 'runtime-artifact-link-result-v2', ...source, queriedAt: at, artifactDigest: artifact, componentId: id(4), path: review.path.map(row => ({ ...row })), sboms: [{ sbomId: id(5), evidenceId: id(6), format: 'cyclonedx-json', adapterVersion: 'cyclonedx-json-v2', componentCount: 2, registeredAt: at }], offset: 0, limit: 25, nextOffset: null, semantics: { authority: 'verified_content_digest_path', runtimePresence: 'collector_reported_at_snapshot', sbomEvidence: 'declared_in_sbom', reachability: 'not_assessed', overallClean: null, signatureSourceTestTrust: 'not_assessed', proofRetained: false } };
  return { bytes, artifact, review, result };
}

test('calculating a root digest preserves byte differences and the manifest size bound', async () => {
  const bytes = new TextEncoder().encode(file + '\r\n');
  const expected = `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
  assert.equal(await runtimeManifestDigest(bytes), expected);
  assert.notEqual(await runtimeManifestDigest(new TextEncoder().encode(file)), expected);
  assert.ok(await reviewRuntimeArtifactProof([bytes], expected, config, id(4)));
  assert.equal(await runtimeManifestDigest(new Uint8Array(0)), null);
  assert.equal(await runtimeManifestDigest(new Uint8Array(ARTIFACT_MANIFEST_MAX_BYTES + 1)), null);
});

test('runtime artifact review preserves original bytes and exact root/order intent', async () => {
  const { bytes, artifact, review } = await context();
  assert.deepEqual(runtimeArtifactRequest(review).manifests, [file]);
  assert.equal(runtimeArtifactRequest(review).schemaVersion, 'runtime-artifact-link-query-v2');
  assert.equal(review.path[0]!.sizeBytes, bytes.length);
  assert.equal(await reviewRuntimeArtifactProof([bytes], config, config, null), null);
  assert.equal(await reviewRuntimeArtifactProof([bytes, bytes], artifact, config, null), null);
  assert.equal(await reviewRuntimeArtifactProof([new Uint8Array([255])], artifact, config, null), null);
  assert.equal(await reviewRuntimeArtifactProof([bytes], artifact, config, 'bad'), null);
  assert.equal(await reviewRuntimeArtifactProof([new Uint8Array(1024 * 1024 + 1)], artifact, config, null), null);
  assert.throws(() => runtimeArtifactRequest(review, -1));
});

test('reopening a focused SBOM uses its exact reading with no catalogue page hint', async () => {
  const { bytes, review, result } = await context();
  const page = readRuntimeArtifactResult({ ...result, offset: 25 }, source, review, 25);
  assert.ok(page);
  const focus = { type: 'sbom', id: id(5) } as const;
  const replay = runtimeArtifactReplayScope(page, focus);
  const url = new URL(replay.href, 'https://vulnweave.invalid');
  assert.equal(replay.sbomId, id(5));
  assert.equal(url.searchParams.get('sbomId'), id(5));
  assert.equal(url.searchParams.get('focus'), nexusFocus(focus));
  assert.equal(url.searchParams.get('focusOffset'), null);
  assert.equal(url.searchParams.get('manifestDigest'), source.sourceInventoryDigest);
  assert.equal(runtimeArtifactSelection(url.search).invalid, false);
  const exported = scopedRuntimeArtifactRequest(review, source, replay.sbomId);
  const imported = readPreparedRuntimeArtifactRequest(exported, config, id(4), review.artifactDigest, source, replay.sbomId);
  assert.equal(imported?.sbomId, replay.sbomId);
  assert.deepEqual(imported?.manifests, [bytes]);

  for (const misplaced of [null, { type: 'sbom', id: id(6) } as const]) {
    const unbound = runtimeArtifactReplayScope(page, misplaced);
    assert.equal(unbound.sbomId, null);
    assert.equal(new URL(unbound.href, url.origin).searchParams.has('focus'), false);
  }
  const artifact = runtimeArtifactReplayScope(page, { type: 'artifact', id: review.artifactDigest });
  assert.equal(new URL(artifact.href, url.origin).searchParams.get('focusOffset'), '25');
});

test('published CLI format imports only exact scoped proof inputs and preserves original bytes', async () => {
  const { bytes, artifact, review } = await context();
  const encoder = new TextEncoder();
  const request = { artifactDigest: artifact, componentId: id(4), configDigest: config,
    limit: 10, manifests: [...review.manifests], offset: 40, schemaVersion: 'runtime-artifact-link-query-v1' };
  const encoded = JSON.stringify(request);
  const imported = readPreparedRuntimeArtifactRequest(encoder.encode(encoded), config, id(4));
  assert.deepEqual(imported, { artifactDigest: artifact, componentId: id(4), sbomId: null, manifests: [bytes] });
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(encoded), config, id(9)), null);
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(encoded), artifact, null), null);
  assert.ok(readPreparedRuntimeArtifactRequest(encoder.encode(encoded), config, id(4), artifact));
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(encoded), config, id(4), config), null);
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(encoded.replace('"offset":40', '"offset":0,"offset":40')), config, null), null);
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(JSON.stringify({ ...request, limit: 26 })), config, null), null);
  assert.equal(readPreparedRuntimeArtifactRequest(encoder.encode(JSON.stringify({ ...request, manifests: ['\ud800'] })), config, null), null);
});

test('browser download reopens ordered original bytes and exact proof selectors', async () => {
  const encode = new TextEncoder();
  const leaf = encode.encode(file + '\r\n');
  const leafDigest = await runtimeManifestDigest(leaf);
  const root = encode.encode(JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.index.v1+json',
    annotations: { label: 'café' },
    manifests: [{
      digest: leafDigest, size: leaf.length, mediaType: 'application/vnd.oci.image.manifest.v1+json',
    }],
  }, null, 2) + '\n');
  const digest = await runtimeManifestDigest(root);
  assert.ok(digest);
  const review = await reviewRuntimeArtifactProof([root, leaf], digest, config, id(4));
  assert.ok(review);
  const download = preparedRuntimeArtifactRequest(review);
  assert.deepEqual(readPreparedRuntimeArtifactRequest(download, config, id(4), digest), {
    artifactDigest: digest, componentId: id(4), sbomId: null, manifests: [root, leaf],
  });
  assert.equal(readPreparedRuntimeArtifactRequest(download, config, id(9), digest), null);
  const envelope = JSON.parse(new TextDecoder().decode(download));
  assert.deepEqual(Object.keys(envelope), [
    'artifactDigest', 'componentId', 'configDigest', 'limit', 'manifests', 'offset', 'schemaVersion',
  ]);
  assert.equal(envelope.offset, 0);
});

test('content result refuses wrong tenant/scope/times/proof/authority/pagination and duplicate declarations', async () => {
  const { review, result } = await context();
  assert.ok(readRuntimeArtifactResult(result, source, review));
  const terminal = { ...result, offset: 25 };
  assert.equal(readRuntimeArtifactResult(terminal, source, review, 25)?.offset, 25);
  assert.equal(readRuntimeArtifactResult(result, source, review, 25), null);
  assert.equal(readRuntimeArtifactResult(terminal, source, review), null);
  assert.equal(readRuntimeArtifactResult({ ...terminal, limit: 10 }, source, review, 25), null);
  const { offset, limit, ...unbound } = result;
  assert.equal(readRuntimeArtifactResult({ ...unbound, schemaVersion: 'runtime-artifact-link-result-v1' }, source, review), null);
  for (const delta of [ { organisationId: id(9) }, { snapshotId: id(9) }, { configDigest: result.artifactDigest }, { sourceInventoryDigest: config }, { observedAt: '2026-11-18T00:00:00.000000Z' }, { observedWorkloadCount: 0 }, { componentId: null }, { extra: true }, { path: [{ ...result.path[0], sizeBytes: 1 }] }, { semantics: { ...result.semantics, overallClean: true } }, { nextOffset: 25 }, { sboms: [...result.sboms, ...result.sboms] } ]) assert.equal(readRuntimeArtifactResult({ ...result, ...delta }, source, review), null);
  assert.equal(readRuntimeArtifactResult({ ...result, sboms: [{ ...result.sboms[0], adapterVersion: 'spdx-json-v1' }] }, source, review), null);
  assert.equal(readRuntimeArtifactResult({ ...result, sboms: [{ ...result.sboms[0], format: ['cyclonedx-json'], adapterVersion: ['cyclonedx-json-v2'] }] }, source, review), null);
  assert.equal(readRuntimeArtifactResult({ ...result, queriedAt: at + '\n' }, source, review), null);
});

test('only a referenced manifest can start a new observation-bound proof with its exact original suffix', async () => {
  const { bytes, result } = await context();
  const encoder = new TextEncoder(), indexType = 'application/vnd.oci.image.index.v1+json';
  const leaf = { digest: await runtimeManifestDigest(bytes), mediaType: result.path[0]!.mediaType, size: bytes.byteLength };
  const innerBytes = encoder.encode(JSON.stringify({ schemaVersion: 2, mediaType: indexType, manifests: [leaf] }, null, 2) + '\r\n');
  const inner = { digest: await runtimeManifestDigest(innerBytes), mediaType: indexType, size: innerBytes.byteLength };
  const rootBytes = encoder.encode(JSON.stringify({ schemaVersion: 2, mediaType: indexType, manifests: [inner] }));
  const root = await runtimeManifestDigest(rootBytes);
  assert.ok(root && inner.digest && leaf.digest);
  const original = await reviewRuntimeArtifactProof([rootBytes, innerBytes, bytes], root, config, id(4));
  assert.ok(original);
  const admitted = readRuntimeArtifactResult({ ...result, artifactDigest: root, path: original.path }, source, original);
  assert.ok(admitted);
  const proof = referencedManifestReview(original, inner.digest);
  assert.ok(proof);
  const download = scopedRuntimeArtifactRequest(proof, source);
  assert.deepEqual(readPreparedRuntimeArtifactRequest(download, config, id(4), inner.digest, source), {
    artifactDigest: inner.digest, componentId: id(4), sbomId: null, manifests: [innerBytes, bytes],
  });
  assert.equal(readPreparedRuntimeArtifactRequest(download, config, id(4), root, source), null);
  assert.equal(readPreparedRuntimeArtifactRequest(download, config, id(4), inner.digest, { ...source, snapshotId: id(8) }), null);
  assert.equal(runtimeArtifactRequest(proof).offset, 0);
  assert.equal(readRuntimeArtifactResult(admitted, source, proof), null);
  assert.equal(referencedManifestReview(original, root), null);
  assert.equal(referencedManifestProofPage(admitted, config), null);
  assert.equal(referencedManifestProofPage(admitted, root), null);
  const graph = buildRuntimeArtifactScene(admitted);
  const node = graph.nodes.find(item => item.entityRef.id === inner.digest)!;
  assert.ok(runtimeArtifactEntityLinks(node, admitted).some(link => link.href === runtimeArtifactPage(id(2), id(3), config, id(4), inner.digest, source.sourceInventoryDigest)));
});

test('observation-bound proof import requires the exact admitted snapshot and preserves original bytes', async () => {
  const { bytes, artifact, review } = await context();
  const exported = scopedRuntimeArtifactRequest(review, source);
  assert.deepEqual(readPreparedRuntimeArtifactRequest(exported, config, id(4), artifact, source), {
    artifactDigest: artifact, componentId: id(4), sbomId: null, manifests: [bytes],
  });
  for (const mismatch of [{ organisationId: id(9) }, { collectorId: id(9) }, { snapshotId: id(9) }, { sourceInventoryDigest: artifact }]) {
    assert.equal(readPreparedRuntimeArtifactRequest(exported, config, id(4), artifact, { ...source, ...mismatch }), null);
  }
  assert.equal(readPreparedRuntimeArtifactRequest(exported, config, id(4), artifact), null);
  const encoded = new TextDecoder().decode(exported);
  const encoder = new TextEncoder();
  const duplicate = encoder.encode(encoded.replace('"observation":', '"observation":null,"observation":'));
  assert.equal(readPreparedRuntimeArtifactRequest(duplicate, config, id(4), artifact, source), null);
  const extras = encoder.encode(encoded.replace('"request":', '"result":{},"request":'));
  assert.equal(readPreparedRuntimeArtifactRequest(extras, config, id(4), artifact, source), null);
});

test('component context and artifact scope stay explicit across runtime deep links', () => {
  const page = runtimeArtifactPage(id(2), id(3), config, id(4));
  const selected = runtimeArtifactSelection(page.split('?')[1]!);
  assert.equal(selected.componentId, id(4));
  const inventory = runtimeInventoryPage(id(2), selected.snapshotId, selected.componentId);
  assert.equal(inventory, `/runtime/${id(2)}?snapshotId=${id(3)}&componentId=${id(4)}`);
  assert.deepEqual(inventorySelection(inventory!.split('?')[1]!), { ...inventorySelection(''), snapshotId: id(3), componentId: id(4) });
  assert.equal(runtimeInventoryPage(id(2)), `/runtime/${id(2)}`);
  assert.equal(runtimeInventoryPage(id(2), id(3)), `/runtime/${id(2)}?snapshotId=${id(3)}`);
  assert.equal(runtimeInventoryPage(id(2) + '/..', id(3), id(4)), null);
  assert.equal(runtimeInventoryPage(id(2), id(3) + '\n', id(4)), null);
  assert.equal(runtimeInventoryPage(id(2), id(3), id(4) + '\n'), null);
  assert.equal(runtimeInventoryPage(id(2), null, id(4), config), null);
  const artifactDigest = 'sha256:' + 'f'.repeat(64);
  const directory = artifactRuntimePage(artifactDigest);
  assert.ok(directory);
  assert.equal(new URL(directory, 'https://fixture.invalid').pathname, '/runtime');
  assert.equal(runtimeArtifactContext(new URL(directory, 'https://fixture.invalid').searchParams).artifactDigest, artifactDigest);
  assert.equal(artifactRuntimePage(artifactDigest + '\n'), null);
  assert.equal(artifactRuntimePage('main'), null);
  const pinnedProof = runtimeArtifactPage(id(2), id(3), config, id(4), artifactDigest, source.sourceInventoryDigest);
  const pinnedSearch = pinnedProof.split('?')[1]!;
  assert.deepEqual(runtimeArtifactSelection(pinnedSearch), {
    snapshotId: id(3), configDigest: config, componentId: id(4), artifactDigest, sbomId: null, manifestDigest: source.sourceInventoryDigest, invalid: false,
  });
  assert.equal(runtimeArtifactSelection(`${pinnedSearch}&manifestDigest=${config}`).invalid, true);
  const pinnedHost = runtimeInventoryPage(id(2), null, id(4), null, artifactDigest);
  assert.ok(pinnedHost);
  assert.equal(inventorySelection(pinnedHost.split('?')[1]!).artifactDigest, artifactDigest);
  assert.equal(runtimeArtifactContext(new URLSearchParams(`artifactDigest=${artifactDigest}&artifactDigest=${artifactDigest}`)).invalid, true);
  assert.equal(runtimeArtifactSelection(`${pinnedProof.split('?')[1]}%0A`).invalid, true);
  const focusedInventory = runtimeInventoryPage(id(2), id(3), id(4), config);
  assert.ok(focusedInventory);
  assert.equal(inventorySelection(focusedInventory.split('?')[1]!).configDigest, config);
  const receipt = runtimeInventoryPage(id(2), id(3), id(4), config, artifactDigest, config);
  assert.ok(receipt);
  assert.deepEqual(inventorySelection(receipt.split('?')[1]!), {
    ...inventorySelection(''), snapshotId: id(3), componentId: id(4), artifactDigest, configDigest: config, manifestDigest: config,
  });
  assert.equal(runtimeInventoryPage(id(2), null, null, null, null, config), null);
  assert.equal(inventorySelection(`configDigest=${config}`).invalid, true);
  assert.equal(inventorySelection(`snapshotId=${id(3)}&configDigest=${config}&configDigest=${config}`).invalid, true);
  assert.equal(runtimeArtifactSelection(page.split('?')[1]! + '&focus=artifact:' + config).invalid, false);
  for (const raw of ['snapshotId=bad', `snapshotId=${id(3)}&configDigest=${config}&componentId=bad`, `snapshotId=${id(3)}&snapshotId=${id(3)}&configDigest=${config}`]) assert.equal(runtimeArtifactSelection(raw).invalid, true);
  assert.equal(runtimeArtifactContext(new URLSearchParams(`componentId=${id(4)}`)).componentId, id(4));
  assert.equal(runtimeArtifactContext(new URLSearchParams(`componentId=${id(4)}&componentId=${id(4)}`)).invalid, true);
  assert.equal(inventorySelection(`componentId=${id(4)}`).componentId, id(4));
  assert.equal(inventorySelection('componentId=bad').invalid, true);
  for (const suffix of ['%0A', '%0D', '%0D%0A']) {
    assert.equal(runtimeArtifactSelection(`snapshotId=${id(3)}&configDigest=${config}&componentId=${id(4)}${suffix}`).invalid, true);
    assert.equal(runtimeArtifactContext(new URLSearchParams(`componentId=${id(4)}${suffix}`)).invalid, true);
    assert.equal(inventorySelection(`snapshotId=${id(3)}${suffix}`).invalid, true);
    assert.equal(inventorySelection(`componentId=${id(4)}${suffix}`).invalid, true);
  }
  assert.equal(parseNexusFocus(`artifact:${config}\n`).invalid, true);
  assert.equal(parseNexusFocus(`runtime_image:${id(2)}/${config}\n`).invalid, true);
});

test('graph projects content refs and declared SBOM edges with distinct typed digest identities', async () => {
  const { result, review, artifact } = await context();
  const read = readRuntimeArtifactResult(result, source, review); assert.ok(read);
  const scene = buildRuntimeArtifactScene(read);
  assert.deepEqual(scene.edges.map(row => row.kind).sort(), ['contains', 'content_ref', 'declared_in', 'describes']);
  assert.equal(scene.nodes.every(row => row.riskBand === null), true);
  const hostHref = scene.nodes.find(row => row.kind === 'collector')?.detailHref;
  assert.ok(hostHref);
  assert.deepEqual(inventorySelection(hostHref.split('?')[1]!), {
    ...inventorySelection(''), snapshotId: source.snapshotId, componentId: id(4), artifactDigest: artifact, manifestDigest: source.sourceInventoryDigest,
  });
  const configNode = scene.nodes.find(row => row.kind === 'runtime_image');
  assert.ok(configNode);
  const configHref = runtimeArtifactEntityLinks(configNode)[0]?.href;
  assert.ok(configHref);
  assert.deepEqual(inventorySelection(configHref.split('?')[1]!), {
    ...inventorySelection(''), snapshotId: source.snapshotId, componentId: id(4), configDigest: config, artifactDigest: artifact, manifestDigest: source.sourceInventoryDigest,
  });
  assert.equal(JSON.stringify(scene).includes('never echoed'), false);
  const focused = findFocusedNode(scene, nexusFocus({ type: 'artifact', id: artifact })); assert.equal(focused?.kind, 'artifact');
  assert.equal(findFocusedNode(scene, `artifact:${config}`), null);
  const layout = layoutSecurityUniverse(scene); assert.equal(Object.keys(layout.positions).length, scene.nodes.length);
  const empty = buildRuntimeArtifactScene({ ...read, sboms: [] });
  assert.equal(empty.nodes.find(row => row.kind === 'component')?.semanticState, 'selected_component');
  assert.equal(empty.edges.some(row => row.kind === 'declared_in'), false);
  const secondPage = readRuntimeArtifactResult({ ...result, offset: 25 }, source, review, 25);
  assert.ok(secondPage);
  const secondScene = buildRuntimeArtifactScene(secondPage);
  assert.equal(secondScene.summary.partial, true);
  assert.notEqual(secondScene.sceneId, scene.sceneId);
});

test('an exact SBOM query admits only the selected reading and pins its graph navigation', async () => {
  const { result, review } = await context();
  const sbomId = result.sboms[0]!.sbomId;
  const exact = { ...result, schemaVersion: 'runtime-artifact-link-result-v3', sbomId };
  assert.equal(runtimeArtifactRequest(review, 0, sbomId).sbomId, sbomId);
  assert.throws(() => runtimeArtifactRequest(review, 25, sbomId));
  const read = readRuntimeArtifactResult(exact, source, review, 0, sbomId);
  assert.ok(read);
  assert.equal(readRuntimeArtifactResult(exact, source, review), null);
  assert.equal(readRuntimeArtifactResult(result, source, review, 0, sbomId), null);
  assert.equal(readRuntimeArtifactResult({ ...exact, sboms: [{ ...exact.sboms[0], sbomId: id(90) }] }, source, review, 0, sbomId), null);
  assert.equal(readRuntimeArtifactResult({ ...exact, nextOffset: 25 }, source, review, 0, sbomId), null);
  assert.ok(readRuntimeArtifactResult({ ...exact, sboms: [] }, source, review, 0, sbomId));
  const scene = buildRuntimeArtifactScene(read);
  const url = scene.nodes.find(node => node.kind === 'runtime_image')?.detailHref;
  assert.equal(inventorySelection(url!.split('?')[1]!).sbomId, sbomId);
  assert.equal(runtimeArtifactContext(new URLSearchParams({ sbomId })).invalid, true);
  assert.equal(runtimeArtifactContext(new URLSearchParams(`artifactDigest=${review.artifactDigest}&sbomId=${sbomId}&sbomId=${sbomId}`)).invalid, true);
});

test('portable exact SBOM proofs keep the reading, bytes and observation scope', async () => {
  const { artifact, bytes, review } = await context();
  const sbomId = id(95);
  const scoped = scopedRuntimeArtifactRequest(review, source, sbomId);
  const unscoped = preparedRuntimeArtifactRequest(review, sbomId);
  const parsed = JSON.parse(new TextDecoder().decode(scoped));
  assert.equal(parsed.schemaVersion, 'runtime-artifact-observation-proof-v2');
  assert.equal(parsed.request.schemaVersion, 'runtime-artifact-link-query-v3');
  assert.deepEqual(Object.keys(parsed.request), Object.keys(parsed.request).sort());
  assert.deepEqual(readPreparedRuntimeArtifactRequest(scoped, config, id(4), artifact, source), {
    artifactDigest: artifact, componentId: id(4), sbomId, manifests: [bytes],
  });
  assert.equal(readPreparedRuntimeArtifactRequest(unscoped, config, null)?.sbomId, sbomId);
  assert.equal(readPreparedRuntimeArtifactRequest(scoped, config, id(4), artifact, source, id(96)), null);
  assert.equal(readPreparedRuntimeArtifactRequest(scoped, config, id(4), artifact, { ...source, snapshotId: id(98) }), null);
  for (const invalid of [
    { ...parsed, schemaVersion: 'runtime-artifact-observation-proof-v1' },
    { ...parsed, request: { ...parsed.request, offset: 25 } },
    { ...parsed, request: { ...parsed.request, sbomId: null } },
  ]) assert.equal(readPreparedRuntimeArtifactRequest(new TextEncoder().encode(JSON.stringify(invalid)), config, null, null, source), null);
});

test('graph drilldowns use each manifest digest and the exact returned SBOM evidence identity', async () => {
  const { bytes, artifact: leafDigest, result } = await context();
  const index = new TextEncoder().encode(JSON.stringify({
    schemaVersion: 2, mediaType: 'application/vnd.oci.image.index.v1+json',
    manifests: [{ mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: leafDigest, size: bytes.length }],
  }));
  const rootDigest = await runtimeManifestDigest(index);
  assert.ok(rootDigest);
  const review = await reviewRuntimeArtifactProof([index, bytes], rootDigest, config, id(4));
  assert.ok(review);
  const accepted = readRuntimeArtifactResult({ ...result, artifactDigest: rootDigest, path: review.path }, source, review);
  assert.ok(accepted);
  const scene = buildRuntimeArtifactScene(accepted);
  const cfg = scene.nodes.find(node => node.kind === 'runtime_image');
  assert.ok(cfg);
  const observationLink = runtimeArtifactEntityLinks(cfg).find(link => link.label === 'Completed scans from this observation');
  assert.equal(observationLink?.href, cfg.detailHref + '#runtime-observation-scans');
  const manifests = scene.nodes.filter(node => node.kind === 'artifact');
  assert.deepEqual(manifests.map(node => node.entityRef.id), [rootDigest, leafDigest]);
  for (const node of manifests) {
    const links = runtimeArtifactEntityLinks(node);
    assert.deepEqual(links, runtimeArtifactManifestLinks(node.entityRef.id));
    assert.equal(links[0]?.label, 'Search provenance for this digest');
    const destinations = links.map(link => new URL(link.href, 'https://fixture.invalid'));
    assert.deepEqual(destinations.map(url => url.pathname), ['/provenance', '/sboms', '/releases', '/passports']);
    for (const href of destinations) {
      assert.deepEqual([...href.searchParams.keys()], ['artifactDigest']);
      assert.deepEqual(readArtifactDigestSearch(href.searchParams), { artifactDigest: node.entityRef.id, invalid: false });
    }
  }
  assert.deepEqual(runtimeArtifactManifestLinks(rootDigest + '\n'), []);
  assert.equal(artifactProvenancePage(rootDigest + '\n'), null);
  assert.equal(artifactSbomCataloguePage(rootDigest + '\n'), null);
  const declaration = scene.nodes.find(node => node.kind === 'sbom');
  assert.ok(declaration);
  const links = runtimeArtifactEntityLinks(declaration);
  assert.deepEqual(links.map(link => link.href), [
    sbomArtifactDetailUrl(id(5), rootDigest, id(6)), `/evidence/${id(6)}`, `/nexus/blast?component=${id(4)}&sbom=${id(5)}`,
  ]);
  const unfiltered = buildRuntimeArtifactScene({ ...accepted, componentId: null }).nodes.find(node => node.kind === 'sbom');
  assert.ok(unfiltered);
  assert.equal(runtimeArtifactEntityLinks(unfiltered).some(link => link.label === 'Declared component paths'), false);
  assert.equal(runtimeArtifactEntityLinks({ ...declaration, metrics: { ...declaration.metrics, componentId: id(4) + '\n' } }).length, 2);
  assert.equal(runtimeArtifactEntityLinks({ ...declaration, metrics: { evidenceId: '../admin' } }).length, 1);
  assert.equal(scene.edges.filter(edge => edge.kind === 'content_ref').length, 2);
  assert.ok(scene.nodes.every(node => node.riskBand === null));
});
