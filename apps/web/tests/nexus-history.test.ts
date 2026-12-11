import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { NEXUS_CAPTURE_MAX_BYTES, captureRequestBuilder, describeNexusCaptureScope, nexusCaptureListPath, nexusCaptureScopeUrl, nexusCapturedEntityUrl, nexusHistoryUrl, nexusPickerInstant, readNexusCapture, readNexusCaptureAt, readNexusCaptureDiff, readNexusCaptureList, readNexusHistorySelection, verifyNexusCapture, verifyNexusCaptureExport, type NexusCapture, type NexusCaptureDiff, type NexusCaptureSelector } from '../lib/nexus-history.ts';

const hash = (bytes: Uint8Array) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
test('capture export checks exact retained bytes rather than equivalent JSON', async () => {
  const retained = new TextEncoder().encode('{"frozen":true}');
  assert.equal(await verifyNexusCaptureExport(retained, hash(retained)), true);
  assert.equal(await verifyNexusCaptureExport(new TextEncoder().encode('{ "frozen": true }'), hash(retained)), false);
  assert.equal(await verifyNexusCaptureExport(retained, 'sha256:bad'), false);
});
test('capture export rejects nonUTF8 and oversized payloads before download', async () => {
  const invalid = new Uint8Array([0xff, 0xfe]);
  assert.equal(await verifyNexusCaptureExport(invalid, hash(invalid)), false);
  assert.equal(await verifyNexusCaptureExport(new Uint8Array(NEXUS_CAPTURE_MAX_BYTES + 1), hash(invalid)), false);
});

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const at = '2026-11-07T12:00:00.000001Z', until = '2027-11-07T12:00:00.000001Z';
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, value]) => `${JSON.stringify(key)}:${canonical(value)}`).join(',')}}` : JSON.stringify(v);
const objectHash = (v: unknown) => hash(new TextEncoder().encode(canonical(v)));
function fixture(n = 1): NexusCapture {
  const selector = { kind: 'remediation' as const, findingId: id(2) }, scopeDigest = objectHash({ organisationId: id(100), sceneType: 'remediation_flow', selector });
  const manifest: NexusCapture['manifest'] = { schemaVersion: 'nexus-capture-manifest-v1', captureId: id(n), organisationId: id(100), sceneType: 'remediation_flow', projectionVersion: 'nexus-capture-projection-v1', selector, scopeDigest, captureStartedAt: '2026-11-07T12:00:00.000000Z', capturedAt: at, capturedBy: { actorType: 'user', actorId: id(101) }, factsSchemaVersion: 'nexus-remediation-facts-v1', facts: { schemaVersion: 'nexus-remediation-facts-v1', findingId: id(2), supported: true, findingState: 'active', items: [], truncated: false }, sourceReferences: [], coverage: { complete: true, partialReasons: [], loadedNodeCount: 1, loadedEdgeCount: 0 }, projection: { entities: [{ ref: { type: 'finding', id: id(2) }, label: 'Finding', state: 'active', riskBand: null, risk: null }], relations: [] }, semantics: { mode: 'captured_projection', asOfReconstruction: false, sourceRawEvidenceAvailability: 'not_checked', riskRecalculated: false } };
  return { schemaVersion: 'nexus-capture-v1', captureId: id(n), organisationId: id(100), sceneType: 'remediation_flow', selector, scopeDigest, captureStartedAt: manifest.captureStartedAt, capturedAt: at, capturedBy: manifest.capturedBy, manifestDigest: objectHash(manifest), payloadAvailableUntil: until, historyAvailableUntil: until, manifest };
}
function summary(capture: NexusCapture, available = true) { const { schemaVersion: _schema, capturedBy: _actor, manifest, ...outer } = capture; return { ...outer, available, partial: !manifest.coverage.complete, loadedNodeCount: manifest.coverage.loadedNodeCount, loadedEdgeCount: manifest.coverage.loadedEdgeCount }; }

test('catalogue scope links select exact retained scope without carrying time, paging or baseline state', () => {
  const capture = summary(fixture());
  for (const open of [false, true]) {
    const link = nexusCaptureScopeUrl(capture, open);
    assert.equal(link.split('?')[0], '/nexus/time');
    assert.deepEqual(readNexusHistorySelection(link.split('?')[1]), {
      invalid: false, captureId: open ? capture.captureId : null, baselineId: null,
      sceneType: capture.sceneType, scopeDigest: capture.scopeDigest,
      cursor: null, at: null, focus: null,
    });
  }
});

test('scope descriptions expose the actual selector identities for all capture modes', () => {
  const cases: [NexusCaptureSelector, string[]][] = [
    [{ kind: 'universe', projectId: null }, ['Organisation', 'all projects']],
    [{ kind: 'universe', projectId: id(3) }, [id(3)]],
    [{ kind: 'runtime', collectorIds: [id(3), id(4)] }, [id(3), id(4)]],
    [{ kind: 'runtime_blast', collectorIds: [id(3)], findingId: id(2) }, [id(3), id(2)]],
    [{ kind: 'component_blast', componentId: id(4), projectId: id(3), sbomId: id(5), bomRef: 'pkg:declared' }, [id(4), id(3), id(5), 'pkg:declared']],
    [{ kind: 'component_blast', componentId: id(4), projectId: null, sbomId: null, bomRef: null }, [id(4), 'all projects', 'all returned SBOM declarations']],
    [{ kind: 'remediation', findingId: id(2) }, [id(2)]],
    [{ kind: 'learning', lessonId: id(5) }, [id(5)]],
  ];
  for (const [selector, identities] of cases) {
    const description = describeNexusCaptureScope(selector);
    for (const identity of identities) assert.ok(description.includes(identity), description);
    assert.ok(!description.includes('sha256:'));
  }
});

test('capture requests accept all five scenes and both Blast modes with server selectors only', () => {
  for (const [scene, selector] of [
    ['security_universe', { kind: 'universe' }], ['runtime_constellation', { kind: 'runtime', collectorIds: [id(4), id(3)] }], ['blast_radius', { kind: 'runtime_blast', collectorIds: [id(3)], findingId: id(2) }], ['blast_radius', { kind: 'component_blast', componentId: id(4) }], ['remediation_flow', { kind: 'remediation', findingId: id(2) }], ['learning_convergence', { kind: 'learning', lessonId: id(5) }],
  ]) assert.ok(captureRequestBuilder(scene, selector, id(8)));
  assert.deepEqual(captureRequestBuilder('runtime_constellation', { kind: 'runtime', collectorIds: [id(4), id(3)] }, id(8))?.selector, { kind: 'runtime', collectorIds: [id(3), id(4)] });
  for (const selector of [{ kind: 'runtime', collectorIds: [id(3), id(3)] }, { kind: 'runtime', collectorIds: [id(3)], snapshots: [] }, { kind: 'runtime', collectorIds: [id(3)], scene: {} }, { kind: 'runtime', collectorIds: Array.from({ length: 6 }, (_, n) => id(n + 1)) }]) assert.equal(captureRequestBuilder('runtime_constellation', selector, id(8)), null);
  assert.equal(captureRequestBuilder('security_universe', { kind: 'learning', lessonId: id(5) }, id(8)), null);
  assert.equal(captureRequestBuilder('blast_radius', { kind: 'component_blast', componentId: id(4), bomRef: 'x' }, id(8)), null);
});

test('capture reads bind exact manifest identity, registrar, tenant, source scope and microsecond interval', async () => {
  const raw = fixture(), capture = readNexusCapture(raw, id(100), id(1));
  assert.ok(capture); assert.equal(await verifyNexusCapture(capture), true);
  assert.equal(await verifyNexusCaptureExport(new TextEncoder().encode(canonical(raw.manifest)), raw.manifestDigest), true);
  assert.equal(await verifyNexusCaptureExport(new TextEncoder().encode(canonical(raw)), raw.manifestDigest), false);
  for (const mutate of [
    (c: NexusCapture) => { c.manifest.capturedBy = { actorType: 'user', actorId: id(9) }; },
    (c: NexusCapture) => { c.manifest.facts.findingId = id(9); },
    (c: NexusCapture) => { c.manifest.projection.entities.push(structuredClone(c.manifest.projection.entities[0])); c.manifest.coverage.loadedNodeCount++; },
    (c: NexusCapture) => { c.manifest.projection.relations.push({ source: { type: 'finding', id: id(2) }, target: { type: 'finding', id: id(9) }, kind: 'depends_on' }); c.manifest.coverage.loadedEdgeCount++; },
    (c: NexusCapture) => { c.captureStartedAt = '2026-11-07T12:00:00.000002Z'; c.manifest.captureStartedAt = c.captureStartedAt; },
    (c: NexusCapture) => { c.manifest.semantics.riskRecalculated = true as never; },
    (c: NexusCapture) => { c.manifest.factsSchemaVersion = 'future-schema'; },
  ]) { const changed = structuredClone(raw); mutate(changed); assert.equal(readNexusCapture(changed, id(100), id(1)), null); }
  assert.equal(readNexusCapture(raw, id(999), id(1)), null);
  assert.equal(readNexusCapture(raw, id(100), id(999)), null);
  const wrongDigest = readNexusCapture({ ...raw, manifestDigest: `sha256:${'0'.repeat(64)}` }, id(100))!;
  assert.equal(await verifyNexusCapture(wrongDigest), false);
  const wrongScope = structuredClone(raw); wrongScope.scopeDigest = `sha256:${'0'.repeat(64)}`; wrongScope.manifest.scopeDigest = wrongScope.scopeDigest; wrongScope.manifestDigest = objectHash(wrongScope.manifest);
  assert.equal(await verifyNexusCapture(readNexusCapture(wrongScope, id(100))!), false);
});

test('history navigation keeps typed focus and strict bounded opaque cursors without extra selectors', () => {
  const selected = readNexusHistorySelection(`captureId=${id(1)}&baselineId=${id(8)}&focus=finding:${id(2)}&cursor=a%2Bb%2Fc`);
  assert.equal(selected.invalid, false);
  assert.equal(readNexusHistorySelection(nexusHistoryUrl(selected).split('?')[1]).focus, `finding:${id(2)}`);
  assert.equal(nexusCaptureListPath(selected), '/api/v1/nexus/captures?limit=25&cursor=a%2Bb%2Fc');
  for (const value of [`baselineId=${id(1)}`, `captureId=${id(1)}&captureId=${id(1)}`, `captureId=${id(1)}&baselineId=${id(1)}`, 'sceneType=future', 'at=2026-11-07T12:00:00.000000Z', 'focus=finding:bad', 'cursor=' + 'x'.repeat(4097), 'url=https://external.invalid']) assert.equal(readNexusHistorySelection(value).invalid, true);
});

test('native time picker normalizes UTC independent of browser timezone and rejects rollover', () => {
  assert.equal(nexusPickerInstant('2026-11-07T12:30'), '2026-11-07T12:30:00.000000Z');
  assert.equal(nexusPickerInstant('2026-11-07T12:30:01.123'), '2026-11-07T12:30:01.123000Z');
  for (const value of ['2026-02-30T12:00', '2026-11-07T25:00', '2026-11-07T12:00Z', '0000-01-01T00:00']) assert.equal(nexusPickerInstant(value), null);
});

test('list and time selection never substitute current or future captures for no_capture/expired', () => {
  const c = fixture(), scope = readNexusHistorySelection(`sceneType=remediation_flow&scopeDigest=${c.scopeDigest}&at=${at}`);
  const list = { schemaVersion: 'nexus-capture-list-v1', organisationId: id(100), items: [summary(c)], nextCursor: null };
  assert.equal(readNexusCaptureList(list, id(100), scope)?.items.length, 1);
  assert.equal(readNexusCaptureList({ ...list, organisationId: id(9) }, id(100), scope), null);
  assert.equal(readNexusCaptureList({ ...list, items: [summary(c), summary(c)] }, id(100), scope), null);
  const selection = { schemaVersion: 'nexus-capture-selection-v1', organisationId: id(100), requestedAt: at, availability: 'captured', capture: summary(c), selection: 'nearest_capture_at_or_before', historicalReconstruction: false };
  assert.equal(readNexusCaptureAt(selection, id(100), scope)?.availability, 'captured');
  assert.equal(readNexusCaptureAt({ ...selection, availability: 'no_capture', capture: null }, id(100), scope)?.capture, null);
  assert.equal(readNexusCaptureAt({ ...selection, availability: 'expired', capture: summary(c, false) }, id(100), scope)?.availability, 'expired');
  assert.equal(readNexusCaptureAt({ ...selection, capture: { ...summary(c), capturedAt: '2026-11-07T12:00:00.000002Z' } }, id(100), scope), null);
  assert.equal(readNexusCaptureAt({ ...selection, historicalReconstruction: true }, id(100), scope), null);
});

test('diff validates exact retained states and suppresses absence when either projection is partial', () => {
  const baseline = fixture(), target = fixture(9); target.manifest.projection.entities[0].state = 'resolved'; target.manifestDigest = objectHash(target.manifest);
  const before = baseline.manifest.projection.entities[0], after = target.manifest.projection.entities[0];
  const delta: NexusCaptureDiff = { entitiesAdded: [], entitiesAbsent: [], semanticChanges: [{ ref: before.ref, changedFields: ['state'], before, after }], relationsAdded: [], relationsAbsent: [], riskChanges: [], completeness: { baselineComplete: true, targetComplete: true, absenceComparable: true }, unknownReasons: [] };
  const endpoint = { schemaVersion: 'nexus-capture-diff-v1', organisationId: id(100), scopeDigest: target.scopeDigest, sceneType: target.sceneType, projectionVersion: 'nexus-capture-projection-v1', baseline: { captureId: baseline.captureId, manifestDigest: baseline.manifestDigest, capturedAt: baseline.capturedAt }, target: { captureId: target.captureId, manifestDigest: target.manifestDigest, capturedAt: target.capturedAt }, ...delta };
  const checked = readNexusCaptureDiff(endpoint, baseline, target);
  assert.ok(checked);
  for (const capture of [baseline, target]) {
    const url: URL = new URL(nexusCapturedEntityUrl(capture, checked.semanticChanges[0].ref), 'https://fixture.invalid');
    assert.equal(url.pathname, '/nexus/time');
    assert.deepEqual(readNexusHistorySelection(url.search), {
      captureId: capture.captureId, sceneType: capture.sceneType, scopeDigest: capture.scopeDigest,
      focus: `finding:${before.ref.id}`, baselineId: null, cursor: null, at: null, invalid: false,
    });
  }
  assert.equal(readNexusCaptureDiff({ ...endpoint, semanticChanges: [] }, baseline, target), null);
  const partial = structuredClone(target); partial.manifest.coverage = { complete: false, partialReasons: ['bounded'], loadedNodeCount: 0, loadedEdgeCount: 0 }; partial.manifest.projection.entities = []; partial.manifestDigest = objectHash(partial.manifest);
  const unknown = { ...endpoint, target: { ...endpoint.target, manifestDigest: partial.manifestDigest }, semanticChanges: [], completeness: { baselineComplete: true, targetComplete: false, absenceComparable: false }, unknownReasons: ['partial_projection_absence_unknown'] };
  assert.ok(readNexusCaptureDiff(unknown, baseline, partial));
  assert.equal(readNexusCaptureDiff({ ...unknown, entitiesAbsent: [before] }, baseline, partial), null);
  assert.equal(readNexusCaptureDiff(endpoint, { ...baseline, scopeDigest: `sha256:${'0'.repeat(64)}` }, target), null);
});

test('universe and component captures bind embedded facts to the tenant and requested component', () => {
  const universe = fixture(); universe.sceneType = 'security_universe'; universe.selector = { kind: 'universe', projectId: null }; universe.manifest.sceneType = universe.sceneType; universe.manifest.selector = universe.selector;
  universe.manifest.factsSchemaVersion = 'nexus-universe-facts-v1'; universe.manifest.facts = { schemaVersion: 'nexus-universe-facts-v1', organisation: { id: id(100), name: 'Owned' }, projects: { items: [], nextCursor: null }, repositories: { items: [], nextCursor: null }, findings: { items: [], nextCursor: null }, more: { projects: false, repositories: false, findings: false }, risks: [] };
  universe.scopeDigest = objectHash({ organisationId: universe.organisationId, sceneType: universe.sceneType, selector: universe.selector }); universe.manifest.scopeDigest = universe.scopeDigest; universe.manifestDigest = objectHash(universe.manifest);
  assert.ok(readNexusCapture(universe, id(100)));
  universe.manifest.facts.organisation = { id: id(999), name: 'Foreign' };
  assert.equal(readNexusCapture(universe, id(100)), null);
  const component = fixture(); component.sceneType = 'blast_radius'; component.selector = { kind: 'component_blast', componentId: id(9), projectId: null, sbomId: null, bomRef: null }; component.manifest.sceneType = component.sceneType; component.manifest.selector = component.selector; component.manifest.factsSchemaVersion = 'nexus-component-facts-v1';
  component.manifest.facts = { schemaVersion: 'nexus-component-facts-v1', impact: { evidence: 'declared_in_sbom', reachability: 'not_assessed', component: { componentId: id(9), purl: null, ecosystem: 'npm', group: null, name: 'example', version: '1' }, projectFilter: null, subjects: [], projects: [], unscopedSubjects: 0, truncated: false }, paths: null };
  component.scopeDigest = objectHash({ organisationId: component.organisationId, sceneType: component.sceneType, selector: component.selector }); component.manifest.scopeDigest = component.scopeDigest; component.manifestDigest = objectHash(component.manifest);
  assert.ok(readNexusCapture(component, id(100)));
  component.manifest.facts.paths = {};
  assert.equal(readNexusCapture(component, id(100)), null);
});

test('captured risk values stay frozen and cross-model differences are explicitly incomparable', () => {
  const baseline = fixture(), target = fixture(9), h = `sha256:${'a'.repeat(64)}`;
  const oldRisk = { evaluationId: id(10), modelVersion: 'risk-v1', modelDefinitionDigest: h, inputDigest: h, evaluationDigest: h, score: 20, band: 'moderate' as const, isCurrentAtCapture: true, evaluatedAt: at };
  const newRisk = { ...oldRisk, evaluationId: id(11), modelVersion: 'risk-v2', modelDefinitionDigest: `sha256:${'b'.repeat(64)}`, score: 60, band: 'high' as const };
  baseline.manifest.projection.entities[0].risk = oldRisk; baseline.manifest.projection.entities[0].riskBand = 'moderate'; baseline.manifestDigest = objectHash(baseline.manifest);
  target.manifest.projection.entities[0].risk = newRisk; target.manifest.projection.entities[0].riskBand = 'high'; target.manifestDigest = objectHash(target.manifest);
  assert.ok(readNexusCapture(baseline, id(100)));
  const before = baseline.manifest.projection.entities[0], after = target.manifest.projection.entities[0];
  const raw = { schemaVersion: 'nexus-capture-diff-v1', organisationId: id(100), scopeDigest: target.scopeDigest, sceneType: target.sceneType, projectionVersion: 'nexus-capture-projection-v1', baseline: { captureId: baseline.captureId, manifestDigest: baseline.manifestDigest, capturedAt: at }, target: { captureId: target.captureId, manifestDigest: target.manifestDigest, capturedAt: at }, completeness: { baselineComplete: true, targetComplete: true, absenceComparable: true }, entitiesAdded: [], entitiesAbsent: [], relationsAdded: [], relationsAbsent: [], unknownReasons: [], semanticChanges: [{ ref: before.ref, changedFields: ['riskBand', 'risk'], before, after }], riskChanges: [{ ref: before.ref, before: oldRisk, after: newRisk, comparable: false, reason: 'model_changed' }] };
  assert.equal(readNexusCaptureDiff(raw, baseline, target)?.riskChanges[0].comparable, false);
  assert.equal(readNexusCaptureDiff({ ...raw, riskChanges: [{ ...raw.riskChanges[0], comparable: true, reason: null }] }, baseline, target), null);
  const stale = structuredClone(baseline); stale.manifest.projection.entities[0].risk!.isCurrentAtCapture = false;
  assert.equal(readNexusCapture(stale, id(100)), null);
  stale.manifest.projection.entities[0].riskBand = null;
  assert.ok(readNexusCapture(stale, id(100)));
});
