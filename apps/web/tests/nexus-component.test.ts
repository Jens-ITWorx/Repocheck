import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildComponentBlastScene, componentArtifactLinks, componentBlastUrl, componentImpactUrl, readComponentBlastImpact, readComponentBlastPaths, readComponentBlastSelection, readComponentImpactSelection } from '../lib/nexus-component.ts';
import { runtimeArtifactContext } from '../lib/runtime-artifact-links.ts';
import { impactPath } from '../lib/software-graph.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';
import { parseNexusFocus } from '../../../packages/nexus/src/selection.ts';

const COMPONENT = 'a1234567-b123-4123-8123-a123456789ab';
const SBOM = 'b1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'c1234567-b123-4123-8123-a123456789ab';
const LABELS = { evidence: 'declared_in_sbom', reachability: 'not_assessed' };
const component = { componentId: COMPONENT, purl: null, ecosystem: 'npm', group: null, name: 'example', version: '1' };
const occurrence = { sbomId: SBOM, subjectKind: 'artifact', subjectIdentity: `sha256:${'a'.repeat(64)}`, repositoryId: null, repositoryName: null, projectId: null, projectName: null, bomRef: 'component/example', isRoot: false, direct: null, registeredAt: '2026-11-07T12:00:00+00:00', builds: null, deployments: null };
function impact() { return { ...LABELS, component, subjects: [occurrence], projects: [], projectFilter: null, unscopedSubjects: 1, truncated: false }; }

test('component selectors are bounded, canonical and round trip through the local route', () => {
  const selected = readComponentBlastSelection(`component=${COMPONENT}&project=${PROJECT}&sbom=${SBOM}`);
  assert.equal(selected.invalid, false);
  assert.equal(componentBlastUrl(selected), `/nexus/blast?component=${COMPONENT}&project=${PROJECT}&sbom=${SBOM}`);
  assert.deepEqual(readComponentBlastSelection(''), { componentId: null, projectId: null, sbomId: null, invalid: false });
  assert.equal(readComponentBlastSelection(`component=${COMPONENT}&sbom=${SBOM}%0A`).invalid, true);
  for (const search of [`component=${COMPONENT}&component=${COMPONENT}`, `component=../x`, `project=${PROJECT}`, `component=${COMPONENT}&other=x`, `component=${COMPONENT.toUpperCase()}`, `component=${COMPONENT}&sbom=`, 'x'.repeat(1025)]) assert.equal(readComponentBlastSelection(search).invalid, true, search);
});

test('artifact actions bind the exact loaded component and artifact without guessing from repository revisions', () => {
  const scope = { componentId: COMPONENT, projectId: null, sbomId: null };
  const data = readComponentBlastImpact(impact(), scope)!;
  const sbom = buildComponentBlastScene(data, PROJECT, '2026-11-07T12:00:00Z').nodes.find(node => node.kind === 'sbom')!;
  const links = componentArtifactLinks(data.component.componentId, sbom.metrics.subjectKind, sbom.metrics.subjectIdentity, sbom.entityRef.id);
  assert.ok(links);
  const target = new URL(links.runtime, 'https://fixture.invalid');
  assert.equal(target.pathname, '/runtime');
  assert.deepEqual(runtimeArtifactContext(target.searchParams), { componentId: COMPONENT, artifactDigest: occurrence.subjectIdentity, sbomId: sbom.entityRef.id, invalid: false });
  assert.equal(links.provenance, `/provenance?${new URLSearchParams({ artifactDigest: occurrence.subjectIdentity })}`);
  assert.equal(componentArtifactLinks(COMPONENT, 'repository_revision', occurrence.subjectIdentity), null);
  assert.equal(componentArtifactLinks(COMPONENT, 'artifact', 'fixture:latest'), null);
  assert.equal(componentArtifactLinks(COMPONENT, 'artifact', occurrence.subjectIdentity + '\n'), null);
  assert.equal(componentArtifactLinks(COMPONENT + '\n', 'artifact', occurrence.subjectIdentity), null);
});

test('SBOM component links preserve exact impact scope on the way to Blast Radius', () => {
  const href = componentImpactUrl(COMPONENT, PROJECT, SBOM);
  assert.equal(href, `/components/${COMPONENT}?project=${PROJECT}&sbom=${SBOM}`);
  const scope = readComponentImpactSelection(COMPONENT, Object.fromEntries(new URL(href, 'https://fixture.invalid').searchParams));
  assert.deepEqual(scope, { componentId: COMPONENT, projectId: PROJECT, sbomId: SBOM, invalid: false });
  assert.equal(componentBlastUrl(scope), `/nexus/blast?component=${COMPONENT}&project=${PROJECT}&sbom=${SBOM}`);
  assert.equal(componentImpactUrl(COMPONENT, PROJECT, null), `/components/${COMPONENT}?project=${PROJECT}`);
  assert.equal(componentImpactUrl(COMPONENT, null, SBOM), `/components/${COMPONENT}?sbom=${SBOM}`);
  assert.equal(readComponentImpactSelection(COMPONENT, { sbom: [SBOM, SBOM] }).invalid, true);
  assert.equal(readComponentImpactSelection(COMPONENT, { project: '' }).invalid, true);
  assert.equal(readComponentImpactSelection(COMPONENT, { sbom: SBOM + '\n' }).invalid, true);
  assert.equal(readComponentImpactSelection('invalid', {}).invalid, true);
});

test('impact keeps complete returned occurrences and explicitly scoped local SBOM filtering', () => {
  const result = readComponentBlastImpact(impact(), { componentId: COMPONENT, projectId: null, sbomId: SBOM });
  assert.equal(result?.occurrences.length, 1);
  assert.equal(result?.visibleOccurrences.length, 1);
  assert.equal(readComponentBlastImpact(impact(), { componentId: COMPONENT, projectId: null, sbomId: PROJECT })?.visibleOccurrences.length, 0);
  assert.equal(readComponentBlastImpact({ ...impact(), truncated: true }, { componentId: COMPONENT, projectId: null, sbomId: SBOM })?.truncated, true);
});

test('live exact SBOM scope needs a matching server echo and only admits that SBOM', () => {
  const scope = { componentId: COMPONENT, projectId: null, sbomId: SBOM };
  assert.equal(impactPath(COMPONENT, PROJECT, SBOM), `/api/v1/components/${COMPONENT}/impact?projectId=${PROJECT}&sbomId=${SBOM}`);
  assert.equal(readComponentBlastImpact(impact(), scope, true), null);
  assert.equal(readComponentBlastImpact({ ...impact(), sbomFilter: PROJECT }, scope, true), null);
  const selected = { ...impact(), sbomFilter: SBOM };
  assert.deepEqual(readComponentBlastImpact(selected, scope, true)?.visibleOccurrences.map(row => row.sbomId), [SBOM]);
  assert.ok(readComponentBlastImpact({ ...selected, subjects: [], unscopedSubjects: 0 }, scope, true));
  assert.equal(readComponentBlastImpact({ ...selected, subjects: [{ ...occurrence, sbomId: PROJECT }] }, scope, true), null);
});

test('foreign scope, duplicate occurrences, invalid aggregates and unknown joins fail closed', () => {
  for (const raw of [
    { ...impact(), projectFilter: PROJECT },
    { ...impact(), unscopedSubjects: 0 },
    { ...impact(), subjects: [occurrence, occurrence], unscopedSubjects: 2 },
    { ...impact(), subjects: [{ ...occurrence, deployments: [] }] },
    { ...impact(), subjects: [{ ...occurrence, registeredAt: 'invalid' }] },
    { ...impact(), subjects: Array.from({ length: 501 }, () => occurrence) },
  ]) assert.equal(readComponentBlastImpact(raw, { componentId: COMPONENT, projectId: null, sbomId: null }), null);
  assert.equal(readComponentBlastImpact(impact(), { componentId: SBOM, projectId: null, sbomId: null }), null);
});

test('project response must bind every occurrence and its exact returned aggregation', () => {
  const row = { ...occurrence, subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'a'.repeat(40)}`, repositoryId: COMPONENT, repositoryName: 'org/repo', projectId: PROJECT, projectName: 'Project' };
  const raw = { ...impact(), projectFilter: PROJECT, subjects: [row], projects: [{ projectId: PROJECT, projectName: 'Project', subjects: 1 }], unscopedSubjects: 0 };
  const selected = { componentId: COMPONENT, projectId: PROJECT, sbomId: null };
  assert.equal(readComponentBlastImpact(raw, selected)?.occurrences[0].repositoryId, COMPONENT);
  assert.equal(readComponentBlastImpact({ ...raw, projects: [{ ...raw.projects[0], subjects: 2 }] }, selected), null);
  assert.equal(readComponentBlastImpact({ ...raw, subjects: [occurrence] }, selected), null);
});

test('declared dependency paths bind exact occurrence and retain all truncation reasons', () => {
  const step = { bomRef: occurrence.bomRef, name: 'example', version: '1' };
  const raw = { ...LABELS, sbomId: SBOM, target: step, startsFrom: 'root', paths: [[step]], truncated: false, truncationReason: null, maxDepth: 16 };
  assert.equal(readComponentBlastPaths(raw, occurrence)?.paths.length, 1);
  for (const reason of ['limit', 'depth', 'budget']) assert.equal(readComponentBlastPaths({ ...raw, truncated: true, truncationReason: reason }, occurrence)?.truncationReason, reason);
  for (const bad of [{ ...raw, sbomId: PROJECT }, { ...raw, maxDepth: 32 }, { ...raw, paths: Array.from({ length: 11 }, () => [step]) }, { ...raw, paths: [[step], [step]] }, { ...raw, reachability: 'reachable' }]) assert.equal(readComponentBlastPaths(bad, occurrence), null);
});

test('component scene deduplicates SBOM occurrences without inventing subjects or risk', () => {
  const raw = { ...impact(), subjects: [occurrence, { ...occurrence, bomRef: 'second-instance' }], unscopedSubjects: 2, truncated: true };
  const checked = readComponentBlastImpact(raw, { componentId: COMPONENT, projectId: null, sbomId: null })!;
  const scene = buildComponentBlastScene(checked, PROJECT, '2026-11-07T12:00:00Z');
  assert.equal(scene.nodes.length, 2);
  assert.equal(scene.edges.length, 1);
  assert.equal(scene.summary.partial, true);
  assert.equal(scene.nodes.find(node => node.kind === 'sbom')?.metrics.shownOccurrenceCount, 2);
  assert.equal(scene.edges[0].source, `node:sbom:${SBOM}`);
  assert.equal(scene.edges[0].target, `node:component:${COMPONENT}`);
  assert.ok(scene.nodes.every(node => node.riskBand === null && node.metrics.reachability === 'not_assessed'));
  assert.deepEqual(scene.nodes.map(node => node.detailHref).sort(), [`/components/${COMPONENT}`, `/sboms/${SBOM}`].sort());
  assert.ok(scene.nodes.every(node => ['component', 'sbom'].includes(node.kind)));
  assert.equal(parseNexusFocus(`component:${COMPONENT}`).invalid, false);
  assert.equal(parseNexusFocus(`sbom:${SBOM}`).invalid, false);
  const layout = layoutSecurityUniverse(scene);
  assert.equal(Object.keys(layout.positions).length, 2);
  assert.ok(Object.values(layout.positions).flat().every(Number.isFinite));
});

test('project scene clusters satisfy the canonical layout contract and use visible scope only', () => {
  const row = { ...occurrence, projectId: PROJECT, projectName: 'A real project', repositoryId: COMPONENT, repositoryName: 'owner/repo', subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'a'.repeat(40)}` };
  const raw = { ...impact(), subjects: [row, { ...occurrence, sbomId: COMPONENT }], projects: [{ projectId: PROJECT, projectName: 'A real project', subjects: 1 }] };
  const filtered = readComponentBlastImpact(raw, { componentId: COMPONENT, projectId: null, sbomId: SBOM })!;
  const scene = buildComponentBlastScene(filtered, PROJECT, '2026-11-07T12:00:00Z');
  assert.deepEqual(scene.nodes.map(node => node.kind).sort(), ['component', 'project', 'sbom']);
  assert.equal(scene.edges.length, 2);
  assert.deepEqual(scene.clusters.find(cluster => cluster.kind === 'project'), { id: `cluster:project:${PROJECT}`, kind: 'project', label: 'A real project', entityRef: { type: 'project', id: PROJECT } });
  assert.equal(scene.nodes.find(node => node.kind === 'component')?.metrics.returnedOccurrenceCount, 2);
  assert.equal(scene.nodes.find(node => node.kind === 'component')?.metrics.shownOccurrenceCount, 1);
  assert.doesNotThrow(() => layoutSecurityUniverse(scene));
  assert.throws(() => buildComponentBlastScene(filtered, '../foreign', '2026-11-07T12:00:00Z'));
  assert.throws(() => buildComponentBlastScene(filtered, PROJECT, 'invalid'));
  const empty = buildComponentBlastScene({ ...filtered, visibleOccurrences: [] }, PROJECT, '2026-11-07T12:00:00Z');
  assert.equal(empty.nodes.length, 1);
  assert.equal(empty.edges.length, 0);
});

test('one SBOM cannot fabricate different subject or project facts across occurrences', () => {
  const raw = { ...impact(), subjects: [occurrence, { ...occurrence, bomRef: 'second', subjectIdentity: `sha256:${'b'.repeat(64)}` }], unscopedSubjects: 2 };
  assert.equal(readComponentBlastImpact(raw, { componentId: COMPONENT, projectId: null, sbomId: null }), null);
});
