import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createSecurityUniverse } from '../../../packages/nexus/src/scene.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';
import { foldedProjectIds, projectNameGroups } from '../lib/nexus-portfolio.ts';

const id = (value: number) => `00000000-0000-4000-8000-${value.toString().padStart(12, '0')}`;
const organisation = { id: id(1), name: 'Estate' };
const generatedAt = '2026-12-07T00:00:00Z';

function portfolio(names: string[]) {
  const projects = names.map((name, index) => ({ projectId: id(index + 2), organisationId: organisation.id, name }));
  const items = projects.map((project, index) => ({
    ...project, repositoryId: id(index + 1000), displayUri: `https://forge.example/owner/${project.name}`,
    createdAt: generatedAt,
  }));
  const scene = createSecurityUniverse({
    organisation, generatedAt, projects, repositories: items, findings: [],
    coverage: { projectsHasMore: false, repositoriesHasMore: false, findingsHasMore: false },
  });
  return { scene, items, projects };
}

test('a 100-project estate spreads across the disc with separated, deterministic project centres', () => {
  const { scene } = portfolio(Array.from({ length: 100 }, (_, index) => `Project-${index}`));
  const result = layoutSecurityUniverse(scene);
  assert.deepEqual(result, layoutSecurityUniverse({ ...scene, nodes: [...scene.nodes].reverse(), clusters: [...scene.clusters].reverse() }));
  const centres = scene.nodes.filter((node) => node.kind === 'project').map((node) => result.positions[node.id]!);
  const reach = Math.max(...centres.map(([x, , z]) => Math.hypot(x, z)));
  assert.ok(reach >= 70 && reach < 100);
  for (const [index, [x, , z]] of centres.entries()) {
    for (const [otherX, , otherZ] of centres.slice(index + 1)) assert.ok(Math.hypot(x - otherX, z - otherZ) >= 10);
  }
});

test('same-namespace name groups fold in the overview and expand for a selected member', () => {
  const { scene, items, projects } = portfolio(['Atlas', 'Atlas-Public', 'Atlas-Component', 'Atlas-Ops', 'AtlasExtra']);
  items[3] = { ...items[3]!, displayUri: 'https://forge.example/another-owner/Atlas-Ops' };
  const groups = projectNameGroups(scene.nodes, { items, nextCursor: null });
  const primary = projects[0]!.projectId;
  const variant = projects[1]!.projectId;
  const component = projects[2]!.projectId;
  assert.deepEqual(groups.get(primary)?.variants.map((node) => node.entityRef.id), [component, variant]);
  assert.equal(groups.size, 3);
  assert.deepEqual(foldedProjectIds(groups, scene.nodes, null), new Set([component, variant]));
  const repository = scene.nodes.find((node) => node.kind === 'repository' && node.metrics.projectId === variant)!;
  assert.equal(foldedProjectIds(groups, scene.nodes, repository).size, 0);
  assert.equal(projectNameGroups(scene.nodes, { items, nextCursor: 'another-page' }).size, 0);
  assert.equal(projectNameGroups(scene.nodes, { items: [...items, { ...items[0]!, repositoryId: id(9999) }], nextCursor: null }).size, 0);
});

test('a variant with a loaded finding stays visible', () => {
  const { scene, items, projects } = portfolio(['Atlas', 'Atlas-Public']);
  const groups = projectNameGroups(scene.nodes, { items, nextCursor: null });
  const variant = projects[1]!.projectId;
  const finding = { ...scene.nodes[0]!, kind: 'finding' as const, metrics: { projectId: variant } };
  assert.equal(foldedProjectIds(groups, [...scene.nodes, finding], null).size, 0);
});
