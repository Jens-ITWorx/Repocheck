import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildNexusScene, nexusDetailPath, nexusPagePath, nexusProjectPagePath, readNexusFocus, singleProjectPage } from '../lib/nexus-data.ts';
import type { OrganisationDTO, ProjectDTO } from '../lib/types.ts';

const organisation: OrganisationDTO = { id: '00000000-0000-4000-8000-000000000001', name: 'Owned estate', slug: 'owned', mode: 'real' };
const project: ProjectDTO = { projectId: '00000000-0000-4000-8000-000000000002', organisationId: organisation.id, name: 'Project', slug: 'project', createdAt: '2026-10-09T00:00:00Z' };
const pages = { projects: { items: [], nextCursor: 'more' }, repositories: { items: [], nextCursor: null }, findings: { items: [], nextCursor: null } };
const focus = { type: 'project' as const, id: project.projectId };

test('universe selection never fetches or accepts a scan reference from workflow scenes', () => {
  assert.deepEqual(readNexusFocus(`focus=scan:${project.projectId}`), { requested: null, invalid: true });
  assert.equal(nexusDetailPath({type:'scan',id:project.projectId},organisation.id),null);
});

test('deep links resolve typed entities outside the current cursor page without guessing', () => {
  const scene = buildNexusScene(organisation, pages, focus, project, '2026-10-09T00:00:00Z');
  assert.equal(scene.nodes.find((node) => node.entityRef.type === 'project')?.entityRef.id, project.projectId);
  assert.equal(scene.summary.partial, true);
  assert.equal(nexusDetailPath(focus, organisation.id), `/api/v1/projects/${project.projectId}`);
  assert.equal(nexusDetailPath({ type: 'organisation', id: organisation.id }, organisation.id), null);
});

test('foreign tenant and mismatched entity responses fail closed', () => {
  assert.throws(() => buildNexusScene(organisation, pages, focus, { ...project, organisationId: '00000000-0000-4000-8000-000000000099' }, 'now'));
  assert.throws(() => buildNexusScene(organisation, pages, focus, { ...project, projectId: '00000000-0000-4000-8000-000000000099' }, 'now'));
});

test('fresh detail replaces the same projected identity without duplicating or conflicting', () => {
  const loaded = { ...pages, projects: { items: [project], nextCursor: null } };
  const scene = buildNexusScene(organisation, loaded, focus, { ...project, name: 'Updated project' }, 'now');
  assert.equal(scene.nodes.filter((node) => node.kind === 'project').length, 1);
  assert.equal(scene.nodes.find((node) => node.kind === 'project')?.label, 'Updated project');
});

test('ambiguous, malformed and unsupported focus links never select a default entity', () => {
  for (const value of ['focus=project:nope', 'focus=runtime:00000000-0000-4000-8000-000000000002', `focus=project:${project.projectId}&focus=project:${project.projectId}`]) {
    assert.deepEqual(readNexusFocus(value), { requested: null, invalid: true });
  }
  assert.deepEqual(readNexusFocus(''), { requested: null, invalid: false });
  assert.equal(nexusDetailPath({ type: 'project', id: '../organisations' }, organisation.id), null);
});

test('opaque pagination cursors cannot add arbitrary API query parameters', () => {
  const query = new URL(nexusPagePath('findings', 'cursor&organisationId=foreign'), 'https://example.invalid').searchParams;
  assert.equal(query.get('limit'), '250');
  assert.equal(query.get('cursor'), 'cursor&organisationId=foreign');
  assert.equal(query.has('organisationId'), false);
});

test('a project preview requests only that project and rejects non-canonical identifiers', () => {
  const query = new URL(nexusProjectPagePath('findings', project.projectId)!, 'https://example.invalid');
  assert.equal(query.pathname, '/api/v1/findings');
  assert.equal(query.searchParams.get('projectId'), project.projectId);
  assert.equal(query.searchParams.get('limit'), '250');
  assert.equal(nexusProjectPagePath('repositories', '../organisations'), null);
  assert.equal(nexusProjectPagePath('repositories', `${project.projectId}&organisationId=foreign`), null);
});

test('a single loaded project builds a complete scoped scene and stays tenant-checked', () => {
  const scoped = { projects: singleProjectPage(project), repositories: { items: [], nextCursor: null }, findings: { items: [], nextCursor: null } };
  const scene = buildNexusScene(organisation, scoped, null, null, 'now');
  assert.deepEqual(scene.nodes.filter((node) => node.kind === 'project').map((node) => node.entityRef.id), [project.projectId]);
  assert.equal(scene.summary.partial, false);
  const foreign = { ...scoped, projects: singleProjectPage({ ...project, organisationId: '00000000-0000-4000-8000-000000000099' }) };
  assert.throws(() => buildNexusScene(organisation, foreign, null, null, 'now'));
});
