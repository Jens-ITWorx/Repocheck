import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

import * as api from '../lib/api.ts';
import * as registration from '../lib/inventory-registration.ts';

const ORG = '00000000-0000-4000-8000-000000000001', USER = '00000000-0000-4000-8000-000000000002';
const PROJECT = '00000000-0000-4000-8000-000000000003', REPOSITORY = '00000000-0000-4000-8000-000000000004';
const at = '2026-11-16T00:00:00.123456Z';

test('registration drafts are bounded metadata and reject credentials or extra provenance authority', () => {
  assert.deepEqual(registration.projectRegistration('payments-api', 'Payments API'), { slug: 'payments-api', name: 'Payments API' });
  for (const [slug, name] of [['Upper', 'Name'], ['a'.repeat(81), 'Name'], ['valid', ''], ['valid', ' Name '], ['valid', 'line\nbreak'], ['valid', 'x'.repeat(201)]]) assert.equal(registration.projectRegistration(slug, name), null);
  assert.deepEqual(registration.repositoryRegistration(PROJECT, 'gitea:owner/repo', ''), { projectId: PROJECT, canonicalKey: 'gitea:owner/repo', displayUri: null });
  const normal = registration.repositoryRegistration(PROJECT, 'https://git.invalid/owner/repo', 'https://git.invalid/owner/repo');
  assert.ok(normal && Object.isFrozen(normal));
  assert.deepEqual(Object.keys(normal).sort(), ['canonicalKey', 'displayUri', 'projectId']);
  for (const [project, key, url] of [
    ['wrong', 'repo', ''], [PROJECT, 'https://user:secret@git.invalid/repo', ''],
    [PROJECT, 'https://git.invalid/repo?token=private', ''], [PROJECT, 'repo', 'javascript:alert(1)'],
    [PROJECT, 'repo', 'https://git.invalid/repo?token=private'], [PROJECT, 'repo', 'https://git.invalid/repo#branch'],
  ]) assert.equal(registration.repositoryRegistration(project, key, url), null);
  assert.equal(registration.PROJECT_REGISTRATION_PATH, '/api/v2/projects');
  assert.equal(registration.REPOSITORY_REGISTRATION_PATH, '/api/v2/repositories');
});

test('created record readers bind exact reviewed fields, tenant, project and UTC time', () => {
  const project = registration.projectRegistration('payments', 'Payments')!;
  const projectReply = { projectId: PROJECT, organisationId: ORG, ...project, createdAt: at };
  assert.ok(registration.readRegisteredProject(projectReply, ORG, project));
  for (const change of [{ organisationId: USER }, { slug: 'different' }, { name: 'Changed' }, { projectId: 'bad' }, { createdAt: '2026-02-30T00:00:00Z' }, { createdAt: '2026-11-16T00:00:00' }, { verified: true }]) assert.equal(registration.readRegisteredProject({ ...projectReply, ...change }, ORG, project), null);
  const repository = registration.repositoryRegistration(PROJECT, 'gitea:owner/repo', '')!;
  const repoReply = { repositoryId: REPOSITORY, organisationId: ORG, ...repository, createdAt: '2026-11-16T00:00:00Z' };
  assert.ok(registration.readRegisteredRepository(repoReply, ORG, repository));
  for (const change of [{ projectId: USER }, { organisationId: USER }, { canonicalKey: 'other' }, { displayUri: 'https://git.invalid' }, { repositoryId: 'bad' }, { revisionVerified: true }]) assert.equal(registration.readRegisteredRepository({ ...repoReply, ...change }, ORG, repository), null);
});

test('a registration refresh needs a fresh inventory page bound to its organisation and project', () => {
  const row = { projectId: PROJECT, organisationId: ORG, repositoryId: REPOSITORY };
  const page = { items: [row], nextCursor: null };
  assert.equal(registration.isRegistrationInventoryPage(page, ORG, PROJECT), true);
  assert.equal(registration.isRegistrationInventoryPage({ items: [], nextCursor: null }, ORG), true);
  assert.equal(registration.isRegistrationInventoryPage(page, USER, PROJECT), false);
  assert.equal(registration.isRegistrationInventoryPage(page, ORG, USER), false);
  assert.equal(registration.isRegistrationInventoryPage({ items: page.items }, ORG, PROJECT), false);
  assert.equal(registration.isRegistrationInventoryPage({ ...page, items: Array(9).fill(row) }, ORG, PROJECT), false);
});

test('existing-layout forms only render for real-organisation human admins and bind the project tenant', () => {
  const require = createRequire(import.meta.url);
  let connection = { actor: { actor_type: 'user', actor_id: USER, role: 'administrator' }, organisation: { id: ORG, mode: 'real' } };
  const source = readFileSync(new URL('../components/screens/inventory-registration-forms.tsx', import.meta.url), 'utf8');
  const output = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true } }).outputText;
  const module = { exports: {} };
  const mocks: Record<string, unknown> = {
    '../../lib/api': api, '../../lib/inventory-registration': registration,
    '../connection-provider': { useConnection: () => ({ connection, sessionVersion: 1, send: () => { throw new Error('Initial rendering must not mutate'); } }) },
    '../use-api-operation': { useApiOperation: () => ({ pending: false, run: () => { throw new Error('Initial rendering must not submit'); } }) },
  };
  new Function('require', 'module', 'exports', output)((specifier: string) => Object.hasOwn(mocks, specifier) ? mocks[specifier] : require(specifier), module, module.exports);
  const forms = module.exports as { CreateProjectForm: ComponentType<{ onCreated: () => void; onRefresh: () => void }>; CreateRepositoryForm: ComponentType<{ projectId: string; projectOrganisationId: string; onCreated: () => void; onRefresh: () => void }> };
  const callbacks = { onCreated: () => {}, onRefresh: () => {} };
  const project = () => renderToStaticMarkup(createElement(forms.CreateProjectForm, callbacks));
  const repository = (organisationId = ORG) => renderToStaticMarkup(createElement(forms.CreateRepositoryForm, { projectId: PROJECT, projectOrganisationId: organisationId, ...callbacks }));
  assert.match(project(), /Review project/); assert.match(project(), /Project slug/);
  assert.match(repository(), /Review repository/); assert.match(repository(), /does not fetch source/);
  assert.equal(repository(USER), '');
  for (const [actorType, role, mode] of [['user', 'viewer', 'real'], ['user', 'project_owner', 'real'], ['service', 'administrator', 'real'], ['user', 'administrator', 'demo']]) {
    connection = { actor: { actor_type: actorType, actor_id: USER, role }, organisation: { id: ORG, mode } };
    assert.equal(project(), ''); assert.equal(repository(), '');
    assert.equal(registration.canRegisterInventory(connection), false);
  }
});
