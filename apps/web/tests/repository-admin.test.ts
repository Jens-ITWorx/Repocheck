import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import * as api from '../lib/api.ts';
import * as registration from '../lib/inventory-registration.ts';
import * as admin from '../lib/repository-admin.ts';
import * as settings from '../lib/settings.ts';
import type { ServiceIdentity } from '../lib/settings.ts';

const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const binding = { organisationId: uuid(1), projectId: uuid(2), repositoryId: uuid(3) };
const at = '2026-11-16T00:00:00.123456Z';
const head = { revisionId: uuid(4), commitSha: 'a'.repeat(40), objectFormat: 'sha1' as const, verifiedAt: at };
const branch = { branchId: uuid(5), canonicalRef: 'refs/heads/main', isTracked: false, headGeneration: 1, head, createdAt: at };
const grant = { verifierGrantId: uuid(6), serviceIdentityId: uuid(7), createdAt: at, revokedAt: null };

test('branch and grant readers bind tenant/project/repository and accept only retained metadata', () => {
  const response = { schemaVersion: 'repository-branches-v1', ...binding, items: [branch], nextCursor: null };
  assert.ok(admin.readRepositoryBranches(response, binding));
  for (const changes of [{ organisationId: uuid(9) }, { projectId: uuid(9) }, { repositoryId: uuid(9) }, { proof: 'secret' }, { items: [branch, branch] }, { items: [{ ...branch, headGeneration: 0 }] }, { items: [{ ...branch, head: { ...head, verificationDigest: 'b'.repeat(64) } }] }, { items: [{ ...branch, head: { ...head, objectFormat: 'sha256' } }] }, { items: [{ ...branch, createdAt: '2026-02-30T00:00:00.000000Z' }] }]) assert.equal(admin.readRepositoryBranches({ ...response, ...changes }, binding), null);
  assert.ok(admin.readRepositoryBranches({ ...response, items: [{ ...branch, headGeneration: 0, head: null }] }, binding));
  const grants = { schemaVersion: 'repository-verifiers-v1', ...binding, items: [grant], offset: 0, nextOffset: null };
  assert.ok(admin.readRepositoryVerifiers(grants, binding, 0));
  for (const changes of [{ offset: 25 }, { nextOffset: 25 }, { items: [{ ...grant, token: 'secret' }] }, { items: [{ ...grant, revokedAt: '2026-11-16T00:00:00' }] }, { organisationId: uuid(9) }]) assert.equal(admin.readRepositoryVerifiers({ ...grants, ...changes }, binding, 0), null);
});

test('reviewed actions contain no proof and acknowledgements must match exact subject and desired action', () => {
  const reply = { branchId: branch.branchId, repositoryId: binding.repositoryId, canonicalRef: branch.canonicalRef, isTracked: true, headGeneration: 1, headRevisionId: head.revisionId, createdAt: at };
  assert.ok(admin.matchesTrackingReply(reply, binding.repositoryId, branch, true));
  for (const changes of [{ repositoryId: uuid(9) }, { branchId: uuid(9) }, { isTracked: false }, { verified: true }]) assert.equal(admin.matchesTrackingReply({ ...reply, ...changes }, binding.repositoryId, branch, true), false);
  assert.deepEqual(admin.repositoryTrackingBody(true), { isTracked: true });
  assert.ok(Object.isFrozen(admin.repositoryTrackingBody(true)));
  assert.deepEqual(admin.repositoryVerifierBody(grant.serviceIdentityId), { serviceIdentityId: grant.serviceIdentityId });
  assert.equal(admin.repositoryVerifierBody('agent/not-an-id'), null);
  assert.ok(admin.matchesVerifierGrantReply({ ...grant, repositoryId: binding.repositoryId, revokedAt: undefined } , binding.repositoryId, grant.serviceIdentityId) === false);
  assert.ok(admin.matchesVerifierGrantReply({ verifierGrantId: grant.verifierGrantId, repositoryId: binding.repositoryId, serviceIdentityId: grant.serviceIdentityId, createdAt: at }, binding.repositoryId, grant.serviceIdentityId));
  assert.ok(admin.matchesVerifierRevokeReply({ verifierGrantId: grant.verifierGrantId, repositoryId: binding.repositoryId, serviceIdentityId: grant.serviceIdentityId, revokedAt: at }, binding.repositoryId, grant));
  assert.match(admin.repositoryTrackingPath(binding.repositoryId, branch.branchId)!, /\/tracking$/);
  assert.equal(admin.repositoryTrackingPath('bad', branch.branchId), null);
  assert.match(admin.repositoryBranchesPath(binding.repositoryId, 'opaque+/=')!, /cursor=opaque%2B%2F%3D/);
  assert.equal(admin.repositoryBranchesPath(binding.repositoryId, '\n'), null);
  const identity: ServiceIdentity = { identityId: grant.serviceIdentityId, name: 'Verifier', kind: 'integration', scopes: ['inventory:write'], createdAt: at, lastUsedAt: null, activeTokens: 1, tokenExpiresAt: null, revokedAt: null };
  assert.equal(admin.eligibleRepositoryVerifier(identity), true);
  for (const change of [{ kind: 'agent' as const }, { activeTokens: 0 }, { revokedAt: at }, { scopes: ['scans:ingest'] }]) assert.equal(admin.eligibleRepositoryVerifier({ ...identity, ...change }), false);
});

test('repository controls are human-admin only and initial rendering never mutates or requests proof', () => {
  const require = createRequire(import.meta.url);
  let connection = { actor: { actor_type: 'user', actor_id: uuid(8), role: 'administrator' }, organisation: { id: binding.organisationId, mode: 'real' } };
  const source = readFileSync(new URL('../components/screens/repository-admin-controls.tsx', import.meta.url), 'utf8');
  const output = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true } }).outputText;
  const module = { exports: {} };
  const reads: string[] = [];
  const fixtures = new Map<string, unknown>();
  const mocks: Record<string, unknown> = {
    'next/link': ({ children }: { children: unknown }) => children,
    '../../lib/api': api, '../../lib/inventory-registration': registration, '../../lib/repository-admin': admin,
    '../../lib/settings': settings, '../../lib/view-models': { formatTimestamp: (value: string) => value },
    '../connection-provider': { useConnection: () => ({ connection, sessionVersion: 1, send: () => { throw Error('Unexpected mutation'); } }), useApiQuery: (path: string) => { reads.push(path); return { data: fixtures.get(path) ?? null, error: null, loading: false, reload: () => {} }; } },
    '../use-api-operation': { useApiOperation: () => ({ pending: false, run: () => { throw Error('Unexpected submission'); } }) },
    '../ui': { AsyncState: () => null, Pagination: () => null, ShortId: ({ value }: { value: string }) => value },
  };
  new Function('require', 'module', 'exports', output)((specifier: string) => Object.hasOwn(mocks, specifier) ? mocks[specifier] : require(specifier), module, module.exports);
  const controls = (module.exports as { RepositoryAdminControls: ComponentType<{ binding: admin.RepositoryBinding; onChanged: () => void }> }).RepositoryAdminControls;
  const render = () => renderToStaticMarkup(createElement(controls, { binding, onChanged: () => {} }));
  assert.match(render(), /Refresh repository administration/);
  assert.ok(reads.includes('/api/v1/admin/access?limit=50'));
  assert.ok(!reads.includes('/api/v1/admin/access'));
  fixtures.set(admin.repositoryBranchesPath(binding.repositoryId, null)!, { schemaVersion: 'repository-branches-v1', ...binding, items: [], nextCursor: null });
  fixtures.set(admin.repositoryVerifiersPath(binding.repositoryId, 0)!, { schemaVersion: 'repository-verifiers-v1', ...binding, items: [], offset: 0, nextOffset: null });
  const access = { schemaVersion: 'access-overview-v1', scopes: [], kinds: [], maxLifetimeDays: 30, identities: [], truncated: false, nextCursor: null };
  fixtures.set(settings.accessOverviewPath(null), access);
  const empty = render();
  assert.match(empty, /No branches have been reported/);
  assert.match(empty, /No verifier has been authorized/);
  assert.doesNotMatch(empty, /<table|Previous verifier grants|Review verifier authorization/);
  fixtures.set(settings.accessOverviewPath(null), { ...access, identities: [{ identityId: uuid(7), name: 'CI verifier', kind: 'ci', scopes: ['inventory:write'], createdAt: at, lastUsedAt: null, activeTokens: 1, tokenExpiresAt: null, revokedAt: null }] });
  assert.match(render(), /Review verifier authorization/);
  assert.doesNotMatch(render(), /type="password"|name="proof"|name="commitSha"/);
  for (const [actorType, role, mode, organisationId] of [['user', 'viewer', 'real', binding.organisationId], ['service', 'administrator', 'real', binding.organisationId], ['user', 'administrator', 'demo', binding.organisationId], ['user', 'administrator', 'real', uuid(9)]]) {
    connection = { actor: { actor_type: actorType, actor_id: uuid(8), role }, organisation: { id: organisationId, mode } };
    assert.equal(render(), '');
  }
});
