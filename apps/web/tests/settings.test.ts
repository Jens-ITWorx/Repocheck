import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COMMANDS, NAVIGATION, NAV_ITEMS, activeItem, filterCommands } from '../lib/navigation.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import {
  accessOverviewPath, bindingProblems, createIdentityBody, draftFrom, draftProblems, parseLifetime, policyRegistrationBody, readAccess, readAccessPage, readIssuedToken,
  isServiceIdentityRevocation, readPlatform, readSection, readServiceIdentityAccess, readServiceIdentitySelection, readServiceTokenHistory, readServiceTokenIssuance, serviceIdentityAccessPath, serviceIdentityHref, serviceTokenHistoryPath, serviceTokenIssuancePath, slaProblems,
} from '../lib/settings.ts';
import { parsePreference, resolveTheme } from '../lib/theme.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-29T12:00:00Z';
const ORIGIN = 'http://web.local';

test('navigation is grouped, complete and resolves nested routes', () => {
  assert.deepEqual(NAVIGATION.map((group) => group.label), [null, 'Inventory & scans', 'Release & policy', 'Agents & learning', 'Administration']);
  assert.deepEqual(NAVIGATION[0].items.map((item) => item.key), ['overview', 'nexus', 'projects', 'findings', 'actions', 'help']);
  assert.equal(new Set(NAV_ITEMS.map((item) => item.href)).size, NAV_ITEMS.length);
  assert.ok(NAV_ITEMS.some((item) => item.href === '/provenance'), 'every workspace page is reachable');
  assert.equal(activeItem('/findings/abc')?.label, 'Findings');
  assert.equal(activeItem('/lab/runs/abc')?.label, 'Agent Lab');
  assert.equal(activeItem('/')?.label, 'Overview');
  assert.equal(activeItem('/unknown'), null);
});

test('command palette search matches labels and keywords, every word', () => {
  assert.equal(filterCommands('').length, COMMANDS.length);
  assert.equal(filterCommands('find')[0].label, 'Findings');
  assert.ok(filterCommands('cve').some((command) => command.label === 'Findings'));
  assert.ok(filterCommands('token').some((command) => command.href === '/settings?section=access'));
  assert.deepEqual(filterCommands('zzz-nothing'), []);
  assert.ok(filterCommands('policy edit').every((command) => /policy|polic/i.test(`${command.label} ${command.hint}`)));
});

test('theme preference defaults to the system and never invents a value', () => {
  assert.equal(parsePreference(null), 'system');
  assert.equal(parsePreference('neon'), 'system');
  assert.equal(parsePreference('light'), 'light');
  assert.equal(resolveTheme('system', true), 'light');
  assert.equal(resolveTheme('system', false), 'dark');
  assert.equal(resolveTheme('dark', true), 'dark');
});

test('access overview is read strictly and tokens are recognisable', () => {
  const access = {
    schemaVersion: 'access-overview-v1', maxLifetimeDays: 365, truncated: false,
    scopes: [{ scope: 'scans:ingest', description: 'Upload scanner reports' }, { scope: 'scan-runs:write', description: 'Issue scan runs' }],
    kinds: [{ kind: 'ci', label: 'CI pipeline', scopes: ['scan-runs:write', 'scans:ingest'] }],
    identities: [{ identityId: ID, name: 'legacy', kind: 'integration', scopes: ['scan-profiles:write'], createdAt: TIME, lastUsedAt: null, activeTokens: 1, tokenExpiresAt: null, revokedAt: null }],
  };
  assert.equal(readAccess(access)?.identities[0].scopes[0], 'scan-profiles:write');
  assert.equal(readAccess(access)?.identities[0].rotationScopes, null);
  assert.equal(readAccess(access)?.nextCursor, undefined);
  const href = serviceIdentityHref(ID);
  assert.ok(href);
  const params = new URL(href, ORIGIN).searchParams;
  assert.equal(readServiceIdentitySelection(params), ID);
  params.append('identityId', ID);
  assert.equal(readServiceIdentitySelection(params), null);
  assert.equal(serviceIdentityHref(ID + '\n'), null);
  assert.equal(serviceIdentityAccessPath(ID), `/api/v1/admin/access/identities/${ID}`);
  assert.equal(readServiceIdentityAccess(access, ID)?.identities[0].name, 'legacy');
  assert.equal(readServiceIdentityAccess(access, ID.slice(0, -1) + 'c'), null);
  assert.equal(readServiceIdentityAccess({ ...access, identities: [...access.identities, ...access.identities] }, ID), null);
  const cursor = `test_payload.${'a'.repeat(64)}`;
  const paged = { ...access, truncated: true, nextCursor: cursor };
  assert.equal(readAccess(paged)?.nextCursor, cursor);
  assert.equal(readServiceIdentityAccess(paged, ID), null);
  assert.equal(readAccess({ ...paged, truncated: false }), null);
  assert.equal(readAccess({ ...paged, nextCursor: '../cursor' }), null);
  assert.equal(readAccess({ ...paged, identities: [] }), null);
  assert.equal(accessOverviewPath(null), '/api/v1/admin/access?limit=50');
  assert.equal(accessOverviewPath(cursor), `/api/v1/admin/access?limit=50&cursor=${cursor}`);
  const full = { ...paged, identities: Array.from({ length: 50 }, (_, index) => ({
    ...access.identities[0], identityId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  })) };
  assert.equal(readAccessPage(full, null)?.nextCursor, cursor);
  assert.equal(readAccessPage(full, cursor), null);
  assert.equal(readAccessPage(paged, null), null);
  assert.equal(readAccessPage({ ...access, nextCursor: null }, cursor)?.identities[0].identityId, ID);
  assert.equal(readAccessPage({ ...access, nextCursor: null, identities: [...access.identities, ...access.identities] }, cursor), null);
  assert.equal(readAccessPage(access, null), null);
  const expired = { ...access.identities[0], kind: 'ci', scopes: [], activeTokens: 0, rotationScopes: ['scans:ingest'] };
  assert.deepEqual(readAccess({ ...access, identities: [expired] })?.identities[0].rotationScopes, ['scans:ingest']);
  assert.equal(readAccess({ ...access, identities: [{ ...expired, rotationScopes: ['root:all'] }] }), null);
  assert.equal(readAccess({ ...access, identities: [{ ...expired, activeTokens: 1, scopes: ['scan-runs:write'] }] }), null);
  assert.equal(readAccess({ ...access, identities: [{ ...expired, revokedAt: TIME }] }), null);
  assert.equal(readAccess({ ...access, kinds: [{ kind: 'ci', label: 'CI', scopes: ['root:all'] }] }), null);
  assert.equal(readAccess({ ...access, kinds: [{ kind: 'admin', label: 'Admin', scopes: [] }] }), null);
  assert.equal(readAccess({ ...access, identities: [{ ...access.identities[0], identityId: 'x' }] }), null);
  const issued = { identityId: ID, name: 'ci', kind: 'ci', scopes: ['scans:ingest'], tokenExpiresAt: TIME, token: `vw_${'a'.repeat(43)}` };
  const expected = { name: issued.name, kind: issued.kind, scopes: issued.scopes, expires: true };
  assert.equal(readIssuedToken(issued, expected)?.token, issued.token);
  assert.equal(readIssuedToken({ ...issued, token: 'secret' }, expected), null);
  assert.equal(readIssuedToken({ ...issued, kind: 'agent' }, expected), null);
  assert.equal(readIssuedToken({ ...issued, name: 'other' }, expected), null);
  assert.equal(readIssuedToken({ ...issued, scopes: ['policy:read'] }, expected), null);
  assert.equal(readIssuedToken({ ...issued, scopes: ['scans:ingest', 'scans:ingest'] }, expected), null);
  assert.equal(readIssuedToken({ ...issued, tokenExpiresAt: '2026-02-30T00:00:00Z' }, expected), null);
  assert.equal(readIssuedToken({ ...issued, tokenExpiresAt: null }, expected), null);
  assert.ok(readIssuedToken({ ...issued, tokenExpiresAt: null }, { ...expected, expires: false }));
  const rotation = { ...expected, identityId: ID, scopes: ['scans:ingest', 'policy:read'] };
  assert.ok(readIssuedToken(issued, rotation));
  assert.equal(readIssuedToken(issued, { ...rotation, identityId: ID.slice(0, -1) + 'c' }), null);
  assert.equal(readIssuedToken(issued, { ...expected, scopes: rotation.scopes }), null);
  assert.equal(isServiceIdentityRevocation({ identityId: ID, revokedAt: TIME }, ID), true);
  assert.equal(isServiceIdentityRevocation({ identityId: ID.slice(0, -1) + 'c', revokedAt: TIME }, ID), false);
  assert.deepEqual(createIdentityBody(' ci ', 'ci', ['scans:ingest', 'policy:read'], 30),
    { schemaVersion: 'service-identity-create-v1', name: 'ci', kind: 'ci', scopes: ['policy:read', 'scans:ingest'], lifetimeDays: 30 });
  assert.equal(parseLifetime('', 365), null);
  assert.equal(parseLifetime('90', 365), 90);
  assert.equal(parseLifetime('0', 365), 'invalid');
  assert.equal(parseLifetime('366', 365), 'invalid');
  assert.equal(parseLifetime('1e2', 365), 'invalid');
});

test('summary credentials are only revealed for the requested project', () => {
  const project = 'a1234567-b123-4123-8123-a123456789ac';
  const scopes = ['agent:project-summary'];
  const body = createIdentityBody(' project summary ', 'agent', scopes, null, project);
  assert.equal(body.projectSummaryId, project);
  const expected = { identityId: ID, name: 'project summary', kind: 'agent', scopes, projectSummaryId: project, expires: false };
  const issued = { ...expected, tokenExpiresAt: null, token: `vw_${'a'.repeat(43)}` };
  assert.equal(readIssuedToken(issued, expected)?.projectSummaryId, project);
  assert.equal(readIssuedToken({ ...issued, projectSummaryId: ID }, expected), null);
  assert.equal(readIssuedToken({ ...issued, projectSummaryId: undefined }, expected), null);
  assert.equal(readIssuedToken({ ...issued, scopes: ['agent:read'] }, expected), null);
});

test('platform overview only accepts presence flags for connections', () => {
  const platform = {
    schemaVersion: 'platform-overview-v1', environment: 'production', authentication: 'oidc',
    switches: [{ key: 'agent_api_enabled', environmentVariable: 'REPOCHECK_AGENT_API', area: 'Agents', description: 'Agent endpoint', enabled: true }],
    disabledAgentTools: [], integrations: { giteaWebhookSecretConfigured: true }, limits: { evidenceMaxBytes: 1024 }, sbomAdapters: ['spdx-json-v1'],
  };
  assert.equal(readPlatform(platform)?.switches.length, 1);
  assert.equal(readPlatform({ ...platform, integrations: { giteaWebhookSecret: 'hunter2' } }), null);
  assert.equal(readPlatform({ ...platform, switches: [{ ...platform.switches[0], environmentVariable: 'PATH' }] }), null);
});

test('policy drafts keep every rule explicit and evidence never off', () => {
  const version = {
    policyVersionId: ID, version: 'pull-request-v1', title: 'Baseline', origin: 'builtin' as const, definitionDigest: `sha256:${'a'.repeat(64)}`, createdAt: TIME,
    maxEvidenceAgeHours: 168,
    rules: [
      ...(['newSecrets', 'newKnownExploited', 'newCritical', 'newHigh', 'newImmediateRisk', 'unknownIntelligence', 'expiredException'] as const)
        .map((key) => ({ key, effect: 'block' as const, waivable: true })),
      { key: 'evidence' as const, effect: 'block' as const, waivable: false },
    ],
  };
  const draft = { ...draftFrom(version), version: 'team-v2' };
  assert.deepEqual(draftProblems(draft, ['pull-request-v1']), []);
  assert.equal(draftProblems({ ...draft, version: 'Team V2' }, []).length, 1);
  assert.equal(draftProblems(draft, ['team-v2']).length, 1);
  assert.equal(draftProblems({ ...draft, maxEvidenceAgeHours: 0 }, []).length, 1);
  const body = policyRegistrationBody(draft) as { definition: { rules: Record<string, Record<string, unknown>> } };
  assert.equal(Object.keys(body.definition.rules).length, 8);
  assert.deepEqual(body.definition.rules.evidence, { effect: 'block', maxAgeHours: 168 });
});

test('SLA targets and Gitea bindings are validated before sending', () => {
  const days = { immediate: 2, severe: 7, high: 30, moderate: 90, low: 180 };
  assert.deepEqual(slaProblems('sla-v1', days), []);
  assert.equal(slaProblems('sla-v1', { ...days, immediate: 60 }).length, 1);
  assert.equal(slaProblems('SLA', days).length, 1);
  assert.deepEqual(bindingProblems(ID, '42', 'team/service'), []);
  assert.equal(bindingProblems('x', '0', 'service').length, 3);
  assert.equal(readSection('access'), 'access');
  assert.equal(readSection('human-access'), 'human-access');
  assert.equal(readSection('../etc'), 'platform');
});

test('token history binds the tenant and exact identity and admits only canonical metadata', () => {
  const org = ID.slice(0, -1) + 'c';
  const now = '2026-10-29T12:00:00.000000Z';
  const row = { tokenId: ID, issuedAt: now, expiresAt: null, lastUsedAt: null, state: 'active' };
  const page = { schemaVersion: 'service-token-history-v1', organisationId: org, identityId: ID, assessedAt: now, items: [row], nextCursor: null };
  assert.deepEqual(readServiceTokenHistory(page, org, ID, null)?.items, [row]);
  assert.equal(serviceTokenHistoryPath(ID, null), `/api/v1/admin/access/identities/${ID}/tokens?limit=25`);
  assert.equal(readServiceTokenHistory(page, ID, ID, null), null);
  assert.equal(readServiceTokenHistory(page, org, org, null), null);
  for (const change of [{ tokenHash: 'unexpected' }, { expiresAt: now }, { lastUsedAt: '2026-02-30T12:00:00.000000Z' }]) {
    assert.equal(readServiceTokenHistory({ ...page, items: [{ ...row, ...change }] }, org, ID, null), null);
  }
  assert.equal(readServiceTokenHistory({ ...page, items: [row, row] }, org, ID, null), null);
  assert.ok(readServiceTokenHistory({ ...page, items: [{ ...row, expiresAt: now, state: 'expired' }] }, org, ID, null));
});

test('proxy admits the settings routes and nothing around them', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  assert.equal((await get(['admin', 'access'])).status, 200);
  assert.equal((await get(['admin', 'access', 'identities', ID])).status, 200);
  assert.equal((await get(['admin', 'access', 'identities', ID, 'tokens'])).status, 200);
  assert.equal((await get(['admin', 'access', 'identities', ID, 'tokens', 'raw'])).status, 400);
  assert.equal((await get(['admin', 'access', 'identities', ID, 'token-issuance', ID])).status, 200);
  assert.equal((await get(['admin', 'access', 'identities', ID, 'token-issuance', 'invalid'])).status, 400);
  assert.equal((await get(['admin', 'access', 'identities', ID, 'rotate'])).status, 400);
  assert.equal((await get(['admin', 'access', 'identities', 'unknown'])).status, 400);
  assert.equal((await get(['admin', 'platform'])).status, 200);
  assert.equal((await get(['admin', 'service-identities'])).status, 400);
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  for (const path of [
    ['admin', 'access', 'identities'], ['admin', 'access', 'identities', ID, 'rotate'], ['admin', 'access', 'identities', ID, 'revoke'],
    ['policies', 'versions'], ['admin', 'projects', ID, 'sla-policy'], ['integrations', 'gitea', 'bindings'],
    ['integrations', 'gitea', 'bindings', ID, 'disable'], ['agents', 'identities', ID, 'revoke'],
  ]) {
    assert.equal((await post(path)).status, 200, path.join('/'));
  }
  for (const path of [
    ['admin', 'service-identities'], ['admin', 'access', 'identities', ID], ['admin', 'access', 'identities', 'x', 'rotate'], ['admin', 'access', 'identities', ID, 'delete'],
    ['admin', 'projects', ID, 'members'], ['integrations', 'gitea', 'webhook'], ['admin', 'platform'], ['admin', 'access', 'identities', ID, 'tokens'],
  ]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});

test('issuance accepts only metadata for the requested audit event', () => {
  const org = ID.slice(0, -1) + 'c';
  const eventId = ID.slice(0, -1) + 'd';
  const now = '2026-10-29T12:00:00.000000Z';
  const item = { tokenId: ID, issuedAt: now, expiresAt: now, lastUsedAt: null, state: 'expired' };
  const event = { schemaVersion: 'service-token-issuance-v1', organisationId: org, identityId: ID, eventId, action: 'service_identity.created', requestId: null, assessedAt: now, item };
  assert.equal(serviceTokenIssuancePath(ID, eventId), `/api/v1/admin/access/identities/${ID}/token-issuance/${eventId}`);
  assert.deepEqual(readServiceTokenIssuance(event, org, ID, eventId)?.item, item);
  assert.equal(readServiceTokenIssuance({ ...event, item: null }, org, ID, eventId)?.item, null);
  assert.equal(readServiceTokenIssuance(event, org, ID, ID), null);
  assert.equal(readServiceTokenIssuance({ ...event, item: { ...item, tokenHash: 'unexpected' } }, org, ID, eventId), null);
  assert.equal(readServiceTokenIssuance({ ...event, action: 'service_identity.revoked' }, org, ID, eventId), null);
});
