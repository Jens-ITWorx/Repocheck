import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canRevokeAgents, canViewAgents, readAgentAccess } from '../lib/agents.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const IDENTITY = 'a1234567-b123-4123-8123-a123456789ab';
const ORIGIN = 'http://web.local';
const access = {
  enabled: true,
  endpoint: '/api/v1/agents/mcp',
  tools: [{ name: 'security.finding.get', title: 'Get finding', description: 'One finding.', enabled: true }],
  identities: [{ identityId: IDENTITY, name: 'codex', scopes: ['agent:read'], canUseTools: true, lastUsedAt: null, revokedAt: null }],
};

test('agent access is read strictly', () => {
  assert.equal(readAgentAccess(access)?.identities[0].canUseTools, true);
  assert.equal(readAgentAccess({ ...access, endpoint: '/mcp' }), null);
  assert.equal(readAgentAccess({ ...access, tools: [{ ...access.tools[0], name: 'shell.exec' }] }), null);
  assert.equal(readAgentAccess({ ...access, identities: [{ ...access.identities[0], canUseTools: true, scopes: [] }] }), null);
  assert.equal(canViewAgents('security_analyst', 'user'), true);
  assert.equal(canViewAgents('developer', 'user'), false);
  assert.equal(canRevokeAgents('security_analyst', 'user'), false);
  assert.equal(canRevokeAgents('administrator', 'user'), true);
});

test('proxy admits the overview and revoke, never the MCP endpoint', async () => {
  const seen: string[] = [];
  const fetcher = (async (input, init) => { seen.push(`${init?.method} ${new URL(String(input)).pathname}`); return Response.json({}); }) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  assert.equal((await get(['agents'])).status, 200);
  assert.equal((await get(['agents', 'mcp'])).status, 400);
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  assert.equal((await post(['agents', 'identities', IDENTITY, 'revoke'])).status, 200);
  for (const path of [['agents', 'mcp'], ['agents', 'identities', 'x', 'revoke'], ['agents', 'identities', IDENTITY, 'delete']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
  assert.deepEqual(seen, ['GET /api/v1/agents', `POST /api/v1/agents/identities/${IDENTITY}/revoke`]);
});
