/** Agent access overview (A01): read-only tools and agent identities. */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TOOL = /^security\.[a-z.]{3,60}$/;

export interface AgentTool {
  name: string;
  title: string;
  description: string;
  enabled: boolean;
}

export interface AgentIdentity {
  identityId: string;
  name: string;
  scopes: string[];
  canUseTools: boolean;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface AgentAccess {
  enabled: boolean;
  endpoint: string;
  tools: AgentTool[];
  identities: AgentIdentity[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, max = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function nullableText(value: unknown): value is string | null {
  return value === null || text(value, 64);
}

export function readAgentAccess(value: unknown): AgentAccess | null {
  if (!isRecord(value) || typeof value.enabled !== 'boolean' || value.endpoint !== '/api/v1/agents/mcp') return null;
  if (!Array.isArray(value.tools) || !Array.isArray(value.identities)) return null;
  const tools: AgentTool[] = [];
  for (const raw of value.tools) {
    if (!isRecord(raw) || typeof raw.name !== 'string' || !TOOL.test(raw.name) || !text(raw.title, 120) || !text(raw.description, 400) || typeof raw.enabled !== 'boolean') return null;
    tools.push({ name: raw.name, title: raw.title, description: raw.description, enabled: raw.enabled });
  }
  const identities: AgentIdentity[] = [];
  for (const raw of value.identities) {
    if (!isRecord(raw) || typeof raw.identityId !== 'string' || !UUID.test(raw.identityId) || !text(raw.name, 120)) return null;
    if (!Array.isArray(raw.scopes) || raw.scopes.length > 100 || !raw.scopes.every((scope) => text(scope, 80))) return null;
    if (typeof raw.canUseTools !== 'boolean' || raw.canUseTools !== raw.scopes.includes('agent:read')) return null;
    if (!nullableText(raw.lastUsedAt) || !nullableText(raw.revokedAt)) return null;
    identities.push({ identityId: raw.identityId, name: raw.name, scopes: raw.scopes as string[], canUseTools: raw.canUseTools, lastUsedAt: raw.lastUsedAt, revokedAt: raw.revokedAt });
  }
  return { enabled: value.enabled, endpoint: value.endpoint, tools, identities };
}

export function canViewAgents(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && (role === 'security_analyst' || role === 'administrator');
}

export function canRevokeAgents(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && role === 'administrator';
}
