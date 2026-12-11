/** Organisation settings: access, platform switches, policy drafts, SLA and Gitea bindings. Responses are read strictly. */
import { RULE_KEYS, type Effect, type PolicyVersion, type RuleKey } from './policy.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SCOPE = /^[a-z][a-z-]{0,39}:[a-z][a-z-]{0,39}$/;
const VERSION = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const FULL_NAME = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export const SETTINGS_SECTIONS = ['platform', 'access', 'human-access', 'policies', 'sla', 'intelligence', 'integrations', 'notifications', 'trust', 'appearance'] as const;
export type SettingsSection = (typeof SETTINGS_SECTIONS)[number];
export const SECTION_TEXT: Readonly<Record<SettingsSection, { label: string; description: string }>> = {
  platform: { label: 'Platform', description: 'Operator switches, integrations and limits' },
  access: { label: 'Access', description: 'Service identities, scopes and API tokens' },
  'human-access': { label: 'People and projects', description: 'Existing local roles and explicit project assignments' },
  policies: { label: 'Policies', description: 'Design and activate pull request policies' },
  sla: { label: 'SLA', description: 'Remediation targets per project' },
  intelligence: { label: 'Intelligence', description: 'Opt-in vulnerability feeds, freshness and refresh status' },
  integrations: { label: 'Integrations', description: 'Gitea repositories and pull request checks' },
  notifications: { label: 'Notifications', description: 'Outbound channel status and recent deliveries' },
  trust: { label: 'Trust', description: 'Keys allowed to sign build provenance' },
  appearance: { label: 'Appearance', description: 'Colour scheme for this browser' },
};

export function readSection(value: string | null): SettingsSection {
  return (SETTINGS_SECTIONS as readonly string[]).includes(value ?? '') ? (value as SettingsSection) : 'platform';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, max = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function nullableText(value: unknown): value is string | null {
  return value === null || text(value, 64);
}

// --- Access -----------------------------------------------------------------

export const IDENTITY_KINDS = ['ci', 'collector', 'agent', 'integration'] as const;
export const PROJECT_SUMMARY_SCOPE = 'agent:project-summary';
export type IdentityKind = (typeof IDENTITY_KINDS)[number];

export interface ServiceIdentity {
  identityId: string;
  name: string;
  kind: IdentityKind;
  scopes: string[];
  rotationScopes?: string[] | null;
  projectSummaryId?: string;
  createdAt: string;
  lastUsedAt: string | null;
  activeTokens: number;
  tokenExpiresAt: string | null;
  revokedAt: string | null;
}

export interface AccessOverview {
  scopes: { scope: string; description: string }[];
  kinds: { kind: IdentityKind; label: string; scopes: string[] }[];
  maxLifetimeDays: number;
  identities: ServiceIdentity[];
  truncated: boolean;
  nextCursor?: string | null;
}

const ACCESS_PAGE_SIZE = 50;

export function accessOverviewPath(cursor: string | null): string {
  const params = new URLSearchParams({ limit: String(ACCESS_PAGE_SIZE) });
  if (cursor) params.set('cursor', cursor);
  return `/api/v1/admin/access?${params}`;
}

export function readServiceIdentitySelection(params: Pick<URLSearchParams, 'getAll'>, key: 'identityId' | 'issuanceEventId' = 'identityId'): string | null | undefined {
  const ids = params.getAll(key);
  if (ids.length === 0) return undefined;
  return ids.length === 1 && ids[0]!.length === 36 && UUID.test(ids[0]!) ? ids[0] : null;
}

export function serviceIdentityHref(identityId: string, issuanceEventId?: string): string | null {
  if (!serviceUuid(identityId) || (issuanceEventId !== undefined && !serviceUuid(issuanceEventId))) return null;
  const params = new URLSearchParams({ section: 'access', identityId });
  if (issuanceEventId !== undefined) params.set('issuanceEventId', issuanceEventId);
  return `/settings?${params}`;
}

function serviceUuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

export function serviceIdentityAccessPath(identityId: string): string {
  if (identityId.length !== 36 || !UUID.test(identityId)) throw new TypeError('A canonical service identity UUID is required.');
  return `/api/v1/admin/access/identities/${identityId}`;
}

const TOKEN_HISTORY_PAGE_SIZE = 25;
const TOKEN_CURSOR = /^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/;

export function serviceTokenHistoryPath(identityId: string, cursor: string | null): string {
  const params = new URLSearchParams({ limit: String(TOKEN_HISTORY_PAGE_SIZE) });
  if (cursor) params.set('cursor', cursor);
  return `${serviceIdentityAccessPath(identityId)}/tokens?${params}`;
}

export interface ServiceTokenHistoryItem {
  tokenId: string;
  issuedAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  state: 'active' | 'expired' | 'identity_revoked';
}

function tokenHistoryInstant(value: unknown): value is string {
  return typeof value === 'string' && value.length === 27
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`;
}

function readTokenMetadata(row: unknown, assessedAt: string): ServiceTokenHistoryItem | null {
  if (!isRecord(row) || Object.keys(row).length !== 5 || !serviceUuid(row.tokenId)
    || !tokenHistoryInstant(row.issuedAt) || !(row.expiresAt === null || tokenHistoryInstant(row.expiresAt))
    || !(row.lastUsedAt === null || tokenHistoryInstant(row.lastUsedAt))) return null;
  const expected = row.expiresAt !== null && row.expiresAt <= assessedAt ? 'expired' : 'active';
  const state = row.state === 'identity_revoked' ? 'identity_revoked' : expected;
  return row.state === state
    ? { tokenId: row.tokenId, issuedAt: row.issuedAt, expiresAt: row.expiresAt, lastUsedAt: row.lastUsedAt, state } : null;
}

export function serviceTokenIssuancePath(identityId: string, eventId: string): string {
  if (!serviceUuid(eventId)) throw new TypeError('A canonical audit event UUID is required.');
  return `${serviceIdentityAccessPath(identityId)}/token-issuance/${eventId}`;
}

export function isServiceTokenIssuanceAction(action: unknown): action is 'service_identity.created' | 'service_identity.rotated' {
  return action === 'service_identity.created' || action === 'service_identity.rotated';
}

export function readServiceTokenIssuance(value: unknown, organisationId: string, identityId: string, eventId: string) {
  if (!serviceUuid(organisationId) || !serviceUuid(identityId) || !serviceUuid(eventId)
    || !isRecord(value) || Object.keys(value).length !== 8 || value.schemaVersion !== 'service-token-issuance-v1'
    || value.organisationId !== organisationId || value.identityId !== identityId || value.eventId !== eventId
    || !isServiceTokenIssuanceAction(value.action) || !(value.requestId === null || serviceUuid(value.requestId))
    || !tokenHistoryInstant(value.assessedAt)) return null;
  const item = value.item === null ? null : readTokenMetadata(value.item, value.assessedAt);
  if (value.item !== null && item === null) return null;
  return { action: value.action, requestId: value.requestId, assessedAt: value.assessedAt, item };
}

export function readServiceTokenHistory(value: unknown, organisationId: string, identityId: string, cursor: string | null): { assessedAt: string; items: ServiceTokenHistoryItem[]; nextCursor: string | null } | null {
  if (!UUID.test(organisationId) || organisationId.length !== 36 || !UUID.test(identityId) || identityId.length !== 36
    || !isRecord(value) || Object.keys(value).length !== 6 || value.schemaVersion !== 'service-token-history-v1'
    || value.organisationId !== organisationId || value.identityId !== identityId || !tokenHistoryInstant(value.assessedAt)
    || !Array.isArray(value.items) || value.items.length > TOKEN_HISTORY_PAGE_SIZE) return null;
  const { assessedAt, nextCursor } = value;
  if (nextCursor !== null && (typeof nextCursor !== 'string' || nextCursor.length > 4096 || !TOKEN_CURSOR.test(nextCursor)
    || nextCursor === cursor || value.items.length !== TOKEN_HISTORY_PAGE_SIZE)) return null;
  const items: ServiceTokenHistoryItem[] = [];
  const seen = new Set<string>();
  for (const raw of value.items) {
    const row = readTokenMetadata(raw, assessedAt);
    if (!row || seen.has(row.tokenId)) return null;
    const previous = items.at(-1);
    if (previous && (row.issuedAt > previous.issuedAt || row.issuedAt === previous.issuedAt && row.tokenId >= previous.tokenId
      || (previous.state === 'identity_revoked') !== (row.state === 'identity_revoked'))) return null;
    seen.add(row.tokenId);
    items.push(row);
  }
  return { assessedAt, items, nextCursor };
}

function scopes(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 30 && value.every((item) => typeof item === 'string' && SCOPE.test(item));
}

export function readAccess(value: unknown): AccessOverview | null {
  if (!isRecord(value) || value.schemaVersion !== 'access-overview-v1' || !Array.isArray(value.scopes) || !Array.isArray(value.kinds)) return null;
  if (!Array.isArray(value.identities) || !count(value.maxLifetimeDays) || typeof value.truncated !== 'boolean') return null;
  const cursor = value.nextCursor;
  if (cursor !== undefined && cursor !== null && (typeof cursor !== 'string' || cursor.length > 4096 || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/.test(cursor))) return null;
  if (cursor !== undefined && (value.truncated !== (cursor !== null) || value.identities.length > 100
    || cursor !== null && value.identities.length === 0)) return null;
  const catalogue = value.scopes;
  if (!catalogue.every((item) => isRecord(item) && typeof item.scope === 'string' && SCOPE.test(item.scope) && text(item.description, 200))) return null;
  const known = new Set(catalogue.map((item) => (item as { scope: string }).scope));
  const kinds = value.kinds;
  if (!kinds.every((item) => isRecord(item) && (IDENTITY_KINDS as readonly unknown[]).includes(item.kind) && text(item.label, 80) && scopes(item.scopes) && item.scopes.every((scope) => known.has(scope)))) return null;
  const catalogueByKind = new Map((kinds as AccessOverview['kinds']).map(item => [item.kind as string, item.scopes]));
  const identities: ServiceIdentity[] = [];
  for (const raw of value.identities) {
    if (!isRecord(raw) || typeof raw.identityId !== 'string' || raw.identityId.length !== 36 || !UUID.test(raw.identityId) || !text(raw.name, 120)) return null;
    // Legacy identities may carry kinds and scopes from before the catalogue; show them, never trust them.
    if (!text(raw.kind, 40) || !scopes(raw.scopes) || !text(raw.createdAt, 64) || !count(raw.activeTokens)) return null;
    if (!nullableText(raw.lastUsedAt) || !nullableText(raw.tokenExpiresAt) || !nullableText(raw.revokedAt)) return null;
    const projectSummaryId = raw.projectSummaryId;
    if (projectSummaryId !== undefined && (raw.kind !== 'agent' || typeof projectSummaryId !== 'string'
      || projectSummaryId.length !== 36 || !UUID.test(projectSummaryId))) return null;
    let rotationScopes: string[] | null = null;
    if (raw.rotationScopes !== undefined) {
      const allowed = catalogueByKind.get(raw.kind) ?? [];
      const { activeTokens, scopes: activeScopes, rotationScopes: selected } = raw;
      if (!scopes(selected) || new Set(selected).size !== selected.length
        || (raw.revokedAt !== null && selected.length > 0)
        || selected.some(scope => !allowed.includes(scope) || activeTokens > 0 && !activeScopes.includes(scope))) return null;
      rotationScopes = selected;
    }
    identities.push({
      identityId: raw.identityId, name: raw.name, kind: raw.kind as IdentityKind, scopes: raw.scopes, createdAt: raw.createdAt,
      rotationScopes,
      ...(projectSummaryId === undefined ? {} : { projectSummaryId }),
      lastUsedAt: raw.lastUsedAt, activeTokens: raw.activeTokens, tokenExpiresAt: raw.tokenExpiresAt, revokedAt: raw.revokedAt,
    });
  }
  return {
    scopes: catalogue as AccessOverview['scopes'], kinds: kinds as AccessOverview['kinds'], maxLifetimeDays: value.maxLifetimeDays,
    identities, truncated: value.truncated, ...(cursor === undefined ? {} : { nextCursor: cursor }),
  };
}

export function readServiceIdentityAccess(value: unknown, identityId: string): AccessOverview | null {
  const overview = readAccess(value);
  return overview?.identities.length === 1 && overview.identities[0]!.identityId === identityId
    && overview.nextCursor === undefined && overview.truncated === false ? overview : null;
}

export function readAccessPage(value: unknown, cursor: string | null): (AccessOverview & { nextCursor: string | null }) | null {
  const page = readAccess(value);
  if (!page || page.nextCursor === undefined || page.identities.length > ACCESS_PAGE_SIZE
    || (page.nextCursor !== null && (page.nextCursor === cursor || page.identities.length !== ACCESS_PAGE_SIZE))
    || new Set(page.identities.map(identity => identity.identityId)).size !== page.identities.length) return null;
  return { ...page, nextCursor: page.nextCursor };
}

export interface IssuedToken {
  identityId: string;
  name: string;
  scopes: string[];
  projectSummaryId?: string;
  tokenExpiresAt: string | null;
  token: string;
}

export interface ExpectedTokenIssue {
  identityId?: string;
  name: string;
  kind: string;
  scopes: readonly string[];
  projectSummaryId?: string;
  expires: boolean;
}

function utcInstant(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value)) return false;
  const stamp = Date.parse(value);
  return Number.isFinite(stamp) && new Date(stamp).toISOString().slice(0, 19) === value.slice(0, 19);
}

export function readIssuedToken(value: unknown, expected: ExpectedTokenIssue): IssuedToken | null {
  if (!isRecord(value) || typeof value.identityId !== 'string' || !UUID.test(value.identityId) || !text(value.name, 120) || !scopes(value.scopes)) return null;
  if (value.name !== expected.name || value.kind !== expected.kind || expected.identityId !== undefined && value.identityId !== expected.identityId) return null;
  const projectSummaryId = expected.projectSummaryId;
  if (value.projectSummaryId !== projectSummaryId) return null;
  if (value.scopes.includes(PROJECT_SUMMARY_SCOPE) && projectSummaryId === undefined) return null;
  if (projectSummaryId !== undefined && (value.kind !== 'agent' || projectSummaryId.length !== 36 || !UUID.test(projectSummaryId)
    || value.scopes.length !== 1 || value.scopes[0] !== PROJECT_SUMMARY_SCOPE)) return null;
  if (value.scopes.length === 0 || new Set(value.scopes).size !== value.scopes.length || value.scopes.some(scope => !expected.scopes.includes(scope))) return null;
  if (expected.identityId === undefined && value.scopes.length !== new Set(expected.scopes).size) return null;
  if (!(value.tokenExpiresAt === null || utcInstant(value.tokenExpiresAt)) || (value.tokenExpiresAt !== null) !== expected.expires) return null;
  if (typeof value.token !== 'string' || !/^vw_[A-Za-z0-9_-]{20,200}$/.test(value.token)) return null;
  return { identityId: value.identityId, name: value.name, scopes: value.scopes,
    ...(projectSummaryId === undefined ? {} : { projectSummaryId }), tokenExpiresAt: value.tokenExpiresAt, token: value.token };
}

export function isServiceIdentityRevocation(value: unknown, expectedId: string): boolean {
  return isRecord(value) && value.identityId === expectedId && UUID.test(expectedId) && utcInstant(value.revokedAt);
}

export function createIdentityBody(name: string, kind: IdentityKind, chosen: string[], lifetimeDays: number | null, projectSummaryId?: string): Record<string, unknown> {
  return { schemaVersion: 'service-identity-create-v1', name: name.trim(), kind, scopes: [...chosen].sort(), lifetimeDays,
    ...(projectSummaryId === undefined ? {} : { projectSummaryId }) };
}

export function rotateBody(lifetimeDays: number | null): Record<string, unknown> {
  return { schemaVersion: 'service-identity-rotate-v1', lifetimeDays };
}

export function revokeBody(): Record<string, unknown> {
  return { schemaVersion: 'service-identity-revoke-v1' };
}

export function parseLifetime(input: string, max: number): number | null | 'invalid' {
  const value = input.trim();
  if (value === '' || value === 'never') return null;
  if (!/^\d{1,3}$/.test(value)) return 'invalid';
  const days = Number(value);
  return days >= 1 && days <= max ? days : 'invalid';
}

// --- Platform ---------------------------------------------------------------

export interface PlatformSwitch {
  key: string;
  environmentVariable: string;
  area: string;
  description: string;
  enabled: boolean;
}

export interface PlatformOverview {
  environment: string;
  authentication: 'oidc' | 'token';
  switches: PlatformSwitch[];
  disabledAgentTools: string[];
  integrations: Record<string, boolean>;
  limits: Record<string, number>;
  sbomAdapters: string[];
}

export function readPlatform(value: unknown): PlatformOverview | null {
  if (!isRecord(value) || value.schemaVersion !== 'platform-overview-v1' || !text(value.environment, 40)) return null;
  if (value.authentication !== 'oidc' && value.authentication !== 'token') return null;
  if (!Array.isArray(value.switches) || !Array.isArray(value.disabledAgentTools) || !Array.isArray(value.sbomAdapters)) return null;
  const switches: PlatformSwitch[] = [];
  for (const raw of value.switches) {
    if (!isRecord(raw) || !text(raw.key, 64) || typeof raw.environmentVariable !== 'string' || !/^REPOCHECK_[A-Z_]+$/.test(raw.environmentVariable)) return null;
    if (!text(raw.area, 40) || !text(raw.description, 200) || typeof raw.enabled !== 'boolean') return null;
    switches.push({ key: raw.key, environmentVariable: raw.environmentVariable, area: raw.area, description: raw.description, enabled: raw.enabled });
  }
  const integrations = value.integrations;
  const limits = value.limits;
  // Integration entries are presence flags only: a string here could be a leaked secret.
  if (!isRecord(integrations) || !Object.values(integrations).every((item) => typeof item === 'boolean')) return null;
  if (!isRecord(limits) || !Object.values(limits).every(count)) return null;
  if (!value.disabledAgentTools.every((item) => text(item, 80)) || !value.sbomAdapters.every((item) => text(item, 80))) return null;
  return {
    environment: value.environment, authentication: value.authentication, switches,
    disabledAgentTools: value.disabledAgentTools as string[], integrations: integrations as Record<string, boolean>,
    limits: limits as Record<string, number>, sbomAdapters: value.sbomAdapters as string[],
  };
}

// --- Policy drafts ----------------------------------------------------------

export interface PolicyDraft {
  version: string;
  title: string;
  rules: Record<Exclude<RuleKey, 'evidence'>, { effect: Effect; waivable: boolean }>;
  evidenceEffect: 'warn' | 'block';
  maxEvidenceAgeHours: number;
}

export const MAX_EVIDENCE_AGE_HOURS = 24 * 90;

export function draftFrom(version: PolicyVersion): PolicyDraft {
  const rules = {} as PolicyDraft['rules'];
  let evidenceEffect: 'warn' | 'block' = 'block';
  for (const rule of version.rules) {
    if (rule.key === 'evidence') evidenceEffect = rule.effect === 'warn' ? 'warn' : 'block';
    else rules[rule.key] = { effect: rule.effect, waivable: rule.waivable };
  }
  return { version: '', title: version.title, rules, evidenceEffect, maxEvidenceAgeHours: version.maxEvidenceAgeHours };
}

export function draftProblems(draft: PolicyDraft, existing: readonly string[]): string[] {
  const problems: string[] = [];
  if (!VERSION.test(draft.version)) problems.push('The version name uses lowercase letters, digits, dots, dashes or underscores (max 64).');
  else if (existing.includes(draft.version)) problems.push('A policy version with this name already exists.');
  if (draft.title.trim() !== draft.title || draft.title.length < 1 || draft.title.length > 120) problems.push('The title is 1–120 characters without leading or trailing spaces.');
  if (!Number.isInteger(draft.maxEvidenceAgeHours) || draft.maxEvidenceAgeHours < 1 || draft.maxEvidenceAgeHours > MAX_EVIDENCE_AGE_HOURS) {
    problems.push(`Scan evidence age is 1–${MAX_EVIDENCE_AGE_HOURS} hours.`);
  }
  return problems;
}

export function policyRegistrationBody(draft: PolicyDraft): Record<string, unknown> {
  const rules: Record<string, unknown> = {};
  for (const key of RULE_KEYS) {
    if (key === 'evidence') rules.evidence = { effect: draft.evidenceEffect, maxAgeHours: draft.maxEvidenceAgeHours };
    else rules[key] = { effect: draft.rules[key].effect, waivable: draft.rules[key].waivable };
  }
  return {
    schemaVersion: 'policy-version-registration-v1',
    definition: { schemaVersion: 'vulnweave-policy-v1', kind: 'pull_request', version: draft.version, title: draft.title, rules },
  };
}

export function readRegisteredVersion(value: unknown): string | null {
  return isRecord(value) && typeof value.policyVersionId === 'string' && UUID.test(value.policyVersionId) ? value.policyVersionId : null;
}

// --- SLA --------------------------------------------------------------------

export const SLA_BANDS = ['immediate', 'severe', 'high', 'moderate', 'low'] as const;
export type SlaBand = (typeof SLA_BANDS)[number];
export const CRITICALITIES = ['low', 'normal', 'high', 'critical'] as const;
export type Criticality = (typeof CRITICALITIES)[number];
export const DEFAULT_BAND_DAYS: Readonly<Record<SlaBand, number>> = { immediate: 2, severe: 7, high: 30, moderate: 90, low: 180 };

export function slaProblems(version: string, days: Record<SlaBand, number>): string[] {
  const problems: string[] = [];
  if (!VERSION.test(version)) problems.push('The SLA version name uses lowercase letters, digits, dots, dashes or underscores.');
  if (SLA_BANDS.some((band) => !Number.isInteger(days[band]) || days[band] < 1 || days[band] > 3650)) problems.push('Each target is 1–3650 days.');
  // A more urgent band never gets more time than a less urgent one.
  for (let index = 1; index < SLA_BANDS.length; index += 1) {
    if (days[SLA_BANDS[index - 1]] > days[SLA_BANDS[index]]) {
      problems.push('Targets must not grow as urgency rises (immediate ≤ severe ≤ high ≤ moderate ≤ low).');
      break;
    }
  }
  return problems;
}

export function slaBody(version: string, criticality: Criticality, days: Record<SlaBand, number>) {
  return { schemaVersion: 'sla-policy-v1' as const, version, criticality, bandDays: { ...days } };
}

// --- Gitea ------------------------------------------------------------------

export function bindingProblems(repositoryId: string, giteaRepositoryId: string, fullName: string): string[] {
  const problems: string[] = [];
  if (!UUID.test(repositoryId)) problems.push('Choose a Repocheck repository.');
  if (!/^[1-9]\d{0,17}$/.test(giteaRepositoryId)) problems.push('The Gitea repository ID is a positive number (see the repository settings in Gitea).');
  if (!FULL_NAME.test(fullName) || fullName.length > 201) problems.push('The Gitea name is owner/repository.');
  return problems;
}

export function bindingBody(repositoryId: string, giteaRepositoryId: string, fullName: string): Record<string, unknown> {
  return { schemaVersion: 'gitea-binding-v1', repositoryId, giteaRepositoryId: Number(giteaRepositoryId), fullName };
}

export function disableBindingBody(): Record<string, unknown> {
  return { schemaVersion: 'gitea-binding-disable-v1' };
}
