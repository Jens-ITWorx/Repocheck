/** Two fixed public feeds. Configuration never authorises arbitrary fetch URLs. */
export const INTELLIGENCE_PROVIDERS = ['cisa-kev', 'first-epss'] as const;
export type IntelligenceProvider = typeof INTELLIGENCE_PROVIDERS[number];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CVE = /^CVE-[0-9]{4}-[0-9]{4,19}$/;
function record(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function exact(raw: Record<string, unknown>, fields: string[]): boolean { return Object.keys(raw).sort().join('|') === [...fields].sort().join('|'); }
function id(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 36 && UUID.test(raw); }
function revision(raw: unknown): raw is number { return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0; }
function instant(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 27 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw) && !raw.startsWith('0000') && Number.isFinite(Date.parse(raw)) && new Date(raw).toISOString() === `${raw.slice(0, 23)}Z`; }
function nullableInstant(raw: unknown): raw is string | null { return raw === null || instant(raw); }
export function isIntelligenceProvider(raw: unknown): raw is IntelligenceProvider { return raw === 'cisa-kev' || raw === 'first-epss'; }
function cves(raw: unknown, provider: IntelligenceProvider, sorted: boolean): string[] | null {
  if (!Array.isArray(raw) || raw.length > 100 || raw.some(item => typeof item !== 'string' || item.length > 32 || item.trim() !== item || !CVE.test(item)) || new Set(raw).size !== raw.length || raw.join(',').length > 2000 || provider === 'cisa-kev' && raw.length !== 0) return null;
  const canonical = [...raw].sort() as string[];
  return sorted && canonical.some((item, index) => item !== raw[index]) ? null : canonical;
}
export interface IntelligenceProviderState {
  provider: IntelligenceProvider; revision: number; enabled: boolean; requestedCves: string[];
  updatedAt: string | null; updatedBy: { actorType: 'user'; actorId: string } | null;
  lastSuccessfulRefreshAt: string | null; nextAttemptAt: string | null; refreshInProgress: boolean;
  snapshotId: string | null; lastErrorCode: 'INTELLIGENCE_PROVIDER_UNAVAILABLE' | null;
}
export interface IntelligenceManagement { schemaVersion: 'intelligence-management-v1'; organisationId: string; dispatchAvailable: boolean; providers: [IntelligenceProviderState, IntelligenceProviderState] }
function readProvider(raw: unknown, expected: IntelligenceProvider): IntelligenceProviderState | null {
  if (!record(raw) || !exact(raw, ['provider', 'revision', 'enabled', 'requestedCves', 'updatedAt', 'updatedBy', 'lastSuccessfulRefreshAt', 'nextAttemptAt', 'refreshInProgress', 'snapshotId', 'lastErrorCode']) || raw.provider !== expected || !revision(raw.revision) || typeof raw.enabled !== 'boolean' || !nullableInstant(raw.updatedAt) || !nullableInstant(raw.lastSuccessfulRefreshAt) || !nullableInstant(raw.nextAttemptAt) || typeof raw.refreshInProgress !== 'boolean' || !(raw.snapshotId === null || id(raw.snapshotId)) || !(raw.lastErrorCode === null || raw.lastErrorCode === 'INTELLIGENCE_PROVIDER_UNAVAILABLE')) return null;
  const requestedCves = cves(raw.requestedCves, expected, true);
  if (requestedCves === null) return null;
  let updatedBy: IntelligenceProviderState['updatedBy'] = null;
  if (raw.updatedBy !== null) {
    if (!record(raw.updatedBy) || !exact(raw.updatedBy, ['actorType', 'actorId']) || raw.updatedBy.actorType !== 'user' || !id(raw.updatedBy.actorId)) return null;
    updatedBy = { actorType: 'user', actorId: raw.updatedBy.actorId };
  }
  if (raw.revision === 0 ? raw.enabled || requestedCves.length !== 0 || raw.updatedAt !== null || updatedBy !== null : raw.updatedAt === null || updatedBy === null) return null;
  if ((raw.snapshotId === null) !== (raw.lastSuccessfulRefreshAt === null) || raw.refreshInProgress && raw.nextAttemptAt === null || raw.lastErrorCode !== null && raw.nextAttemptAt === null || raw.lastSuccessfulRefreshAt !== null && (raw.nextAttemptAt === null || raw.lastSuccessfulRefreshAt > raw.nextAttemptAt)) return null;
  return { provider: expected, revision: raw.revision, enabled: raw.enabled, requestedCves, updatedAt: raw.updatedAt, updatedBy, lastSuccessfulRefreshAt: raw.lastSuccessfulRefreshAt, nextAttemptAt: raw.nextAttemptAt, refreshInProgress: raw.refreshInProgress, snapshotId: raw.snapshotId, lastErrorCode: raw.lastErrorCode };
}
export function readIntelligenceManagement(raw: unknown, organisationId: string): IntelligenceManagement | null {
  if (!id(organisationId) || !record(raw) || !exact(raw, ['schemaVersion', 'organisationId', 'dispatchAvailable', 'providers']) || raw.schemaVersion !== 'intelligence-management-v1' || raw.organisationId !== organisationId || typeof raw.dispatchAvailable !== 'boolean' || !Array.isArray(raw.providers) || raw.providers.length !== 2) return null;
  const kev = readProvider(raw.providers[0], 'cisa-kev'), epss = readProvider(raw.providers[1], 'first-epss');
  return kev && epss ? { schemaVersion: 'intelligence-management-v1', organisationId, dispatchAvailable: raw.dispatchAvailable, providers: [kev, epss] } : null;
}

export function readProviderSnapshot(raw: unknown, organisationId: string, provider: IntelligenceProvider, snapshotId: string) {
  if (!record(raw) || !exact(raw, ['schemaVersion', 'organisationId', 'provider', 'snapshotId', 'contentDigest', 'sourceTime', 'fetchedAt', 'asOf', 'status']) ||
      raw.schemaVersion !== 'intelligence-provider-snapshot-v1' || !id(organisationId) || raw.organisationId !== organisationId ||
      !isIntelligenceProvider(provider) || raw.provider !== provider || !id(snapshotId) || raw.snapshotId !== snapshotId ||
      typeof raw.contentDigest !== 'string' || raw.contentDigest.length !== 71 || !/^sha256:[a-f0-9]{64}$/.test(raw.contentDigest) ||
      !instant(raw.sourceTime) || !instant(raw.fetchedAt) || !instant(raw.asOf) || raw.sourceTime > raw.fetchedAt ||
      (raw.status !== 'fresh' && raw.status !== 'stale') || raw.status === 'fresh' && raw.fetchedAt > raw.asOf) return null;
  return { contentDigest: raw.contentDigest, sourceTime: raw.sourceTime, fetchedAt: raw.fetchedAt, asOf: raw.asOf, status: raw.status };
}

export interface IntelligenceConfigurationRequest { schemaVersion: 'intelligence-configuration-request-v1'; expectedRevision: number; enabled: boolean; requestedCves: string[] }
export function intelligenceConfigurationRequest(provider: unknown, expectedRevision: unknown, enabled: unknown, requestedCves: unknown): IntelligenceConfigurationRequest | null {
  if (!isIntelligenceProvider(provider) || !revision(expectedRevision) || expectedRevision === Number.MAX_SAFE_INTEGER || typeof enabled !== 'boolean') return null;
  const checked = cves(requestedCves, provider, false);
  return checked === null ? null : { schemaVersion: 'intelligence-configuration-request-v1', expectedRevision, enabled, requestedCves: checked };
}
export function parseIntelligenceCves(value: string): string[] | null {
  if (value.length > 4096) return null;
  const values = value.trim() ? value.trim().split(/[\s,]+/) : [];
  return cves(values, 'first-epss', false);
}
/** Enabled EPSS without a fixed selection looks up the active CVE findings. */
export function epssSelection(provider: Pick<IntelligenceProviderState, 'enabled' | 'requestedCves'>): string {
  if (provider.requestedCves.length) return `Fixed selection: ${provider.requestedCves.join(', ')}`;
  return provider.enabled ? 'Follows the active CVE findings' : 'None';
}
export function intelligenceConfigurationPath(provider: unknown): string | null { return isIntelligenceProvider(provider) ? `/api/v1/intelligence/providers/${provider}/configuration` : null; }
export function matchesIntelligenceConfiguration(raw: unknown, previous: IntelligenceManagement, provider: IntelligenceProvider, body: IntelligenceConfigurationRequest, actorId: string): IntelligenceManagement | null {
  const updated = readIntelligenceManagement(raw, previous.organisationId);
  const before = previous.providers.find(item => item.provider === provider), after = updated?.providers.find(item => item.provider === provider);
  const checked = intelligenceConfigurationRequest(provider, body.expectedRevision, body.enabled, body.requestedCves);
  if (!checked || !id(actorId) || !before || !after || body.expectedRevision !== before.revision || after.revision !== before.revision + 1 || after.enabled !== body.enabled || after.requestedCves.join(',') !== checked.requestedCves.join(',') || after.updatedBy?.actorId !== actorId) return null;
  return updated;
}
