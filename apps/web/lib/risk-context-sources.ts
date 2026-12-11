import { formatProbability, isProbability, readFindingIntelligence, type FindingIntelligenceBinding, type IntelligenceProvider } from './intelligence.ts';

export interface RiskContextProviderDTO {
  provider: IntelligenceProvider;
  snapshotId: string;
  contentDigest: string;
  sourceTime: string;
  fetchedAt: string;
  lastSuccessfulRefreshAt: string;
  statusAtSelection: 'fresh' | 'stale_retained';
  knownExploited: boolean | null;
  epss: string | null;
  percentile: string | null;
}

export interface RiskContextSourcesDTO {
  schemaVersion: 'risk-context-sources-v1';
  contextId: string;
  contentDigest: string;
  createdAt: string;
  cveId: string;
  baseSourceDigest: string | null;
  providers: RiskContextProviderDTO[];
}

export type RiskContextSourcesState =
  | { status: 'bound'; sources: RiskContextSourcesDTO }
  | { status: 'legacy' }
  | { status: 'invalid' };

const PROVIDERS: IntelligenceProvider[] = ['cisa-kev', 'first-epss'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const BARE_DIGEST = /^[0-9a-f]{64}$/;
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/;
const SOURCE_KEYS = ['schemaVersion', 'contextId', 'contentDigest', 'createdAt', 'cveId', 'baseSourceDigest', 'providers'];
const PROVIDER_KEYS = ['provider', 'snapshotId', 'contentDigest', 'sourceTime', 'fetchedAt',
  'lastSuccessfulRefreshAt', 'statusAtSelection', 'knownExploited', 'epss', 'percentile'];

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.test(value);
}

function utcTimestamp(value: unknown): value is string {
  if (!matches(value, UTC_TIMESTAMP)) return false;
  const parsed = Date.parse(value);
  // Date.parse can normalize impossible dates; do not display them as evidence.
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 19) === value.slice(0, 19);
}

function nullable(value: unknown, valid: (value: unknown) => boolean): boolean {
  return value === null || valid(value);
}

/** Check the retained projection and its exact reference before displaying provenance. */
export function readRiskContextSources(risk: unknown): RiskContextSourcesState {
  const invalid: RiskContextSourcesState = { status: 'invalid' };
  if (!record(risk) || !record(risk.inputSnapshot) || risk.inputSnapshot.schemaVersion !== 'risk-input-v1'
    || !record(risk.inputSnapshot.context)) return invalid;
  const context = risk.inputSnapshot.context;
  if (context.schemaVersion === 'risk-context-v1') {
    return risk.contextSources === null || risk.contextSources === undefined ? { status: 'legacy' } : invalid;
  }
  if (context.schemaVersion !== 'risk-context-v2' || !matches(context.intelligenceContextId, UUID)
    || !matches(context.sourceDigest, BARE_DIGEST)) return invalid;
  const value = risk.contextSources;
  if (!record(value) || !exactKeys(value, SOURCE_KEYS) || value.schemaVersion !== 'risk-context-sources-v1'
    || !matches(value.contextId, UUID) || !matches(value.contentDigest, DIGEST)
    || value.contextId !== context.intelligenceContextId || value.contentDigest !== `sha256:${context.sourceDigest}`
    || !utcTimestamp(value.createdAt) || !matches(value.cveId, /^CVE-\d{4}-\d{4,19}$/)
    || !nullable(value.baseSourceDigest, (digest) => matches(digest, DIGEST))
    || !Array.isArray(value.providers) || value.providers.length < 1 || value.providers.length > 2) return invalid;

  let previousProvider = -1;
  for (const item of value.providers) {
    if (!record(item) || !exactKeys(item, PROVIDER_KEYS)) return invalid;
    const providerIndex = PROVIDERS.indexOf(item.provider as IntelligenceProvider);
    if (providerIndex <= previousProvider || providerIndex === -1
      || !matches(item.snapshotId, UUID) || !matches(item.contentDigest, DIGEST)
      || !utcTimestamp(item.sourceTime) || !utcTimestamp(item.fetchedAt) || !utcTimestamp(item.lastSuccessfulRefreshAt)
      || (item.statusAtSelection !== 'fresh' && item.statusAtSelection !== 'stale_retained')
      || !nullable(item.knownExploited, (known) => typeof known === 'boolean')
      || !nullable(item.epss, isProbability) || !nullable(item.percentile, isProbability)) return invalid;
    if (item.provider === 'cisa-kev'
      && (item.knownExploited !== true || item.epss !== null || item.percentile !== null)) return invalid;
    if (item.provider === 'first-epss'
      && (item.knownExploited !== null || item.epss === null || item.percentile === null)) return invalid;
    previousProvider = providerIndex;
  }
  return { status: 'bound', sources: value as unknown as RiskContextSourcesDTO };
}

/** Captured labels never depend on today's provider freshness or the browser clock. */
export function riskContextProviderRows(data: RiskContextSourcesDTO) {
  return data.providers.map((source) => ({
    provider: source.provider,
    label: source.provider === 'cisa-kev' ? 'CISA KEV' : 'FIRST EPSS',
    statusLabel: source.statusAtSelection === 'fresh' ? 'Fresh when selected' : 'Stale retained input',
    value: source.provider === 'cisa-kev'
      ? source.knownExploited === true ? 'Known exploited'
        : source.knownExploited === false ? 'Not listed in this snapshot' : 'Unknown'
      : formatProbability(source.epss),
    percentile: formatProbability(source.percentile),
    source,
  }));
}

export function readCapturedIntelligence(
  raw: unknown,
  expected: FindingIntelligenceBinding,
  cveId: string,
  captured: RiskContextProviderDTO,
) {
  const data = readFindingIntelligence(raw, expected);
  if (!data || data.cveId !== cveId) return null;
  const source = data.providers.find(item => item.provider === captured.provider);
  if (!source || source.status === 'missing' || source.snapshotId !== captured.snapshotId
    || source.contentDigest !== captured.contentDigest || source.knownExploited !== captured.knownExploited
    || source.epss !== captured.epss || source.percentile !== captured.percentile
    || data.providers.some(item => item.provider !== captured.provider && (item.status !== 'missing' || item.snapshotId !== null))) return null;
  return { source, asOf: data.asOf };
}
