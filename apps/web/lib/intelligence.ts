export type IntelligenceProvider = 'cisa-kev' | 'first-epss';

export interface IntelligenceProviderDTO {
  provider: IntelligenceProvider;
  status: 'fresh' | 'stale' | 'missing';
  snapshotId: string | null;
  contentDigest: string | null;
  sourceTime: string | null;
  fetchedAt: string | null;
  lastSuccessfulRefreshAt: string | null;
  nextAttemptAt: string | null;
  knownExploited: boolean | null;
  epss: string | null;
  percentile: string | null;
  lastErrorCode?: string | null;
}

export interface FindingIntelligenceDTO {
  schemaVersion: 'intel-lookup-v1';
  cveId: string | null;
  asOf: string;
  providers: IntelligenceProviderDTO[];
}

export interface FindingIntelligenceBinding {
  findingId: string;
  organisationId: string;
}

const PROVIDERS: IntelligenceProvider[] = ['cisa-kev', 'first-epss'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Validate before formatting: a missing or corrupt probability must never become zero. */
export function isProbability(value: unknown): value is string {
  return typeof value === 'string' && /^(?:0(?:\.\d{1,32})?|1(?:\.0{1,32})?)$/.test(value);
}

/** Shift the decimal point exactly, without binary floating-point rounding. */
export function formatProbability(value: unknown): string {
  if (!isProbability(value)) return 'Unknown';
  const [whole, fraction = ''] = value.split('.');
  const digits = fraction.padEnd(2, '0');
  const integer = `${whole}${digits.slice(0, 2)}`.replace(/^0+(?=\d)/, '');
  const remainder = digits.slice(2).replace(/0+$/, '');
  return `${integer}${remainder ? `.${remainder}` : ''}%`;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && TIMESTAMP.test(value) && Number.isFinite(Date.parse(value));
}

function nullable(value: unknown, valid: (value: unknown) => boolean): boolean {
  return value === null || valid(value);
}

/** The browser renders only validated API data; provider text is never a URL or HTML. */
export function readFindingIntelligence(value: unknown, expected?: FindingIntelligenceBinding): FindingIntelligenceDTO | null {
  if (!record(value) || value.schemaVersion !== 'intel-lookup-v1' || !timestamp(value.asOf)
    || (expected && (value.findingId !== expected.findingId || value.organisationId !== expected.organisationId))
    || !nullable(value.cveId, (cve) => typeof cve === 'string' && /^CVE-\d{4}-\d{4,19}$/.test(cve))
    || !Array.isArray(value.providers) || value.providers.length !== 2) return null;

  const seen = new Set<string>();
  for (const item of value.providers) {
    if (!record(item) || !PROVIDERS.includes(item.provider as IntelligenceProvider)
      || seen.has(item.provider as string) || !['fresh', 'stale', 'missing'].includes(item.status as string)
      || !nullable(item.snapshotId, (id) => typeof id === 'string' && UUID.test(id))
      || !nullable(item.contentDigest, (digest) => typeof digest === 'string' && DIGEST.test(digest))
      || !nullable(item.sourceTime, timestamp) || !nullable(item.fetchedAt, timestamp)
      || !nullable(item.lastSuccessfulRefreshAt, timestamp) || !nullable(item.nextAttemptAt, timestamp)
      || !nullable(item.knownExploited, (known) => typeof known === 'boolean')
      || !nullable(item.epss, isProbability) || !nullable(item.percentile, isProbability)
      || (item.lastErrorCode !== undefined && !nullable(item.lastErrorCode,
        (code) => typeof code === 'string' && /^[A-Za-z0-9_]{1,80}$/.test(code)))) return null;
    if (item.status !== 'missing' && [item.snapshotId, item.contentDigest, item.sourceTime,
      item.fetchedAt, item.lastSuccessfulRefreshAt].some((field) => field === null)) return null;
    if (value.cveId === null && item.status !== 'missing') return null;
    seen.add(item.provider as string);
  }
  return value as unknown as FindingIntelligenceDTO;
}

export function intelligenceProviderRows(data: FindingIntelligenceDTO) {
  return PROVIDERS.map((provider) => {
    const source = data.providers.find((item) => item.provider === provider) ?? null;
    const applicable = data.cveId !== null;
    const available = applicable && source !== null && source.status !== 'missing';
    const value = !applicable ? 'Not applicable' : !available ? 'Unknown'
      : provider === 'cisa-kev'
        ? source.knownExploited === true ? 'Known exploited'
          : source.knownExploited === false ? 'Not listed in this snapshot' : 'Unknown'
        : formatProbability(source.epss);
    return {
      provider,
      label: provider === 'cisa-kev' ? 'CISA KEV' : 'FIRST EPSS',
      status: source?.status ?? 'missing',
      value,
      percentile: available && provider === 'first-epss' ? formatProbability(source.percentile) : 'Unknown',
      source,
    };
  });
}
