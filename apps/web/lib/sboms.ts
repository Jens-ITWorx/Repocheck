/** SBOM inventory and explicit retained-document reprocessing (S01/S02). Presence is not a finding. */

import { isArtifactDigest, readArtifactDigestSearch } from './artifact-digest.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SPEC_VERSIONS = ['1.4', '1.5', '1.6', 'SPDX-2.2', 'SPDX-2.3'] as const;
const FORMATS = ['cyclonedx-json', 'spdx-json'] as const;
const ADAPTER = /^[a-z][a-z0-9-]{2,31}$/;
const SUBJECT_KINDS = ['artifact', 'repository_revision'] as const;
export const COMPONENT_PAGE_SIZE = 100;

export interface SbomSummary {
  sbomId: string;
  evidenceId: string;
  subjectKind: (typeof SUBJECT_KINDS)[number];
  subjectIdentity: string;
  repositoryId?: string | null;
  specVersion: (typeof SPEC_VERSIONS)[number];
  format: (typeof FORMATS)[number];
  adapterVersion: string;
  componentCount: number;
  dependencyCount: number;
  skippedCount: number;
  cycleCount: number;
  ignoredCount: number;
  supersedesSbomId: string | null;
  warnings: string[];
  createdAt: string;
}

export interface SbomDetail extends SbomSummary {
  serialNumber: string | null;
  supersededBySbomId: string | null;
  ecosystems: Record<string, number>;
}

export interface SbomVersion extends SbomSummary {
  current: boolean;
}

export interface SbomComponent {
  bomRef: string;
  componentId: string;
  purl: string | null;
  ecosystem: string;
  group: string | null;
  name: string;
  version: string | null;
  isRoot: boolean;
  direct: boolean | null;
  licenses: string[];
  dependsOnCount: number;
  dependentCount: number;
}

export interface SbomComponentPage {
  items: SbomComponent[];
  nextOffset: number | null;
}

export interface ComponentUsageItem {
  sbomId: string;
  subjectKind: SbomSummary['subjectKind'];
  subjectIdentity: string;
  version: string | null;
  direct: boolean | null;
  registeredAt: string;
}

export const WARNING_LABELS: Readonly<Record<string, string>> = {
  component_missing_identity: 'Some components had no name or package URL and were skipped.',
  dependency_unknown_ref: 'Some dependencies pointed at components that are not in the SBOM.',
  dependency_cycle: 'The dependency graph contains cycles.',
  file_components_ignored: 'Files listed in the document are not components and were not stored as such.',
  package_multiple_purls: 'Some packages listed more than one package URL; the first in sorted order is used.',
  licenses_truncated: 'Some components list more licences than are stored.',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function text(value: unknown, max = 1024): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function nullableText(value: unknown, max = 1024): value is string | null {
  return value === null || text(value, max);
}

function oneOf<T extends string>(value: unknown, options: readonly T[]): value is T {
  return typeof value === 'string' && (options as readonly string[]).includes(value);
}

function readSummary(value: unknown): SbomSummary | null {
  if (!isRecord(value) || typeof value.sbomId !== 'string' || !UUID.test(value.sbomId)) return null;
  if (typeof value.evidenceId !== 'string' || !UUID.test(value.evidenceId)) return null;
  if (!oneOf(value.subjectKind, SUBJECT_KINDS) || !text(value.subjectIdentity, 256) || !oneOf(value.specVersion, SPEC_VERSIONS)) return null;
  if (!oneOf(value.format, FORMATS) || typeof value.adapterVersion !== 'string' || !ADAPTER.test(value.adapterVersion)) return null;
  if ((value.format === 'spdx-json') !== String(value.specVersion).startsWith('SPDX-')) return null;
  if (value.repositoryId !== undefined && value.repositoryId !== null && (typeof value.repositoryId !== 'string' || !UUID.test(value.repositoryId))) return null;
  if (![value.componentCount, value.dependencyCount, value.skippedCount, value.cycleCount, value.ignoredCount].every(count)) return null;
  if (value.supersedesSbomId !== null && !(typeof value.supersedesSbomId === 'string' && UUID.test(value.supersedesSbomId))) return null;
  if (!Array.isArray(value.warnings) || !value.warnings.every((item) => text(item, 64)) || !text(value.createdAt, 64)) return null;
  return {
    sbomId: value.sbomId, evidenceId: value.evidenceId, subjectKind: value.subjectKind, subjectIdentity: value.subjectIdentity as string,
    ...(value.repositoryId === undefined ? {} : { repositoryId: value.repositoryId as string | null }),
    specVersion: value.specVersion, format: value.format, adapterVersion: value.adapterVersion,
    componentCount: value.componentCount as number, ignoredCount: value.ignoredCount as number,
    supersedesSbomId: value.supersedesSbomId as string | null,
    dependencyCount: value.dependencyCount as number, skippedCount: value.skippedCount as number,
    cycleCount: value.cycleCount as number, warnings: value.warnings as string[], createdAt: value.createdAt as string,
  };
}

export function readSbomList(value: unknown): { items: SbomSummary[]; truncated: boolean } | null {
  if (!isRecord(value) || !Array.isArray(value.items) || typeof value.truncated !== 'boolean') return null;
  const items: SbomSummary[] = [];
  for (const raw of value.items) {
    const item = readSummary(raw);
    if (!item) return null;
    items.push(item);
  }
  return { items, truncated: value.truncated };
}

export const SBOM_CATALOGUE_PAGE_SIZE = 25;
const CATALOGUE_CURSOR = /^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/;
export function sbomCataloguePath(cursor: string | null, artifactDigest: string | null = null): string {
  if (cursor !== null && (cursor.length > 4096 || CATALOGUE_CURSOR.exec(cursor)?.[0] !== cursor)) throw new TypeError('Invalid SBOM cursor');
  const query = new URLSearchParams({ limit: String(SBOM_CATALOGUE_PAGE_SIZE) });
  if (cursor !== null) query.set('cursor', cursor);
  if (artifactDigest !== null) {
    if (!isArtifactDigest(artifactDigest)) throw new TypeError('Invalid artifact digest');
    query.set('artifactDigest', artifactDigest);
  }
  return `/api/v1/sboms/catalogue?${query}`;
}

export function readSbomCatalogue(value: unknown, organisationId: string, after: string | null, artifactDigest: string | null = null): { items: SbomSummary[]; nextCursor: string | null } | null {
  if (!canonicalUuid(organisationId) || !isRecord(value) || value.schemaVersion !== 'sbom-catalogue-page-v1' || value.organisationId !== organisationId
      || (value.artifactDigest ?? null) !== artifactDigest
      || !Array.isArray(value.items) || value.items.length > SBOM_CATALOGUE_PAGE_SIZE) return null;
  const next = value.nextCursor;
  if (next !== null && (typeof next !== 'string' || next.length > 4096 || CATALOGUE_CURSOR.exec(next)?.[0] !== next || next === after || value.items.length !== SBOM_CATALOGUE_PAGE_SIZE)) return null;
  const items: SbomSummary[] = [], ids = new Set<string>();
  let previous: { instant: string; id: string } | null = null;
  for (const raw of value.items) {
    const item = readSummary(raw);
    if (!item || !canonicalUuid(item.sbomId) || !canonicalUuid(item.evidenceId) || ids.has(item.sbomId)) return null;
    if (artifactDigest !== null && (item.subjectKind !== 'artifact' || item.subjectIdentity !== artifactDigest)) return null;
    if (item.subjectKind === 'artifact' ? item.repositoryId !== null || !isArtifactDigest(item.subjectIdentity)
        : !canonicalUuid(item.repositoryId) || /^git:(?:sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})$/.exec(item.subjectIdentity)?.[0] !== item.subjectIdentity) return null;
    const instant = readingInstant(item.createdAt);
    if (instant === null || previous && (instant > previous.instant || instant === previous.instant && item.sbomId >= previous.id)) return null;
    previous = { instant, id: item.sbomId };
    ids.add(item.sbomId);
    items.push(item);
  }
  return { items, nextCursor: next as string | null };
}

export function readSbomDetail(value: unknown, sbomId: string, artifactDigest: string | null = null, evidenceId: string | null = null): SbomDetail | null {
  const summary = readSummary(value);
  if (!summary || summary.sbomId !== sbomId || !isRecord(value)) return null;
  if (artifactDigest !== null && (summary.subjectKind !== 'artifact' || summary.subjectIdentity !== artifactDigest)) return null;
  if (evidenceId !== null && summary.evidenceId !== evidenceId) return null;
  if (!nullableText(value.serialNumber, 256) || !isRecord(value.ecosystems)) return null;
  if (!Object.values(value.ecosystems).every(count)) return null;
  if (value.supersededBySbomId !== null && !(typeof value.supersededBySbomId === 'string' && UUID.test(value.supersededBySbomId))) return null;
  return {
    ...summary, serialNumber: value.serialNumber, supersededBySbomId: value.supersededBySbomId as string | null,
    ecosystems: value.ecosystems as Record<string, number>,
  };
}

export function canReprocessSbom(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && (role === 'security_analyst' || role === 'administrator');
}

export function sbomReprocessBody(): { schemaVersion: 'sbom-reprocess-v1' } {
  return { schemaVersion: 'sbom-reprocess-v1' };
}

function canonicalUuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

function readingInstant(value: string): string | null {
  // The existing API uses UTC datetime.isoformat(): +00:00, with the six-digit
  // fraction omitted when zero. Canonical Z inputs remain compatible as well.
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{6}))?(?:Z|\+00:00)$/.exec(value);
  if (!match || match[0] !== value || value.startsWith('0000')) return null;
  const fraction = match[2] ?? '000000';
  const millis = `${match[1]}.${fraction.slice(0, 3)}Z`;
  const parsed = Date.parse(millis);
  if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== millis) return null;
  return `${match[1]}.${fraction}Z`;
}

export function sbomReprocessPath(sbomId: string): string {
  if (!canonicalUuid(sbomId)) throw new TypeError('Invalid SBOM identity');
  return `/api/v1/sboms/${sbomId}/reprocess`;
}

/** Bind a successful new reading to the exact reviewed document and subject.
 * Adapter selection belongs to the server; no client-side latest-version guess.
 */
export function readSbomReprocessResponse(value: unknown, previous: SbomDetail): SbomDetail | null {
  const old = readSbomDetail(previous, previous.sbomId);
  if (!old || old.supersededBySbomId !== null || !isRecord(value) || typeof value.sbomId !== 'string') return null;
  const current = readSbomDetail(value, value.sbomId);
  if (!current || current.sbomId === old.sbomId || current.supersedesSbomId !== old.sbomId || current.supersededBySbomId !== null
      || ![old.sbomId, old.evidenceId, current.sbomId, current.evidenceId].every(canonicalUuid)
      || current.evidenceId !== old.evidenceId || current.subjectKind !== old.subjectKind || current.subjectIdentity !== old.subjectIdentity
      || current.format !== old.format || current.specVersion !== old.specVersion || current.adapterVersion === old.adapterVersion
      || new RegExp(`^${current.format}-v[1-9][0-9]*$`).exec(current.adapterVersion)?.[0] !== current.adapterVersion) return null;
  if (old.subjectKind === 'artifact') {
    if (!/^sha256:[0-9a-f]{64}$/.exec(old.subjectIdentity)?.[0] || old.subjectIdentity.length !== 71 || old.repositoryId != null || value.repositoryId !== null) return null;
  } else {
    if (!canonicalUuid(old.repositoryId) || value.repositoryId !== old.repositoryId
        || /^git:(?:sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})$/.exec(old.subjectIdentity)?.[0] !== old.subjectIdentity) return null;
  }
  const before = readingInstant(old.createdAt), after = readingInstant(current.createdAt);
  if (before === null || after === null || after < before) return null;
  return current;
}

/** All projections of one document for one subject; exactly one is current. */
export function readSbomVersions(value: unknown, sbomId: string, artifactDigest: string | null = null, evidenceId: string | null = null): SbomVersion[] | null {
  if (!isRecord(value) || value.sbomId !== sbomId || !Array.isArray(value.items)) return null;
  const items: SbomVersion[] = [];
  for (const raw of value.items) {
    const summary = readSummary(raw);
    if (!summary || !isRecord(raw) || typeof raw.current !== 'boolean') return null;
    if (artifactDigest !== null && (summary.subjectKind !== 'artifact' || summary.subjectIdentity !== artifactDigest)) return null;
    if (evidenceId !== null && summary.evidenceId !== evidenceId) return null;
    items.push({ ...summary, current: raw.current });
  }
  if (items.length > 0 && items.filter((item) => item.current).length !== 1) return null;
  return items;
}

export function formatLabel(summary: Pick<SbomSummary, 'format' | 'specVersion'>): string {
  return summary.format === 'spdx-json' ? summary.specVersion.replace('SPDX-', 'SPDX ') : `CycloneDX ${summary.specVersion}`;
}

export function readSbomComponentOffset(value: string | string[] | undefined): number | null {
  if (value === undefined) return 0;
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,5})$/.test(value)) return null;
  const offset = Number(value);
  return offset % COMPONENT_PAGE_SIZE === 0 ? offset : null;
}

export function readSbomReadingScope(artifact: string | string[] | undefined, evidence: string | string[] | undefined) {
  const { artifactDigest, invalid } = readArtifactDigestSearch({ getAll: () => typeof artifact === 'string' ? [artifact] : artifact ?? [] });
  const evidenceId = canonicalUuid(evidence) ? evidence : null;
  return { artifactDigest, evidenceId, invalid: invalid || (evidence !== undefined && (evidenceId === null || artifactDigest === null)) };
}

export function sbomArtifactDetailUrl(sbomId: unknown, artifactDigest: unknown, evidenceId: unknown = null): string | null {
  if (!canonicalUuid(sbomId) || !isArtifactDigest(artifactDigest) || (evidenceId !== null && !canonicalUuid(evidenceId))) return null;
  const query = new URLSearchParams({ artifactDigest });
  if (typeof evidenceId === 'string') query.set('evidenceId', evidenceId);
  return `/sboms/${sbomId}?${query}`;
}

export function sbomComponentPageUrl(sbomId: string, offset: number, artifactDigest: string | null = null, evidenceId: string | null = null): string {
  const detail = sbomArtifactDetailUrl(sbomId, artifactDigest, evidenceId);
  const base = detail ?? `/sboms/${sbomId}`;
  return `${base}${offset ? `${detail ? '&' : '?'}componentOffset=${offset}` : ''}#sbom-components-title`;
}

export function readComponentPage(value: unknown, sbomId: string, offset: number, total: number): SbomComponentPage | null {
  if (sbomId.length !== 36 || !UUID.test(sbomId) || !isRecord(value) || value.sbomId !== sbomId || !Array.isArray(value.items)) return null;
  const end = Math.min(offset + COMPONENT_PAGE_SIZE, total);
  if (value.offset !== offset || value.items.length !== end - offset || value.nextOffset !== (end < total ? end : null)) return null;
  const items: SbomComponent[] = [];
  const seen = new Set<string>();
  for (const raw of value.items) {
    if (!isRecord(raw) || !text(raw.bomRef, 512) || seen.has(raw.bomRef) || !text(raw.name, 256) || !text(raw.ecosystem, 64)) return null;
    if (typeof raw.componentId !== 'string' || raw.componentId.length !== 36 || !UUID.test(raw.componentId)) return null;
    if (!nullableText(raw.purl) || !nullableText(raw.group, 256) || !nullableText(raw.version, 256)) return null;
    if (typeof raw.isRoot !== 'boolean' || !(raw.direct === null || typeof raw.direct === 'boolean')) return null;
    if (!Array.isArray(raw.licenses) || !raw.licenses.every((item) => text(item, 256))) return null;
    if (!count(raw.dependsOnCount) || !count(raw.dependentCount)) return null;
    seen.add(raw.bomRef);
    items.push({
      bomRef: raw.bomRef as string, componentId: raw.componentId, purl: raw.purl, ecosystem: raw.ecosystem as string, group: raw.group,
      name: raw.name as string, version: raw.version, isRoot: raw.isRoot, direct: raw.direct,
      licenses: raw.licenses as string[], dependsOnCount: raw.dependsOnCount, dependentCount: raw.dependentCount,
    });
  }
  return { items, nextOffset: value.nextOffset as number | null };
}

export function readComponentUsage(value: unknown, purl: string): { items: ComponentUsageItem[]; truncated: boolean } | null {
  if (!isRecord(value) || value.purl !== purl || !Array.isArray(value.items) || typeof value.truncated !== 'boolean') return null;
  const items: ComponentUsageItem[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.sbomId !== 'string' || !UUID.test(raw.sbomId)) return null;
    if (!oneOf(raw.subjectKind, SUBJECT_KINDS) || !text(raw.subjectIdentity, 256) || !nullableText(raw.version, 256)) return null;
    if (!(raw.direct === null || typeof raw.direct === 'boolean') || !text(raw.registeredAt, 64)) return null;
    items.push({ sbomId: raw.sbomId, subjectKind: raw.subjectKind, subjectIdentity: raw.subjectIdentity as string,
      version: raw.version, direct: raw.direct, registeredAt: raw.registeredAt as string });
  }
  return { items, truncated: value.truncated };
}

/** A package URL the usage search will accept, or null. */
export function normalisePurl(value: string): string | null {
  const purl = value.trim();
  return purl.startsWith('pkg:') && purl.length >= 5 && purl.length <= 1024 && !/\s/.test(purl) ? purl : null;
}

export function componentUsagePath(purl: string): string {
  return `/api/v1/components?${new URLSearchParams({ purl }).toString()}`;
}

export function componentPagePath(sbomId: string, offset: number): string {
  return `/api/v1/sboms/${sbomId}/components?offset=${offset}&limit=${COMPONENT_PAGE_SIZE}`;
}

export function subjectLabel(summary: Pick<SbomSummary, 'subjectKind' | 'subjectIdentity'>): string {
  const identity = summary.subjectIdentity;
  if (summary.subjectKind === 'artifact') return `Artifact ${identity.slice(0, 19)}…`;
  const revision = identity.split(':').at(-1) ?? identity;
  return `Commit ${revision.slice(0, 12)}`;
}
