/** Original bytes stay local until explicit submission; the API verifies content semantics. */
export const ARTIFACT_MANIFEST_MAX_BYTES = 1024 * 1024;
export const ARTIFACT_REQUEST_MAX_BYTES = 8 * ARTIFACT_MANIFEST_MAX_BYTES + 16384;
export const ARTIFACT_IMPORT_MAX_BYTES = ARTIFACT_REQUEST_MAX_BYTES + 512;
export const ARTIFACT_SBOM_PAGE_SIZE = 25;
export const ARTIFACT_SBOM_MAX_OFFSET = 100000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const MEDIA = ['application/vnd.oci.image.manifest.v1+json', 'application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.v2+json', 'application/vnd.docker.distribution.manifest.list.v2+json'] as const;
const PREPARED_FIELDS = 'artifactDigest componentId configDigest limit manifests offset schemaVersion';
const EXACT_PREPARED_FIELDS = 'artifactDigest componentId configDigest limit manifests offset sbomId schemaVersion';
const SCOPED_EXPORT = 'runtime-artifact-observation-proof-v1';
const EXACT_SCOPED_EXPORT = 'runtime-artifact-observation-proof-v2';
function record(v: unknown): v is Record<string, unknown> { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function keys(v: Record<string, unknown>, expected: string) { const list = expected.split(' '); return Object.keys(v).length === list.length && list.every(key => Object.hasOwn(v, key)); }
function text(v: unknown, re: RegExp): v is string { return typeof v === 'string' && re.exec(v)?.[0] === v; }
function count(v: unknown, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= max; }
function pageOffset(value: unknown): value is number {
  return count(value, ARTIFACT_SBOM_MAX_OFFSET) && value % ARTIFACT_SBOM_PAGE_SIZE === 0;
}

/** A page hint is navigation only. It carries no result or inventory authority. */
export function readRuntimeArtifactFocusOffset(values: readonly string[]): number {
  if (values.length !== 1 || !text(values[0], /^[1-9][0-9]{0,5}$/)) return 0;
  const value = Number(values[0]);
  return pageOffset(value) ? value : 0;
}
function instant(v: unknown): v is string { if (typeof v !== 'string' || v.length !== 27 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) || !Number.isFinite(Date.parse(v))) return false; return new Date(v).toISOString().slice(0, 23) === v.slice(0, 23); }
export interface RuntimeArtifactSource {
  organisationId: string; collectorId: string; snapshotId: string; sourceInventoryDigest: string;
  observedAt: string; receivedAt: string; configDigest: string; observedWorkloadCount: number;
}
export interface RuntimeArtifactPathEntry { digest: string; mediaType: typeof MEDIA[number]; sizeBytes: number }
export interface RuntimeArtifactReview {
  readonly artifactDigest: string; readonly configDigest: string; readonly componentId: string | null;
  readonly manifests: readonly string[]; readonly path: readonly RuntimeArtifactPathEntry[];
}
export interface RuntimeArtifactResult extends RuntimeArtifactSource {
  schemaVersion: 'runtime-artifact-link-result-v2' | 'runtime-artifact-link-result-v3'; queriedAt: string; artifactDigest: string; componentId: string | null;
  sbomId?: string;
  path: RuntimeArtifactPathEntry[]; sboms: { sbomId: string; evidenceId: string; format: 'cyclonedx-json' | 'spdx-json'; adapterVersion: string; componentCount: number; registeredAt: string }[];
  offset: number; limit: typeof ARTIFACT_SBOM_PAGE_SIZE; nextOffset: number | null;
  semantics: { authority: 'verified_content_digest_path'; runtimePresence: 'collector_reported_at_snapshot'; sbomEvidence: 'declared_in_sbom'; reachability: 'not_assessed'; overallClean: null; signatureSourceTestTrust: 'not_assessed'; proofRetained: false };
}
export function runtimeArtifactPath(collectorId: string, snapshotId: string): string {
  if (!text(collectorId, UUID) || !text(snapshotId, UUID)) throw new Error('Select an exact Collector and inventory snapshot.');
  return `/api/v1/collectors/${collectorId}/inventory/snapshots/${snapshotId}/artifact-links/query`;
}
export function runtimeArtifactPage(collectorId: string, snapshotId: string, configDigest: string, componentId: string | null = null, artifactDigest: string | null = null, manifestDigest: string | null = null, sbomId: string | null = null): string {
  runtimeArtifactPath(collectorId, snapshotId);
  if (!text(configDigest, DIGEST) || componentId !== null && !text(componentId, UUID) || artifactDigest !== null && !text(artifactDigest, DIGEST)
      || manifestDigest !== null && !text(manifestDigest, DIGEST) || sbomId !== null && (!text(sbomId, UUID) || artifactDigest === null)) throw new Error('Invalid runtime artifact selection.');
  const query = new URLSearchParams({ snapshotId, configDigest });
  if (componentId) query.set('componentId', componentId);
  if (artifactDigest) query.set('artifactDigest', artifactDigest);
  if (manifestDigest) query.set('manifestDigest', manifestDigest);
  if (sbomId) query.set('sbomId', sbomId);
  return `/runtime/${collectorId}/artifacts?${query}`;
}
export function runtimeInventoryPage(collectorId: string, snapshotId: string | null = null, componentId: string | null = null, configDigest: string | null = null, artifactDigest: string | null = null, manifestDigest: string | null = null, sbomId: string | null = null): string | null {
  if (!text(collectorId, UUID) || snapshotId !== null && !text(snapshotId, UUID) || componentId !== null && !text(componentId, UUID) || configDigest !== null && (snapshotId === null || !text(configDigest, DIGEST)) || artifactDigest !== null && !text(artifactDigest, DIGEST)) return null;
  if (manifestDigest !== null && (snapshotId === null || !text(manifestDigest, DIGEST))) return null;
  if (sbomId !== null && (!text(sbomId, UUID) || artifactDigest === null)) return null;
  const query = new URLSearchParams();
  if (snapshotId) query.set('snapshotId', snapshotId);
  if (componentId) query.set('componentId', componentId);
  if (configDigest) query.set('configDigest', configDigest);
  if (artifactDigest) query.set('artifactDigest', artifactDigest);
  if (manifestDigest) query.set('manifestDigest', manifestDigest);
  if (sbomId) query.set('sbomId', sbomId);
  return `/runtime/${collectorId}${query.size ? `?${query}` : ''}`;
}
export function runtimeArtifactEvidencePage(evidenceId: unknown): string | null {
  return text(evidenceId, UUID) ? `/evidence/${evidenceId}` : null;
}
export function readRuntimeScanObservation(observation: unknown, targetIdentity: string) {
  if (!record(observation) || !keys(observation, 'collectorId snapshotId configDigest manifestDigest')) return null;
  const { collectorId, snapshotId, configDigest, manifestDigest } = observation;
  if (!text(collectorId, UUID) || !text(snapshotId, UUID) || !text(configDigest, DIGEST)
      || configDigest !== targetIdentity || !text(manifestDigest, DIGEST)) return null;
  return { collectorId, snapshotId, configDigest, manifestDigest };
}
export function runtimeArtifactContext(query: URLSearchParams) {
  const componentId = query.get('componentId'), artifactDigest = query.get('artifactDigest'), sbomId = query.get('sbomId');
  const invalid = ['componentId', 'artifactDigest', 'sbomId'].some(key => query.getAll(key).length > 1)
    || componentId !== null && !text(componentId, UUID)
    || artifactDigest !== null && !text(artifactDigest, DIGEST)
    || sbomId !== null && (artifactDigest === null || !text(sbomId, UUID));
  return { componentId, artifactDigest, sbomId, invalid };
}
export function sbomRuntimeProofDirectory(artifactDigest: unknown, sbomId: unknown): string | null {
  if (!text(artifactDigest, DIGEST) || !text(sbomId, UUID)) return null;
  return `/runtime?${new URLSearchParams({ artifactDigest, sbomId })}`;
}
export function runtimeArtifactSelection(raw: string) {
  const query = new URLSearchParams(raw), context = runtimeArtifactContext(query);
  const snapshotId = query.get('snapshotId'), configDigest = query.get('configDigest'), manifestDigest = query.get('manifestDigest');
  const invalid = context.invalid
    || [...query.keys()].some(key => !['snapshotId', 'configDigest', 'componentId', 'artifactDigest', 'manifestDigest', 'focus', 'sbomId'].includes(key))
    || ['snapshotId', 'configDigest', 'manifestDigest', 'focus'].some(key => query.getAll(key).length > 1)
    || manifestDigest !== null && !text(manifestDigest, DIGEST)
    || !text(snapshotId, UUID) || !text(configDigest, DIGEST);
  return { ...context, snapshotId, configDigest, manifestDigest, invalid };
}
function preparedRequestFields(value: Record<string, unknown>) {
  const fields = value.schemaVersion === 'runtime-artifact-link-query-v3' ? EXACT_PREPARED_FIELDS : PREPARED_FIELDS;
  return Object.fromEntries(fields.split(' ').map(key => [key, value[key]]));
}

function observationScope(source: RuntimeArtifactSource) {
  const { organisationId, collectorId, snapshotId, sourceInventoryDigest } = source;
  if (![organisationId, collectorId, snapshotId].every(value => text(value, UUID)) || !text(sourceInventoryDigest, DIGEST)) {
    throw new Error('Select a verified inventory observation.');
  }
  return { organisationId, collectorId, snapshotId, sourceInventoryDigest };
}

function scopedRequest(value: Record<string, unknown>, source: RuntimeArtifactSource) {
  const schemaVersion = value.schemaVersion === 'runtime-artifact-link-query-v3' ? EXACT_SCOPED_EXPORT : SCOPED_EXPORT;
  return { schemaVersion, observation: observationScope(source), request: preparedRequestFields(value) };
}

/** Load the canonical offline request as local proof inputs. */
export function readPreparedRuntimeArtifactRequest(raw: Uint8Array, configDigest: string, requiredComponent: string | null, requiredArtifact: string | null = null, source?: RuntimeArtifactSource, requiredSbom: string | null = null) {
  if (!raw.byteLength || raw.byteLength > ARTIFACT_IMPORT_MAX_BYTES) return null;
  try {
    const encoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
    const envelope: unknown = JSON.parse(encoded);
    const scoped = record(envelope) && (envelope.schemaVersion === SCOPED_EXPORT || envelope.schemaVersion === EXACT_SCOPED_EXPORT);
    const value = scoped ? envelope.request : envelope;
    if (scoped ? !source || source.configDigest !== configDigest : raw.byteLength > ARTIFACT_REQUEST_MAX_BYTES) return null;
    if (!record(value)) return null;
    const exact = value.schemaVersion === 'runtime-artifact-link-query-v3';
    const sbomId = exact && text(value.sbomId, UUID) ? value.sbomId : null;
    if (!keys(value, exact ? EXACT_PREPARED_FIELDS : PREPARED_FIELDS) ||
        (exact ? sbomId === null || value.offset !== 0 || requiredSbom !== null && sbomId !== requiredSbom
          : value.schemaVersion !== 'runtime-artifact-link-query-v1') ||
        !text(value.artifactDigest, DIGEST) || !text(value.configDigest, DIGEST) || value.configDigest !== configDigest ||
        (value.componentId !== null && !text(value.componentId, UUID)) ||
        (requiredComponent !== null && value.componentId !== requiredComponent) ||
        (requiredArtifact !== null && value.artifactDigest !== requiredArtifact) ||
        !count(value.limit, 25) || value.limit === 0 || !count(value.offset, 100000) ||
        !Array.isArray(value.manifests) || value.manifests.length < 1 || value.manifests.length > 4) return null;
    const manifests: Uint8Array[] = [];
    for (const manifest of value.manifests) {
      if (typeof manifest !== 'string' || !manifest.isWellFormed()) return null;
      const bytes = new TextEncoder().encode(manifest);
      if (!bytes.byteLength || bytes.byteLength > ARTIFACT_MANIFEST_MAX_BYTES) return null;
      manifests.push(bytes);
    }
    // The CLI emits compact sorted JSON. Equality also refuses duplicate
    // envelope keys before the imported values reach the review controls.
    const canonical = scoped ? scopedRequest(value, source!) : preparedRequestFields(value);
    if (JSON.stringify(canonical) !== encoded) return null;
    return { artifactDigest: value.artifactDigest, componentId: value.componentId, sbomId, manifests };
  } catch {
    return null;
  }
}

export async function runtimeManifestDigest(bytes: Uint8Array<ArrayBuffer>): Promise<string | null> {
  if (bytes.byteLength === 0 || bytes.byteLength > ARTIFACT_MANIFEST_MAX_BYTES) return null;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return `sha256:${Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** Hash-only local review: duplicate-key/descriptor/path semantics remain server-authoritative. */
export async function reviewRuntimeArtifactProof(files: readonly Uint8Array[], artifactDigest: string, configDigest: string, componentId: string | null): Promise<RuntimeArtifactReview | null> {
  try {
    if (!text(artifactDigest, DIGEST) || !text(configDigest, DIGEST) || componentId !== null && !text(componentId, UUID) || files.length < 1 || files.length > 4) return null;
    const manifests: string[] = [], path: RuntimeArtifactPathEntry[] = [], seen = new Set<string>();
    for (const file of files) {
      if (!file.byteLength || file.byteLength > ARTIFACT_MANIFEST_MAX_BYTES) return null;
      const raw = new Uint8Array(file), value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
      const parsed: unknown = JSON.parse(value);
      if (!record(parsed) || parsed.schemaVersion !== 2 || !MEDIA.includes(parsed.mediaType as typeof MEDIA[number])) return null;
      const digest = await runtimeManifestDigest(raw);
      if (!digest || seen.has(digest)) return null; seen.add(digest);
      manifests.push(value); path.push(Object.freeze({ digest, mediaType: parsed.mediaType as typeof MEDIA[number], sizeBytes: raw.byteLength }));
    }
    if (path[0]!.digest !== artifactDigest) return null;
    return Object.freeze({ artifactDigest, configDigest, componentId, manifests: Object.freeze(manifests), path: Object.freeze(path) });
  } catch { return null; }
}
export function runtimeArtifactRequest(review: RuntimeArtifactReview, offset = 0, sbomId: string | null = null) {
  if (!pageOffset(offset) || sbomId !== null && (!text(sbomId, UUID) || offset !== 0)) throw new Error('Invalid SBOM selection.');
  return { schemaVersion: sbomId ? 'runtime-artifact-link-query-v3' : 'runtime-artifact-link-query-v2', artifactDigest: review.artifactDigest, configDigest: review.configDigest, componentId: review.componentId, manifests: [...review.manifests], limit: ARTIFACT_SBOM_PAGE_SIZE, offset, ...(sbomId ? { sbomId } : {}) };
}

/** Preserve the reviewed suffix without transferring the root artifact's result. */
export function referencedManifestReview(review: RuntimeArtifactReview, digest: string): RuntimeArtifactReview | null {
  const index = review.path.findIndex(entry => entry.digest === digest);
  if (index < 1) return null;
  return Object.freeze({
    artifactDigest: digest,
    configDigest: review.configDigest,
    componentId: review.componentId,
    manifests: Object.freeze(review.manifests.slice(index)),
    path: Object.freeze(review.path.slice(index)),
  });
}

export function referencedManifestProofPage(result: RuntimeArtifactResult, digest: string): string | null {
  if (!result.path.slice(1).some(entry => entry.digest === digest)) return null;
  return runtimeArtifactPage(result.collectorId, result.snapshotId, result.configDigest, result.componentId, digest, result.sourceInventoryDigest);
}

/** Export the reviewed inputs in the same format accepted by offline import. */
export function preparedRuntimeArtifactRequest(review: RuntimeArtifactReview, sbomId: string | null = null): Uint8Array<ArrayBuffer> {
  const bytes = new TextEncoder().encode(JSON.stringify(preparedRequestFields(offlineRequest(review, sbomId))));
  if (bytes.byteLength > ARTIFACT_REQUEST_MAX_BYTES) throw new Error('Proof request is too large to export.');
  return bytes;
}

export function scopedRuntimeArtifactRequest(review: RuntimeArtifactReview, source: RuntimeArtifactSource, sbomId: string | null = null): Uint8Array<ArrayBuffer> {
  if (review.configDigest !== source.configDigest) throw new Error('Proof configuration differs from the selected observation.');
  const bytes = new TextEncoder().encode(JSON.stringify(scopedRequest(offlineRequest(review, sbomId), source)));
  if (bytes.byteLength > ARTIFACT_IMPORT_MAX_BYTES) throw new Error('Proof request is too large to export.');
  return bytes;
}
function offlineRequest(review: RuntimeArtifactReview, sbomId: string | null) {
  const request = runtimeArtifactRequest(review, 0, sbomId);
  return sbomId ? request : { ...request, schemaVersion: 'runtime-artifact-link-query-v1' };
}
export function readRuntimeArtifactResult(raw: unknown, source: RuntimeArtifactSource, review: RuntimeArtifactReview, offset = 0, sbomId: string | null = null): RuntimeArtifactResult | null {
  const fields = 'schemaVersion organisationId collectorId snapshotId sourceInventoryDigest observedAt receivedAt queriedAt artifactDigest configDigest componentId path observedWorkloadCount sboms offset limit nextOffset semantics';
  if (!record(raw) || !keys(raw, sbomId ? `${fields} sbomId` : fields)
    || raw.schemaVersion !== (sbomId ? 'runtime-artifact-link-result-v3' : 'runtime-artifact-link-result-v2')
    || raw.offset !== offset || raw.limit !== ARTIFACT_SBOM_PAGE_SIZE) return null;
  if (sbomId !== null && (!text(sbomId, UUID) || raw.sbomId !== sbomId || offset !== 0 || raw.nextOffset !== null)) return null;
  if (!text(source.organisationId, UUID) || !text(source.collectorId, UUID) || !text(source.snapshotId, UUID) || !text(source.sourceInventoryDigest, DIGEST) || !text(source.configDigest, DIGEST) || !instant(source.observedAt) || !instant(source.receivedAt) || !count(source.observedWorkloadCount, 512) || !pageOffset(offset)) return null;
  for (const key of ['organisationId', 'collectorId', 'snapshotId', 'sourceInventoryDigest', 'observedAt', 'receivedAt', 'configDigest', 'observedWorkloadCount'] as const) if (raw[key] !== source[key]) return null;
  if (review.configDigest !== source.configDigest || raw.artifactDigest !== review.artifactDigest || raw.componentId !== review.componentId || !instant(raw.queriedAt)) return null;
  if (!Array.isArray(raw.path) || raw.path.length !== review.path.length || raw.path.some((entry, i) => !record(entry) || !keys(entry, 'digest mediaType sizeBytes') || entry.digest !== review.path[i]!.digest || entry.mediaType !== review.path[i]!.mediaType || entry.sizeBytes !== review.path[i]!.sizeBytes)) return null;
  if (!record(raw.semantics) || !keys(raw.semantics, 'authority runtimePresence sbomEvidence reachability overallClean signatureSourceTestTrust proofRetained') || raw.semantics.authority !== 'verified_content_digest_path' || raw.semantics.runtimePresence !== 'collector_reported_at_snapshot' || raw.semantics.sbomEvidence !== 'declared_in_sbom' || raw.semantics.reachability !== 'not_assessed' || raw.semantics.overallClean !== null || raw.semantics.signatureSourceTestTrust !== 'not_assessed' || raw.semantics.proofRetained !== false) return null;
  if (!Array.isArray(raw.sboms) || raw.sboms.length > (sbomId === null ? ARTIFACT_SBOM_PAGE_SIZE : 1) || !(raw.nextOffset === null || raw.nextOffset === offset + ARTIFACT_SBOM_PAGE_SIZE && raw.sboms.length === ARTIFACT_SBOM_PAGE_SIZE)) return null;
  const seen = new Set<string>();
  for (const row of raw.sboms) {
    if (!record(row) || !keys(row, 'sbomId evidenceId format adapterVersion componentCount registeredAt') || !text(row.sbomId, UUID) || !text(row.evidenceId, UUID) || seen.has(row.sbomId) || typeof row.format !== 'string' || !['cyclonedx-json', 'spdx-json'].includes(row.format) || typeof row.adapterVersion !== 'string' || !['cyclonedx-json-v1', 'cyclonedx-json-v2', 'spdx-json-v1'].includes(row.adapterVersion) || !count(row.componentCount, 100000) || !instant(row.registeredAt)) return null;
    if ((row.format === 'spdx-json') !== (row.adapterVersion === 'spdx-json-v1') || sbomId !== null && row.sbomId !== sbomId) return null;
    seen.add(row.sbomId);
  }
  return raw as unknown as RuntimeArtifactResult;
}
