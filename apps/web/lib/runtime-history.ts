/** Separately retained Collector observations; no assertion about raw availability. */
export const RUNTIME_HISTORY_MAX_BYTES = 1024 * 1024;
export const RUNTIME_HISTORY_RECEIPT_MAX_BYTES = RUNTIME_HISTORY_MAX_BYTES + 2048;
export const RUNTIME_RETIREMENT_BUNDLE_MAX_BYTES = RUNTIME_HISTORY_RECEIPT_MAX_BYTES + 2048;
export const RUNTIME_HISTORY_GAPS = ['docker_unavailable', 'docker_api_incompatible', 'inventory_budget_exceeded', 'invalid_docker_metadata'] as const;
const STATES = ['created', 'restarting', 'running', 'removing', 'paused', 'exited', 'dead', 'unknown'] as const;
export interface RuntimeHistoryProjection {
  schemaVersion: 'collector-normalized-history-v1';
  scope: { organisationId: string; collectorId: string; hostId: string; credentialGeneration: string };
  source: { snapshotId: string; manifestDigest: string; metadataDigest: string };
  sequence: number; revision: number; collectionStartedAt: string; observedAt: string; receivedAt: string;
  complete: boolean; gaps: typeof RUNTIME_HISTORY_GAPS[number][]; previousCompleteSnapshotId: string | null;
  workloads: { containerId: string; imageConfigDigest: string; state: typeof STATES[number]; recordDigest: string }[];
  images: { configDigest: string; recordDigest: string }[];
  eventCount: number; eventSetDigest: string;
}
export interface RuntimeHistoryReceipt {
  schemaVersion: 'collector-normalized-history-receipt-v1'; organisationId: string; collectorId: string; snapshotId: string;
  projectionDigest: string; createdAt: string; minimumRetentionUntil: string; projection: RuntimeHistoryProjection;
}
export function runtimeRetirementPath(retirementId: unknown): string | null {
  return uuid(retirementId) ? `/api/v1/runtime/inventory-retirements/${retirementId}` : null;
}
export function readRuntimeRetirementRecord(raw: unknown, organisationId: string, retirementId?: string) {
  if (!object(raw) || !keys(raw, 'schemaVersion organisationId collectorId snapshotId retirementId requestId manifestDigest sourceMetadataDigest projectionDigest policyVersion logicalBytesRetired retiredAt physicalStorageReclaimed')
      || raw.schemaVersion !== 'collector-inventory-retirement-read-v1'
      || !uuid(organisationId) || raw.organisationId !== organisationId || !uuid(raw.collectorId) || !uuid(raw.snapshotId)
      || !digest(raw.manifestDigest) || !digest(raw.sourceMetadataDigest) || !digest(raw.projectionDigest)
      || !uuid(raw.retirementId) || retirementId !== undefined && raw.retirementId !== retirementId || !uuid(raw.requestId)
      || !count(raw.logicalBytesRetired, 1, RUNTIME_HISTORY_MAX_BYTES) || raw.physicalStorageReclaimed !== null
      || !instant(raw.retiredAt) || raw.policyVersion !== 'complete-inventory-v1' && raw.policyVersion !== 'incomplete-inventory-v1') return null;
  return {
    schemaVersion: raw.schemaVersion, organisationId, retirementId: raw.retirementId, requestId: raw.requestId,
    collectorId: raw.collectorId, snapshotId: raw.snapshotId,
    manifestDigest: raw.manifestDigest, sourceMetadataDigest: raw.sourceMetadataDigest, projectionDigest: raw.projectionDigest,
    retiredAt: raw.retiredAt, logicalBytesRetired: raw.logicalBytesRetired, policyVersion: raw.policyVersion, physicalStorageReclaimed: null,
  };
}
export function readRuntimeInventoryRetirement(raw: unknown, receipt: RuntimeHistoryReceipt) {
  const record = readRuntimeRetirementRecord(raw, receipt.organisationId);
  const policyVersion = receipt.projection.complete ? 'complete-inventory-v1' : 'incomplete-inventory-v1';
  return record && record.collectorId === receipt.collectorId && record.snapshotId === receipt.snapshotId
    && record.manifestDigest === receipt.projection.source.manifestDigest && record.sourceMetadataDigest === receipt.projection.source.metadataDigest
    && record.projectionDigest === receipt.projectionDigest && record.policyVersion === policyVersion
    && micros(record.retiredAt) >= micros(receipt.projection.receivedAt) + 30n * 86400000000n ? record : null;
}
export function runtimeHistoryConfiguration(projection: RuntimeHistoryProjection, configDigest: string | null) {
  return configDigest === null ? { images: projection.images, workloads: projection.workloads } : {
    images: projection.images.filter(item => item.configDigest === configDigest),
    workloads: projection.workloads.filter(item => item.imageConfigDigest === configDigest),
  };
}
function object(v: unknown): v is Record<string, unknown> { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function keys(v: Record<string, unknown>, names: string): boolean { const all = names.split(' '); return Object.keys(v).length === all.length && all.every(k => Object.hasOwn(v, k)); }
function uuid(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v); }
function digest(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && /^sha256:[0-9a-f]{64}$/.test(v); }
function hex(v: unknown): v is string { return typeof v === 'string' && v.length === 64 && /^[0-9a-f]{64}$/.test(v); }
function count(v: unknown, min: number, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max; }
function instant(v: unknown): v is string { return typeof v === 'string' && v.length === 27 && !v.startsWith('0000') && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`; }
function gaps(v: unknown): v is RuntimeHistoryProjection['gaps'] {
  if (!Array.isArray(v) || v.length > 4) return false;
  let previous = '';
  for (const gap of v) { if (typeof gap !== 'string' || !RUNTIME_HISTORY_GAPS.some(known => known === gap) || gap <= previous) return false; previous = gap; }
  return true;
}
function micros(v: string): bigint { return BigInt(Date.parse(v)) * 1000n + BigInt(v.slice(23, 26)); }
function canonical(v: unknown): string { return Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : object(v) ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v); }
function bounded(v: unknown): boolean { try { return new TextEncoder().encode(canonical(v)).length <= RUNTIME_HISTORY_MAX_BYTES; } catch { return false; } }
export function runtimeHistoryPath(collectorId: unknown, snapshotId: unknown): string | null { return uuid(collectorId) && uuid(snapshotId) ? `/api/v1/collectors/${collectorId}/inventory/history/${snapshotId}` : null; }
export function readRuntimeHistory(raw: unknown, organisationId: string, collectorId: string, snapshotId: string, expectedManifestDigest?: string): RuntimeHistoryReceipt | null {
  if (![organisationId, collectorId, snapshotId].every(uuid) || expectedManifestDigest !== undefined && !digest(expectedManifestDigest) || !object(raw) || !keys(raw, 'schemaVersion organisationId collectorId snapshotId projectionDigest createdAt minimumRetentionUntil projection') || raw.schemaVersion !== 'collector-normalized-history-receipt-v1' || raw.organisationId !== organisationId || raw.collectorId !== collectorId || raw.snapshotId !== snapshotId || !digest(raw.projectionDigest) || !instant(raw.createdAt) || !instant(raw.minimumRetentionUntil)) return null;
  const p = raw.projection;
  if (!object(p) || !keys(p, 'schemaVersion scope source sequence revision collectionStartedAt observedAt receivedAt complete gaps previousCompleteSnapshotId workloads images eventCount eventSetDigest') || p.schemaVersion !== 'collector-normalized-history-v1' || !bounded(p) || !object(p.scope) || !keys(p.scope, 'organisationId collectorId hostId credentialGeneration') || p.scope.organisationId !== organisationId || p.scope.collectorId !== collectorId || !uuid(p.scope.hostId) || !uuid(p.scope.credentialGeneration) || !object(p.source) || !keys(p.source, 'snapshotId manifestDigest metadataDigest') || p.source.snapshotId !== snapshotId || !digest(p.source.manifestDigest) || expectedManifestDigest !== undefined && p.source.manifestDigest !== expectedManifestDigest || !digest(p.source.metadataDigest) || !count(p.sequence, 1, Number.MAX_SAFE_INTEGER) || !count(p.revision, 1, Number.MAX_SAFE_INTEGER) || !instant(p.collectionStartedAt) || !instant(p.observedAt) || !instant(p.receivedAt) || typeof p.complete !== 'boolean' || !gaps(p.gaps) || p.complete !== (p.gaps.length === 0) || !(p.previousCompleteSnapshotId === null || uuid(p.previousCompleteSnapshotId) && p.previousCompleteSnapshotId !== snapshotId) || !count(p.eventCount, 0, 3072) || !digest(p.eventSetDigest) || !Array.isArray(p.workloads) || p.workloads.length > 512 || !Array.isArray(p.images) || p.images.length > 1024) return null;
  const started = micros(p.collectionStartedAt), observed = micros(p.observedAt), received = micros(p.receivedAt);
  if (started > observed || observed - started > 300000000n || observed < received - 86400000000n || observed > received + 300000000n || micros(raw.minimumRetentionUntil) !== received + 365n * 86400000000n) return null;
  const images: RuntimeHistoryProjection['images'] = [];
  for (const item of p.images) { if (!object(item) || !keys(item, 'configDigest recordDigest') || !digest(item.configDigest) || !digest(item.recordDigest) || images.length > 0 && images[images.length - 1].configDigest >= item.configDigest) return null; images.push({ configDigest: item.configDigest, recordDigest: item.recordDigest }); }
  const configs = new Set(images.map(item => item.configDigest)), workloads: RuntimeHistoryProjection['workloads'] = [];
  for (const item of p.workloads) {
    if (!object(item) || !keys(item, 'containerId imageConfigDigest state recordDigest') || !hex(item.containerId) || !digest(item.imageConfigDigest) || !digest(item.recordDigest) || !STATES.some(s => s === item.state) || workloads.length > 0 && workloads[workloads.length - 1].containerId >= item.containerId || p.complete && !configs.has(item.imageConfigDigest)) return null;
    workloads.push({ containerId: item.containerId, imageConfigDigest: item.imageConfigDigest, state: item.state as typeof STATES[number], recordDigest: item.recordDigest });
  }
  return { schemaVersion: 'collector-normalized-history-receipt-v1', organisationId, collectorId, snapshotId, projectionDigest: raw.projectionDigest, createdAt: raw.createdAt, minimumRetentionUntil: raw.minimumRetentionUntil, projection: { schemaVersion: 'collector-normalized-history-v1', scope: { organisationId, collectorId, hostId: p.scope.hostId, credentialGeneration: p.scope.credentialGeneration }, source: { snapshotId, manifestDigest: p.source.manifestDigest, metadataDigest: p.source.metadataDigest }, sequence: p.sequence, revision: p.revision, collectionStartedAt: p.collectionStartedAt, observedAt: p.observedAt, receivedAt: p.receivedAt, complete: p.complete, gaps: p.gaps as RuntimeHistoryProjection['gaps'], previousCompleteSnapshotId: p.previousCompleteSnapshotId, workloads, images, eventCount: p.eventCount, eventSetDigest: p.eventSetDigest } };
}
export async function verifyRuntimeHistory(value: RuntimeHistoryReceipt): Promise<boolean> {
  try { const parsed = readRuntimeHistory(value, value.organisationId, value.collectorId, value.snapshotId); if (!parsed) return false; const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(parsed.projection))); return `sha256:${Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('')}` === parsed.projectionDigest; } catch { return false; }
}

export function encodeRuntimeHistoryReceipt(receipt: RuntimeHistoryReceipt): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(canonical(receipt));
}

type RuntimeRetirementRecord = NonNullable<ReturnType<typeof readRuntimeRetirementRecord>>;

export function encodeRuntimeRetirementBundle(receipt: RuntimeHistoryReceipt, retirement: RuntimeRetirementRecord): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(canonical({
    schemaVersion: 'collector-inventory-retirement-bundle-v1', receipt, retirement,
  }));
}

export function readRuntimeRetirementBundle(
  raw: unknown, organisationId: string, collectorId: string, snapshotId: string, manifestDigest: string, retirementId: string,
) {
  if (!object(raw) || !keys(raw, 'schemaVersion receipt retirement') || raw.schemaVersion !== 'collector-inventory-retirement-bundle-v1') return null;
  const receipt = readRuntimeHistory(raw.receipt, organisationId, collectorId, snapshotId, manifestDigest);
  if (!receipt) return null;
  const retirement = readRuntimeInventoryRetirement(raw.retirement, receipt);
  return retirement && retirement.retirementId === retirementId ? { receipt, retirement } : null;
}
