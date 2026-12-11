import { runtimeArtifactContext } from './runtime-artifact-links.ts';
import type { CollectorEnrollmentReceipt } from './runtime.ts';

export const INVENTORY_GAPS = ['docker_unavailable', 'docker_api_incompatible', 'inventory_budget_exceeded', 'invalid_docker_metadata'] as const;
export const INVENTORY_PAGE_SIZE = 25;
export const MAX_INVENTORY_OFFSET = 100_000;
export const OBSERVATION_SCAN_PAGE_SIZE = 10;
type Gap = typeof INVENTORY_GAPS[number];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const HEX = /^[a-f0-9]{64}$/;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const HOST = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TAG = /^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,255}$/;
const REPO_DIGEST = /^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,439}@sha256:[a-f0-9]{64}$/;
const STATES = ['created', 'restarting', 'running', 'removing', 'paused', 'exited', 'dead', 'unknown'] as const;
function record(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function text(value: unknown, pattern: RegExp): value is string { return typeof value === 'string' && pattern.exec(value)?.[0] === value; }
function instant(value: unknown): value is string { return typeof value === 'string' && value.length <= 64 && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value)); }
function count(value: unknown, maximum = Number.MAX_SAFE_INTEGER): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= maximum; }
function strings(value: unknown, maximum: number, pattern: RegExp): value is string[] {
  return Array.isArray(value) && value.length <= maximum && value.every(item => text(item, pattern)) && value.every((item, index) => index === 0 || value[index - 1] < item);
}
function nullableInstant(value: unknown): value is string | null { return value === null || instant(value); }
function scope(raw: Record<string, unknown>, id: string, host?: string): boolean { return raw.collectorId === id && text(raw.hostIdentity, HOST) && (host === undefined || raw.hostIdentity === host); }
function validInventoryPage(items: unknown, nextOffset: unknown, offset: number): items is unknown[] {
  return count(offset, MAX_INVENTORY_OFFSET) && Array.isArray(items) && items.length <= INVENTORY_PAGE_SIZE
    && (nextOffset === null || nextOffset === offset + INVENTORY_PAGE_SIZE && items.length === INVENTORY_PAGE_SIZE);
}

export function inventoryWasRetired(error: { status: number; code: string } | null): boolean {
  return error?.status === 410 && error.code === 'COLLECTOR_INVENTORY_RETIRED';
}

export function readCompleteInventoryReceipt(input: string): { snapshotId: string; manifestDigest: string } | null {
  if (input.length > 256) return null;
  const lines = input.replace(/\r?\n$/, '').split(/\r?\n/);
  if (lines.length !== 4 || lines[0] !== 'Collector heartbeat: healthy' || lines[1] !== 'Collector inventory: complete') return null;
  const snapshotPrefix = 'Inventory snapshot ID: ';
  const digestPrefix = 'Inventory manifest SHA-256: ';
  if (!lines[2].startsWith(snapshotPrefix) || !lines[3].startsWith(digestPrefix)) return null;
  const snapshotId = lines[2].slice(snapshotPrefix.length);
  const manifestDigest = lines[3].slice(digestPrefix.length);
  return text(snapshotId, UUID) && text(manifestDigest, DIGEST) ? { snapshotId, manifestDigest } : null;
}

export interface InventorySummary {
  snapshotId: string; credentialGeneration: string; sequence: number; receivedAt: string;
  collectionStartedAt: string; observedAt: string; complete: boolean; gaps: Gap[];
  manifestDigest: string; workloadCount: number; imageCount: number; eventCount: number;
}
export interface InventoryStatus {
  collectorId: string; hostIdentity: string; assessedAt: string; inventoryProfile: 'docker-list-v1' | null;
  freshness: 'never_received' | 'fresh' | 'stale'; lastAttempt: InventorySummary | null; lastComplete: InventorySummary | null;
}
export function readInventorySummary(raw: unknown): InventorySummary | null {
  if (!record(raw) || !text(raw.snapshotId, UUID) || !text(raw.credentialGeneration, UUID) || !count(raw.sequence) || raw.sequence < 1 || !text(raw.manifestDigest, DIGEST)) return null;
  if (!instant(raw.receivedAt) || !instant(raw.collectionStartedAt) || !instant(raw.observedAt) || Date.parse(raw.collectionStartedAt) > Date.parse(raw.observedAt) || Date.parse(raw.observedAt) - Date.parse(raw.collectionStartedAt) > 300000) return null;
  if (typeof raw.complete !== 'boolean' || !Array.isArray(raw.gaps) || raw.gaps.length > 4 || raw.gaps.some(gap => typeof gap !== 'string' || !(INVENTORY_GAPS as readonly string[]).includes(gap))) return null;
  const gaps = raw.gaps;
  if (new Set(gaps).size !== gaps.length || gaps.some((gap, index) => index > 0 && gaps[index - 1] >= gap) || raw.complete !== (gaps.length === 0)) return null;
  if (!count(raw.workloadCount, 512) || !count(raw.imageCount, 1024) || !count(raw.eventCount, 3072)) return null;
  return { snapshotId: raw.snapshotId, credentialGeneration: raw.credentialGeneration, sequence: raw.sequence, receivedAt: raw.receivedAt,
    collectionStartedAt: raw.collectionStartedAt, observedAt: raw.observedAt, complete: raw.complete, gaps: gaps as Gap[], manifestDigest: raw.manifestDigest,
    workloadCount: raw.workloadCount, imageCount: raw.imageCount, eventCount: raw.eventCount };
}
export function readInventoryStatus(raw: unknown, id: string, host?: string): InventoryStatus | null {
  if (!record(raw) || raw.schemaVersion !== 'collector-inventory-status-v1' || !scope(raw, id, host) || !instant(raw.assessedAt)) return null;
  if (!(raw.inventoryProfile === null || raw.inventoryProfile === 'docker-list-v1') || typeof raw.freshness !== 'string' || !['never_received', 'fresh', 'stale'].includes(raw.freshness)) return null;
  const attempt = raw.lastAttempt === null ? null : readInventorySummary(raw.lastAttempt);
  const complete = raw.lastComplete === null ? null : readInventorySummary(raw.lastComplete);
  if (raw.lastAttempt !== null && attempt === null || raw.lastComplete !== null && complete === null || complete !== null && (!complete.complete || attempt === null)) return null;
  if ((raw.freshness === 'never_received') !== (complete === null)) return null;
  if (attempt?.complete && JSON.stringify(attempt) !== JSON.stringify(complete)) return null;
  return { collectorId: id, hostIdentity: String(raw.hostIdentity), assessedAt: raw.assessedAt, inventoryProfile: raw.inventoryProfile,
    freshness: raw.freshness as InventoryStatus['freshness'], lastAttempt: attempt, lastComplete: complete };
}

export type EnrollmentInventory =
  | { state: 'current'; collectorId: string; lastAttempt: InventorySummary | null; lastComplete: InventorySummary | null }
  | { state: 'unavailable' | 'superseded' | 'not_enabled' };

export function readEnrollmentInventory(raw: unknown, receipt: CollectorEnrollmentReceipt): EnrollmentInventory | null {
  if (!record(raw) || Object.keys(raw).length !== 7 || raw.schemaVersion !== 'collector-enrollment-inventory-v1'
    || raw.enrollmentId !== receipt.enrollmentId || raw.hostIdentity !== receipt.hostIdentity) return null;
  if (raw.state !== 'current') {
    return (raw.state === 'unavailable' || raw.state === 'superseded' || raw.state === 'not_enabled')
      && raw.collectorId === null && raw.lastAttempt === null && raw.lastComplete === null ? { state: raw.state } : null;
  }
  if (!text(raw.collectorId, UUID)) return null;
  const lastAttempt = raw.lastAttempt === null ? null : readInventorySummary(raw.lastAttempt);
  const lastComplete = raw.lastComplete === null ? null : readInventorySummary(raw.lastComplete);
  if (raw.lastAttempt !== null && lastAttempt === null || raw.lastComplete !== null && lastComplete === null
    || lastComplete && (!lastAttempt || !lastComplete.complete || lastComplete.credentialGeneration !== lastAttempt.credentialGeneration)
    || lastAttempt?.complete && JSON.stringify(lastAttempt) !== JSON.stringify(lastComplete)
    || lastAttempt && !lastAttempt.complete && lastComplete && lastComplete.sequence >= lastAttempt.sequence) return null;
  return { state: 'current', collectorId: raw.collectorId, lastAttempt, lastComplete };
}

export interface RuntimePort { containerPort: number; hostPort: number | null; hostIp: string | null; protocol: 'tcp' | 'udp' | 'sctp' }
export interface RuntimeWorkload {
  containerId: string; name: string; imageConfigDigest: string; state: typeof STATES[number]; createdAt: string | null;
  ports: RuntimePort[]; compose: { project: string | null; service: string | null }; networkNames: string[];
}
export interface RuntimeImage { configDigest: string; repoTags: string[]; repoDigests: string[]; createdAt: string | null }
function ip(raw: unknown): raw is string | null {
  if (raw === null) return true;
  if (typeof raw !== 'string' || raw.length > 45 || !/^[0-9a-f:.]+$/.test(raw)) return false;
  try {
    if (raw.includes(':')) return new URL(`http://[${raw}]`).hostname === `[${raw}]`;
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw) && new URL(`http://${raw}`).hostname === raw;
  } catch { return false; }
}
function port(raw: unknown): RuntimePort | null {
  if (!record(raw) || !count(raw.containerPort, 65535) || raw.containerPort < 1 || !(raw.hostPort === null || count(raw.hostPort, 65535) && raw.hostPort >= 1) || !ip(raw.hostIp) || typeof raw.protocol !== 'string' || !['tcp', 'udp', 'sctp'].includes(raw.protocol)) return null;
  return { containerPort: raw.containerPort, hostPort: raw.hostPort, hostIp: raw.hostIp, protocol: raw.protocol as RuntimePort['protocol'] };
}
function portOrder(a: RuntimePort, b: RuntimePort): number {
  if (a.containerPort !== b.containerPort) return a.containerPort - b.containerPort;
  if (a.protocol !== b.protocol) return a.protocol < b.protocol ? -1 : 1;
  if (a.hostIp !== b.hostIp) return (a.hostIp ?? '') < (b.hostIp ?? '') ? -1 : 1;
  return (a.hostPort ?? 0) - (b.hostPort ?? 0);
}
export function readRuntimeWorkload(raw: unknown): RuntimeWorkload | null {
  if (!record(raw) || !text(raw.containerId, HEX) || !text(raw.name, NAME) || !text(raw.imageConfigDigest, DIGEST) || typeof raw.state !== 'string' || !(STATES as readonly string[]).includes(raw.state) || !nullableInstant(raw.createdAt)) return null;
  if (!record(raw.compose) || !(raw.compose.project === null || text(raw.compose.project, NAME)) || !(raw.compose.service === null || text(raw.compose.service, NAME)) || !strings(raw.networkNames, 32, NAME)) return null;
  if (!Array.isArray(raw.ports) || raw.ports.length > 64) return null;
  const ports = raw.ports.map(port);
  if (ports.some(item => item === null)) return null;
  const checked = ports as RuntimePort[];
  if (checked.some((item, index) => index > 0 && portOrder(checked[index - 1], item) >= 0)) return null;
  return { containerId: raw.containerId, name: raw.name, imageConfigDigest: raw.imageConfigDigest, state: raw.state as RuntimeWorkload['state'], createdAt: raw.createdAt,
    ports: checked, compose: { project: raw.compose.project, service: raw.compose.service }, networkNames: raw.networkNames };
}
export function readRuntimeImage(raw: unknown): RuntimeImage | null {
  if (!record(raw) || !text(raw.configDigest, DIGEST) || !strings(raw.repoTags, 32, TAG) || !strings(raw.repoDigests, 32, REPO_DIGEST) || !nullableInstant(raw.createdAt)) return null;
  return { configDigest: raw.configDigest, repoTags: raw.repoTags, repoDigests: raw.repoDigests, createdAt: raw.createdAt };
}
export interface InventoryPage<T> { items: T[]; nextOffset: number | null; snapshotId: string | null; observedAt: string | null; receivedAt: string | null }
function page<T>(raw: unknown, schema: string, id: string, host: string, snapshot: string | null, offset: number, reader: (item: unknown) => T | null, identity: (item: T) => string): InventoryPage<T> | null {
  if (!record(raw) || raw.schemaVersion !== schema || !scope(raw, id, host) || raw.snapshotId !== snapshot || !nullableInstant(raw.observedAt) || !nullableInstant(raw.receivedAt) || !validInventoryPage(raw.items, raw.nextOffset, offset)) return null;
  if ((raw.snapshotId === null) !== (raw.observedAt === null) || (raw.snapshotId === null) !== (raw.receivedAt === null) || raw.snapshotId === null && (raw.items.length > 0 || raw.nextOffset !== null)) return null;
  const items = raw.items.map(reader);
  if (items.some(item => item === null)) return null;
  const checked = items as T[];
  if (checked.some((item, index) => index > 0 && identity(checked[index - 1]) >= identity(item))) return null;
  return { items: checked, nextOffset: raw.nextOffset === null ? null : offset + INVENTORY_PAGE_SIZE, snapshotId: snapshot, observedAt: raw.observedAt, receivedAt: raw.receivedAt };
}
export function readRuntimeWorkloads(raw: unknown, id: string, host: string, snapshot: string | null, offset = 0) { return page(raw, 'runtime-workload-list-v1', id, host, snapshot, offset, readRuntimeWorkload, item => item.containerId); }
export function readRuntimeImages(raw: unknown, id: string, host: string, snapshot: string | null, offset = 0) { return page(raw, 'runtime-image-list-v1', id, host, snapshot, offset, readRuntimeImage, item => item.configDigest); }
export function readInventoryHistory(raw: unknown, id: string, host: string, offset = 0): { items: InventorySummary[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'collector-inventory-list-v1' || !scope(raw, id, host) || !validInventoryPage(raw.items, raw.nextOffset, offset)) return null;
  const items = raw.items.map(readInventorySummary);
  if (items.some(item => item === null)) return null;
  const checked = items as InventorySummary[];
  return new Set(checked.map(item => item.snapshotId)).size === checked.length ? { items: checked, nextOffset: raw.nextOffset === null ? null : offset + INVENTORY_PAGE_SIZE } : null;
}
export interface InventoryDetail { snapshot: InventorySummary; workloads: RuntimeWorkload[]; images: RuntimeImage[]; docker: { apiVersion: '1.44'; engineVersion: string } | null }
export function readInventoryDetail(raw: unknown, id: string, host: string, snapshotId: string, manifestDigest: string | null = null): InventoryDetail | null {
  if (!record(raw) || raw.schemaVersion !== 'collector-inventory-snapshot-v1' || !scope(raw, id, host) || !record(raw.manifest)) return null;
  const summary = readInventorySummary(raw.snapshot);
  if (manifestDigest !== null && summary?.manifestDigest !== manifestDigest) return null;
  const body = raw.manifest;
  if (!summary || summary.snapshotId !== snapshotId || body.schemaVersion !== 'collector-inventory-v1' || body.snapshotId !== snapshotId || body.hostIdentity !== host || body.credentialGeneration !== summary.credentialGeneration || body.sequence !== summary.sequence || body.collectionStartedAt !== summary.collectionStartedAt || body.observedAt !== summary.observedAt || body.complete !== summary.complete || JSON.stringify(body.gaps) !== JSON.stringify(summary.gaps)) return null;
  if (!Array.isArray(body.workloads) || body.workloads.length !== summary.workloadCount || !Array.isArray(body.images) || body.images.length !== summary.imageCount) return null;
  const workloads = body.workloads.map(readRuntimeWorkload);
  const images = body.images.map(readRuntimeImage);
  if (workloads.some(item => item === null) || images.some(item => item === null)) return null;
  const checkedWorkloads = workloads as RuntimeWorkload[];
  const checkedImages = images as RuntimeImage[];
  if (checkedWorkloads.some((item, index) => index > 0 && checkedWorkloads[index - 1].containerId >= item.containerId) || checkedImages.some((item, index) => index > 0 && checkedImages[index - 1].configDigest >= item.configDigest)) return null;
  const imageIds = new Set(checkedImages.map(item => item.configDigest));
  if (summary.complete && checkedWorkloads.some(item => !imageIds.has(item.imageConfigDigest))) return null;
  let docker: InventoryDetail['docker'] = null;
  if (body.docker !== null) {
    if (!record(body.docker) || body.docker.apiVersion !== '1.44' || !text(body.docker.engineVersion, /^[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$/)) return null;
    docker = { apiVersion: '1.44', engineVersion: body.docker.engineVersion };
  }
  if (summary.complete && docker === null) return null;
  return { snapshot: summary, workloads: checkedWorkloads, images: checkedImages, docker };
}
export interface InventoryEvent { eventId: string; snapshotId: string; snapshotManifestDigest: string | null; previousSnapshotId: string | null; previousSnapshotManifestDigest: string | null; kind: string; subjectId: string; occurredAt: string }
const EVENT_KIND = /^(?:workload|image)_(?:appeared|disappeared|changed)$/;

export function inventoryEventImageSnapshots(event: InventoryEvent) {
  return {
    before: event.kind === 'image_changed' || event.kind === 'image_disappeared' ? event.previousSnapshotId : null,
    after: event.kind === 'image_changed' || event.kind === 'image_appeared' ? event.snapshotId : null,
  };
}
export function readInventoryEvents(raw: unknown, id: string, host: string, offset = 0): { items: InventoryEvent[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'collector-inventory-event-list-v1' || !scope(raw, id, host) || !validInventoryPage(raw.items, raw.nextOffset, offset)) return null;
  const items: InventoryEvent[] = [];
  for (const event of raw.items) {
    if (!record(event) || !text(event.eventId, UUID) || !text(event.snapshotId, UUID) || !(event.previousSnapshotId === null || text(event.previousSnapshotId, UUID)) || !instant(event.occurredAt) || !text(event.kind, EVENT_KIND) || !text(event.subjectId, event.kind.startsWith('workload_') ? HEX : DIGEST)) return null;
    if (event.previousSnapshotId === event.snapshotId || event.previousSnapshotId === null && !event.kind.endsWith('_appeared')) return null;
    const after = event.snapshotManifestDigest;
    const before = event.previousSnapshotManifestDigest;
    if (after !== undefined && !text(after, DIGEST)) return null;
    if (before !== null && before !== undefined && (event.previousSnapshotId === null || !text(before, DIGEST))) return null;
    items.push({ eventId: event.eventId, snapshotId: event.snapshotId, snapshotManifestDigest: after ?? null,
      previousSnapshotId: event.previousSnapshotId, previousSnapshotManifestDigest: before ?? null,
      kind: event.kind, subjectId: event.subjectId, occurredAt: event.occurredAt });
  }
  return new Set(items.map(item => item.eventId)).size === items.length ? { items, nextOffset: raw.nextOffset === null ? null : offset + INVENTORY_PAGE_SIZE } : null;
}
const INVENTORY_PAGE_KEYS = ['workloadOffset', 'imageOffset', 'historyOffset', 'eventOffset'] as const;
export type InventoryPageKey = typeof INVENTORY_PAGE_KEYS[number] | 'observationScanOffset';

export function readObservationScanOffset(value: unknown): number | null {
  if (!text(value, /^(?:0|[1-9][0-9]{0,5})$/)) return null;
  const offset = Number(value);
  return offset <= MAX_INVENTORY_OFFSET && offset % OBSERVATION_SCAN_PAGE_SIZE === 0 ? offset : null;
}

const SCAN_RETURN_CONTEXT_KEYS = ['componentId', 'artifactDigest', 'sbomId'] as const;
export type ScanReturnContext = Pick<ReturnType<typeof runtimeArtifactContext>, typeof SCAN_RETURN_CONTEXT_KEYS[number]>;

export function observationScanDetailHref(scanId: string, offset: number, context: ScanReturnContext) {
  const params = new URLSearchParams({ observationScanOffset: String(offset) });
  for (const key of SCAN_RETURN_CONTEXT_KEYS) {
    const value = context[key];
    if (value !== null) params.set(key, value);
  }
  return `/scans/${scanId}?${params}`;
}

export function readObservationScanReturn(search: Record<string, string | string[] | undefined>) {
  const offset = readObservationScanOffset(search.observationScanOffset);
  if (offset === null) return null;
  const params = new URLSearchParams();
  for (const key of SCAN_RETURN_CONTEXT_KEYS) {
    const value = search[key];
    if (Array.isArray(value)) return { offset, context: null };
    if (value !== undefined) params.set(key, value);
  }
  const { invalid, ...context } = runtimeArtifactContext(params);
  return { offset, context: invalid ? null : context };
}

export function inventoryPageHref(collectorId: string, search: string, key: InventoryPageKey, offset: number,
  snapshot: Pick<InventorySummary, 'snapshotId' | 'manifestDigest'> | null) {
  const params = new URLSearchParams(search);
  params.set(key, String(offset));
  if (key === 'observationScanOffset') params.delete('observationScanId');
  if (snapshot && (key === 'workloadOffset' || key === 'imageOffset' || key === 'observationScanOffset')) {
    params.set('snapshotId', snapshot.snapshotId);
    params.set('manifestDigest', snapshot.manifestDigest);
  }
  return `/runtime/${collectorId}?${params}${key === 'observationScanOffset' ? '#runtime-observation-scans' : ''}`;
}

export function inventorySelection(search: string) {
  const params = new URLSearchParams(search);
  const raw = params.get('snapshotId');
  const context = runtimeArtifactContext(params);
  const configDigest = params.get('configDigest');
  const manifestDigest = params.get('manifestDigest');
  const scanOffsets = params.getAll('observationScanOffset');
  const focusScans = params.getAll('observationScanId');
  const observationScanId = focusScans[0] ?? null;
  const observationScanOffset = scanOffsets.length === 0 ? 0 : readObservationScanOffset(scanOffsets[0]);
  const invalid = context.invalid || (raw !== null && !text(raw, UUID))
    || (configDigest !== null && (raw === null || !text(configDigest, DIGEST)))
    || (manifestDigest !== null && (raw === null || !text(manifestDigest, DIGEST)))
    || ['snapshotId', 'configDigest', 'manifestDigest'].some(key => params.getAll(key).length > 1)
    || (scanOffsets.length > 0 && (scanOffsets.length !== 1 || observationScanOffset === null || raw === null || configDigest === null))
    || (observationScanId !== null && (focusScans.length !== 1 || !text(observationScanId, UUID)
      || raw === null || configDigest === null || manifestDigest === null));
  const result = { ...context, snapshotId: raw, configDigest, manifestDigest, invalid, workloadOffset: 0, imageOffset: 0, historyOffset: 0, eventOffset: 0, observationScanOffset: observationScanOffset ?? 0, observationScanId };
  for (const key of INVENTORY_PAGE_KEYS) {
    const value = params.get(key) ?? '0';
    if (!text(value, /^(?:0|[1-9][0-9]{0,5})$/) || Number(value) > MAX_INVENTORY_OFFSET) result.invalid = true;
    else result[key] = Number(value);
    if (params.getAll(key).length > 1) result.invalid = true;
  }
  return result;
}
