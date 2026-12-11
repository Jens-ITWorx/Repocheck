export interface Collector {
  collectorId: string; displayName: string; hostIdentity: string; collectorVersion: string;
  protocolVersion: number; capabilities: string[];
  status: 'healthy' | 'stale' | 'offline' | 'incompatible' | 'revoked';
  lastSeenAt: string | null; lastSequence: number; createdAt: string; revokedAt: string | null; assessedAt: string;
  inventoryProfile: 'docker-list-v1' | null;
}
export interface CollectorEnrollment {
  enrollmentId: string; displayName: string; hostIdentity: string; enrollmentToken: string; expiresAt: string;
  inventoryProfile: 'docker-list-v1' | null;
}
export type CollectorEnrollmentReceipt = Pick<CollectorEnrollment, 'enrollmentId' | 'hostIdentity' | 'expiresAt'>;
export type CollectorEnrollmentState = 'pending' | 'exchanged' | 'cancelled' | 'expired';
export type CollectorEnrollmentStatus = CollectorEnrollmentReceipt & { state: CollectorEnrollmentState };
export type CollectorEnrollmentHeartbeat =
  | { state: 'current'; collector: Collector }
  | { state: 'unavailable' | 'superseded'; collector: null };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HOST = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function record(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function text(value: unknown, max: number): value is string { return typeof value === 'string' && value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value); }
function instant(value: unknown): value is string { return text(value, 64) && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value)); }
function integer(value: unknown): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0; }
export function readCollector(value: unknown): Collector | null {
  if (!record(value) || value.schemaVersion !== 'collector-v1' || typeof value.collectorId !== 'string' || !UUID.test(value.collectorId)) return null;
  if (!text(value.displayName, 120) || value.displayName !== value.displayName.trim() || !text(value.hostIdentity, 128) || !HOST.test(value.hostIdentity) || !text(value.collectorVersion, 80) || !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$/.test(value.collectorVersion)) return null;
  if (!integer(value.protocolVersion) || value.protocolVersion < 1 || value.protocolVersion > 999 || !integer(value.lastSequence) || !Array.isArray(value.capabilities) || value.capabilities.length !== 1 || value.capabilities[0] !== 'heartbeat') return null;
  if (typeof value.status !== 'string' || !['healthy', 'stale', 'offline', 'incompatible', 'revoked'].includes(value.status)) return null;
  if (!instant(value.createdAt) || !instant(value.assessedAt) || !(value.lastSeenAt === null || instant(value.lastSeenAt)) || !(value.revokedAt === null || instant(value.revokedAt))) return null;
  if (value.heartbeatIntervalSeconds !== 60 || value.staleAfterSeconds !== 180 || value.offlineAfterSeconds !== 900) return null;
  if ((value.status === 'revoked') !== (value.revokedAt !== null) || value.status === 'healthy' && (value.lastSeenAt === null || value.protocolVersion !== 1)) return null;
  if (!(value.inventoryProfile === undefined || value.inventoryProfile === null || value.inventoryProfile === 'docker-list-v1')) return null;
  return { collectorId: value.collectorId, displayName: value.displayName, hostIdentity: value.hostIdentity,
    collectorVersion: value.collectorVersion, protocolVersion: value.protocolVersion, capabilities: ['heartbeat'],
    status: value.status as Collector['status'], lastSeenAt: value.lastSeenAt, lastSequence: value.lastSequence,
    createdAt: value.createdAt, revokedAt: value.revokedAt, assessedAt: value.assessedAt, inventoryProfile: value.inventoryProfile ?? null };
}
export function readCollectorHostFilter(search: string): { host: string | null; invalid: boolean } {
  const hosts = new URLSearchParams(search).getAll('hostIdentity');
  if (hosts.length === 0) return { host: null, invalid: false };
  if (hosts.length !== 1 || !isCollectorHostIdentity(hosts[0])) return { host: null, invalid: true };
  return { host: hosts[0], invalid: false };
}
export function isCollectorHostIdentity(value: string): boolean { return text(value, 128) && HOST.test(value); }

export function readCollectorEnrollmentSelection(search: string): string | null | undefined {
  const ids = new URLSearchParams(search).getAll('enrollmentId');
  if (ids.length === 0) return undefined;
  return ids.length === 1 && text(ids[0], 36) && UUID.test(ids[0]) ? ids[0] : null;
}

export function collectorEnrollmentHref(enrollmentId: string): string {
  return `/runtime?${new URLSearchParams({ enrollmentId })}`;
}

export function collectorSetupCommands(origin: string, inventory: boolean) {
  const entered = origin.trim();
  // Limit command input to a bare HTTPS authority. Quotes inside the
  // generated shell arguments are supplied here, never by the operator.
  if (entered.length > 2048 || !/^https:\/\/(?:[A-Z0-9._-]+|\[[0-9A-F:.]+\])(?::[0-9]{1,5})?\/?$/i.test(entered)) return null;
  try {
    const url = new URL(entered);
    if (url.port === '0') return null;
    const command = 'python -m repocheck_collector.main';
    const server = `"${url.origin}"`;
    const profile = inventory ? ' --inventory' : '';
    const socket = inventory ? ' --docker-socket /operator/provisioned/socket' : '';
    return {
      version: `${command} --version`,
      localStatus: `${command} status --expected-server ${server}`,
      probe: `${command} probe --server ${server}${profile}`,
      socketProbe: inventory ? `${command} probe-inventory-socket${socket}` : null,
      enroll: `${command} enroll --server ${server} --token-stdin${profile}`,
      heartbeat: `${command} run --once --expected-server ${server}`,
      inventoryCheck: inventory ? `${command} run --once --expected-server ${server}${socket}` : null,
      start: `${command} run --expected-server ${server}${socket}`,
    };
  } catch {
    return null;
  }
}

export function readCollectors(value: unknown, expectedHost: string | null = null): { items: Collector[]; nextOffset: number | null; assessedAt: string } | null {
  if (!record(value) || value.schemaVersion !== 'collector-list-v1' || !instant(value.assessedAt) || !Array.isArray(value.items) || value.items.length > 100 || !(value.nextOffset === null || integer(value.nextOffset) && value.nextOffset <= 100000)) return null;
  const items = value.items.map(readCollector);
  if (items.some(item => item === null || item.assessedAt !== value.assessedAt)) return null;
  const checked = items as Collector[];
  if (new Set(checked.map(item => item.collectorId)).size !== checked.length) return null;
  if (expectedHost !== null && (checked.length > 1 || value.nextOffset !== null || checked.some(item => item.hostIdentity !== expectedHost))) return null;
  return { items: checked, nextOffset: value.nextOffset, assessedAt: value.assessedAt };
}

export const COLLECTOR_PAGE_SIZE = 25;

export function collectorPagePath(offset: number, host: string | null = null): string {
  const params = new URLSearchParams({ limit: String(COLLECTOR_PAGE_SIZE), offset: String(offset) });
  if (host !== null) params.set('hostIdentity', host);
  return `/api/v1/collectors?${params}`;
}

export function readCollectorPage(value: unknown, offset: number, host: string | null = null): ReturnType<typeof readCollectors> {
  const page = readCollectors(value, host);
  if (!page || page.items.length > COLLECTOR_PAGE_SIZE) return null;
  if (page.nextOffset !== null && (page.nextOffset !== offset + COLLECTOR_PAGE_SIZE || page.items.length !== COLLECTOR_PAGE_SIZE)) return null;
  return page;
}
export function enrollmentBody(displayName: string, hostIdentity: string, inventory = false) {
  if (!text(displayName, 120) || displayName !== displayName.trim() || !isCollectorHostIdentity(hostIdentity)) throw new Error('Enter a name and a stable host identity starting with a letter or number.');
  return inventory
    ? { schemaVersion: 'collector-enrollment-request-v2', inventoryProfile: 'docker-list-v1', displayName, hostIdentity }
    : { schemaVersion: 'collector-enrollment-request-v1', displayName, hostIdentity };
}
export function readEnrollment(value: unknown, expectedName: string, expectedHost: string, inventory = false): CollectorEnrollment | null {
  if (!record(value) || value.schemaVersion !== (inventory ? 'collector-enrollment-v2' : 'collector-enrollment-v1') || !text(value.enrollmentId, 36) || !UUID.test(value.enrollmentId)) return null;
  if (inventory ? value.inventoryProfile !== 'docker-list-v1' : value.inventoryProfile !== undefined && value.inventoryProfile !== null) return null;
  if (value.displayName !== expectedName || value.hostIdentity !== expectedHost || !instant(value.expiresAt) || !text(value.enrollmentToken, 48) || !/^vwce_[A-Za-z0-9_-]{43}$/.test(value.enrollmentToken)) return null;
  return { enrollmentId: value.enrollmentId, displayName: expectedName, hostIdentity: expectedHost, enrollmentToken: value.enrollmentToken, expiresAt: value.expiresAt, inventoryProfile: inventory ? 'docker-list-v1' : null };
}
export function readEnrollmentStatus(value: unknown, enrollmentId: string, receipt?: CollectorEnrollmentReceipt): CollectorEnrollmentStatus | null {
  if (!record(value) || Object.keys(value).length !== 5 || value.schemaVersion !== 'collector-enrollment-status-v1'
    || value.enrollmentId !== enrollmentId || typeof value.hostIdentity !== 'string' || !isCollectorHostIdentity(value.hostIdentity)
    || !instant(value.expiresAt) || (receipt && (value.hostIdentity !== receipt.hostIdentity || value.expiresAt !== receipt.expiresAt))) return null;
  const state = value.state;
  return state === 'pending' || state === 'exchanged' || state === 'cancelled' || state === 'expired'
    ? { enrollmentId, hostIdentity: value.hostIdentity, expiresAt: value.expiresAt, state } : null;
}

export function readEnrollmentHeartbeat(value: unknown, receipt: CollectorEnrollmentReceipt): CollectorEnrollmentHeartbeat | null {
  if (!record(value) || Object.keys(value).length !== 5 || value.schemaVersion !== 'collector-enrollment-heartbeat-v1'
    || value.enrollmentId !== receipt.enrollmentId || value.hostIdentity !== receipt.hostIdentity) return null;
  if (value.state === 'current') {
    const collector = readCollector(value.collector);
    return collector?.hostIdentity === receipt.hostIdentity ? { state: 'current', collector } : null;
  }
  return (value.state === 'unavailable' || value.state === 'superseded') && value.collector === null
    ? { state: value.state, collector: null } : null;
}
