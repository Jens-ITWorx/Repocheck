/** Structural host/config aggregation. Counts never establish a clean estate. */
import { nexusNodeId } from '../../../packages/nexus/src/selection.ts';
import type { NexusEntityRef, NexusNode, NexusScene } from '../../../packages/nexus/src/types.ts';
import { readInventorySummary, type InventorySummary } from './runtime-inventory.ts';
import { matchesRuntimeSnapshot, runtimeScenePath, runtimeSnapshotIds, type RuntimeConfigFact, type RuntimeFacts, type RuntimeScanFact, type RuntimeSelection } from './nexus-runtime.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const SEVERITIES = ['unknown', 'info', 'low', 'medium', 'high', 'critical'] as const;
type Severity = (typeof SEVERITIES)[number];
type Reason = 'detail_budget' | 'source_budget' | 'unassessed' | 'incomplete_coverage';
export interface RuntimeOverviewConfig {
  configDigest: string; digestKind: 'docker_image_config'; workloadCount: number; runningWorkloadCount: number;
  latestAttempt: RuntimeConfigFact['latestAttempt']; scan: RuntimeScanFact | null;
  assessmentState: 'retained' | 'unassessed' | 'limited';
  assessmentReason: 'no_verified_scan' | 'historical_inventory' | 'not_running' | 'source_budget' | null;
  positiveFindingRelationCount: number | null; severityCounts: Record<Severity, number> | null;
}
export interface RuntimeOverviewHost {
  collectorId: string; runtimeHostId: string | null; hostIdentity: string; credentialGeneration: string | null;
  collectorStatus: 'healthy' | 'stale' | 'offline' | 'incompatible' | 'revoked'; inventoryFreshness: 'never_received' | 'fresh' | 'stale';
  lastAttempt: InventorySummary | null; lastComplete: InventorySummary | null; selectedSnapshot: InventorySummary | null; historical: boolean;
  workloadCount: number | null; runningWorkloadCount: number | null; imageCount: number | null;
  assessmentReason: 'detail_budget' | null; observedPositiveFindingRelationCount: number;
  retainedConfigCount: number; unassessedConfigCount: number; limitedConfigCount: number; configs: RuntimeOverviewConfig[];
}
export interface RuntimeOverview {
  schemaVersion: 'nexus-runtime-overview-v1'; organisationId: string; assessedAt: string;
  scope: { collectorIds: string[]; snapshots: RuntimeFacts['scope']['snapshots'] }; aggregationLevel: 'host_config' | 'host'; hosts: RuntimeOverviewHost[];
  bounds: { loadedHostCount: number; loadedConfigCount: number; knownWorkloadCount: number; knownImageCount: number; unknownInventoryHostCount: number; observedPositiveFindingRelationCount: number; projectedNodeCount: number; projectedEdgeCount: number; partialAssessment: boolean; reasons: Reason[] };
  semantics: { assessmentScope: 'vulnerability_only'; overallClean: null; riskBand: null; reachability: 'not_assessed'; exposure: 'observed_bindings_only'; artifactBinding: 'unavailable' };
}
const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const number = (v: unknown, maximum = Number.MAX_SAFE_INTEGER): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= maximum;
const id = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && DIGEST.test(v);
const oneOf = (v: unknown, values: readonly string[]) => typeof v === 'string' && values.includes(v);
function keys(value: Record<string, unknown>, expected: string[]): boolean { return same(Object.keys(value).sort(), expected.sort()); }
function instant(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) && !value.startsWith('0000') && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`;
}

export function runtimeOverviewApiPath(selection: RuntimeSelection): string | null {
  if (selection.findingId !== null) return null;
  const path = runtimeScenePath(selection, true);
  return path?.replace('/nexus/runtime?', '/nexus/runtime/overview?') ?? null;
}
export function runtimeOverviewPagePath(selection: RuntimeSelection): string | null {
  if (selection.findingId !== null) return null;
  const path = runtimeScenePath(selection);
  return path === null ? null : `${path}${path.includes('?') ? '&' : '?'}view=overview`;
}

function scan(value: unknown, generation: unknown): value is RuntimeScanFact {
  if (!object(value) || !keys(value, ['scanId', 'runId', 'attemptId', 'grantId', 'credentialGeneration', 'inventorySnapshotId', 'profileDigest', 'manifestDigest', 'provenanceDigest', 'evidenceId', 'completedAt', 'vulnerabilityCoverage'])) return false;
  return ['scanId', 'runId', 'attemptId', 'grantId', 'credentialGeneration', 'inventorySnapshotId', 'evidenceId'].every(key => id(value[key])) && value.credentialGeneration === generation && ['profileDigest', 'manifestDigest', 'provenanceDigest'].every(key => digest(value[key])) && instant(value.completedAt) && oneOf(value.vulnerabilityCoverage, ['complete', 'incomplete', 'unsupported']);
}
function attempt(value: unknown): boolean {
  return value === null || object(value) && keys(value, ['jobId', 'status', 'createdAt', 'scanId']) && id(value.jobId) && (value.scanId === null || id(value.scanId)) && instant(value.createdAt) && oneOf(value.status, ['queued', 'leased', 'processing', 'completed', 'failed', 'cancelled', 'expired']);
}

/** Validate scope, exact counts and unknown states before building either view. */
export function readRuntimeOverview(value: unknown, organisationId: string, selection: RuntimeSelection): RuntimeOverview | null {
  if (selection.invalid || selection.findingId !== null || !id(organisationId) || !object(value) || !keys(value, ['schemaVersion', 'organisationId', 'assessedAt', 'scope', 'aggregationLevel', 'hosts', 'bounds', 'semantics'])) return null;
  if (value.schemaVersion !== 'nexus-runtime-overview-v1' || value.organisationId !== organisationId || !instant(value.assessedAt) || !object(value.scope) || !keys(value.scope, ['collectorIds', 'snapshots']) || !same(value.scope.collectorIds, selection.hosts) || !same(value.scope.snapshots, runtimeSnapshotIds(selection))) return null;
  if (!oneOf(value.aggregationLevel, ['host_config', 'host']) || !object(value.semantics) || !keys(value.semantics, ['assessmentScope', 'overallClean', 'riskBand', 'reachability', 'exposure', 'artifactBinding'])) return null;
  const semantics = value.semantics;
  if (semantics.assessmentScope !== 'vulnerability_only' || semantics.overallClean !== null || semantics.riskBand !== null || semantics.reachability !== 'not_assessed' || semantics.exposure !== 'observed_bindings_only' || semantics.artifactBinding !== 'unavailable') return null;
  if (!Array.isArray(value.hosts) || !value.hosts.length || value.hosts.length > 5 || value.hosts.length !== selection.hosts.length) return null;
  const reasons = new Set<Reason>();
  let configs = 0, workloads = 0, images = 0, unknown = 0, positives = 0;
  for (const [index, host] of value.hosts.entries()) {
    if (!object(host) || !keys(host, ['collectorId', 'runtimeHostId', 'hostIdentity', 'credentialGeneration', 'collectorStatus', 'inventoryFreshness', 'lastAttempt', 'lastComplete', 'selectedSnapshot', 'historical', 'workloadCount', 'runningWorkloadCount', 'imageCount', 'assessmentReason', 'observedPositiveFindingRelationCount', 'retainedConfigCount', 'unassessedConfigCount', 'limitedConfigCount', 'configs'])) return null;
    if (host.collectorId !== selection.hosts[index] || !(host.runtimeHostId === null || id(host.runtimeHostId)) || !(host.credentialGeneration === null || id(host.credentialGeneration)) || (host.runtimeHostId === null) !== (host.credentialGeneration === null) || typeof host.hostIdentity !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(host.hostIdentity)) return null;
    if (!oneOf(host.collectorStatus, ['healthy', 'stale', 'offline', 'incompatible', 'revoked']) || !oneOf(host.inventoryFreshness, ['never_received', 'fresh', 'stale'])) return null;
    for (const key of ['lastAttempt', 'lastComplete', 'selectedSnapshot']) if (host[key] !== null && !readInventorySummary(host[key])) return null;
    const summary = host.selectedSnapshot === null ? null : readInventorySummary(host.selectedSnapshot);
    const pin = selection.snapshots.find(snapshot => snapshot.collectorId === host.collectorId);
    if (host.historical !== Boolean(pin) || pin && (!matchesRuntimeSnapshot(pin, summary) || host.inventoryFreshness !== 'stale') || !pin && !same(host.selectedSnapshot, host.lastComplete) || summary && !summary.complete || host.inventoryFreshness === 'fresh' && summary?.credentialGeneration !== host.credentialGeneration) return null;
    if (summary === null) {
      if (host.workloadCount !== null || host.runningWorkloadCount !== null || host.imageCount !== null) return null;
      unknown++;
    } else if (!number(host.workloadCount, 512) || !number(host.runningWorkloadCount, host.workloadCount) || !number(host.imageCount, 1024) || host.workloadCount !== summary.workloadCount || host.imageCount !== summary.imageCount) return null;
    if (!Array.isArray(host.configs) || host.configs.length > 1000 || !['retainedConfigCount', 'unassessedConfigCount', 'limitedConfigCount'].every(key => number(host[key], 1024)) || !number(host.observedPositiveFindingRelationCount, 25000)) return null;
    workloads += (host.workloadCount as number | null) ?? 0; images += (host.imageCount as number | null) ?? 0;
    if (value.aggregationLevel === 'host') {
      if (host.configs.length || host.assessmentReason !== 'detail_budget' || host.retainedConfigCount !== 0 || host.unassessedConfigCount !== 0 || host.limitedConfigCount !== (host.imageCount ?? 0) || host.observedPositiveFindingRelationCount !== 0) return null;
      reasons.add('detail_budget');
      continue;
    }
    if (host.assessmentReason !== null || host.configs.length !== (host.imageCount ?? 0)) return null;
    if (!summary) reasons.add('unassessed');
    const seen = new Set<string>();
    let hostWorkloads = 0, hostRunning = 0, hostPositives = 0, retained = 0, unassessed = 0, limited = 0;
    for (const config of host.configs) {
      if (!object(config) || !keys(config, ['configDigest', 'digestKind', 'workloadCount', 'runningWorkloadCount', 'latestAttempt', 'scan', 'assessmentState', 'assessmentReason', 'positiveFindingRelationCount', 'severityCounts'])) return null;
      if (!digest(config.configDigest) || seen.has(config.configDigest) || config.digestKind !== 'docker_image_config' || !number(config.workloadCount, 512) || !number(config.runningWorkloadCount, config.workloadCount) || !attempt(config.latestAttempt)) return null;
      seen.add(config.configDigest); hostWorkloads += config.workloadCount; hostRunning += config.runningWorkloadCount;
      if ((host.historical || config.runningWorkloadCount === 0) && config.latestAttempt !== null) return null;
      if (config.assessmentState === 'retained') {
        if (host.historical || !config.runningWorkloadCount || config.assessmentReason !== null || !scan(config.scan, host.credentialGeneration) || !number(config.positiveFindingRelationCount, 1000) || !object(config.severityCounts) || !keys(config.severityCounts, [...SEVERITIES]) || !SEVERITIES.every(key => number((config.severityCounts as Record<string, unknown>)[key], 1000)) || SEVERITIES.reduce((sum, key) => sum + (config.severityCounts as Record<Severity, number>)[key], 0) !== config.positiveFindingRelationCount) return null;
        retained++; hostPositives += config.positiveFindingRelationCount;
        if (config.scan.vulnerabilityCoverage !== 'complete') reasons.add('incomplete_coverage');
      } else {
        if (config.scan !== null || config.positiveFindingRelationCount !== null || config.severityCounts !== null) return null;
        if (config.assessmentState === 'limited') {
          if (host.historical || !config.runningWorkloadCount || config.assessmentReason !== 'source_budget') return null;
          limited++; reasons.add('source_budget');
        } else if (config.assessmentState === 'unassessed') {
          if (config.assessmentReason !== (host.historical ? 'historical_inventory' : !config.runningWorkloadCount ? 'not_running' : 'no_verified_scan')) return null;
          unassessed++; reasons.add('unassessed');
        } else return null;
      }
    }
    if (hostWorkloads !== (host.workloadCount ?? 0) || hostRunning !== (host.runningWorkloadCount ?? 0) || host.retainedConfigCount !== retained || host.unassessedConfigCount !== unassessed || host.limitedConfigCount !== limited || host.observedPositiveFindingRelationCount !== hostPositives) return null;
    configs += host.configs.length; positives += hostPositives;
  }
  const expected = { loadedHostCount: value.hosts.length, loadedConfigCount: configs, knownWorkloadCount: workloads, knownImageCount: images, unknownInventoryHostCount: unknown, observedPositiveFindingRelationCount: positives, projectedNodeCount: value.hosts.length + configs, projectedEdgeCount: configs, partialAssessment: reasons.size > 0, reasons: [...reasons].sort() };
  if ((value.aggregationLevel === 'host') !== (images + value.hosts.length > 1000) || positives > 25000 || expected.projectedNodeCount > 1000 || !object(value.bounds) || !keys(value.bounds, Object.keys(expected)) || Object.entries(expected).some(([key, expectedValue]) => !same(value.bounds && (value.bounds as Record<string, unknown>)[key], expectedValue))) return null;
  return value as unknown as RuntimeOverview;
}

export function buildRuntimeOverviewScene(overview: RuntimeOverview): NexusScene {
  const nodes: NexusNode[] = [], edges: NexusScene['edges'][number][] = [], clusters: NexusScene['clusters'][number][] = [];
  for (const host of overview.hosts) {
    const clusterId = `cluster:runtime:${host.collectorId}`;
    const ref: NexusEntityRef = { type: host.runtimeHostId ? 'runtime_host' : 'collector', id: host.runtimeHostId ?? host.collectorId };
    const hostId = nexusNodeId(ref), href = `/runtime/${host.collectorId}${host.historical ? `?snapshotId=${host.selectedSnapshot!.snapshotId}` : ''}`;
    clusters.push({ id: clusterId, kind: 'aggregate', label: host.hostIdentity, entityRef: null });
    nodes.push({ id: hostId, entityRef: ref, kind: ref.type, label: host.hostIdentity, clusterId, semanticState: host.collectorStatus, riskBand: null, detailHref: href, metrics: { workloads: host.workloadCount, runningWorkloads: host.runningWorkloadCount, configs: host.imageCount, observedPositiveFindingRelations: host.observedPositiveFindingRelationCount, limitedConfigs: host.limitedConfigCount, unassessedConfigs: host.unassessedConfigCount, aggregationLevel: overview.aggregationLevel }, flags: ['Inventory and contact health are not security acceptance', ...(host.assessmentReason ? ['Assessment unknown: detail budget; open paged inventory'] : [])] });
    for (const config of host.configs) {
      const configRef: NexusEntityRef = { type: 'runtime_image', id: `${host.collectorId}/${config.configDigest}` };
      const nodeId = nexusNodeId(configRef);
      nodes.push({ id: nodeId, entityRef: configRef, kind: 'runtime_image', label: `Docker config ${config.configDigest.slice(7, 19)} · ${host.hostIdentity}`, clusterId, semanticState: config.scan?.vulnerabilityCoverage ?? 'unassessed', riskBand: null, detailHref: href, metrics: { configDigest: config.configDigest, workloads: config.workloadCount, runningWorkloads: config.runningWorkloadCount, positiveFindingRelations: config.positiveFindingRelationCount, assessmentState: config.assessmentState, assessmentReason: config.assessmentReason, scannerSeverityCounts: config.severityCounts ? SEVERITIES.map(key => `${key}: ${config.severityCounts![key]}`).join(', ') : null, scanId: config.scan?.scanId ?? null }, flags: ['Retained scan counts are not a clean assertion', 'Registry manifest, SBOM binding and reachability are not assessed'] });
      edges.push({ id: `contains:${hostId}:${nodeId}`, source: hostId, target: nodeId, kind: 'contains' });
    }
  }
  return { schemaVersion: '1', sceneType: 'runtime_constellation', sceneId: `${overview.organisationId}:runtime-overview-v1:${overview.assessedAt}:${overview.scope.collectorIds.join(',')}`, generatedAt: overview.assessedAt, source: 'canonical', scope: { organisationId: overview.organisationId }, nodes: nodes.sort((a, b) => a.id.localeCompare(b.id)), edges: edges.sort((a, b) => a.id.localeCompare(b.id)), clusters, summary: { loadedNodeCount: nodes.length, loadedEdgeCount: edges.length, partial: overview.bounds.partialAssessment, unavailableDomains: ['individual_workloads', 'individual_findings', 'reachability', 'internet_exposure', 'risk', 'registry_manifest_sbom_binding'] } };
}
