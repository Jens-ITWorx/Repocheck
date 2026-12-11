/** Runtime scenes consume verified facts; graph position never creates security facts. */
import { isArtifactDigest } from './artifact-digest.ts';
import { readInventorySummary, readRuntimeImage, readRuntimeWorkload, type InventorySummary, type RuntimeImage, type RuntimeWorkload } from './runtime-inventory.ts';
import { runtimeArtifactContext, runtimeArtifactPage, runtimeInventoryPage } from './runtime-artifact-links.ts';
import { nexusNodeId, parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import type { NexusNode, NexusScene, NexusEntityRef, NexusEdge } from '../../../packages/nexus/src/types.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const rec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (v: unknown, re: RegExp): v is string => typeof v === 'string' && re.test(v);
const instant = (v: unknown): v is string => typeof v === 'string' && v.length <= 64 && /^\d{4}-\d{2}-\d{2}T/.test(v) && Number.isFinite(Date.parse(v));
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const unique = (ids: string[]) => new Set(ids).size === ids.length;
const member = (v: unknown, values: readonly string[]): v is string => typeof v === 'string' && values.includes(v);

interface RuntimeSnapshotId { collectorId: string; snapshotId: string }
interface RuntimeSnapshotPin extends RuntimeSnapshotId { manifestDigest?: string }
interface RuntimeProofScope {
  configDigest: string;
  artifactDigest: string | null;
  componentId: string | null;
  sbomId: string | null;
}
export interface RuntimeSelection { hosts: string[]; snapshots: RuntimeSnapshotPin[]; findingId: string | null; focus: string | null; invalid: boolean; proof?: RuntimeProofScope }
const PROOF_SELECTORS = ['proofConfig', 'artifactDigest', 'componentId', 'sbomId'] as const;

export function runtimeSnapshotIds(selection: RuntimeSelection): RuntimeSnapshotId[] {
  return selection.snapshots.map(({ collectorId, snapshotId }) => ({ collectorId, snapshotId }));
}

export function matchesRuntimeSnapshot(pin: RuntimeSnapshotPin, summary: InventorySummary | null): boolean {
  return summary?.snapshotId === pin.snapshotId && (pin.manifestDigest === undefined || summary.manifestDigest === pin.manifestDigest);
}
export function updateRuntimeScope(selection: RuntimeSelection, hosts: string[], findingId: string | null): RuntimeSelection {
  return {
    hosts: [...hosts].sort(),
    snapshots: selection.snapshots.filter(pin => hosts.includes(pin.collectorId)),
    findingId,
    focus: null,
    invalid: false,
  };
}
export function readRuntimeSelection(search: string, blast = false): RuntimeSelection {
  const empty: RuntimeSelection = { hosts: [], snapshots: [], findingId: null, focus: null, invalid: true };
  if (search.length > 2048) return empty;
  const q = new URLSearchParams(search);
  if ([...q.keys()].some(k => !['host', 'snapshot', 'finding', 'focus', ...PROOF_SELECTORS].includes(k))) return empty;
  const hosts = q.getAll('host').sort();
  if (hosts.length > 5 || hosts.some(id => !UUID.test(id)) || !unique(hosts)) return empty;
  const snapshots: RuntimeSelection['snapshots'] = [];
  for (const value of q.getAll('snapshot')) {
    const [collectorId, snapshotId, algorithm, hex, ...extra] = value.split(':');
    if (!text(collectorId, UUID) || !text(snapshotId, UUID) || !hosts.includes(collectorId) || snapshots.some(s => s.collectorId === collectorId) || extra.length) return empty;
    if (algorithm === undefined) { snapshots.push({ collectorId, snapshotId }); continue; }
    const manifestDigest = `${algorithm}:${hex}`;
    if (manifestDigest.length !== 71 || !DIGEST.test(manifestDigest)) return empty;
    snapshots.push({ collectorId, snapshotId, manifestDigest });
  }
  if (q.getAll('finding').length > 1 || q.getAll('focus').length > 1) return empty;
  const findingId = q.get('finding'), focus = q.get('focus');
  if (findingId !== null && (!blast || !UUID.test(findingId)) || parseNexusFocus(focus).invalid) return empty;
  if (findingId !== null && snapshots.length === hosts.length) return empty;
  const selected: RuntimeSelection = { hosts, snapshots: snapshots.sort((a, b) => a.collectorId.localeCompare(b.collectorId)), findingId, focus, invalid: false };
  if (PROOF_SELECTORS.some(key => q.has(key))) {
    const configDigest = q.get('proofConfig');
    const { artifactDigest, componentId, sbomId, invalid } = runtimeArtifactContext(q);
    if (blast || hosts.length !== 1 || !snapshots[0]?.manifestDigest || q.getAll('proofConfig').length !== 1
      || !isArtifactDigest(configDigest) || invalid) return empty;
    selected.proof = { configDigest, artifactDigest, componentId, sbomId };
  }
  return selected;
}
export function runtimeScenePath(selection: RuntimeSelection, api = false, blast = false): string | null {
  const q = new URLSearchParams();
  for (const host of selection.hosts) q.append('host', host);
  for (const s of selection.snapshots) q.append('snapshot', `${s.collectorId}:${s.snapshotId}${s.manifestDigest === undefined ? '' : `:${s.manifestDigest}`}`);
  if (selection.findingId !== null) q.set('finding', selection.findingId);
  if (selection.focus !== null && !api) q.set('focus', selection.focus);
  if (selection.proof) {
    const { configDigest, artifactDigest, componentId, sbomId } = selection.proof;
    q.set('proofConfig', configDigest);
    if (artifactDigest !== null) q.set('artifactDigest', artifactDigest);
    if (componentId !== null) q.set('componentId', componentId);
    if (sbomId !== null) q.set('sbomId', sbomId);
  }
  if (selection.invalid || readRuntimeSelection(q.toString(), blast).invalid) return null;
  if (api) {
    if (!selection.hosts.length || blast && selection.findingId === null) return null;
    const query = new URLSearchParams();
    for (const host of selection.hosts) query.append('collectorId', host);
    for (const s of selection.snapshots) query.append('snapshot', `${s.collectorId}:${s.snapshotId}`);
    if (selection.findingId) query.set('findingId', selection.findingId);
    return `/api/v1/nexus/runtime?${query}`;
  }
  return `/nexus/${blast ? 'blast' : 'runtime'}${q.size ? `?${q}` : ''}`;
}

export function runtimeNexusObservationPage(observation: {
  collectorId: string; snapshotId: string; manifestDigest: string;
} & ({ configDigest: string; proof?: Omit<RuntimeProofScope, 'configDigest'> } | { containerId: string })): string | null {
  const { collectorId, snapshotId, manifestDigest } = observation;
  if (!isArtifactDigest(manifestDigest)) return null;
  const focus = 'containerId' in observation
    ? `runtime_workload:${collectorId}/${observation.containerId}`
    : `runtime_image:${collectorId}/${observation.configDigest}`;
  return runtimeScenePath({
    hosts: [collectorId], snapshots: [{ collectorId, snapshotId, manifestDigest }], findingId: null,
    focus, invalid: false,
    ...('configDigest' in observation && observation.proof ? { proof: { ...observation.proof, configDigest: observation.configDigest } } : {}),
  });
}

export interface RuntimeScanFact { scanId: string; runId: string; attemptId: string; grantId: string; credentialGeneration: string; inventorySnapshotId: string; profileDigest: string; manifestDigest: string; provenanceDigest: string; evidenceId: string; completedAt: string; vulnerabilityCoverage: 'complete' | 'incomplete' | 'unsupported' }
export interface RuntimeFindingFact { findingId: string; type: 'vulnerability'; severity: string; operationalState: string; riskBand: null }
export interface RuntimeConfigFact { configDigest: string; digestKind: 'docker_image_config'; workloadIds: string[]; runningWorkloadIds: string[]; latestAttempt: { jobId: string; status: string; createdAt: string; scanId: string | null } | null; scan: RuntimeScanFact | null; findings: RuntimeFindingFact[]; findingsComplete: boolean }
export interface RuntimeHostFact { collectorId: string; runtimeHostId: string | null; hostIdentity: string; credentialGeneration: string | null; collectorStatus: string; inventoryFreshness: string; lastAttempt: InventorySummary | null; lastComplete: InventorySummary | null; selectedSnapshot: InventorySummary | null; historical: boolean; findingState: 'current' | 'unassessed'; workloads: RuntimeWorkload[]; images: RuntimeImage[]; configs: RuntimeConfigFact[] }
export type RuntimeConfigObservation = Pick<RuntimeHostFact, 'collectorId' | 'selectedSnapshot'> & {
  configs: readonly { configDigest: string }[];
  workloads?: readonly Pick<RuntimeWorkload, 'containerId' | 'imageConfigDigest'>[];
};

export function runtimeNexusProofReturn(selection: RuntimeSelection, hosts: readonly RuntimeConfigObservation[]): string | null {
  const { proof, snapshots } = selection;
  const pin = snapshots[0];
  if (selection.invalid || !proof || !pin?.manifestDigest) return null;
  const host = hosts.find(candidate => candidate.collectorId === pin.collectorId);
  if (!host?.selectedSnapshot?.complete || !matchesRuntimeSnapshot(pin, host.selectedSnapshot)
    || !host.configs.some(config => config.configDigest === proof.configDigest)) return null;
  return runtimeArtifactPage(pin.collectorId, pin.snapshotId, proof.configDigest,
    proof.componentId, proof.artifactDigest, pin.manifestDigest, proof.sbomId);
}

export function runtimeNexusArtifactLinks(hosts: readonly RuntimeConfigObservation[], ref: NexusEntityRef): { inventory: string; proof: string } | null {
  if (ref.type !== 'runtime_image' && ref.type !== 'runtime_workload') return null;
  const [collectorId, identity, ...extra] = ref.id.split('/');
  if (!collectorId || !identity || extra.length) return null;
  const host = hosts.find(candidate => candidate.collectorId === collectorId);
  if (!host) return null;
  const digest = ref.type === 'runtime_image' ? identity
    : host.workloads?.find(workload => workload.containerId === identity)?.imageConfigDigest;
  return digest ? runtimeNexusConfigLinks(host, digest) : null;
}

export function runtimeNexusConfigLinks(host: RuntimeConfigObservation, digest: string): { inventory: string; proof: string } | null {
  if (!host.selectedSnapshot?.complete || !host.configs.some(config => config.configDigest === digest)) return null;
  const { collectorId } = host;
  const { snapshotId, manifestDigest } = host.selectedSnapshot;
  const inventory = runtimeInventoryPage(collectorId, snapshotId, null, digest, null, manifestDigest);
  if (inventory === null) return null;
  return { inventory, proof: runtimeArtifactPage(collectorId, snapshotId, digest, null, null, manifestDigest) };
}
export interface RuntimeFacts { schemaVersion: 'nexus-runtime-facts-v1'; organisationId: string; assessedAt: string; scope: { collectorIds: string[]; findingId: string | null; snapshots: RuntimeSnapshotId[] }; hosts: RuntimeHostFact[]; bounds: { partial: false; reasons: []; loadedHostCount: number; loadedWorkloadCount: number; loadedImageCount: number; loadedFindingCount: number; projectedNodeCount: number; projectedEdgeCount: number }; semantics: { assessmentScope: 'vulnerability_only'; overallClean: null; riskBand: null; reachability: 'not_assessed'; exposure: 'observed_bindings_only'; artifactBinding: 'unavailable' } }

/** Reject foreign scope, inconsistent relationships, invented assessment, and over-budget facts. */
export function readRuntimeFacts(raw: unknown, organisationId: string, selection: RuntimeSelection): RuntimeFacts | null {
  if (selection.invalid || !UUID.test(organisationId) || !rec(raw) || raw.schemaVersion !== 'nexus-runtime-facts-v1' || raw.organisationId !== organisationId || !instant(raw.assessedAt) || !rec(raw.scope) || !same(raw.scope.collectorIds, selection.hosts) || raw.scope.findingId !== selection.findingId || !same(raw.scope.snapshots, runtimeSnapshotIds(selection))) return null;
  if (!rec(raw.semantics) || raw.semantics.assessmentScope !== 'vulnerability_only' || raw.semantics.overallClean !== null || raw.semantics.riskBand !== null || raw.semantics.reachability !== 'not_assessed' || raw.semantics.exposure !== 'observed_bindings_only' || raw.semantics.artifactBinding !== 'unavailable') return null;
  if (!Array.isArray(raw.hosts) || raw.hosts.length !== selection.hosts.length || !raw.hosts.length || raw.hosts.length > 5) return null;
  let wc = 0, ic = 0, fc = 0;
  let matched = selection.findingId === null;
  for (const [index, h] of raw.hosts.entries()) {
    if (!rec(h) || h.collectorId !== selection.hosts[index] || !(h.runtimeHostId === null || text(h.runtimeHostId, UUID)) || !(h.credentialGeneration === null || text(h.credentialGeneration, UUID)) || !text(h.hostIdentity, /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/) || !member(h.collectorStatus, ['healthy', 'stale', 'offline', 'incompatible', 'revoked']) || !member(h.inventoryFreshness, ['fresh', 'stale', 'never_received'])) return null;
    if ((h.runtimeHostId === null) !== (h.credentialGeneration === null)) return null;
    for (const k of ['lastAttempt', 'lastComplete', 'selectedSnapshot']) if (h[k] !== null && !readInventorySummary(h[k])) return null;
    const summary = h.selectedSnapshot === null ? null : readInventorySummary(h.selectedSnapshot);
    const pinned = selection.snapshots.find(s => s.collectorId === h.collectorId);
    if (h.historical !== Boolean(pinned) || h.findingState !== (pinned ? 'unassessed' : 'current') || pinned && (!matchesRuntimeSnapshot(pinned, summary) || h.inventoryFreshness !== 'stale') || summary && !summary.complete || !pinned && !same(h.selectedSnapshot, h.lastComplete)) return null;
    if (h.inventoryFreshness === 'fresh' && (!summary || summary.credentialGeneration !== h.credentialGeneration)) return null;
    if (!Array.isArray(h.workloads) || h.workloads.length > 512 || !Array.isArray(h.images) || h.images.length > 1024 || !Array.isArray(h.configs) || h.configs.length !== h.images.length) return null;
    const workloads = h.workloads.map(readRuntimeWorkload), images = h.images.map(readRuntimeImage);
    if (workloads.some(w => !w) || images.some(i => !i)) return null;
    const checkedW = workloads as RuntimeWorkload[], checkedI = images as RuntimeImage[];
    if (!unique(checkedW.map(w => w.containerId)) || !unique(checkedI.map(i => i.configDigest)) || !unique(h.configs.map(c => rec(c) ? String(c.configDigest) : ''))) return null;
    if (summary === null ? checkedW.length !== 0 || checkedI.length !== 0 : summary.workloadCount !== checkedW.length || summary.imageCount !== checkedI.length) return null;
    if (checkedW.some(w => !checkedI.some(i => i.configDigest === w.imageConfigDigest))) return null;
    for (const c of h.configs) {
      if (!rec(c) || !text(c.configDigest, DIGEST) || !checkedI.some(i => i.configDigest === c.configDigest) || c.digestKind !== 'docker_image_config' || typeof c.findingsComplete !== 'boolean') return null;
      const expected = checkedW.filter(w => w.imageConfigDigest === c.configDigest);
      if (!same(c.workloadIds, expected.map(w => w.containerId).sort()) || !same(c.runningWorkloadIds, expected.filter(w => w.state === 'running').map(w => w.containerId).sort())) return null;
      if (c.latestAttempt !== null && (!rec(c.latestAttempt) || !text(c.latestAttempt.jobId, UUID) || !instant(c.latestAttempt.createdAt) || !member(c.latestAttempt.status, ['queued', 'leased', 'processing', 'completed', 'failed', 'cancelled', 'expired']) || !(c.latestAttempt.scanId === null || text(c.latestAttempt.scanId, UUID)))) return null;
      if (c.scan !== null) {
        if (!rec(c.scan) || !['scanId', 'runId', 'attemptId', 'grantId', 'credentialGeneration', 'inventorySnapshotId', 'evidenceId'].every(k => text((c.scan as Record<string, unknown>)[k], UUID)) || !['profileDigest', 'manifestDigest', 'provenanceDigest'].every(k => text((c.scan as Record<string, unknown>)[k], DIGEST)) || c.scan.credentialGeneration !== h.credentialGeneration || !instant(c.scan.completedAt) || !member(c.scan.vulnerabilityCoverage, ['complete', 'incomplete', 'unsupported'])) return null;
      }
      if (c.findingsComplete !== (rec(c.scan) && c.scan.vulnerabilityCoverage === 'complete') || !Array.isArray(c.findings) || c.findings.length > 1000) return null;
      if ((pinned || !expected.some(w => w.state === 'running')) && (c.scan !== null || c.latestAttempt !== null || c.findings.length)) return null;
      if (c.scan === null && c.findings.length) return null;
      const ids = new Set<string>();
      for (const f of c.findings) {
        if (!rec(f) || !text(f.findingId, UUID) || ids.has(f.findingId) || f.type !== 'vulnerability' || !member(f.severity, ['unknown', 'info', 'low', 'medium', 'high', 'critical']) || !member(f.operationalState, ['active', 'resolved', 'historical']) || f.riskBand !== null) return null;
        ids.add(f.findingId); if (f.findingId === selection.findingId) matched = true;
      }
      fc += c.findings.length;
    }
    wc += checkedW.length; ic += checkedI.length;
  }
  const nodes = raw.hosts.length + wc + ic + fc, edges = ic + 2 * wc + fc;
  const expectedBounds = { partial: false, reasons: [], loadedHostCount: raw.hosts.length, loadedWorkloadCount: wc, loadedImageCount: ic, loadedFindingCount: fc, projectedNodeCount: nodes, projectedEdgeCount: edges };
  if (!matched || fc > 1000 || nodes > 2000 || edges > 5000 || !rec(raw.bounds) || Object.entries(expectedBounds).some(([key, v]) => !same(raw.bounds && (raw.bounds as Record<string, unknown>)[key], v))) return null;
  return raw as unknown as RuntimeFacts;
}

export function buildRuntimeScene(facts: RuntimeFacts, blast = false): NexusScene {
  const nodes = new Map<string, NexusNode>(), edges = new Map<string, NexusEdge>();
  const clusters: NexusScene['clusters'][number][] = [];
  const severities=new Map<string,Set<string>>();
  for(const host of facts.hosts)for(const config of host.configs)for(const finding of config.findings) {
    const values=severities.get(finding.findingId)??new Set<string>();values.add(finding.severity);severities.set(finding.findingId,values);
  }
  function add(ref: NexusEntityRef, label: string, clusterId: string, state: string, href: string | null, metrics: NexusNode['metrics'], flags: string[] = []) {
    const id = nexusNodeId(ref);
    if (!nodes.has(id)) nodes.set(id, { id, entityRef: ref, kind: ref.type, label: label.slice(0, 160), clusterId, semanticState: state, riskBand: null, detailHref: href, metrics, flags });
    return id;
  }
  function edge(source: string, target: string, kind: NexusEdge['kind']) {
    const id = `${kind}:${source}:${target}`; edges.set(id, { id, source, target, kind });
  }
  for (const h of facts.hosts) {
    const configs = blast ? h.configs.filter(c => c.findings.some(f => f.findingId === facts.scope.findingId)) : h.configs;
    if (blast && !configs.length) continue;
    const clusterId = `cluster:runtime:${h.collectorId}`;
    clusters.push({ id: clusterId, kind: 'aggregate', label: h.hostIdentity, entityRef: null });
    const hostHref = `/runtime/${h.collectorId}${h.historical ? `?snapshotId=${h.selectedSnapshot!.snapshotId}` : ''}`;
    const host = add({ type: h.runtimeHostId ? 'runtime_host' : 'collector', id: h.runtimeHostId ?? h.collectorId }, h.hostIdentity, clusterId, h.collectorStatus, hostHref, { collectorId: h.collectorId, freshness: h.inventoryFreshness, observedAt: h.selectedSnapshot?.observedAt ?? null, receivedAt: h.selectedSnapshot?.receivedAt ?? null, findingState: h.findingState, historical: h.historical });
    for (const c of configs) {
      const configHref = runtimeNexusConfigLinks(h, c.configDigest)?.inventory ?? null;
      const image = add({ type: 'runtime_image', id: `${h.collectorId}/${c.configDigest}` }, `Docker config ${c.configDigest.slice(7, 19)} · ${h.hostIdentity}`, clusterId, c.scan?.vulnerabilityCoverage ?? 'unassessed', configHref, { digestKind: c.digestKind, configDigest: c.configDigest, collectorId: h.collectorId }, ['Registry manifest and SBOM binding unavailable']);
      edge(host, image, 'contains');
      for (const w of h.workloads.filter(w => c.workloadIds.includes(w.containerId))) {
        const workload = add({ type: 'runtime_workload', id: `${h.collectorId}/${w.containerId}` }, w.name, clusterId, w.state, configHref, { collectorId: h.collectorId, containerId: w.containerId, configDigest: c.configDigest, observedPortBindings: w.ports.length, composeProject: w.compose.project, composeService: w.compose.service }, ['Reachability and internet exposure not assessed']);
        edge(host, workload, 'contains'); edge(workload, image, 'depends_on');
      }
      for (const f of c.findings.filter(f => !blast || f.findingId === facts.scope.findingId)) {
        const finding = add({ type: 'finding', id: f.findingId }, `Vulnerability ${f.findingId.slice(0, 8)}`, clusterId, f.operationalState, `/findings/${f.findingId}`, { observedScannerSeverities: [...severities.get(f.findingId)!].sort().join(', '), findingType: f.type, findingState: 'current' });
        edge(image, finding, 'affected_by');
      }
    }
  }
  return { schemaVersion: '1', sceneType: blast ? 'blast_radius' : 'runtime_constellation', sceneId: `${facts.organisationId}:${blast ? 'blast' : 'runtime'}:${facts.assessedAt}:${facts.scope.collectorIds.join(',')}:${facts.scope.findingId ?? ''}`, generatedAt: facts.assessedAt, source: 'canonical', scope: { organisationId: facts.organisationId }, nodes: [...nodes.values()].sort((a,b) => a.id.localeCompare(b.id)), edges: [...edges.values()].sort((a,b) => a.id.localeCompare(b.id)), clusters, summary: { loadedNodeCount: nodes.size, loadedEdgeCount: edges.size, partial: false, unavailableDomains: ['reachability', 'internet_exposure', 'risk', 'registry_manifest_sbom_binding'] } };
}
