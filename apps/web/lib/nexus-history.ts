/** Retained Nexus captures never fall back to current operational state. */
import { nexusFocus, parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import type { NexusEntityRef } from '../../../packages/nexus/src/types.ts';
import { readRuntimeFacts } from './nexus-runtime.ts';
import { readRuntimeOverview } from './nexus-runtime-overview.ts';
import { readLearningScene, readRemediationFacts } from './nexus-workflows.ts';
import { readComponentBlastImpact, readComponentBlastPaths } from './nexus-component.ts';

export const NEXUS_CAPTURE_SCENES = ['security_universe', 'runtime_constellation', 'blast_radius', 'remediation_flow', 'learning_convergence'] as const;
export type NexusCaptureScene = typeof NEXUS_CAPTURE_SCENES[number];
export type NexusCaptureSelector =
  | { kind: 'universe'; projectId: string | null }
  | { kind: 'runtime'; collectorIds: string[] }
  | { kind: 'runtime_overview'; schemaVersion: 'nexus-runtime-overview-selector-v1'; collectorIds: string[]; snapshots: { collectorId: string; snapshotId: string }[] }
  | { kind: 'runtime_blast'; collectorIds: string[]; findingId: string }
  | { kind: 'component_blast'; componentId: string; projectId: string | null; sbomId: string | null; bomRef: string | null }
  | { kind: 'remediation'; findingId: string }
  | { kind: 'remediation_baseline'; findingId: string }
  | { kind: 'learning'; lessonId: string };
export interface NexusCaptureRequest { schemaVersion: 'nexus-capture-request-v1'; requestId: string; sceneType: NexusCaptureScene; selector: NexusCaptureSelector }
export interface NexusCapturedRisk { evaluationId: string; modelVersion: string; modelDefinitionDigest: string; inputDigest: string; evaluationDigest: string; score: number; band: 'low' | 'moderate' | 'high' | 'severe' | 'immediate'; isCurrentAtCapture: boolean; evaluatedAt: string }
export interface NexusCapturedEntity { ref: NexusEntityRef; label: string; state: string; riskBand: NexusCapturedRisk['band'] | null; risk: NexusCapturedRisk | null }
export interface NexusCapturedRelation { source: NexusEntityRef; target: NexusEntityRef; kind: 'owns' | 'contains' | 'affected_by' | 'depends_on' | 'attempt_for' | 'uses_baseline' | 'assessed_by' | 'derived_from' | 'supersedes' | 'supplied_to' | 'targets' }
export interface NexusCaptureReference { kind: 'inventory_snapshot' | 'scan' | 'risk_evaluation' | 'lesson_version' | 'remediation_verification' | 'sbom' | 'evidence' | 'agent_outcome'; id: string; digest: string | null; observedAt: string | null; receivedAt: string | null; pinUntil: string }
export interface NexusCaptureManifest {
  schemaVersion: 'nexus-capture-manifest-v1'; captureId: string; organisationId: string; sceneType: NexusCaptureScene; projectionVersion: 'nexus-capture-projection-v1' | 'nexus-runtime-overview-projection-v1' | 'nexus-remediation-baseline-projection-v1'; selector: NexusCaptureSelector; scopeDigest: string;
  captureStartedAt: string; capturedAt: string; capturedBy: { actorType: 'user'; actorId: string };
  factsSchemaVersion: string; facts: Record<string, unknown>; sourceReferences: NexusCaptureReference[];
  coverage: { complete: boolean; partialReasons: string[]; loadedNodeCount: number; loadedEdgeCount: number };
  projection: { entities: NexusCapturedEntity[]; relations: NexusCapturedRelation[] };
  semantics: { mode: 'captured_projection'; asOfReconstruction: false; sourceRawEvidenceAvailability: 'not_checked'; riskRecalculated: false };
}
export interface NexusCapture {
  schemaVersion: 'nexus-capture-v1'; captureId: string; organisationId: string; sceneType: NexusCaptureScene; selector: NexusCaptureSelector; scopeDigest: string;
  captureStartedAt: string; capturedAt: string; capturedBy: { actorType: 'user'; actorId: string }; manifestDigest: string; payloadAvailableUntil: string; historyAvailableUntil: string; manifest: NexusCaptureManifest;
}
export interface NexusCaptureSummary extends Omit<NexusCapture, 'schemaVersion' | 'capturedBy' | 'manifest'> { available: boolean; partial: boolean; loadedNodeCount: number; loadedEdgeCount: number }
export const NEXUS_CAPTURE_MAX_BYTES = 2 * 1024 * 1024;
const HASH = /^sha256:[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const encoder = new TextEncoder();
const relationKinds = ['owns', 'contains', 'affected_by', 'depends_on', 'attempt_for', 'uses_baseline', 'assessed_by', 'derived_from', 'supersedes', 'supplied_to', 'targets'];
const referenceKinds = ['inventory_snapshot', 'scan', 'risk_evaluation', 'lesson_version', 'remediation_verification', 'sbom', 'evidence', 'agent_outcome'];
const bands = ['low', 'moderate', 'high', 'severe', 'immediate'];
function rec(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null && !Array.isArray(v); }
function keys(v: Record<string, unknown>, wanted: readonly string[]): boolean { return Object.keys(v).sort().join('|') === [...wanted].sort().join('|'); }
function id(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && UUID.test(v); }
function digest(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && HASH.test(v); }
function nullableId(v: unknown): v is string | null { return v === null || id(v); }
function text(v: unknown, max: number): v is string { return typeof v === 'string' && v.length > 0 && [...v].length <= max && v.isWellFormed() && !/[\u0000-\u001f\u007f]/.test(v); }
function count(v: unknown, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= max; }
function instant(v: unknown): v is string { return typeof v === 'string' && v.length === 27 && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) && !v.startsWith('0000') && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`; }
function micros(v: string): bigint { return BigInt(Date.parse(v)) * 1000n + BigInt(v.slice(23, 26)); }
function canonical(v: unknown): string { if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`; if (rec(v)) return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`; return JSON.stringify(v); }
function same(a: unknown, b: unknown): boolean { return canonical(a) === canonical(b); }
async function hash(v: unknown): Promise<string> { const bytes = await crypto.subtle.digest('SHA-256', encoder.encode(canonical(v))); return `sha256:${Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('')}`; }
function scene(v: unknown): v is NexusCaptureScene { return typeof v === 'string' && (NEXUS_CAPTURE_SCENES as readonly string[]).includes(v); }
function actor(v: unknown): v is NexusCapture['capturedBy'] { return rec(v) && keys(v, ['actorType', 'actorId']) && v.actorType === 'user' && id(v.actorId); }
function ref(v: unknown): NexusEntityRef | null { if (!rec(v) || !keys(v, ['type', 'id']) || typeof v.type !== 'string' || typeof v.id !== 'string' || v.type === 'artifact') return null; const parsed = parseNexusFocus(`${v.type}:${v.id}`); return parsed.invalid ? null : parsed.requested; }
function refKey(v: NexusEntityRef): string { return `${v.type}:${v.id}`; }
function readSelector(v: unknown, type: NexusCaptureScene): NexusCaptureSelector | null {
  if (!rec(v) || typeof v.kind !== 'string') return null;
  if (type === 'security_universe' && v.kind === 'universe' && keys(v, ['kind', 'projectId']) && nullableId(v.projectId)) return { kind: 'universe', projectId: v.projectId };
  if (type === 'runtime_constellation' && v.kind === 'runtime_overview') {
    if (!keys(v, ['kind', 'schemaVersion', 'collectorIds', 'snapshots']) || v.schemaVersion !== 'nexus-runtime-overview-selector-v1' || !Array.isArray(v.collectorIds) || v.collectorIds.length < 1 || v.collectorIds.length > 5 || !v.collectorIds.every(id) || new Set(v.collectorIds).size !== v.collectorIds.length || !Array.isArray(v.snapshots) || v.snapshots.length > 5) return null;
    const collectorIds = [...v.collectorIds].sort(), snapshots: { collectorId: string; snapshotId: string }[] = [];
    for (const pin of v.snapshots) { if (!rec(pin) || !keys(pin, ['collectorId', 'snapshotId']) || !id(pin.collectorId) || !id(pin.snapshotId) || !collectorIds.includes(pin.collectorId) || snapshots.some(item => item.collectorId === pin.collectorId)) return null; snapshots.push({ collectorId: pin.collectorId, snapshotId: pin.snapshotId }); }
    snapshots.sort((a, b) => a.collectorId < b.collectorId ? -1 : a.collectorId > b.collectorId ? 1 : 0);
    return { kind: 'runtime_overview', schemaVersion: 'nexus-runtime-overview-selector-v1', collectorIds, snapshots };
  }
  if ((type === 'runtime_constellation' && v.kind === 'runtime' || type === 'blast_radius' && v.kind === 'runtime_blast') && keys(v, v.kind === 'runtime' ? ['kind', 'collectorIds'] : ['kind', 'collectorIds', 'findingId']) && Array.isArray(v.collectorIds) && v.collectorIds.length >= 1 && v.collectorIds.length <= 5 && v.collectorIds.every(id) && new Set(v.collectorIds).size === v.collectorIds.length) {
    const collectorIds = [...v.collectorIds].sort();
    return v.kind === 'runtime' ? { kind: 'runtime', collectorIds } : id(v.findingId) ? { kind: 'runtime_blast', collectorIds, findingId: v.findingId } : null;
  }
  if (type === 'blast_radius' && v.kind === 'component_blast' && keys(v, ['kind', 'componentId', 'projectId', 'sbomId', 'bomRef']) && id(v.componentId) && nullableId(v.projectId) && nullableId(v.sbomId) && (v.bomRef === null || v.sbomId !== null && text(v.bomRef, 512))) return { kind: 'component_blast', componentId: v.componentId, projectId: v.projectId, sbomId: v.sbomId, bomRef: v.bomRef };
  if (type === 'remediation_flow' && (v.kind === 'remediation' || v.kind === 'remediation_baseline') && keys(v, ['kind', 'findingId']) && id(v.findingId)) return { kind: v.kind, findingId: v.findingId };
  if (type === 'learning_convergence' && v.kind === 'learning' && keys(v, ['kind', 'lessonId']) && id(v.lessonId)) return { kind: 'learning', lessonId: v.lessonId };
  return null;
}
export function captureRequestBuilder(sceneType: unknown, selector: unknown, requestId: string): NexusCaptureRequest | null {
  if (!scene(sceneType) || !id(requestId)) return null;
  const defaulted = rec(selector) && selector.kind === 'universe' ? { projectId: null, ...selector } : rec(selector) && selector.kind === 'component_blast' ? { projectId: null, sbomId: null, bomRef: null, ...selector } : selector;
  const normalized = readSelector(defaulted, sceneType);
  return normalized ? { schemaVersion: 'nexus-capture-request-v1', requestId, sceneType, selector: normalized } : null;
}
function readRisk(v: unknown): NexusCapturedRisk | null {
  if (!rec(v) || !keys(v, ['evaluationId', 'modelVersion', 'modelDefinitionDigest', 'inputDigest', 'evaluationDigest', 'score', 'band', 'isCurrentAtCapture', 'evaluatedAt']) || !id(v.evaluationId) || !text(v.modelVersion, 128) || !digest(v.modelDefinitionDigest) || !digest(v.inputDigest) || !digest(v.evaluationDigest) || !count(v.score, 100) || typeof v.band !== 'string' || !bands.includes(v.band) || typeof v.isCurrentAtCapture !== 'boolean' || !instant(v.evaluatedAt)) return null;
  return { evaluationId: v.evaluationId, modelVersion: v.modelVersion, modelDefinitionDigest: v.modelDefinitionDigest, inputDigest: v.inputDigest, evaluationDigest: v.evaluationDigest, score: v.score, band: v.band as NexusCapturedRisk['band'], isCurrentAtCapture: v.isCurrentAtCapture, evaluatedAt: v.evaluatedAt };
}
function readEntity(v: unknown): NexusCapturedEntity | null {
  if (!rec(v) || !keys(v, ['ref', 'label', 'state', 'riskBand', 'risk']) || !text(v.label, 160) || !text(v.state, 100) || !(v.riskBand === null || typeof v.riskBand === 'string' && bands.includes(v.riskBand))) return null;
  const entityRef = ref(v.ref), risk = v.risk === null ? null : readRisk(v.risk);
  if (!entityRef || v.risk !== null && !risk || v.riskBand !== null && (!risk || !risk.isCurrentAtCapture || v.riskBand !== risk.band)) return null;
  return { ref: entityRef, label: v.label, state: v.state, riskBand: v.riskBand as NexusCapturedEntity['riskBand'], risk };
}
function readRelation(v: unknown): NexusCapturedRelation | null {
  if (!rec(v) || !keys(v, ['source', 'target', 'kind']) || typeof v.kind !== 'string' || !relationKinds.includes(v.kind)) return null;
  const source = ref(v.source), target = ref(v.target);
  return source && target && refKey(source) !== refKey(target) ? { source, target, kind: v.kind as NexusCapturedRelation['kind'] } : null;
}
const SUMMARY_KEYS = ['captureId', 'organisationId', 'sceneType', 'selector', 'scopeDigest', 'captureStartedAt', 'capturedAt', 'manifestDigest', 'payloadAvailableUntil', 'historyAvailableUntil'];
function summaryFields(v: Record<string, unknown>, org: string): Omit<NexusCaptureSummary, 'available' | 'partial' | 'loadedNodeCount' | 'loadedEdgeCount'> | null {
  if (!id(org) || !id(v.captureId) || v.organisationId !== org || !scene(v.sceneType) || !digest(v.scopeDigest) || !digest(v.manifestDigest) || !instant(v.captureStartedAt) || !instant(v.capturedAt) || micros(v.captureStartedAt) > micros(v.capturedAt) || !instant(v.payloadAvailableUntil) || !instant(v.historyAvailableUntil) || micros(v.payloadAvailableUntil) < micros(v.capturedAt) || micros(v.historyAvailableUntil) < micros(v.payloadAvailableUntil)) return null;
  const selector = readSelector(v.selector, v.sceneType); if (!selector || !same(selector, v.selector)) return null;
  return { captureId: v.captureId, organisationId: org, sceneType: v.sceneType, selector, scopeDigest: v.scopeDigest, captureStartedAt: v.captureStartedAt, capturedAt: v.capturedAt, manifestDigest: v.manifestDigest, payloadAvailableUntil: v.payloadAvailableUntil, historyAvailableUntil: v.historyAvailableUntil };
}
export function readNexusCaptureSummary(raw: unknown, org: string): NexusCaptureSummary | null {
  if (!rec(raw) || !keys(raw, [...SUMMARY_KEYS, 'available', 'partial', 'loadedNodeCount', 'loadedEdgeCount']) || typeof raw.available !== 'boolean' || typeof raw.partial !== 'boolean' || !count(raw.loadedNodeCount, 2000) || !count(raw.loadedEdgeCount, 5000)) return null;
  const checked = summaryFields(raw, org);
  return checked ? { ...checked, available: raw.available, partial: raw.partial, loadedNodeCount: raw.loadedNodeCount, loadedEdgeCount: raw.loadedEdgeCount } : null;
}
function jsonFacts(v: unknown, budget = { left: 100000 }, depth = 0): boolean {
  if (--budget.left < 0 || depth > 48) return false;
  if (v === null || typeof v === 'boolean') return true;
  if (typeof v === 'number') return Number.isFinite(v);
  if (typeof v === 'string') return v.length <= NEXUS_CAPTURE_MAX_BYTES && v.isWellFormed();
  if (Array.isArray(v)) return v.length <= 10000 && v.every(item => jsonFacts(item, budget, depth + 1));
  return rec(v) && Object.entries(v).every(([key, value]) => key.length <= 256 && key.isWellFormed() && jsonFacts(value, budget, depth + 1));
}
function boundFacts(facts: Record<string, unknown>, org: string, selector: NexusCaptureSelector): boolean {
  if (selector.kind === 'runtime_overview') return readRuntimeOverview(facts, org, { hosts: selector.collectorIds, snapshots: selector.snapshots, findingId: null, focus: null, invalid: false }) !== null;
  if (selector.kind === 'runtime' || selector.kind === 'runtime_blast') return readRuntimeFacts(facts, org, { hosts: selector.collectorIds, snapshots: [], findingId: selector.kind === 'runtime_blast' ? selector.findingId : null, focus: null, invalid: false }) !== null;
  if (selector.kind === 'remediation' || selector.kind === 'remediation_baseline') return readRemediationFacts(facts, selector.findingId) !== null;
  if (selector.kind === 'learning') return readLearningScene(facts, org, selector.lessonId) !== null;
  if (selector.kind === 'component_blast') {
    if (!readComponentBlastImpact(facts.impact, { componentId: selector.componentId, projectId: selector.projectId, sbomId: selector.sbomId })) return false;
    return selector.bomRef !== null && selector.sbomId !== null ? readComponentBlastPaths(facts.paths, { sbomId: selector.sbomId, bomRef: selector.bomRef }) !== null : facts.paths === null;
  }
  const more = facts.more;
  if (!rec(facts.organisation) || facts.organisation.id !== org || !text(facts.organisation.name, 256) || !rec(more) || !keys(more, ['projects', 'repositories', 'findings']) || !['projects', 'repositories', 'findings'].every(key => typeof more[key] === 'boolean') || !Array.isArray(facts.risks) || facts.risks.length > 2000 || facts.risks.some(risk => !readRisk(risk))) return false;
  for (const [domain, idField] of [['projects', 'projectId'], ['repositories', 'repositoryId'], ['findings', 'findingId']] as const) {
    const page = facts[domain]; if (!rec(page) || !Array.isArray(page.items) || page.items.length > 2000 || page.nextCursor !== null) return false;
    const ids = new Set<string>();
    for (const item of page.items) { if (!rec(item) || !id(item[idField]) || item.organisationId !== org || ids.has(item[idField]) || selector.projectId !== null && item.projectId !== selector.projectId) return false; ids.add(item[idField]); }
  }
  return true;
}
export function captureProjectionVersion(selector: NexusCaptureSelector): NexusCaptureManifest['projectionVersion'] {
  if (selector.kind === 'runtime_overview') return 'nexus-runtime-overview-projection-v1';
  if (selector.kind === 'remediation_baseline') return 'nexus-remediation-baseline-projection-v1';
  return 'nexus-capture-projection-v1';
}

export function readNexusCapture(raw: unknown, org: string, expectedId?: string): NexusCapture | null {
  try {
    if (!rec(raw) || !keys(raw, ['schemaVersion', ...SUMMARY_KEYS, 'capturedBy', 'manifest']) || raw.schemaVersion !== 'nexus-capture-v1' || expectedId !== undefined && raw.captureId !== expectedId || !actor(raw.capturedBy)) return null;
    const outer = summaryFields(raw, org), m = raw.manifest;
    if (!outer || !rec(m) || !keys(m, ['schemaVersion', 'captureId', 'organisationId', 'sceneType', 'projectionVersion', 'selector', 'scopeDigest', 'captureStartedAt', 'capturedAt', 'capturedBy', 'factsSchemaVersion', 'facts', 'sourceReferences', 'coverage', 'projection', 'semantics']) || m.schemaVersion !== 'nexus-capture-manifest-v1' || m.projectionVersion !== captureProjectionVersion(outer.selector) || !['captureId', 'organisationId', 'sceneType', 'selector', 'scopeDigest', 'captureStartedAt', 'capturedAt'].every(key => same(m[key], raw[key])) || !same(m.capturedBy, raw.capturedBy)) return null;
    const schema = outer.selector.kind === 'runtime_overview' ? 'nexus-runtime-overview-v1' : outer.selector.kind === 'universe' ? 'nexus-universe-facts-v1' : outer.selector.kind === 'runtime' || outer.selector.kind === 'runtime_blast' ? 'nexus-runtime-facts-v1' : outer.selector.kind === 'component_blast' ? 'nexus-component-facts-v1' : outer.selector.kind === 'remediation' ? 'nexus-remediation-facts-v1' : outer.selector.kind === 'remediation_baseline' ? 'nexus-remediation-baseline-facts-v1' : '1';
    if (m.factsSchemaVersion !== schema || !rec(m.facts) || m.facts.schemaVersion !== schema || !jsonFacts(m.facts) || !boundFacts(m.facts, org, outer.selector) || !rec(m.coverage) || !keys(m.coverage, ['complete', 'partialReasons', 'loadedNodeCount', 'loadedEdgeCount']) || typeof m.coverage.complete !== 'boolean' || !Array.isArray(m.coverage.partialReasons) || m.coverage.partialReasons.length > 32 || !m.coverage.partialReasons.every(reason => text(reason, 256)) || new Set(m.coverage.partialReasons).size !== m.coverage.partialReasons.length || m.coverage.complete !== (m.coverage.partialReasons.length === 0) || !count(m.coverage.loadedNodeCount, 2000) || !count(m.coverage.loadedEdgeCount, 5000)) return null;
    if (!rec(m.projection) || !keys(m.projection, ['entities', 'relations']) || !Array.isArray(m.projection.entities) || !Array.isArray(m.projection.relations) || m.projection.entities.length !== m.coverage.loadedNodeCount || m.projection.relations.length !== m.coverage.loadedEdgeCount) return null;
    const entities: NexusCapturedEntity[] = [], relations: NexusCapturedRelation[] = [], entityKeys = new Set<string>(), edgeKeys = new Set<string>();
    for (const entity of m.projection.entities) { const checked = readEntity(entity); if (!checked || entityKeys.has(refKey(checked.ref)) || checked.ref.type === 'organisation' && checked.ref.id !== org) return null; entityKeys.add(refKey(checked.ref)); entities.push(checked); }
    for (const relation of m.projection.relations) { const checked = readRelation(relation); if (!checked) return null; const key = JSON.stringify([checked.kind, refKey(checked.source), refKey(checked.target)]); if (!entityKeys.has(refKey(checked.source)) || !entityKeys.has(refKey(checked.target)) || edgeKeys.has(key)) return null; edgeKeys.add(key); relations.push(checked); }
    if (!Array.isArray(m.sourceReferences) || m.sourceReferences.length > 256) return null;
    const references: NexusCaptureReference[] = [], seen = new Set<string>();
    for (const source of m.sourceReferences) { if (!rec(source) || !keys(source, ['kind', 'id', 'digest', 'observedAt', 'receivedAt', 'pinUntil']) || typeof source.kind !== 'string' || !referenceKinds.includes(source.kind) || !id(source.id) || !(source.digest === null || digest(source.digest)) || !(source.observedAt === null || instant(source.observedAt)) || !(source.receivedAt === null || instant(source.receivedAt)) || !instant(source.pinUntil)) return null; const key = `${source.kind}:${source.id}`; if (seen.has(key)) return null; seen.add(key); references.push({ kind: source.kind as NexusCaptureReference['kind'], id: source.id, digest: source.digest, observedAt: source.observedAt, receivedAt: source.receivedAt, pinUntil: source.pinUntil }); }
    const baselineEdges = relations.filter(relation => relation.kind === 'uses_baseline');
    if (outer.selector.kind === 'remediation_baseline') {
      if (!Array.isArray(m.facts.items)) return null;
      const expected = new Set<string>();
      for (const row of m.facts.items) {
        if (!rec(row) || !id(row.remediationId) || !(row.baselineScanId === null || id(row.baselineScanId))) return null;
        if (typeof row.baselineScanId === 'string') {
          if (!seen.has(`scan:${row.baselineScanId}`)) return null;
          expected.add(JSON.stringify([row.remediationId, row.baselineScanId]));
        }
      }
      if (baselineEdges.length !== expected.size || baselineEdges.some(edge =>
        edge.source.type !== 'remediation' || edge.target.type !== 'scan' ||
        !expected.has(JSON.stringify([edge.source.id, edge.target.id])))) return null;
    } else if (baselineEdges.length > 0) return null;
    if (!rec(m.semantics) || !keys(m.semantics, ['mode', 'asOfReconstruction', 'sourceRawEvidenceAvailability', 'riskRecalculated']) || m.semantics.mode !== 'captured_projection' || m.semantics.asOfReconstruction !== false || m.semantics.sourceRawEvidenceAvailability !== 'not_checked' || m.semantics.riskRecalculated !== false || encoder.encode(canonical(raw)).byteLength > NEXUS_CAPTURE_MAX_BYTES) return null;
    const manifest: NexusCaptureManifest = { schemaVersion: 'nexus-capture-manifest-v1', captureId: outer.captureId, organisationId: org, sceneType: outer.sceneType, projectionVersion: m.projectionVersion as NexusCaptureManifest['projectionVersion'], selector: outer.selector, scopeDigest: outer.scopeDigest, captureStartedAt: outer.captureStartedAt, capturedAt: outer.capturedAt, capturedBy: raw.capturedBy, factsSchemaVersion: schema, facts: m.facts, sourceReferences: references, coverage: { complete: m.coverage.complete, partialReasons: [...m.coverage.partialReasons], loadedNodeCount: m.coverage.loadedNodeCount, loadedEdgeCount: m.coverage.loadedEdgeCount }, projection: { entities, relations }, semantics: { mode: 'captured_projection', asOfReconstruction: false, sourceRawEvidenceAvailability: 'not_checked', riskRecalculated: false } };
    return { schemaVersion: 'nexus-capture-v1', ...outer, capturedBy: raw.capturedBy, manifest };
  } catch { return null; }
}
export async function verifyNexusCapture(capture: NexusCapture): Promise<boolean> {
  try { return await hash(capture.manifest) === capture.manifestDigest && await hash({ organisationId: capture.organisationId, sceneType: capture.sceneType, selector: capture.selector }) === capture.scopeDigest; } catch { return false; }
}
export interface NexusHistorySelection { captureId: string | null; baselineId: string | null; sceneType: NexusCaptureScene | null; scopeDigest: string | null; cursor: string | null; at: string | null; focus: string | null; invalid: boolean }
export function readNexusHistorySelection(search: string): NexusHistorySelection {
  const empty: NexusHistorySelection = { captureId: null, baselineId: null, sceneType: null, scopeDigest: null, cursor: null, at: null, focus: null, invalid: true };
  if (search.length > 8192) return empty;
  const q = new URLSearchParams(search), allowed = ['captureId', 'baselineId', 'sceneType', 'scopeDigest', 'cursor', 'at', 'focus'];
  if ([...q.keys()].some(key => !allowed.includes(key)) || allowed.some(key => q.getAll(key).length > 1)) return empty;
  const captureId = q.get('captureId'), baselineId = q.get('baselineId'), type = q.get('sceneType'), scopeDigest = q.get('scopeDigest'), cursor = q.get('cursor'), at = q.get('at'), focus = q.get('focus');
  if (!(captureId === null || id(captureId)) || !(baselineId === null || id(baselineId)) || baselineId !== null && (captureId === null || baselineId === captureId) || !(type === null || scene(type)) || !(scopeDigest === null || digest(scopeDigest)) || !(cursor === null || text(cursor, 4096)) || !(at === null || instant(at)) || at !== null && (type === null || scopeDigest === null) || parseNexusFocus(focus).invalid || focus !== null && captureId === null) return empty;
  return { captureId, baselineId, sceneType: type, scopeDigest, cursor, at, focus, invalid: false };
}
/** Native datetime-local fields are explicitly interpreted as UTC, never local timezone. */
export function nexusPickerInstant(value: string): string | null {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/.exec(value);
  if (!match || value.startsWith('0000')) return null;
  const normalized = `${match[1]}:${match[2] ?? '00'}.${(match[3] ?? '').padEnd(3, '0')}Z`;
  const time = Date.parse(normalized);
  return Number.isFinite(time) && new Date(time).toISOString() === normalized ? normalized.replace('Z', '000Z') : null;
}
export function nexusHistoryUrl(selection: Omit<NexusHistorySelection, 'invalid'>): string {
  const q = new URLSearchParams(); for (const key of ['captureId', 'baselineId', 'sceneType', 'scopeDigest', 'cursor', 'at', 'focus'] as const) { const value = selection[key]; if (value !== null) q.set(key, value); }
  if (readNexusHistorySelection(q.toString()).invalid) throw new TypeError('Invalid history selector');
  return `/nexus/time${q.size ? `?${q}` : ''}`;
}
/** A row supplies its scope directly; stale paging/time/focus never follows another row. */
export function nexusCaptureScopeUrl(capture: Pick<NexusCaptureSummary, 'captureId' | 'sceneType' | 'scopeDigest'>, openCapture = false): string {
  return nexusHistoryUrl({ captureId: openCapture ? capture.captureId : null, baselineId: null, sceneType: capture.sceneType, scopeDigest: capture.scopeDigest, cursor: null, at: null, focus: null });
}
export function nexusCapturedEntityUrl(capture: NexusCapture, ref: NexusEntityRef): string {
  return nexusHistoryUrl({
    captureId: capture.captureId, baselineId: null, sceneType: capture.sceneType, scopeDigest: capture.scopeDigest,
    cursor: null, at: null, focus: nexusFocus(ref),
  });
}
export function describeNexusCaptureScope(selector: NexusCaptureSelector): string {
  if (selector.kind === 'universe') return selector.projectId ? `Project ${selector.projectId}` : 'Organisation view across all projects';
  if (selector.kind === 'runtime') return `Collectors: ${selector.collectorIds.join(', ')}`;
  if (selector.kind === 'runtime_overview') return `Structural overview; Collectors: ${selector.collectorIds.join(', ')}; ${selector.snapshots.length ? `pinned inventory: ${selector.snapshots.map(pin => `${pin.collectorId}:${pin.snapshotId}`).join(', ')}` : 'current inventory scope'}`;
  if (selector.kind === 'runtime_blast') return `Finding ${selector.findingId}; Collectors: ${selector.collectorIds.join(', ')}`;
  if (selector.kind === 'component_blast') return `Component ${selector.componentId}; ${selector.projectId ? `project ${selector.projectId}` : 'all projects'}; ${selector.sbomId ? `SBOM ${selector.sbomId}` : 'all returned SBOM declarations'}${selector.bomRef !== null ? `; exact BOM reference ${selector.bomRef}` : ''}`;
  if (selector.kind === 'remediation_baseline') return `Remediation attempts with baseline scans for Finding ${selector.findingId}`;
  return selector.kind === 'remediation' ? `Remediation attempts for Finding ${selector.findingId}` : `Learning history for lesson ${selector.lessonId}`;
}
export function nexusCaptureListPath(selection: NexusHistorySelection): string | null {
  if (selection.invalid) return null;
  const q = new URLSearchParams({ limit: '25' }); if (selection.sceneType) q.set('sceneType', selection.sceneType); if (selection.scopeDigest) q.set('scopeDigest', selection.scopeDigest); if (selection.cursor) q.set('cursor', selection.cursor);
  return `/api/v1/nexus/captures?${q}`;
}
export function readNexusCaptureList(raw: unknown, org: string, selection: NexusHistorySelection): { items: NexusCaptureSummary[]; nextCursor: string | null } | null {
  if (selection.invalid || !rec(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'items', 'nextCursor']) || raw.schemaVersion !== 'nexus-capture-list-v1' || raw.organisationId !== org || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextCursor === null || text(raw.nextCursor, 4096) && raw.nextCursor !== selection.cursor)) return null;
  const items: NexusCaptureSummary[] = [];
  for (const item of raw.items) { const checked = readNexusCaptureSummary(item, org); if (!checked || items.some(old => old.captureId === checked.captureId) || selection.sceneType !== null && selection.sceneType !== checked.sceneType || selection.scopeDigest !== null && selection.scopeDigest !== checked.scopeDigest) return null; items.push(checked); }
  return { items, nextCursor: raw.nextCursor };
}
export interface NexusCaptureAt { availability: 'captured' | 'no_capture' | 'expired'; requestedAt: string; capture: NexusCaptureSummary | null }
export function readNexusCaptureAt(raw: unknown, org: string, selection: NexusHistorySelection): NexusCaptureAt | null {
  if (!selection.at || !selection.sceneType || !selection.scopeDigest || !rec(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'requestedAt', 'availability', 'capture', 'selection', 'historicalReconstruction']) || raw.schemaVersion !== 'nexus-capture-selection-v1' || raw.organisationId !== org || raw.requestedAt !== selection.at || typeof raw.availability !== 'string' || !['captured', 'no_capture', 'expired'].includes(raw.availability) || raw.selection !== 'nearest_capture_at_or_before' || raw.historicalReconstruction !== false) return null;
  const capture = raw.capture === null ? null : readNexusCaptureSummary(raw.capture, org);
  if (raw.capture !== null && !capture || raw.availability === 'no_capture' && capture !== null || raw.availability === 'captured' && (!capture || !capture.available) || raw.availability === 'expired' && capture?.available || capture && (capture.sceneType !== selection.sceneType || capture.scopeDigest !== selection.scopeDigest || micros(capture.capturedAt) > micros(selection.at))) return null;
  return { availability: raw.availability as NexusCaptureAt['availability'], requestedAt: selection.at, capture };
}
export interface NexusCaptureDiff {
  entitiesAdded: NexusCapturedEntity[]; entitiesAbsent: NexusCapturedEntity[];
  semanticChanges: { ref: NexusEntityRef; changedFields: string[]; before: NexusCapturedEntity; after: NexusCapturedEntity }[];
  relationsAdded: NexusCapturedRelation[]; relationsAbsent: NexusCapturedRelation[];
  riskChanges: { ref: NexusEntityRef; before: NexusCapturedRisk | null; after: NexusCapturedRisk | null; comparable: boolean; reason: 'model_changed' | 'missing_risk' | null }[];
  completeness: { baselineComplete: boolean; targetComplete: boolean; absenceComparable: boolean }; unknownReasons: string[];
}
/** Validate server deltas against the two verified retained projections, never live facts. */
export function readNexusCaptureDiff(raw: unknown, baseline: NexusCapture, target: NexusCapture): NexusCaptureDiff | null {
  try {
    if (baseline.captureId === target.captureId || baseline.organisationId !== target.organisationId || baseline.scopeDigest !== target.scopeDigest || baseline.sceneType !== target.sceneType || baseline.manifest.projectionVersion !== target.manifest.projectionVersion || !rec(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'scopeDigest', 'sceneType', 'projectionVersion', 'baseline', 'target', 'completeness', 'entitiesAdded', 'entitiesAbsent', 'semanticChanges', 'relationsAdded', 'relationsAbsent', 'riskChanges', 'unknownReasons']) || raw.schemaVersion !== 'nexus-capture-diff-v1' || raw.organisationId !== target.organisationId || raw.scopeDigest !== target.scopeDigest || raw.sceneType !== target.sceneType || raw.projectionVersion !== target.manifest.projectionVersion || encoder.encode(canonical(raw)).length > NEXUS_CAPTURE_MAX_BYTES) return null;
    for (const [key, capture] of [['baseline', baseline], ['target', target]] as const) if (!same(raw[key], { captureId: capture.captureId, manifestDigest: capture.manifestDigest, capturedAt: capture.capturedAt })) return null;
    const baselineComplete = baseline.manifest.coverage.complete, targetComplete = target.manifest.coverage.complete, absenceComparable = baselineComplete && targetComplete;
    const completeness = { baselineComplete, targetComplete, absenceComparable }, unknownReasons = absenceComparable ? [] : ['partial_projection_absence_unknown'];
    if (!same(raw.completeness, completeness) || !same(raw.unknownReasons, unknownReasons)) return null;
    const a = new Map(baseline.manifest.projection.entities.map(entity => [refKey(entity.ref), entity])), b = new Map(target.manifest.projection.entities.map(entity => [refKey(entity.ref), entity]));
    const entitiesAdded = [...b.keys()].filter(key => !a.has(key)).sort().map(key => b.get(key)!);
    const entitiesAbsent = absenceComparable ? [...a.keys()].filter(key => !b.has(key)).sort().map(key => a.get(key)!) : [];
    const semanticChanges: NexusCaptureDiff['semanticChanges'] = [], riskChanges: NexusCaptureDiff['riskChanges'] = [];
    for (const key of [...a.keys()].filter(key => b.has(key)).sort()) {
      const before = a.get(key)!, after = b.get(key)!;
      const changedFields = ['label', 'state', 'riskBand', 'risk'].filter(field => !same(before[field as keyof NexusCapturedEntity], after[field as keyof NexusCapturedEntity]));
      if (changedFields.length) semanticChanges.push({ ref: before.ref, changedFields, before, after });
      if (!same(before.risk, after.risk)) { const old = before.risk, next = after.risk; const reason = old === null || next === null ? 'missing_risk' : old.modelDefinitionDigest !== next.modelDefinitionDigest || old.modelVersion !== next.modelVersion ? 'model_changed' : null; riskChanges.push({ ref: before.ref, before: old, after: next, comparable: reason === null, reason }); }
    }
    const relationKey = (edge: NexusCapturedRelation) => JSON.stringify([refKey(edge.source), refKey(edge.target), edge.kind]);
    const ae = new Map(baseline.manifest.projection.relations.map(edge => [relationKey(edge), edge])), be = new Map(target.manifest.projection.relations.map(edge => [relationKey(edge), edge]));
    const relationsAdded = [...be.keys()].filter(key => !ae.has(key)).sort().map(key => be.get(key)!);
    const relationsAbsent = absenceComparable ? [...ae.keys()].filter(key => !be.has(key)).sort().map(key => ae.get(key)!) : [];
    const checked = { entitiesAdded, entitiesAbsent, semanticChanges, relationsAdded, relationsAbsent, riskChanges, completeness, unknownReasons };
    return Object.entries(checked).every(([key, value]) => same(raw[key], value)) ? checked : null;
  } catch { return null; }
}

/** Verify the exact downloaded bytes, without reserializing the server manifest. */
export async function verifyNexusCaptureExport(bytes: Uint8Array, manifestDigest: string): Promise<boolean> {
  if (!HASH.test(manifestDigest) || bytes.byteLength < 2 || bytes.byteLength > NEXUS_CAPTURE_MAX_BYTES) return false;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const hashed = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes));
    const actual = `sha256:${Array.from(new Uint8Array(hashed), byte => byte.toString(16).padStart(2, '0')).join('')}`;
    return actual === manifestDigest;
  } catch { return false; }
}
