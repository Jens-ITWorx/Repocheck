/** Bounded projections of retained remediation and learning facts. No outcome authority. */
import { readFindingRemediations, remediationAttemptPage, type FindingRemediations, type Remediation, type RemediationVerification } from './finding-remediations.ts';
import { lessonVersionPage, readConvergence } from './lessons.ts';
import { findingAgentTaskPage } from './agent-tasks.ts';
import { nexusNodeId, parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import type { NexusScene, NexusNode, NexusEdge, NexusEntityRef } from '../../../packages/nexus/src/types.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const rec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const id = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);
const text = (v: unknown, max = 1024): v is string => typeof v === 'string' && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);
const date = (v: unknown): v is string => text(v, 64) && /^\d{4}-\d{2}-\d{2}T/.test(v) && Number.isFinite(Date.parse(v));
const nullableId = (v: unknown): v is string | null => v === null || id(v);
const number = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const prose = (v: unknown, max: number): v is string => typeof v === 'string' && v.length > 0 && [...v].length <= max && v.isWellFormed();

export class NexusWorkflowBudgetError extends Error { constructor() { super('The loaded history exceeds the scene budget. Open the canonical record to continue.'); } }
export function readWorkflowSelection(search: string, key: 'finding' | 'lesson'): { id: string | null; invalid: boolean } {
  const q = new URLSearchParams(search), value = q.get(key);
  const invalid = search.length > 1024 || [...q.keys()].some(k => k !== key && k !== 'focus') || q.getAll(key).length > 1 || q.getAll('focus').length > 1 || parseNexusFocus(q.get('focus')).invalid || value !== null && !UUID.test(value);
  return { id: !invalid && value !== null ? value : null, invalid };
}
type EvidenceValue = string | number | boolean | null | EvidenceValue[] | { [key: string]: EvidenceValue };
function evidence(value: unknown, budget = { remaining: 256 }, depth = 0): value is EvidenceValue {
  if (--budget.remaining < 0 || depth > 6) return false;
  if (value === null || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value)) return true;
  if (typeof value === 'string') return value.length <= 2048 && !/[\u0000-\u001f\u007f]/.test(value);
  if (Array.isArray(value)) return value.length <= 64 && value.every(v => evidence(v, budget, depth + 1));
  return rec(value) && Object.keys(value).length <= 40 && Object.entries(value).every(([k,v]) => text(k, 80) && evidence(v, budget, depth + 1));
}
export interface WorkflowVerification extends RemediationVerification { assessmentId: string | null; requestedBy: string; evidence: { [key: string]: EvidenceValue } }
export interface WorkflowRemediation extends Omit<Remediation, 'verifications'> { baselineAssessmentId: string; baselineObservedAt: string; closedAt: string | null; verifications: WorkflowVerification[] }
export interface RemediationFacts extends Omit<FindingRemediations, 'items'> { items: WorkflowRemediation[] }

export function readRemediationFacts(raw: unknown, findingId: string): RemediationFacts | null {
  if (!id(findingId) || !rec(raw) || !Array.isArray(raw.items)) return null;
  let decisions = 0, events = 0;
  for (const row of raw.items) {
    if (!rec(row) || !Array.isArray(row.verifications) || !Array.isArray(row.history)) return null;
    decisions += row.verifications.length; events += row.history.length;
  }
  if (raw.items.length > 20 || decisions > 500 || events > 1000) throw new NexusWorkflowBudgetError();
  const base = readFindingRemediations(raw, findingId); if (!base) return null;
  const items: WorkflowRemediation[] = [];
  const ids = new Set<string>();
  for (const [index,item] of base.items.entries()) {
    const row = raw.items[index]; if (!rec(row) || ids.has(item.remediationId) || !id(row.baselineAssessmentId) || !date(row.baselineObservedAt) || !(row.closedAt === null || date(row.closedAt)) || !date(item.createdAt) || !prose(item.strategy, 2000) || item.fixVersions.length > 20 || item.fixVersions.some(v => !prose(v, 1024))) return null;
    ids.add(item.remediationId);
    if (!Array.isArray(row.verifications) || !Array.isArray(row.history)) return null;
    const verifications: WorkflowVerification[] = [];
    for (const [vindex,v] of item.verifications.entries()) {
      const source = row.verifications[vindex];
      if (!rec(source) || !nullableId(source.assessmentId) || !id(source.requestedBy) || !rec(source.evidence) || !evidence(source.evidence) || source.evidence.schemaVersion !== 'remediation-verification-evidence-v1' || source.evidence.baselineAssessmentId !== row.baselineAssessmentId || source.evidence.fixRevision !== v.fixRevision || !date(v.createdAt) || !number(v.sequence) || v.sequence < 1 || vindex > 0 && item.verifications[vindex - 1].sequence >= v.sequence || !text(v.reason, 120)) return null;
      if (v.result !== 'inconclusive' && (source.assessmentId === null || source.evidence.assessmentId !== source.assessmentId || source.evidence.scanId !== v.scanId)) return null;
      verifications.push({ ...v, assessmentId: source.assessmentId, requestedBy: source.requestedBy, evidence: source.evidence as { [key: string]: EvidenceValue } });
    }
    if (item.history.some((e,i) => !id(e.actorId) || !date(e.occurredAt) || !number(e.sequence) || e.sequence < 1 || i > 0 && item.history[i-1].sequence >= e.sequence || e.note !== null && !prose(e.note, 500))) return null;
    items.push({ ...item, baselineAssessmentId: row.baselineAssessmentId, baselineObservedAt: row.baselineObservedAt, closedAt: row.closedAt, verifications });
  }
  return { ...base, items };
}

export function buildRemediationScene(facts: RemediationFacts, organisationId: string, generatedAt: string): NexusScene {
  if (!id(organisationId) || !id(facts.findingId) || !date(generatedAt)) throw new TypeError('Invalid remediation projection scope.');
  const nodes = new Map<string,NexusNode>(), edges = new Map<string,NexusEdge>();
  const cluster = 'cluster:remediation';
  function add(ref: NexusEntityRef, label: string, state: string, href: string | null, metrics: NexusNode['metrics'], flags: string[] = []) { const nodeId = nexusNodeId(ref); if (!nodes.has(nodeId)) nodes.set(nodeId,{ id: nodeId, entityRef: ref, kind: ref.type, label, clusterId: cluster, semanticState: state, riskBand: null, detailHref: href, metrics, flags }); return nodeId; }
  function edge(source: string,target: string,kind: NexusEdge['kind']) { const eid = `${kind}:${source}:${target}`; edges.set(eid,{id:eid,source,target,kind}); }
  function scanReference(scanId: string, state: 'referenced_baseline' | 'referenced_verification_evidence') {
    const nodeId = add({type:'scan',id:scanId}, `Scan ${scanId.slice(0,8)}`, state, `/scans/${scanId}`, {});
    const node = nodes.get(nodeId)!;
    if (node.semanticState !== state) nodes.set(nodeId, { ...node, semanticState: 'referenced_baseline_and_verification' });
    return nodeId;
  }
  const finding = add({type:'finding',id:facts.findingId},`Finding ${facts.findingId.slice(0,8)}`,facts.findingState,`/findings/${facts.findingId}`,{remediationSupported:facts.supported});
  for (const r of facts.items) {
    const attempt = add({type:'remediation',id:r.remediationId},`Remediation ${r.remediationId.slice(0,8)}`,r.status,remediationAttemptPage(facts.findingId,r.remediationId),{baselineAssessmentId:r.baselineAssessmentId,baselineObservedAt:r.baselineObservedAt,fixRevision:r.fixRevision,createdAt:r.createdAt,closedAt:r.closedAt,regressedSinceVerification:r.regressedSinceVerification,verificationCount:r.verifications.length,historyCount:r.history.length},r.regressedSinceVerification?['Finding regressed after the retained verification']:[]);
    edge(attempt,finding,'attempt_for');
    if (r.baselineScanId) edge(attempt, scanReference(r.baselineScanId, 'referenced_baseline'), 'uses_baseline');
    for (const v of r.verifications) if (v.scanId) {
      const scan = scanReference(v.scanId, 'referenced_verification_evidence');
      edge(attempt,scan,'assessed_by');
    }
  }
  return {schemaVersion:'1',sceneType:'remediation_flow',sceneId:`${organisationId}:remediation:${facts.findingId}:${generatedAt}`,generatedAt,source:'canonical',scope:{organisationId},nodes:[...nodes.values()].sort((a,b)=>a.id.localeCompare(b.id)),edges:[...edges.values()].sort((a,b)=>a.id.localeCompare(b.id)),clusters:[{id:cluster,kind:'aggregate',label:'Retained remediation attempts',entityRef:null}],summary:{loadedNodeCount:nodes.size,loadedEdgeCount:edges.size,partial:facts.truncated,unavailableDomains:facts.truncated?['older_remediation_attempts']:[]}};
}

export function readLearningScene(raw: unknown, organisationId: string, lessonId: string): NexusScene | null {
  if (!id(organisationId) || !id(lessonId) || !rec(raw) || !rec(raw.scope) || raw.scope.organisationId !== organisationId || raw.scope.lessonId !== lessonId || raw.source !== 'canonical' || !date(raw.generatedAt) || !rec(raw.summary) || !Array.isArray(raw.nodes) || !Array.isArray(raw.edges) || !Array.isArray(raw.events) || raw.events.length !== 0) return null;
  if (raw.nodes.length > 200 || raw.edges.length > 1000) throw new NexusWorkflowBudgetError();
  const base = readConvergence(raw,lessonId); if (!base) return null;
  const domains = raw.summary.truncatedDomains;
  if (!Array.isArray(domains) || domains.length > 2 || domains.some(d => d !== 'findings' && d !== 'agent_tasks') || new Set(domains).size !== domains.length || base.partial !== (domains.length > 0) || !text(raw.summary.notice,1024)) return null;
  if (!Array.isArray(raw.clusters) || raw.clusters.length !== 3) return null;
  const clusterNames: Record<string,string> = {'cluster:history':'Historical Findings','cluster:knowledge':'Candidate and lesson versions','cluster:uses':'Later agent tasks'};
  if (raw.clusters.some(c => !rec(c) || typeof c.id !== 'string' || !Object.hasOwn(clusterNames,c.id) || c.kind !== 'aggregate' || c.entityRef !== null) || new Set(raw.clusters.map(c => rec(c) ? c.id : null)).size !== 3) return null;
  const nodes: NexusNode[] = [], byOldId = new Map<string,NexusNode>();
  for (const [index,b] of base.nodes.entries()) {
    const n = raw.nodes[index]; if (!rec(n) || !rec(n.entityRef) || n.riskBand !== null || !rec(n.metrics) || Object.keys(n.metrics).length > 20) return null;
    const parts = b.id.split(':'); if (parts.length !== 3 || parts[0] !== 'node' || !id(parts[2])) return null;
    let ref: NexusEntityRef, href: string | null = null;
    const metrics: Record<string,string|number|boolean|null> = {};
    for (const [key,value] of Object.entries(n.metrics)) { if (!text(key,80) || !(value === null || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value) || typeof value === 'string' && text(value,512))) return null; metrics[key] = value as string|number|boolean|null; }
    if (parts[1] === 'finding' && b.kind === 'finding' && n.entityRef.type === 'finding' && n.entityRef.id === parts[2] && b.detailHref === `/findings/${parts[2]}`) { ref={type:'finding',id:parts[2]}; href=b.detailHref; }
    else if (parts[1] === 'lesson_version' && b.kind === 'lesson' && n.entityRef.type === 'lesson' && n.entityRef.id === lessonId && b.detailHref === `/lessons/${lessonId}` && number(metrics.version) && metrics.version >= 1 && ['low','medium','high'].includes(String(metrics.confidence))) { ref={type:'lesson_version',id:parts[2]}; href=lessonVersionPage(lessonId,metrics.version); metrics.lessonId=lessonId; }
    else if (parts[1] === 'lesson_candidate' && b.kind === 'lesson' && n.entityRef.type === 'lesson_candidate' && n.entityRef.id === parts[2] && b.detailHref === null) { ref={type:'lesson_candidate',id:parts[2]}; }
    else if (parts[1] === 'agent_run' && b.kind === 'agent_run' && n.entityRef.type === 'agent_task' && n.entityRef.id === parts[2] && typeof b.detailHref === 'string' && /^\/findings\/[0-9a-f-]{36}$/.test(b.detailHref) && id(b.detailHref.slice(10))) { ref={type:'agent_task',id:parts[2]}; href=b.detailHref; metrics.relationshipMeaning='Task targets a Finding; the edge does not claim a fix'; }
    else return null;
    const states = ref.type === 'finding' ? ['active','resolved','historical'] : ref.type === 'lesson_version' ? ['active','verifying','historical'] : ref.type === 'lesson_candidate' ? ['historical'] : ['normal','verifying','verified','warning','historical'];
    if (!states.includes(b.semanticState)) return null;
    if (ref.type === 'agent_task') {
      const result=metrics.result;
      if (!(result===null || result==='fixed' || result==='not_fixed' || result==='inconclusive')) return null;
      if (b.semanticState==='verified' && result!=='fixed' || b.semanticState==='warning' && result!=='not_fixed' || (b.semanticState==='normal' || b.semanticState==='verifying') && result!==null && result!=='inconclusive') return null;
    }
    const nodeId = nexusNodeId(ref);
    const node: NexusNode={id:nodeId,entityRef:ref,kind:ref.type,label:b.label,clusterId:b.clusterId,semanticState:b.semanticState,riskBand:null,detailHref:href,metrics,flags:b.flags};
    byOldId.set(b.id,node); nodes.push(node);
  }
  if (new Set(nodes.map(n=>n.id)).size !== nodes.length) return null;
  const edges: NexusEdge[] = [], edgeIds = new Set<string>();
  for (const e of base.edges) {
    const source=byOldId.get(e.source)!,target=byOldId.get(e.target)!;
    const valid = e.kind === 'derived_from' ? (source.kind === 'lesson_version' || source.kind === 'lesson_candidate') && (target.kind === 'finding' || target.kind === 'lesson_candidate') : e.kind === 'supersedes' ? source.kind === 'lesson_version' && target.kind === 'lesson_version' : e.kind === 'supplied_to' ? source.kind === 'lesson_version' && target.kind === 'agent_task' : source.kind === 'agent_task' && target.kind === 'finding' && source.detailHref === `/findings/${target.entityRef.id}`;
    if (!valid || source.id === target.id) return null;
    const kind=e.kind === 'remediates'?'targets':e.kind, eid=`${kind}:${source.id}:${target.id}`;
    if (edgeIds.has(eid)) return null; edgeIds.add(eid); edges.push({id:eid,source:source.id,target:target.id,kind});
  }
  const linkedNodes = nodes.map(node => node.kind === 'agent_task' && node.detailHref
    ? { ...node, detailHref: findingAgentTaskPage(node.detailHref.slice('/findings/'.length), node.entityRef.id) }
    : node);
  return {schemaVersion:'1',sceneType:'learning_convergence',sceneId:`${String(raw.sceneId)}:${raw.generatedAt}`,generatedAt:raw.generatedAt,source:'canonical',scope:{organisationId},nodes:linkedNodes.sort((a,b)=>a.id.localeCompare(b.id)),edges:edges.sort((a,b)=>a.id.localeCompare(b.id)),clusters:Object.entries(clusterNames).map(([cid,label])=>({id:cid,kind:'aggregate',label,entityRef:null})),summary:{loadedNodeCount:nodes.length,loadedEdgeCount:edges.length,partial:base.partial,unavailableDomains:domains}};
}
