/** Historical rendering uses retained facts only. Never request current detail to fill a gap. */
import { createSecurityUniverse } from '../../../packages/nexus/src/scene.ts';
import { nexusNodeId } from '../../../packages/nexus/src/selection.ts';
import type { NexusScene, NexusSceneInput, NexusNode } from '../../../packages/nexus/src/types.ts';
import { readRuntimeFacts, runtimeNexusArtifactLinks, type RuntimeFacts, type RuntimeSelection } from './nexus-runtime.ts';
import { readRuntimeOverview, buildRuntimeOverviewScene, type RuntimeOverview } from './nexus-runtime-overview.ts';
import { readLearningScene, readRemediationFacts, type RemediationFacts } from './nexus-workflows.ts';
import { remediationAttemptPage } from './finding-remediations.ts';
import { readComponentBlastImpact, readComponentBlastPaths, type ComponentBlastImpact } from './nexus-component.ts';
import type { DependencyPaths } from './software-graph.ts';
import { captureProjectionVersion, type NexusCapture, type NexusCaptureReference } from './nexus-history.ts';
import { runtimeInventoryPage } from './runtime-artifact-links.ts';

const object=(v:unknown):v is Record<string,unknown>=>typeof v==='object'&&v!==null&&!Array.isArray(v);
export type CapturedFacts =
  | {kind:'runtime';value:RuntimeFacts}
  | {kind:'runtime_overview';value:RuntimeOverview}
  | {kind:'learning';value:NexusScene}
  | {kind:'remediation';value:RemediationFacts}
  | {kind:'component';value:ComponentBlastImpact;paths:DependencyPaths|null}
  | {kind:'universe';value:NexusScene};

export function capturedRuntimeArtifactLookup(capture: NexusCapture, facts: CapturedFacts | null) {
  const sources = new Map(capture.manifest.sourceReferences
    .filter(source => source.kind === 'inventory_snapshot').map(source => [source.id, source.digest]));
  const hosts = facts?.kind === 'runtime' || facts?.kind === 'runtime_overview'
    ? facts.value.hosts.filter(({ selectedSnapshot }) =>
      selectedSnapshot && sources.get(selectedSnapshot.snapshotId) === selectedSnapshot.manifestDigest)
    : [];
  return (ref: NexusNode['entityRef']) => runtimeNexusArtifactLinks(hosts, ref);
}

export function capturedSourceHref(reference: NexusCaptureReference, facts: CapturedFacts | null): string | null {
  switch (reference.kind) {
    case 'scan': return `/scans/${reference.id}`;
    case 'sbom': return `/sboms/${reference.id}`;
    case 'evidence': return `/evidence/${reference.id}`;
    case 'inventory_snapshot': {
      if (!reference.digest || facts?.kind !== 'runtime' && facts?.kind !== 'runtime_overview') return null;
      const matches = facts.value.hosts.filter(host => [host.selectedSnapshot, host.lastAttempt].some(snapshot =>
        snapshot?.snapshotId === reference.id && snapshot.manifestDigest === reference.digest));
      if (matches.length !== 1) return null;
      return runtimeInventoryPage(matches[0].collectorId, reference.id, null, null, null, reference.digest);
    }
    default: return null;
  }
}

export function readCapturedFacts(capture:NexusCapture):CapturedFacts|null {
  const m=capture.manifest,s=m.selector,f=m.facts;
  try {
    if(s.kind==='runtime_overview'&&m.projectionVersion==='nexus-runtime-overview-projection-v1'&&m.factsSchemaVersion==='nexus-runtime-overview-v1') {
      const selection:RuntimeSelection={hosts:s.collectorIds,snapshots:s.snapshots,findingId:null,focus:null,invalid:false};
      const value=readRuntimeOverview(f,capture.organisationId,selection);return value?{kind:'runtime_overview',value}:null;
    }
    if((s.kind==='runtime'||s.kind==='runtime_blast')&&m.factsSchemaVersion==='nexus-runtime-facts-v1') {
      const selection:RuntimeSelection={hosts:s.collectorIds,snapshots:[],findingId:s.kind==='runtime_blast'?s.findingId:null,focus:null,invalid:false};
      const value=readRuntimeFacts(f,capture.organisationId,selection);return value?{kind:'runtime',value}:null;
    }
    if(s.kind==='learning'&&m.factsSchemaVersion==='1') {const value=readLearningScene(f,capture.organisationId,s.lessonId);return value?{kind:'learning',value}:null;}
    if(s.kind==='remediation'&&m.factsSchemaVersion==='nexus-remediation-facts-v1'&&f.schemaVersion==='nexus-remediation-facts-v1') {const value=readRemediationFacts(f,s.findingId);return value?{kind:'remediation',value}:null;}
    if(s.kind==='remediation_baseline'&&m.factsSchemaVersion==='nexus-remediation-baseline-facts-v1'&&f.schemaVersion==='nexus-remediation-baseline-facts-v1') {const value=readRemediationFacts(f,s.findingId);return value?{kind:'remediation',value}:null;}
    if(s.kind==='component_blast'&&m.factsSchemaVersion==='nexus-component-facts-v1'&&f.schemaVersion==='nexus-component-facts-v1') {
      const value=readComponentBlastImpact(f.impact,{componentId:s.componentId,projectId:s.projectId,sbomId:s.sbomId});if(!value)return null;
      const paths=f.paths===null?null:s.sbomId&&s.bomRef?readComponentBlastPaths(f.paths,{sbomId:s.sbomId,bomRef:s.bomRef}):null;
      if(f.paths!==null&&!paths||s.bomRef!==null&&!paths)return null;
      return {kind:'component',value,paths};
    }
    if(s.kind==='universe'&&m.factsSchemaVersion==='nexus-universe-facts-v1'&&f.schemaVersion==='nexus-universe-facts-v1'&&object(f.organisation)&&f.organisation.id===capture.organisationId&&typeof f.organisation.name==='string'&&object(f.more)) {
      const pages=['projects','repositories','findings'] as const;
      const more=f.more;
      for(const key of pages) {const page=f[key];if(!object(page)||!Array.isArray(page.items)||page.items.length>250||page.nextCursor!==null||typeof more[key]!=='boolean')return null;}
      const value=createSecurityUniverse({organisation:{id:capture.organisationId,name:f.organisation.name},generatedAt:capture.capturedAt,
        projects:(f.projects as {items:NexusSceneInput['projects']}).items,repositories:(f.repositories as {items:NexusSceneInput['repositories']}).items,findings:(f.findings as {items:NexusSceneInput['findings']}).items,
        coverage:{projectsHasMore:f.more.projects as boolean,repositoriesHasMore:f.more.repositories as boolean,findingsHasMore:f.more.findings as boolean}});
      if(s.projectId!==null&&value.nodes.some(n=>n.kind==='project'&&n.entityRef.id!==s.projectId))return null;
      return {kind:'universe',value};
    }
  } catch { return null; }
  return null;
}

/** The server's pinned normalized projection determines graph identity and diff semantics. */
export function projectCapturedScene(capture:NexusCapture):NexusScene|null {
  if(capture.manifest.projectionVersion!==captureProjectionVersion(capture.selector))return null;
  const facts=readCapturedFacts(capture);if(!facts)return null;
  try {
    const projection=capture.manifest.projection;
    if(projection.entities.length>2000||projection.relations.length>5000)return null;
    const overviewScene=facts.kind==='runtime_overview'?buildRuntimeOverviewScene(facts.value):null;
    const overviewNodes=overviewScene?new Map(overviewScene.nodes.map(node=>[node.id,node])):null;
    if(overviewScene&&overviewNodes) {
      if(projection.entities.length!==overviewNodes.size||projection.entities.some(entity=>!overviewNodes.has(nexusNodeId(entity.ref))||entity.risk!==null||entity.riskBand!==null))return null;
      const expected=new Set(overviewScene.edges.map(edge=>JSON.stringify([edge.kind,edge.source,edge.target])));
      if(projection.relations.length!==expected.size||projection.relations.some(edge=>!expected.has(JSON.stringify([edge.kind,nexusNodeId(edge.source),nexusNodeId(edge.target)]))))return null;
    }
    const clusters=new Map<string,NexusScene['clusters'][number]>();
    const artifactLinks = capturedRuntimeArtifactLookup(capture, facts);
    const nodes:NexusNode[]=projection.entities.map(e=>{
      const ref=e.ref, nodeId=nexusNodeId(ref);
      const clusterId=ref.type==='project'?`cluster:project:${ref.id}`:`cluster:captured:${ref.type}`;
      clusters.set(clusterId,ref.type==='project'?{id:clusterId,kind:'project',label:e.label,entityRef:ref}:{id:clusterId,kind:'aggregate',label:`Captured ${ref.type.replaceAll('_',' ')} records`,entityRef:null});
      const metrics:Record<string,string|number|boolean|null>={capturedAt:capture.capturedAt};
      let detailHref:string|null=null;
      const routes:Partial<Record<typeof ref.type,string>>={project:'projects',finding:'findings',scan:'scans',sbom:'sboms',component:'components',collector:'runtime'};
      if(routes[ref.type]) detailHref=`/${routes[ref.type]}/${ref.id}`;
      else if(ref.type==='organisation'||ref.type==='repository')detailHref=`/nexus?focus=${encodeURIComponent(`${ref.type}:${ref.id}`)}`;
      else if(ref.type==='remediation'&&facts.kind==='remediation'&&facts.value.items.some(item=>item.remediationId===ref.id))detailHref=remediationAttemptPage(facts.value.findingId,ref.id);
      else if(ref.type==='lesson_version'&&capture.selector.kind==='learning')detailHref=`/lessons/${capture.selector.lessonId}`;
      if(facts.kind==='runtime') {
        const h=facts.value.hosts.find(h=>ref.type==='runtime_host'?h.runtimeHostId===ref.id:ref.type==='collector'?h.collectorId===ref.id:ref.id.startsWith(`${h.collectorId}/`));
        if(h) {detailHref=`/runtime/${h.collectorId}`;Object.assign(metrics,{collectorId:h.collectorId,collectorStatusAtCapture:h.collectorStatus,inventoryFreshnessAtCapture:h.inventoryFreshness,inventoryObservedAt:h.selectedSnapshot?.observedAt??null,inventoryReceivedAt:h.selectedSnapshot?.receivedAt??null});}
        const findings=ref.type==='finding'?facts.value.hosts.flatMap(h=>h.configs).flatMap(c=>c.findings).filter(f=>f.findingId===ref.id):[];
        if(findings.length)Object.assign(metrics,{observedScannerSeverities:[...new Set(findings.map(f=>f.severity))].sort().join(', '),operationalStateAtCapture:e.state,riskAssessed:false});
      }
      if(facts.kind==='runtime_overview') {
        const original=overviewNodes?.get(nodeId);if(original){detailHref=original.detailHref;Object.assign(metrics,original.metrics);}
        const host=facts.value.hosts.find(item=>ref.type==='runtime_host'?item.runtimeHostId===ref.id:ref.type==='collector'?item.collectorId===ref.id:ref.id.startsWith(`${item.collectorId}/`));
        if(host)Object.assign(metrics,{collectorId:host.collectorId,collectorStatusAtCapture:host.collectorStatus,inventoryFreshnessAtCapture:host.inventoryFreshness,inventoryObservedAt:host.selectedSnapshot?.observedAt??null,inventoryReceivedAt:host.selectedSnapshot?.receivedAt??null});
      }
      const runtimeObservation = ref.type === 'runtime_image' || ref.type === 'runtime_workload';
      if (runtimeObservation) detailHref = artifactLinks(ref)?.inventory ?? null;
      if(facts.kind==='learning') {const original=facts.value.nodes.find(n=>n.entityRef.type===ref.type&&n.entityRef.id===ref.id);if(original){detailHref=original.detailHref;Object.assign(metrics,original.metrics);}}
      if(e.risk)Object.assign(metrics,{evaluationId:e.risk.evaluationId,modelVersion:e.risk.modelVersion,modelDefinitionDigest:e.risk.modelDefinitionDigest,inputDigest:e.risk.inputDigest,evaluationDigest:e.risk.evaluationDigest,[e.risk.isCurrentAtCapture?'scoreAtCapture':'lastEvaluatedScore']:e.risk.score,isCurrentAtCapture:e.risk.isCurrentAtCapture,evaluatedAt:e.risk.evaluatedAt});
      const detailNote = runtimeObservation
        ? detailHref ? 'Frozen at capture. The inventory link checks the recorded snapshot and manifest.' : 'Frozen at capture. The captured inventory link is unavailable.'
        : 'Frozen at capture; detail links open current canonical records';
      return {id:nodeId,entityRef:ref,kind:ref.type,label:e.label,clusterId,semanticState:e.state,riskBand:e.risk?.isCurrentAtCapture?e.risk.band:null,detailHref,metrics,flags:[detailNote]};
    });
    const ids=new Set(nodes.map(n=>n.id));if(ids.size!==nodes.length)return null;
    const edges=projection.relations.map(r=>({id:`${r.kind}:${nexusNodeId(r.source)}:${nexusNodeId(r.target)}`,source:nexusNodeId(r.source),target:nexusNodeId(r.target),kind:r.kind}));
    if(edges.some(e=>!ids.has(e.source)||!ids.has(e.target)||e.source===e.target)||new Set(edges.map(e=>e.id)).size!==edges.length)return null;
    return {schemaVersion:'1',sceneType:capture.sceneType,sceneId:`capture:${capture.captureId}:${capture.manifestDigest}`,generatedAt:capture.capturedAt,source:'canonical',scope:{organisationId:capture.organisationId},nodes,edges,clusters:[...clusters.values()],summary:{loadedNodeCount:nodes.length,loadedEdgeCount:edges.length,partial:!capture.manifest.coverage.complete,unavailableDomains:capture.manifest.coverage.partialReasons}};
  } catch {return null;}
}
