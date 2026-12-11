import assert from 'node:assert/strict';
import test from 'node:test';
import { buildRemediationScene, NexusWorkflowBudgetError, readLearningScene, readRemediationFacts, readWorkflowSelection } from '../lib/nexus-workflows.ts';
import { layoutSecurityUniverse } from '../../../packages/nexus/src/layout.ts';
import { findFocusedNode,nexusFocus } from '../../../packages/nexus/src/selection.ts';
const id=(n:number)=>`00000000-0000-4000-8000-${n.toString(16).padStart(12,'0')}`;
const at='2026-11-07T12:00:00.000000Z',revision='a'.repeat(40);
function remediation() { return {findingId:id(2),supported:true,findingState:'active',truncated:false,items:[{remediationId:id(3),findingId:id(2),status:'verified',strategy:'upgrade dependency',fixVersions:['2.0'],baselineAssessmentId:id(4),baselineObservedAt:at,fixRevision:revision,pullRequestUrl:null,createdBy:{userId:id(5),displayName:'Analyst',member:true},createdAt:at,closedAt:at,version:3,regressedSinceVerification:true,verifications:[{sequence:1,result:'verified',reason:'finding_absent_at_fix_revision',fixRevision:revision,assessmentId:id(6),scanId:id(7),requestedBy:id(5),createdAt:at,evidence:{schemaVersion:'remediation-verification-evidence-v1',baselineAssessmentId:id(4),fixRevision:revision,assessmentId:id(6),scanId:id(7)}}],history:[{sequence:1,kind:'created',actorId:id(5),note:null,occurredAt:at}]}]}; }
function learning() {
  const node=(kind:string,identifier:string,refType:string,refId:string,cluster:string,href:string|null,metrics:Record<string,string|number|null>={})=>({id:`node:${kind}:${identifier}`,kind:kind==='lesson_version'?'lesson':kind==='agent_run'?'agent_run':'finding',entityRef:{type:refType,id:refId},label:kind,clusterId:cluster,semanticState:kind==='finding'?'active':kind==='lesson_version'?'active':'verified',riskBand:null,detailHref:href,metrics,flags:[]});
  const nodes=[node('finding',id(2),'finding',id(2),'cluster:history',`/findings/${id(2)}`),node('lesson_version',id(4),'lesson',id(3),'cluster:knowledge',`/lessons/${id(3)}`,{version:1,confidence:'high'}),node('lesson_version',id(5),'lesson',id(3),'cluster:knowledge',`/lessons/${id(3)}`,{version:2,confidence:'medium'}),node('agent_run',id(6),'agent_task',id(6),'cluster:uses',`/findings/${id(2)}`,{result:'fixed',harness:'codex'})];
  const edges=[{source:nodes[2].id,target:nodes[1].id,kind:'supersedes'},{source:nodes[1].id,target:nodes[0].id,kind:'derived_from'},{source:nodes[2].id,target:nodes[3].id,kind:'supplied_to'},{source:nodes[3].id,target:nodes[0].id,kind:'remediates'}];
  return {schemaVersion:'1',sceneType:'learning_convergence',sceneId:`learning_convergence:${id(3)}`,generatedAt:at,source:'canonical',scope:{organisationId:id(1),lessonId:id(3)},nodes,edges,clusters:['history','knowledge','uses'].map(c=>({id:`cluster:${c}`,kind:'aggregate',label:c,entityRef:null})),events:[],summary:{loadedNodeCount:nodes.length,loadedEdgeCount:edges.length,partial:false,truncatedDomains:[],notice:'Descriptive; not causal.'}};
}
test('workflow selectors reject duplicates, unsupported fields and malformed focus',()=>{
  assert.equal(readWorkflowSelection(`finding=${id(2)}`,'finding').id,id(2));
  for(const search of [`finding=${id(2)}&finding=${id(2)}`,`lesson=${id(3)}`,'finding=bad',`finding=${id(2)}&focus=finding:bad`]) assert.equal(readWorkflowSelection(search,'finding').invalid,true);
});
test('remediation preserves regression, exact revision, assessment, independent evidence and historical actor',()=>{
  const facts=readRemediationFacts(remediation(),id(2));assert.ok(facts);
  assert.equal(facts.items[0].regressedSinceVerification,true);assert.equal(facts.items[0].verifications[0].assessmentId,id(6));
  const scene=buildRemediationScene(facts,id(1),at);assert.equal(scene.nodes.length,3);assert.equal(scene.edges.length,2);assert.equal(scene.nodes.find(n=>n.kind==='scan')?.semanticState,'referenced_verification_evidence');
  assert.equal(scene.nodes.find(node => node.kind === 'remediation')?.detailHref,
    `/findings/${id(2)}?remediationId=${id(3)}#finding-remediation-title`);
  assert.ok(scene.nodes.every(n=>n.riskBand===null));assert.doesNotThrow(()=>layoutSecurityUniverse(scene));
  for(const n of scene.nodes) assert.equal(findFocusedNode(scene,nexusFocus(n.entityRef))?.id,n.id);
  const wrong=remediation();wrong.items[0].verifications[0].evidence.scanId=id(99);assert.equal(readRemediationFacts(wrong,id(2)),null);
});
test('remediation links the retained baseline and keeps it distinct from verification evidence', () => {
  const raw = remediation();
  const attempt = raw.items[0];
  const withBaseline = { ...raw, items: [{ ...attempt, baselineScanId: id(8) }] };
  const facts = readRemediationFacts(withBaseline, id(2));
  assert.ok(facts);
  const scene = buildRemediationScene(facts, id(1), at);
  const baseline = scene.nodes.find(node => node.entityRef.id === id(8));
  const verification = scene.nodes.find(node => node.entityRef.id === id(7));
  assert.ok(baseline && verification);
  assert.equal(baseline.semanticState, 'referenced_baseline');
  assert.equal(baseline.detailHref, `/scans/${id(8)}`);
  assert.ok(scene.edges.some(edge => edge.kind === 'uses_baseline' && edge.target === baseline.id));
  assert.ok(scene.edges.some(edge => edge.kind === 'assessed_by' && edge.target === verification.id));
  assert.doesNotThrow(() => layoutSecurityUniverse(scene));

  const shared = readRemediationFacts({ ...raw, items: [{ ...attempt, baselineScanId: id(7) }] }, id(2));
  assert.ok(shared);
  const sharedScene = buildRemediationScene(shared, id(1), at);
  assert.equal(sharedScene.nodes.filter(node => node.entityRef.id === id(7)).length, 1);
  assert.equal(sharedScene.nodes.find(node => node.entityRef.id === id(7))?.semanticState, 'referenced_baseline_and_verification');
  assert.equal(sharedScene.edges.filter(edge => edge.target === verification.id).length, 2);
});
test('nested remediation history has an explicit global budget without silent truncation',()=>{
  const raw=remediation();raw.items[0].verifications=Array.from({length:501},()=>structuredClone(raw.items[0].verifications[0]));
  assert.throws(()=>readRemediationFacts(raw,id(2)),NexusWorkflowBudgetError);
  const incomplete=remediation();incomplete.items[0].verifications[0].requestedBy='bad';assert.equal(readRemediationFacts(incomplete,id(2)),null);
});
test('an incomplete scan stays in the retained decision without adding a verification edge', () => {
  const raw = remediation();
  const attempt = raw.items[0];
  const decision = attempt.verifications[0];
  const facts = readRemediationFacts({ ...raw, items: [{ ...attempt,
    status: 'verification_pending', regressedSinceVerification: false, closedAt: null, baselineScanId: id(8),
    verifications: [{ ...decision, result: 'inconclusive', reason: 'coverage_incomplete', assessmentId: null, scanId: null,
      evidence: { ...decision.evidence, coverage: { authoritative: false } } }],
  }] }, id(2));
  assert.ok(facts);
  assert.equal(facts.items[0].verifications[0].incompleteScanId, id(7));
  const scene = buildRemediationScene(facts, id(1), at);
  assert.equal(scene.nodes.some(node => node.entityRef.id === id(7)), false);
  assert.deepEqual(scene.edges.map(edge => edge.kind).sort(), ['attempt_for', 'uses_baseline']);
});
test('lesson versions retain separate UUID identities and normalize task target semantics',()=>{
  const raw=learning(),scene=readLearningScene(raw,id(1),id(3));assert.ok(scene);
  assert.deepEqual(scene.nodes.filter(n=>n.kind==='lesson_version').map(n=>n.entityRef.id),[id(4),id(5)]);
  assert.deepEqual(scene.nodes.filter(n=>n.kind==='lesson_version').map(n=>n.detailHref), [`/lessons/${id(3)}?version=1`, `/lessons/${id(3)}?version=2`]);
  assert.equal(scene.edges.find(e=>e.kind==='targets')?.source,`node:agent_task:${id(6)}`);assert.doesNotThrow(()=>layoutSecurityUniverse(scene));
  assert.equal(scene.nodes.find(node=>node.kind==='agent_task')?.detailHref, `/findings/${id(2)}?agentTaskId=${id(6)}#agent-tasks-${id(2)}`);
  assert.ok(scene.nodes.every(n=>n.riskBand===null));assert.equal(readLearningScene(raw,id(99),id(3)),null);
  raw.nodes[2].entityRef.id=id(99);assert.equal(readLearningScene(raw,id(1),id(3)),null);
});
test('learning projection rejects invented target joins, risk, forged links and partial claims',()=>{
  for(const mutate of [
    (r:ReturnType<typeof learning>)=>{r.nodes[3].detailHref=`/findings/${id(99)}`;},
    (r:ReturnType<typeof learning>)=>{r.nodes[1].detailHref='https://external.invalid';},
    (r:ReturnType<typeof learning>)=>{r.nodes[1].riskBand='high' as never;},
    (r:ReturnType<typeof learning>)=>{r.nodes[3].metrics.result='not_fixed';},
    (r:ReturnType<typeof learning>)=>{r.nodes[3].metrics.result='unexpected_success';},
    (r:ReturnType<typeof learning>)=>{r.nodes[3].metrics.result=null;},
    (r:ReturnType<typeof learning>)=>{r.summary.partial=true;},
    (r:ReturnType<typeof learning>)=>{r.clusters[0].id='__proto__';},
  ]) {const raw=learning();mutate(raw);assert.equal(readLearningScene(raw,id(1),id(3)),null);}
  const partial=learning();partial.summary.partial=true;partial.summary.truncatedDomains=['findings'] as never;
  assert.equal(readLearningScene(partial,id(1),id(3))?.summary.partial,true);
});
