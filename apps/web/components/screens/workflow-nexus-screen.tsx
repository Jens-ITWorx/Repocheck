'use client';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMemo, useState, type FormEvent } from 'react';
import { ApiError } from '../../lib/api';
import { buildRemediationScene, NexusWorkflowBudgetError, readLearningScene, readRemediationFacts, readWorkflowSelection } from '../../lib/nexus-workflows';
import { remediationAttemptPage } from '../../lib/finding-remediations';
import { scanComparisonPage } from '../../lib/scan-comparison';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState, PageHeader } from '../ui';
import { NexusFactScene } from '../nexus/fact-scene';
import { NexusCaptureAction } from '../nexus/capture-action';
import { RemediationRegression } from './remediation-regression';

export function WorkflowNexusScreen({ mode }: { mode: 'remediation' | 'learning' }) {
  const { connection, sessionVersion } = useConnection();
  if (!connection) return null;
  return <WorkflowWorkspace key={`${sessionVersion}:${mode}`} mode={mode} organisationId={connection.organisation.id} />;
}
function WorkflowWorkspace({ mode, organisationId }: { mode: 'remediation' | 'learning'; organisationId: string }) {
  const router = useRouter(), params = useSearchParams(), search = params.toString();
  const key = mode === 'remediation' ? 'finding' : 'lesson';
  const selection = useMemo(() => readWorkflowSelection(search,key), [search,key]);
  const query = useApiQuery<unknown>(selection.id ? `/api/v1/${mode === 'remediation' ? `findings/${selection.id}/remediations` : `lessons/${selection.id}/convergence`}` : null);
  const [formError,setFormError] = useState<string|null>(null);
  const projection = useMemo(() => {
    if (query.data === null || !selection.id) return { scene:null, facts:null, error:null };
    try {
      if (mode === 'learning') { const scene=readLearningScene(query.data,organisationId,selection.id); return { scene,facts:null,error:scene?null:new ApiError('The learning scene does not match this scope or evidence contract.',502,'INVALID_LEARNING_SCENE') }; }
      const facts=readRemediationFacts(query.data,selection.id);
      return {scene:facts?buildRemediationScene(facts,organisationId,new Date().toISOString()):null,facts,error:facts?null:new ApiError('The retained remediation facts could not be verified.',502,'INVALID_REMEDIATION_SCENE')};
    } catch (cause) { return {scene:null,facts:null,error:new ApiError(cause instanceof NexusWorkflowBudgetError?cause.message:'The recorded workflow could not be projected.',cause instanceof NexusWorkflowBudgetError?409:502,cause instanceof NexusWorkflowBudgetError?'NEXUS_WORKFLOW_BUDGET':'INVALID_WORKFLOW_SCENE')}; }
  },[query.data,selection.id,organisationId,mode]);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); const value=String(new FormData(event.currentTarget).get(key)??'').trim();
    const next=new URLSearchParams({[key]:value});
    if (readWorkflowSelection(next.toString(),key).invalid) {setFormError(`Enter a canonical ${key} UUID.`);return;}
    setFormError(null);router.push(`/nexus/${mode}?${next}`);
  }
  const canonical=selection.id?`/${mode==='remediation'?'findings':'lessons'}/${selection.id}`:null;
  return <div className="workspace-page"><PageHeader eyebrow="Nexus" title={mode==='remediation'?'Remediation Flow':'Learning Convergence'} description={mode==='remediation'?'Retained attempts, fix revisions and independent scan-verification decisions.':'Historical Findings, lesson candidates, exact lesson versions and subsequent agent tasks.'} actions={<Link className="button button--quiet" href="/nexus">Security Universe</Link>} />
    <section className="section"><h2>Choose {key}</h2><form key={search} onSubmit={submit}><label className="field"><span>{mode==='remediation'?'Finding':'Lesson'} UUID</span><input className="control-input" name={key} required maxLength={36} defaultValue={selection.id??''} /></label><button type="submit" className="button">Open recorded flow</button></form>{formError&&<p role="alert">{formError}</p>}{selection.invalid&&<p role="alert">The scene link contains invalid or duplicate selectors.</p>}{canonical&&<p><Link href={canonical}>Open the canonical {key} record</Link></p>}</section>
    {mode==='remediation'?<p>A commit, pull request or agent statement does not verify a fix. Only retained scan decisions determine verification. A later regression does not rewrite the earlier decision; each decision and its exact revision remain below.</p>:<p>These are descriptive production observations. Task assignment was not randomized; lesson versions change. The relationships do not prove a lesson caused a fix or prevented a Finding. Small samples, incomplete attribution and missing outcomes remain limitations. Open the lesson record for the full outcome and caveat summary.</p>}
    <AsyncState loading={query.loading} error={query.error??projection.error} onRetry={query.reload} />
    {projection.scene&&selection.id&&<NexusCaptureAction sceneType={mode==='remediation'?'remediation_flow':'learning_convergence'} selector={mode==='remediation'?{kind:'remediation_baseline',findingId:selection.id}:{kind:'learning',lessonId:selection.id}} />}
    {projection.scene&&<NexusFactScene key={`${organisationId}:${selection.id}`} scene={projection.scene} path={`/nexus/${mode}`} />}
    {projection.facts&&<section className="section"><h2>Retained attempts and decisions</h2>{!projection.facts.supported&&<p>Independent remediation attempts are supported for repository Findings only.</p>}{projection.facts.truncated&&<p role="status">Older attempts exist beyond the newest twenty loaded attempts.</p>}{!projection.facts.items.length&&<p>No remediation attempt is recorded in this loaded scope.</p>}{projection.facts.items.map(r=><article className="panel" key={r.remediationId}><h3>Attempt {r.remediationId}</h3><p>{r.status} · {r.strategy} · revision {r.fixRevision??'not submitted'}</p><dl><div><dt>Baseline assessment</dt><dd><code>{r.baselineAssessmentId}</code> · {r.baselineObservedAt}</dd></div><div><dt>Created / closed</dt><dd>{r.createdAt} / {r.closedAt??'open'}</dd></div><div><dt>Creator</dt><dd>{r.createdBy.displayName??r.createdBy.userId} · {r.createdBy.member?'current member':'historical member'}</dd></div><div><dt>Regressed after verification</dt><dd>{r.regressedSinceVerification?'Yes':'No recorded regression'}</dd></div><div><dt>Declared fix versions</dt><dd>{r.fixVersions.join(', ')||'None'}</dd></div></dl>
      <RemediationRegression findingId={projection.facts!.findingId} item={r} />
      {r.baselineScanId && <p><Link href={`/scans/${r.baselineScanId}`}>Open baseline scan</Link></p>}
      <div className="table-wrap"><table className="data-table"><thead><tr><th>Decision / revision</th><th>Assessment / scan</th><th>Requested by / recorded at</th><th>Retained evidence metadata</th></tr></thead>
        <tbody>{r.verifications.map(v => {
          const checkedScanId = v.scanId ?? v.incompleteScanId;
          const comparison = scanComparisonPage(r.baselineScanId, checkedScanId);
          return <tr key={v.sequence}>
            <td>{v.sequence}: {v.result}<br />{v.reason}<br /><code>{v.fixRevision}</code></td>
            <td><code>{v.assessmentId ?? 'No conclusive assessment'}</code><br />
              {checkedScanId ? <Link href={`/scans/${checkedScanId}`} prefetch={false}>
                {v.incompleteScanId ? 'Scan with incomplete coverage ' : 'Scan '}{checkedScanId}
              </Link> : 'No scan recorded'}
              {comparison && <div><Link href={comparison} prefetch={false}>Compare with baseline</Link></div>}
            </td>
            <td><code>{v.requestedBy}</code><br />{v.createdAt}</td>
            <td><details><summary>Decision evidence</summary><pre className="code">{JSON.stringify(v.evidence,null,2)}</pre></details></td>
          </tr>;
        })}</tbody>
      </table></div>{!r.verifications.length&&<p>No verification decision has been recorded.</p>}
      <details><summary>Attempt history ({r.history.length})</summary><ol>{r.history.map(e=><li key={e.sequence}>{e.occurredAt} · {e.kind} · <code>{e.actorId}</code>{e.note&&<p>{e.note}</p>}</li>)}</ol></details>
      <Link href={remediationAttemptPage(projection.facts!.findingId,r.remediationId) ?? `/findings/${projection.facts!.findingId}#finding-remediation-title`} prefetch={false}>Open retained attempt</Link>
    </article>)}</section>}
  </div>;
}
