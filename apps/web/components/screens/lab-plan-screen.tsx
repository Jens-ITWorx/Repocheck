'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { readLabRun, reviewLabCandidate, verifyLabRun, type LabCandidateReview, type LabRunRequest } from '../../lib/lab-execution';
import { labPlanExportJson, labPlanPath, labPlanSlotRequest, nextLabPlanSlot, readLabPlan, verifyLabPlan, type LabPlan } from '../../lib/lab-plans';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, PageHeader, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The plan, assigned candidate identity or retained run/result digests could not be verified.', 502, 'INVALID_LAB_PLAN_RESPONSE'); }
interface Reviewed { manifestDigest: string; slotId: string; candidate: LabCandidateReview; body: LabRunRequest }
export function LabPlanScreen({ planId }: { planId: string }) {
  const { connection, sessionVersion } = useConnection();
  return <PlanWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}:${planId}`} planId={planId} />;
}
function PlanWorkspace({ planId }: { planId: string }) {
  const { connection, send } = useConnection();
  const org = connection?.organisation.id ?? '', path = labPlanPath(planId);
  const allowed = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const canSubmit = allowed && ['security_analyst', 'administrator'].includes(connection!.actor.role ?? '');
  const query = useApiQuery<unknown>(allowed ? path : null);
  const parsed = useMemo(() => query.data === null ? null : readLabPlan(query.data, org, planId), [query.data, org, planId]);
  const [checked, setChecked] = useState<{ raw: unknown; value: LabPlan | null } | null>(null);
  useEffect(() => { let current = true; if (parsed) void verifyLabPlan(parsed).then(ok => { if (current) setChecked({ raw: query.data, value: ok ? parsed : null }); }).catch(() => { if (current) setChecked({ raw: query.data, value: null }); }); return () => { current = false; }; }, [parsed, query.data]);
  const checking = parsed !== null && checked?.raw !== query.data;
  const data = !query.loading && checked?.raw === query.data ? checked?.value ?? null : null;
  const next = data ? nextLabPlanSlot(data) : null;
  const download = () => {
    if (!allowed || !data) return;
    const href = URL.createObjectURL(new Blob([labPlanExportJson(data)], { type: 'application/json;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = href;
    link.download = `lab-candidate-plan-${data.planId}.json`;
    document.body.append(link);
    try { link.click(); }
    finally {
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(href), 0);
    }
  };
  const [reviewed, setReviewed] = useState<Reviewed | null>(null), [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const loadFile = (file: File | undefined) => {
    if (!file || !data || !next || !canSubmit || pending) return;
    const value = data, slot = next;
    setReviewed(null); setError(null);
    void run(async () => { if (file.name !== 'app.py' || file.size < 1 || file.size > 262144) throw new ApiError('Choose the declared UTF-8 app.py file, at most 262144 bytes.', 400, 'INVALID_LAB_CANDIDATE'); const candidate = await reviewLabCandidate(new Uint8Array(await file.arrayBuffer())); const body = candidate && labPlanSlotRequest(value, slot.slotId, candidate); if (!candidate || !body) throw new ApiError('The file does not match the byte count and SHA-256 identities declared for this assigned slot.', 409, 'LAB_CANDIDATE_PLAN_SLOT_CONFLICT'); return { candidate, body, slotId: slot.slotId, manifestDigest: value.manifestDigest }; }, { onSuccess: setReviewed, onError: setError });
  };
  const queue = () => {
    if (!canSubmit || !data || !next || !reviewed || pending || reviewed.manifestDigest !== data.manifestDigest || reviewed.slotId !== next.slotId || !labPlanSlotRequest(data, reviewed.slotId, reviewed.candidate)) return;
    const intent = reviewed, m = data.manifest;
    setError(null);
    void run(async signal => { const raw = await send<unknown>('/api/v1/lab/runs', intent.body, signal); const value = readLabRun(raw, org); if (!value || value.requestId !== intent.body.requestId || value.challengeVersionId !== m.challengeVersionId || value.challengeManifestDigest !== m.challengeManifestDigest || value.profileId !== m.profileId || value.profileDigest !== m.profileDigest || value.candidate.bytes !== intent.candidate.bytes || value.candidate.sha256 !== intent.candidate.sha256 || value.candidate.candidateDigest !== intent.candidate.candidateDigest || value.createdAt < m.createdAt || !await verifyLabRun(value)) throw invalid(); return value; }, { onSuccess: () => { setReviewed(null); query.reload(); }, onError: setError });
  };
  return <div className="workspace-page"><PageHeader eyebrow="Agent Lab · prospective provided candidates" title="Candidate plan" description="Retained declarations, assigned order and every slot state. No ranking, winner or causal conclusion is inferred." actions={<Link className="button button--quiet" href="/lab/plans">Candidate plans</Link>} />
    {!connection ? <p>Connect to inspect this plan.</p> : !allowed ? <p>Human project owners, security analysts and administrators may inspect candidate plans.</p> : <>
      <AsyncState loading={query.loading || checking} error={path === null ? invalid() : query.error ?? (!query.loading && !checking && query.data !== null && !data ? invalid() : null)} onRetry={query.reload} />
      {data && <>
        <section className="section"><h2>Prospective declarations</h2><p>Created {formatTimestamp(data.createdAt)} by <ShortId value={data.createdBy.actorId} />. States observed {formatTimestamp(data.observedAt)}; refresh to observe subsequent changes.</p>
          <dl className="key-values"><div><dt>Plan / request</dt><dd><ShortId value={data.planId} /> / <ShortId value={data.requestId} /></dd></div><div><dt>Challenge version</dt><dd><Link href={`/lab/challenges/${data.manifest.challengeVersionId}`}><ShortId value={data.manifest.challengeVersionId} /></Link><code className="code">{data.manifest.challengeManifestDigest}</code></dd></div><div><dt>Retained execution profile</dt><dd><ShortId value={data.manifest.profileId} /><code className="code">{data.manifest.profileDigest}</code></dd></div><div><dt>Canonical plan manifest SHA-256</dt><dd><code className="code">{data.manifestDigest}</code></dd></div><div><dt>Assigned order / scoring</dt><dd>{data.manifest.assignedOrder} · {data.manifest.scoringVersion} · {data.manifest.replications} replication(s)</dd></div></dl>
          <ul><li>Labels and candidate identities are declared; candidate generation is not instrumented.</li><li>This small plan is not a controlled experiment and does not establish that a model, lesson or context caused a result.</li><li>Provider, model, generation harness, context, lesson versions, seed, actual usage, estimated cost and verified billed cost are unrecorded (null).</li><li>Live states can change. Failed, cancelled and unrun slots remain visible; missing results remain unknown.</li><li>These observations make no general security or production suitability claim.</li></ul>
          {data.manifest.variants.map(v => <details key={v.variantKey}><summary>{v.variantKey}: {v.label}</summary><p>Declared app.py · {v.candidate.bytes} bytes</p><code className="code">{v.candidate.sha256}</code><code className="code">{v.candidate.candidateDigest}</code></details>)}
          <p>The canonical manifest, both candidate metadata hashes and any accepted run result hashes were checked before display. Source file bytes are checked again when selected for submission.</p>
          <button className="button button--quiet" type="button" onClick={download}>Download candidate plan JSON</button>
          <p>The download contains the plan and every slot state observed at the time shown above.</p>
        </section>
        <section className="section"><h2>All assigned slots</h2><div className="table-wrap"><table className="data-table"><caption>Fixed order; runs are not excluded for failure, cancellation or incomplete observations</caption><thead><tr><th scope="col">Order / replication</th><th scope="col">Declared variant</th><th scope="col">Status</th><th scope="col">Run</th><th scope="col">Result</th></tr></thead><tbody>{data.slots.map((state, i) => { const slot = data.manifest.slots[i], variant = data.manifest.variants.find(v => v.variantKey === slot.variantKey)!; return <tr key={slot.slotId}><th scope="row">{slot.ordinal} / {slot.replication}</th><td>{slot.variantKey}: {variant.label}</td><td><StateBadge state={state.status} />{state.run?.errorCode && <div>{state.run.errorCode}</div>}</td><td>{state.run ? <><Link href={`/lab/runs/${state.run.runId}`}><ShortId value={state.run.runId} /></Link><div>{state.run.attemptCount}/3 attempts</div></> : 'Not submitted'}</td><td>{state.run?.result ? <>Accepted {formatTimestamp(state.run.result.acceptedAt)}</> : 'No accepted result; counts and scores unknown'}</td></tr>; })}</tbody></table></div></section>
        <section className="section"><h2>Separate suite observations</h2><p>A complete suite can include failures. Errors or unrun cases leave its score unassessed. This scoring version does not report a separate skipped count.</p><div className="table-wrap"><table className="data-table"><caption>No aggregate, ranking or winner is calculated</caption><thead><tr><th scope="col">Slot</th><th scope="col">Suite</th><th scope="col">Passed</th><th scope="col">Failed</th><th scope="col">Errors</th><th scope="col">Skipped</th><th scope="col">Not run</th><th scope="col">Complete observations</th><th scope="col">Score</th></tr></thead><tbody>{data.slots.flatMap((state, i) => state.run?.result ? (['functional', 'security'] as const).map(kind => { const g = state.run!.result!.scores[kind]; return <tr key={`${state.slotId}:${kind}`}><th scope="row">{i + 1}</th><td>{kind}</td><td>{g.passed}</td><td>{g.failed}</td><td>{g.errors}</td><td>Not reported</td><td>{g.notRun}</td><td>{g.complete ? 'Complete; failures may remain' : 'Incomplete'}</td><td>{g.score ? `${g.score.numerator}/${g.score.denominator}` : 'Unassessed'}</td></tr>; }) : [<tr key={state.slotId}><th scope="row">{i + 1}</th><td colSpan={8}>No accepted result — functional and security counts and scores are unknown.</td></tr>])}</tbody></table></div></section>
        <section className="section"><h2>Submit the next assigned slot</h2><p>Source submission uses the reserved request ID and exact candidate identity. Earlier slots must reach completed, failed or cancelled before the next submission. The server checks current challenge and executor authorisation; creating this plan granted none.</p>
          {!canSubmit ? <p>Human security analysts and administrators can submit candidate source.</p> : !next ? <p>{data.slots.some(s => s.status === 'not_run') ? 'An earlier slot has not reached a terminal state. Refresh after it finishes.' : 'All assigned slots have been submitted.'}</p> : <>
            <p>Next: slot {next.ordinal}, replication {next.replication}, {next.variantKey}. Reserved request <ShortId value={next.requestId} />.</p>
            <label className="field"><span>Re-select this variant’s exact app.py (UTF-8, maximum 262144 bytes)</span><input type="file" accept=".py,text/x-python" disabled={pending} onChange={e => { loadFile(e.target.files?.[0]); e.target.value = ''; }} /></label>
            {reviewed && reviewed.slotId === next.slotId && reviewed.manifestDigest === data.manifestDigest && <div className="card"><h3>Review assigned source submission</h3><p>Slot {next.ordinal} · {next.variantKey} · {reviewed.candidate.bytes} bytes</p><code className="code">{reviewed.candidate.sha256}</code><code className="code">{reviewed.candidate.candidateDigest}</code><p>Request <ShortId value={reviewed.body.requestId} />. Retry after an uncertain response preserves this exact request and source; no new slot or run request ID is generated.</p><button type="button" className="button button--primary" disabled={pending} onClick={queue}>Submit reviewed slot source</button></div>}
          </>}
          <AsyncState loading={pending} error={error} />
        </section>
      </>}
      <button type="button" className="button button--quiet" disabled={pending || query.loading || checking} onClick={query.reload}>Refresh all slot states</button>
    </>}
  </div>;
}
