'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { isLabExecutionId, labRunPath, readLabRun, verifyLabRun, verifyLabRunReceipt, type LabCaseGroup, type LabRun } from '../../lib/lab-execution';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, PageHeader, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The retained Lab run or result could not be verified. Refresh before continuing.', 502, 'INVALID_LAB_EXECUTION_RESPONSE'); }
export function useLabRunPolling(active: boolean, reload: () => void) {
  useEffect(() => {
    if (!active) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const schedule = () => { clearTimeout(timer); if (!document.hidden) timer = setTimeout(() => { if (!document.hidden) reload(); }, 15000); };
    document.addEventListener('visibilitychange', schedule);
    schedule();
    return () => { clearTimeout(timer); document.removeEventListener('visibilitychange', schedule); };
  }, [active, reload]);
}
export function LabRunScreen({ runId }: { runId: string }) {
  const { sessionVersion, connection } = useConnection();
  return <RunWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${runId}`} runId={runId} />;
}
function RunWorkspace({ runId }: { runId: string }) {
  const { connection, send, downloadLabReceipt } = useConnection();
  const query = useApiQuery<unknown>(labRunPath(runId));
  const parsed = useMemo(() => connection && query.data !== null ? readLabRun(query.data, connection.organisation.id, runId) : null, [query.data, connection, runId]);
  const [checked, setChecked] = useState<{ raw: unknown; run: LabRun | null } | null>(null);
  useEffect(() => { let current = true; if (parsed) void verifyLabRun(parsed).then(ok => { if (current) setChecked({ raw: query.data, run: ok ? parsed : null }); }).catch(() => { if (current) setChecked({ raw: query.data, run: null }); }); return () => { current = false; }; }, [parsed, query.data]);
  const checking = parsed !== null && checked?.raw !== query.data;
  const run = checked?.raw === query.data ? checked?.run ?? null : null;
  const [confirm, setConfirm] = useState(false), [error, setError] = useState<ApiError | null>(null), [message, setMessage] = useState<string | null>(null);
  const { pending, run: operation } = useApiOperation();
  const active = run?.status === 'queued' || run?.status === 'leased';
  const canCancel = connection?.actor.actor_type === 'user' && ['security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  useLabRunPolling(active && !pending, query.reload);
  const cancel = () => {
    if (!run || !active || !confirm || pending || !canCancel) return;
    const original = run;
    setError(null); setMessage(null);
    void operation(async signal => {
      const raw = await send<unknown>(`/api/v1/lab/runs/${runId}/cancel`, { schemaVersion: 'lab-run-cancel-v1' }, signal);
      const cancelled = readLabRun(raw, original.organisationId, runId);
      if (!cancelled || cancelled.status !== 'cancelled' || cancelled.requestId !== original.requestId || cancelled.candidate.candidateDigest !== original.candidate.candidateDigest || cancelled.profileDigest !== original.profileDigest || cancelled.challengeManifestDigest !== original.challengeManifestDigest || !await verifyLabRun(cancelled)) throw invalid();
      return cancelled;
    }, { onSuccess: () => { setConfirm(false); setMessage('Cancellation was recorded. Retained run history remains available.'); query.reload(); }, onError: cause => { setError(cause); setConfirm(false); query.reload(); } });
  };
  const download = () => {
    if (!run?.result || pending) return;
    const original = run;
    setError(null); setMessage(null);
    void operation(async signal => { const bytes = await downloadLabReceipt(labRunPath(original.runId, true)!, signal); if (!await verifyLabRunReceipt(bytes, original)) throw invalid(); return bytes; }, {
        onSuccess: bytes => { const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/json' })); try { const link = document.createElement('a'); link.href = url; link.download = `lab-run-${original.runId}-receipt.json`; document.body.appendChild(link); link.click(); link.remove(); } finally { setTimeout(() => URL.revokeObjectURL(url), 0); } setMessage('The exact retained receipt bytes were verified and downloaded.'); }, onError: setError,
    });
  };
  return <div className="workspace-page"><PageHeader eyebrow="Agent Lab · provided candidate" title="Lab run" description="Retained execution metadata and independent case observations. Completion does not imply a passing solution or a clean security state." actions={<Link className="button button--quiet" href="/lab/runs">All Lab runs</Link>} />
    <AsyncState loading={query.loading || checking} error={!isLabExecutionId(runId) ? invalid() : query.error ?? (!query.loading && !checking && query.data !== null && !run ? invalid() : null)} onRetry={query.reload} />
    {run && <><section className="section"><h2>Retained run</h2><p><StateBadge state={run.status} /> · provided_candidate · attempts {run.attemptCount}/3</p><dl className="key-values"><div><dt>Run</dt><dd><ShortId value={run.runId} /></dd></div><div><dt>Challenge</dt><dd><Link href={`/lab/challenges/${run.challengeVersionId}`}><ShortId value={run.challengeVersionId} /></Link></dd></div><div><dt>Created</dt><dd><time dateTime={run.createdAt} title={run.createdAt}>{formatTimestamp(run.createdAt)}</time> by human user <ShortId value={run.createdBy.actorId} /></dd></div><div><dt>Started / finished</dt><dd>{run.startedAt ?? 'Not started'} / {run.finishedAt ?? 'Not finished'}</dd></div><div><dt>Profile</dt><dd><ShortId value={run.profileId} /><code className="code">{run.profileDigest}</code></dd></div><div><dt>Candidate</dt><dd>app.py · {run.candidate.bytes} bytes<code className="code">{run.candidate.sha256}</code><code className="code">{run.candidate.candidateDigest}</code></dd></div></dl>{run.errorCode && <p role="status">{run.errorCode}</p>}<p>The candidate source is not returned by human reads. No hosted model, provider or API key is involved in this run mode.</p></section>
      <section className="section"><h2>Independent evaluation</h2>{run.result ? <><p>Accepted <time dateTime={run.result.acceptedAt} title={run.result.acceptedAt}>{formatTimestamp(run.result.acceptedAt)}</time> · result <ShortId value={run.result.resultId} /> · qualification <ShortId value={run.result.qualificationId} /></p><div className="table-wrap"><table className="data-table"><caption>Exact server-derived case counts. Errors or unrun cases leave that score unassessed; overall security cleanliness is not asserted.</caption><thead><tr><th scope="col">Suite</th><th scope="col">Passed</th><th scope="col">Failed</th><th scope="col">Errors</th><th scope="col">Not run</th><th scope="col">Score</th></tr></thead><tbody><ScoreRow label="Functional" value={run.result.scores.functional} /><ScoreRow label="Security" value={run.result.scores.security} /></tbody></table></div><details><summary>Retained result and receipt identifiers</summary><p>Attempt <ShortId value={run.result.attemptId} /></p><code className="code">{run.result.resultDigest}</code><code className="code">{run.result.receiptDigest}</code></details><button type="button" className="button button--quiet" disabled={pending} onClick={download}>Verify and download receipt</button></> : <p>No accepted independent evaluation result is available. A queued, failed or cancelled run is not a benchmark score.</p>}</section>
      {active && canCancel && <section className="section"><h2>Cancel this run</h2><p>Cancellation fences further acceptance and preserves history. It does not turn an incomplete run into a completed result.</p><label><input type="checkbox" checked={confirm} disabled={pending} onChange={event => setConfirm(event.target.checked)} /> Confirm cancellation of this run</label><button type="button" className="button button--quiet" disabled={pending || !confirm} onClick={cancel}>Cancel Lab run</button></section>}
    </>}
    <p>Queued and leased runs refresh every 15 seconds while this page is visible. Hidden pages and completed runs do not poll.</p><button className="button button--quiet" type="button" disabled={pending} onClick={query.reload}>Refresh Lab run</button>{message && <p role="status">{message}</p>}<AsyncState loading={false} error={error} />
  </div>;
}
function ScoreRow({ label, value }: { label: string; value: LabCaseGroup }) { return <tr><th scope="row">{label} ({value.required} required)</th><td>{value.passed}</td><td>{value.failed}</td><td>{value.errors}</td><td>{value.notRun}</td><td>{value.score ? `${value.score.numerator}/${value.score.denominator}` : 'Unassessed'}</td></tr>; }
