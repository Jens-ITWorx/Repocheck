'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { labComparisonPath, readLabComparison, verifyLabComparison, type LabComparison } from '../../lib/lab-comparison';
import type { LabCaseGroup } from '../../lib/lab-execution';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState, PageHeader, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The selected Lab runs, shared contract or retained result digests could not be verified.', 502, 'INVALID_LAB_COMPARISON_RESPONSE'); }
export function LabComparisonScreen({ runIds }: { runIds: string[] }) {
  const { connection, sessionVersion } = useConnection();
  return <ComparisonWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}:${runIds.join(':')}`} runIds={runIds} />;
}
function ComparisonWorkspace({ runIds }: { runIds: string[] }) {
  const { connection } = useConnection();
  const allowed = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const path = useMemo(() => { try { return labComparisonPath(runIds); } catch { return null; } }, [runIds]);
  const query = useApiQuery<unknown>(allowed ? path : null);
  const parsed = useMemo(() => connection && query.data !== null ? readLabComparison(query.data, connection.organisation.id, runIds) : null, [query.data, connection, runIds]);
  const [checked, setChecked] = useState<{ raw: unknown; value: LabComparison | null } | null>(null);
  useEffect(() => {
    let current = true;
    if (parsed) void verifyLabComparison(parsed).then(valid => { if (current) setChecked({ raw: query.data, value: valid ? parsed : null }); }).catch(() => { if (current) setChecked({ raw: query.data, value: null }); });
    return () => { current = false; };
  }, [parsed, query.data]);
  const checking = parsed !== null && checked?.raw !== query.data;
  const data = !query.loading && checked !== null && checked.raw === query.data ? checked.value : null;
  const error = path === null ? invalid() : query.error ?? (!query.loading && !checking && query.data !== null && !data ? invalid() : null);
  return <div className="workspace-page">
    <PageHeader eyebrow="Agent Lab · selected provided candidates" title="Compare selected Lab runs" description="A description of two to four selected runs under the same challenge and execution profile. No experiment, ranking or general security conclusion is produced." actions={<Link className="button button--quiet" href="/lab/runs">Back to Lab runs</Link>} />
    {!connection ? <p>Connect to inspect the selected runs.</p> : !allowed ? <p>Human project owners, security analysts and administrators may inspect Lab comparisons.</p> : <>
      <AsyncState loading={query.loading || checking} error={error} onRetry={query.reload} />
      {data && <>
        <section className="section" aria-labelledby="lab-comparison-contract"><h2 id="lab-comparison-contract">Selected scope and shared contract</h2>
          <p>Observed from {formatTimestamp(data.observedAt)}. Queued, leased, failed and cancelled runs remain in their selected order. These are live states and may change; refresh to obtain another observation.</p>
          <dl className="key-values"><div><dt>Challenge version</dt><dd><Link href={`/lab/challenges/${data.compatibility.challengeVersionId}`}><ShortId value={data.compatibility.challengeVersionId} /></Link><code className="code">{data.compatibility.challengeManifestDigest}</code></dd></div><div><dt>Execution profile digest</dt><dd><code className="code">{data.compatibility.profileDigest}</code></dd></div><div><dt>Scoring version</dt><dd>{data.compatibility.scoringVersion}</dd></div></dl>
          <ul><li>Only these selected runs are described; other runs may have different outcomes.</li><li>This is not a controlled experiment or evidence that a lesson or model caused a change.</li><li>The small selection does not support general performance or security claims.</li><li>Run states can change. A missing accepted result remains unknown.</li><li>Passing this challenge does not establish production security or an overall clean state.</li></ul>
        </section>
        <section className="section" aria-labelledby="lab-comparison-runs"><h2 id="lab-comparison-runs">Selected run metadata</h2><div className="table-wrap"><table className="data-table"><caption>Exact selected order; no run is excluded for failure or incomplete execution</caption><thead><tr><th scope="col">Run</th><th scope="col">Status</th><th scope="col">Attempts</th><th scope="col">Created</th><th scope="col">Started / finished</th><th scope="col">Accepted result</th></tr></thead><tbody>{data.runs.map(run => <tr key={run.runId}><th scope="row"><Link href={`/lab/runs/${run.runId}`}><ShortId value={run.runId} /></Link></th><td><StateBadge state={run.status} />{run.errorCode && <div>{run.errorCode}</div>}</td><td>{run.attemptCount}/3</td><td>{formatTimestamp(run.createdAt)}</td><td>{run.startedAt ? formatTimestamp(run.startedAt) : 'Not started'} / {run.finishedAt ? formatTimestamp(run.finishedAt) : 'Not finished'}</td><td>{run.result ? <>Accepted {formatTimestamp(run.result.acceptedAt)} · <ShortId value={run.result.resultId} /></> : 'No accepted result; scores unknown'}</td></tr>)}</tbody></table></div></section>
        <section className="section" aria-labelledby="lab-comparison-scores"><h2 id="lab-comparison-scores">Separate functional and security observations</h2><p>Errors or unrun required cases leave the relevant score unassessed. This scoring version has no separate skipped-case field; skipped counts are not inferred as zero.</p><div className="table-wrap"><table className="data-table"><caption>Server-derived counts per selected run and suite; no aggregate or ranking</caption><thead><tr><th scope="col">Run</th><th scope="col">Suite</th><th scope="col">Required</th><th scope="col">Passed</th><th scope="col">Failed</th><th scope="col">Errors</th><th scope="col">Skipped</th><th scope="col">Not run</th><th scope="col">Complete observations</th><th scope="col">Score</th></tr></thead><tbody>{data.runs.flatMap(run => run.result ? [<ScoreRow key={`${run.runId}:functional`} runId={run.runId} name="Functional" group={run.result.scores.functional} />, <ScoreRow key={`${run.runId}:security`} runId={run.runId} name="Security" group={run.result.scores.security} />] : [<tr key={run.runId}><th scope="row"><ShortId value={run.runId} /></th><td colSpan={9}>No accepted result — functional/security counts and scores are unknown.</td></tr>])}</tbody></table></div></section>
        <section className="section" aria-labelledby="lab-comparison-integrity"><h2 id="lab-comparison-integrity">Retained identities</h2><p>Candidate metadata and accepted result digests were checked before display. This page does not download candidate source, hidden evaluator material or raw receipt bytes.</p>{data.runs.map(run => <details key={run.runId}><summary>Run {run.runId}</summary><dl className="key-values"><div><dt>Candidate content SHA-256</dt><dd><code>{run.candidate.sha256}</code> · {run.candidate.bytes} bytes</dd></div><div><dt>Candidate manifest SHA-256</dt><dd><code>{run.candidate.candidateDigest}</code></dd></div>{run.result && <><div><dt>Accepted result SHA-256</dt><dd><code>{run.result.resultDigest}</code></dd></div><div><dt>Receipt SHA-256</dt><dd><code>{run.result.receiptDigest}</code></dd></div><div><dt>Qualification</dt><dd><ShortId value={run.result.qualificationId} /></dd></div></>}</dl><p><Link href={`/lab/runs/${run.runId}`}>Inspect this run and verify its receipt</Link></p></details>)}</section>
      </>}
      <button type="button" className="button button--quiet" disabled={query.loading || checking} onClick={query.reload}>Refresh selected runs</button>
    </>}
  </div>;
}
function ScoreRow({ runId, name, group }: { runId: string; name: string; group: LabCaseGroup }) {
  return <tr><th scope="row"><ShortId value={runId} /></th><td>{name}</td><td>{group.required}</td><td>{group.passed}</td><td>{group.failed}</td><td>{group.errors}</td><td>Not reported</td><td>{group.notRun}</td><td>{group.complete ? 'Complete; failures may remain' : 'Incomplete'}</td><td>{group.score === null ? 'Unassessed' : `${group.score.numerator}/${group.score.denominator}`}</td></tr>;
}
