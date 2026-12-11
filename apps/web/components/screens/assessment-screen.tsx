"use client";

import Link from "next/link";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { readAssessmentFindings, readAssessmentJob, type AssessmentJob } from "../../lib/assessments";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

function invalid() { return new ApiError("The assessment response could not be verified. Refresh before retrying.", 502, "INVALID_ASSESSMENT_RESPONSE"); }
export function AssessmentScreen({ jobId }: { jobId: string }) {
  const { sessionVersion } = useConnection();
  return <AssessmentWorkspace key={`${sessionVersion}\u0000${jobId}`} jobId={jobId} />;
}
function AssessmentWorkspace({ jobId }: { jobId: string }) {
  const { connection, send } = useConnection();
  const allowed = connection?.actor.actor_type === "user" && ["administrator", "security_analyst"].includes(connection.actor.role ?? "");
  const base = `/api/v1/external-assessments/${jobId}`;
  const query = useApiQuery<unknown>(base);
  const job = query.data === null ? null : readAssessmentJob(query.data, jobId);
  const [offset, setOffset] = useState(0);
  const findingsQuery = useApiQuery<unknown>(job ? `${base}/findings?limit=25&offset=${offset}` : null);
  const found = findingsQuery.data === null || !job ? null : readAssessmentFindings(findingsQuery.data, job);
  const findings = found && (found.nextOffset === null || found.nextOffset === offset + 25) ? found : null;
  const [review, setReview] = useState<'cancel' | 'retry' | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const refresh = () => { query.reload(); findingsQuery.reload(); };
  const change = (action: 'cancel' | 'retry', current: AssessmentJob) => {
    if (!allowed || review !== action || pending || current.scanId !== null) return;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>(`${base}/${action}`, { schemaVersion: `external-assessment-${action}-v1` }, signal);
      const value = readAssessmentJob(raw, jobId);
      if (!value || value.profileId !== current.profileId || value.profileDigest !== current.profileDigest || value.manifestDigest !== current.manifestDigest || value.repositoryUrl !== current.repositoryUrl || value.requestedRef !== current.requestedRef || value.scanId !== null || action === 'cancel' && value.status !== 'cancelled' || action === 'retry' && !['queued', 'blocked'].includes(value.status)) throw invalid();
      return value;
    }, { onSuccess: value => { setReview(null); setMessage(value.status === 'cancelled' ? "The unaccepted assessment request was cancelled." : "The request is queued again. Execution still requires current qualification."); }, onError: setError, onSettled: refresh });
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="External source" title="Repository assessment" description="Immutable source attribution, isolated execution status and canonical Finding links." actions={<button type="button" className="button button--quiet" disabled={pending || query.loading} onClick={refresh}>Refresh repository assessment</button>} />
    <p><Link href="/assessments">Back to repository assessments</Link></p>
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !job ? invalid() : null)} onRetry={query.reload} />
    {job && <><section className="section" aria-labelledby="assessment-state-title"><div className="section-heading"><h2 id="assessment-state-title">Source and execution</h2><StateBadge state={job.status} /></div>
      <dl className="key-values"><div><dt>Repository</dt><dd><a href={job.repositoryUrl} target="_blank" rel="noreferrer">{job.repositoryUrl}</a></dd></div><div><dt>Requested ref</dt><dd>{job.requestedRef ?? "Default branch"}</dd></div><div><dt>Resolved commit</dt><dd>{job.resolvedSha ? <code className="code">{job.resolvedSha}</code> : "Not resolved"}</dd></div><div><dt>Provider repository ID</dt><dd>{job.providerRepositoryId ?? "Not resolved"}</dd></div>
        <div><dt>Source binding</dt><dd>{job.sourceBinding === 'provider_asserted' ? "GitHub asserts the commit-to-archive relation. Archive and extracted tree hashes bind the retained input bytes; they do not independently prove a Git commit." : "No source binding yet"}</dd></div>
        <div><dt>Source identity</dt><dd>{job.subjectDigest ? <code className="code">{job.subjectDigest}</code> : "No immutable assessment source yet"}</dd></div><div><dt>Archive digest</dt><dd>{job.archiveDigest ? <code className="code">{job.archiveDigest}</code> : "No archive received"}</dd></div><div><dt>Tree digest</dt><dd>{job.treeDigest ? <code className="code">{job.treeDigest}</code> : "No extracted tree"}</dd></div>
        <div><dt>Approved profile</dt><dd><ShortId value={job.profileId} /><div><code className="code">{job.profileDigest}</code></div></dd></div><div><dt>Request</dt><dd>{formatTimestamp(job.createdAt)} · updated {formatTimestamp(job.updatedAt)} · expires {formatTimestamp(job.expiresAt)} · attempt {job.attempt} of 3</dd></div></dl>
      {job.errorCode && <p>{job.errorCode === 'EXTERNAL_EXECUTOR_UNQUALIFIED' ? "Execution is pending a currently valid signed native qualification for this exact profile. This blocked state does not establish a completed scan." : humanize(job.errorCode)}</p>}
      <p>Source hashes describe the most recent source-bound attempt. A queued retry can resolve a moving ref again.</p>
      <p>The quick profile scans source as data for vulnerabilities, secrets and configuration issues. It does not run project installs, hooks, builds or tests. Licenses and reachability remain unassessed; no overall-clean assertion is made.</p>
      {job.scanId && <p><Link href={`/scans/${job.scanId}`}>Open accepted assessment scan <ShortId value={job.scanId} /></Link>. Acceptance and completed processing are separate states.</p>}
      {allowed && job.scanId === null && <>
        {review ? <div className="card"><p>{review === 'cancel' ? "Cancel this unaccepted assessment? Accepted evidence from a concurrent upload remains retained." : "Retry this failed or expired assessment using the same requested ref and approved profile? A moving ref can resolve to a newer commit."}</p><button className="button button--primary" type="button" disabled={pending} onClick={() => change(review, job)}>{review === 'cancel' ? "Confirm cancel repository assessment" : "Confirm retry repository assessment"}</button>{" "}<button className="button button--quiet" type="button" disabled={pending} onClick={() => setReview(null)}>Keep current request</button></div> : <div className="button-row">{['queued', 'blocked', 'leased', 'failed', 'expired'].includes(job.status) && <button className="button button--quiet" type="button" onClick={() => setReview('cancel')}>Cancel repository assessment</button>}{['failed', 'expired'].includes(job.status) && job.attempt < 3 && <button className="button button--quiet" type="button" onClick={() => setReview('retry')}>Retry repository assessment</button>}</div>}
      </>}
      <AsyncState loading={false} error={error} />{message && <p role="status">{message}</p>}
    </section>
    <section className="section" aria-labelledby="assessment-findings-title"><div className="section-heading"><h2 id="assessment-findings-title">Assessment Findings</h2></div><p>These summaries link to the normal confidential Finding workflow. No rows can mean missing, pending or incomplete assessment; it does not prove absence.</p>
      <AsyncState loading={findingsQuery.loading} error={findingsQuery.error ?? (!findingsQuery.loading && findingsQuery.data !== null && !findings ? invalid() : null)} onRetry={refresh} empty={findings?.items.length === 0} emptyMessage="No retained assessment Findings on this page." />
      {findings && <><ul className="stack">{findings.items.map(item => <li className="card" key={item.findingId}><Link href={`/findings/${item.findingId}`}>Finding <ShortId value={item.findingId} /></Link> · {humanize(item.type)} · <StateBadge state={item.severity} /></li>)}</ul><div className="pagination" aria-label="Assessment Finding pages">{offset > 0 && <button type="button" className="button button--quiet" disabled={pending || findingsQuery.loading} onClick={() => setOffset(Math.max(0, offset - 25))}>Previous assessment Findings</button>}{findings.nextOffset !== null && <button type="button" className="button button--quiet" disabled={pending || findingsQuery.loading} onClick={() => setOffset(findings.nextOffset!)}>Next assessment Findings</button>}</div></>}
    </section></>}
  </div>;
}
