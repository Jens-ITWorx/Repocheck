"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { assessmentOffset, assessmentRef, canonicalSourceUrl, readAssessmentJob, readAssessmentJobs, readAssessmentProfiles, verifyAssessmentProfile } from "../../lib/assessments";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { AssessmentProfileControls } from "./assessment-profile-controls";
import { RepositoryWatches } from "./repository-watches";

function invalid() { return new ApiError("The assessment response could not be verified. Refresh before retrying.", 502, "INVALID_ASSESSMENT_RESPONSE"); }
export function AssessmentsScreen() {
  const { sessionVersion } = useConnection();
  const search = useSearchParams().toString();
  return <AssessmentsWorkspace key={`${sessionVersion}\u0000${search}`} search={search} />;
}
function AssessmentsWorkspace({ search }: { search: string }) {
  const router = useRouter();
  const { connection, send } = useConnection();
  const allowed = connection?.actor.actor_type === "user" && ["administrator", "security_analyst"].includes(connection.actor.role ?? "");
  const offset = assessmentOffset(search);
  const query = useApiQuery<unknown>(offset === null ? null : `/api/v1/external-assessments?limit=25&offset=${offset}`);
  const parsed = query.data === null ? null : readAssessmentJobs(query.data);
  const jobs = parsed && (parsed.nextOffset === null || parsed.nextOffset === (offset ?? 0) + 25) ? parsed : null;
  const profileQuery = useApiQuery<unknown>("/api/v1/external-assessments/profiles?limit=100&offset=0");
  const profiles = profileQuery.data === null ? null : readAssessmentProfiles(profileQuery.data);
  const [repository, setRepository] = useState("");
  const [ref, setRef] = useState("");
  const [profileId, setProfileId] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const submit = () => {
    if (!allowed || pending) return;
    const repositoryUrl = canonicalSourceUrl(repository.trim()), requestedRef = assessmentRef(ref.trim());
    const profile = profiles?.items.find(item => item.profileId === profileId && item.revokedAt === null);
    if (!repositoryUrl || requestedRef === undefined || !profile) { setFormError("Select an approved profile, a public github.com or operator-allowed Gitea repository URL and a supported ref. Leave ref empty for the default branch."); return; }
    setFormError(null); setError(null);
    void run(async signal => {
      if (!await verifyAssessmentProfile(profile)) throw invalid();
      const raw = await send<unknown>("/api/v1/external-assessments", { schemaVersion: "external-assessment-request-v1", repositoryUrl, requestedRef, profileId: profile.profileId }, signal);
      const job = readAssessmentJob(raw);
      if (!job || job.repositoryUrl !== repositoryUrl || job.requestedRef !== requestedRef || job.profileId !== profile.profileId || job.profileDigest !== profile.profileDigest || job.manifestDigest !== profile.manifestDigest) throw invalid();
      return job;
    }, { onSuccess: job => router.push(`/assessments/${job.jobId}`), onError: setError, onSettled: query.reload });
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="External source" title="Repository assessments" description="Assess a public GitHub or operator-allowed Gitea revision as data, with retained source identity and normal Finding evidence." actions={<button className="button button--quiet" type="button" disabled={pending || query.loading} onClick={() => { query.reload(); profileQuery.reload(); }}>Refresh assessments</button>} />
    <p>The quick profile covers vulnerability, secret and configuration scanning. Licenses, builds, tests and reachability remain unassessed. Requests require a separately qualified isolated executor; a blocked request has no scan result.</p>
    {allowed && <section className="section" aria-labelledby="assessment-request-title"><div className="section-heading"><h2 id="assessment-request-title">Request a repository assessment</h2></div>
      <AsyncState loading={profileQuery.loading} error={profileQuery.error ?? (!profileQuery.loading && profileQuery.data !== null && !profiles ? invalid() : null)} onRetry={profileQuery.reload} />
      <form onSubmit={event => { event.preventDefault(); submit(); }} aria-busy={pending}>
        <label className="field"><span id="assessment-repository-label">Repository URL (github.com or allowed Gitea)</span><input aria-labelledby="assessment-repository-label" className="control-input" value={repository} disabled={pending} maxLength={512} onChange={event => { setRepository(event.target.value); setFormError(null); }} placeholder="https://github.com/owner/repository" autoComplete="off" spellCheck={false} /></label>
        <label className="field"><span id="assessment-ref-label">Requested ref</span><input aria-labelledby="assessment-ref-label" className="control-input" value={ref} disabled={pending} maxLength={207} onChange={event => { setRef(event.target.value); setFormError(null); }} placeholder="branch:main, tag:v1.0, exact commit SHA, or empty" autoComplete="off" spellCheck={false} /></label>
        <label className="field"><span id="assessment-profile-label">Assessment profile</span><select aria-labelledby="assessment-profile-label" value={profileId} disabled={pending || profileQuery.loading} onChange={event => setProfileId(event.target.value)}><option value="">Select an approved profile</option>{profiles?.items.filter(item => item.revokedAt === null).map(item => <option key={item.profileId} value={item.profileId}>{item.manifest.profileName} · {item.executionStatus} · {item.profileId}</option>)}</select></label>
        {profiles?.nextOffset !== null && profiles?.nextOffset !== undefined && <p>Only the 100 most recent profiles appear in this selector. The complete profile history is available below.</p>}
        <p>Unqualified profiles retain a blocked request until a qualified executor is available. Requests appear in the history; refresh after an interrupted submission.</p>
        {formError && <p role="alert">{formError}</p>}<AsyncState loading={false} error={error} />
        <button type="submit" className="button button--primary" disabled={pending || !profileId || !repository.trim()}>{pending ? "Requesting…" : "Request repository assessment"}</button>
      </form>
    </section>}
    <RepositoryWatches />
    <section className="section" aria-labelledby="assessment-history-title"><div className="section-heading"><h2 id="assessment-history-title">Assessment history</h2></div>
      {offset === null ? <p role="alert">The page offset is invalid. <Link href="/assessments">Open recent assessments</Link>.</p> : <>
        <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !jobs ? invalid() : null)} onRetry={query.reload} empty={jobs?.items.length === 0} emptyMessage="No repository assessments on this page." />
        {jobs && <><ul className="stack">{jobs.items.map(job => <li className="card" key={job.jobId}><h3><Link href={`/assessments/${job.jobId}`}>{job.repositoryUrl}</Link></h3><p><StateBadge state={job.status} /> · requested {formatTimestamp(job.createdAt)} · attempt {job.attempt} of 3</p><p>{job.requestedRef ?? "Default branch"} · {job.resolvedSha ? <code className="code">{job.resolvedSha}</code> : "Revision not resolved yet"}</p><p>Assessment <ShortId value={job.jobId} />{job.scanId && <> · accepted scan <ShortId value={job.scanId} /></>}</p>{job.status === "blocked" && <p>Execution is pending qualification. This status does not establish a completed scan.</p>}</li>)}</ul>
          <div className="pagination" aria-label="Assessment history pages">{offset > 0 && <button type="button" className="button button--quiet" disabled={query.loading || pending} onClick={() => router.push(`/assessments?offset=${Math.max(0, offset - 25)}`)}>Previous assessments</button>}{jobs.nextOffset !== null && <button type="button" className="button button--quiet" disabled={query.loading || pending} onClick={() => router.push(`/assessments?offset=${jobs.nextOffset}`)}>Next assessments</button>}</div>
        </>}
      </>}
    </section>
    <AssessmentProfileControls onChanged={() => { profileQuery.reload(); query.reload(); }} />
  </div>;
}
