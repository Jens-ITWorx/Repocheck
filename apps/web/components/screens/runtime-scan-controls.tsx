"use client";

import { AuditRecordLink } from "../audit-record-link";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError } from "../../lib/api";
import { runtimeNexusObservationPage } from "../../lib/nexus-runtime";
import { runtimeArtifactPage, runtimeInventoryPage } from "../../lib/runtime-artifact-links";
import type { InventorySummary } from "../../lib/runtime-inventory";
import { normaliseDigest } from "../../lib/releases";
import { canRequestRuntimeScan, readIssuedRuntimeGrant, readRuntimeFindings, readRuntimeGrant, readRuntimeGrants, readRuntimeJob, readRuntimeJobAttempts, readRuntimeJobObservation, readRuntimeJobs, readRuntimeProfiles, readRuntimeScanRequest, runtimeProfilePagePath, runtimeScanJobPage, verifyRuntimeProfile, type RuntimeScanGrant, type RuntimeScanJob } from "../../lib/runtime-scans";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

function invalid() { return new ApiError("The runtime scan response could not be verified. Refresh before retrying.", 502, "INVALID_RUNTIME_SCAN_RESPONSE"); }
export function RuntimeScanControls({ collectorId, hostIdentity, snapshot, componentId, artifactDigest, sbomId, fresh, draftConfigDigest, onRefreshInventory }: { collectorId: string; hostIdentity: string; snapshot: InventorySummary | null; componentId: string | null; artifactDigest: string | null; sbomId: string | null; fresh: boolean; draftConfigDigest?: string; onRefreshInventory: () => void }) {
  const { connection, send } = useConnection();
  const snapshotId = snapshot?.snapshotId ?? null;
  const admin = connection?.actor.actor_type === "user" && connection.actor.role === "administrator";
  const allowed = canRequestRuntimeScan(connection?.actor);
  const base = `/api/v1/collectors/${collectorId}`;
  const [grantOffset, setGrantOffset] = useState(0);
  const [jobOffset, setJobOffset] = useState(0);
  const [findingOffset, setFindingOffset] = useState(0);
  const [profileOffset, setProfileOffset] = useState(0);
  const profilesQuery = useApiQuery<unknown>(admin ? runtimeProfilePagePath(profileOffset) : null);
  const profiles = readRuntimeProfiles(profilesQuery.data, profileOffset);
  const grantsQuery = useApiQuery<unknown>(`${base}/scan-grants?limit=25&offset=${grantOffset}`);
  const grantsValue = grantsQuery.data === null ? null : readRuntimeGrants(grantsQuery.data, collectorId, hostIdentity);
  const grants = grantsValue && (grantsValue.nextOffset === null || grantsValue.nextOffset === grantOffset + 25) ? grantsValue : null;
  const jobsQuery = useApiQuery<unknown>(`${base}/scans?limit=25&offset=${jobOffset}`);
  const jobsValue = jobsQuery.data === null ? null : readRuntimeJobs(jobsQuery.data, collectorId);
  const jobs = jobsValue && (jobsValue.nextOffset === null || jobsValue.nextOffset === jobOffset + 25) ? jobsValue : null;
  const findingsQuery = useApiQuery<unknown>(`${base}/runtime-findings?limit=25&offset=${findingOffset}`);
  const findingsValue = findingsQuery.data === null ? null : readRuntimeFindings(findingsQuery.data, collectorId, snapshotId);
  const findings = findingsValue && (findingsValue.nextOffset === null || findingsValue.nextOffset === findingOffset + 25) ? findingsValue : null;
  const [profileId, setProfileId] = useState("");
  const [requestProfileId, setRequestProfileId] = useState("");
  const [mode, setMode] = useState<'running' | 'selected'>(draftConfigDigest ? "selected" : "running");
  const [digests, setDigests] = useState(draftConfigDigest ?? "");
  const [issued, setIssued] = useState<{ scanCredential: string; grantId: string; profileId: string } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<RuntimeScanJob[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const activeGrants = grants?.items.filter(item => item.active && item.credentialGeneration === snapshot?.credentialGeneration) ?? [];
  const approvedProfiles = profiles?.items.filter(item => item.revokedAt === null) ?? [];
  const chosenProfile = approvedProfiles.find(item => item.profileId === profileId);
  const chosenGrant = activeGrants.find(item => item.profileId === requestProfileId);
  const reload = () => { profilesQuery.reload(); grantsQuery.reload(); jobsQuery.reload(); findingsQuery.reload(); onRefreshInventory(); };
  const createGrant = () => {
    const profile = chosenProfile;
    if (!profile || !admin || pending || profilesQuery.loading || profilesQuery.error || issued !== null) return;
    setIssued(null); setError(null); setMessage(null);
    void run(async signal => {
      if (!await verifyRuntimeProfile(profile)) throw invalid();
      const response = await send<unknown>(`${base}/scan-grants`, { schemaVersion: "runtime-scan-grant-request-v1", profileId: profile.profileId }, signal);
      const grant = readIssuedRuntimeGrant(response, collectorId, hostIdentity, profile);
      if (!grant) throw invalid();
      return grant;
    }, {
      onSuccess: grant => { setIssued({ scanCredential: grant.scanCredential, grantId: grant.grantId, profileId: grant.profileId }); setProfileId(""); setGrantOffset(0); setRequestProfileId(grant.profileId); },
      onError: setError, onSettled: grantsQuery.reload,
    });
  };
  const requestScans = () => {
    if (!allowed || !fresh || !snapshotId || !chosenGrant || pending) return;
    const selected: string[] = [];
    if (mode === "selected") {
      const raw = digests.split(/[\s,]+/).filter(Boolean);
      if (raw.length > 512) { setFormError("Select at most 512 unique local image configuration digests."); return; }
      for (const value of raw) { const digest = normaliseDigest(value); if (!digest) { setFormError("Enter sha256: followed by 64 hex characters for each local image configuration."); return; } selected.push(digest); }
      if (!selected.length || new Set(selected).size !== selected.length) { setFormError("Enter one or more unique local image configuration digests."); return; }
      selected.sort();
    }
    const grant = chosenGrant;
    setFormError(null); setError(null); setMessage(null); setReceipt([]);
    void run(async signal => {
      const response = await send<unknown>(`${base}/scans`, { schemaVersion: "runtime-scan-request-v1", profileId: grant.profileId, snapshotId, selection: mode, configDigests: selected }, signal);
      const result = readRuntimeScanRequest(response, collectorId, grant.profileId, mode === "selected" ? selected : null);
      if (!result || result.items.some(item => item.profileDigest !== grant.profileDigest || item.manifestDigest !== grant.manifestDigest)) throw invalid();
      return result;
    }, {
      onSuccess: result => { setMessage(`Requested ${result.items.length} unique image scan${result.items.length === 1 ? "" : "s"}. ${result.deduplicatedCount} already had a matching job.`); setReceipt(result.items); setJobOffset(0); },
      onError: setError, onSettled: () => { jobsQuery.reload(); findingsQuery.reload(); },
    });
  };
  return <>
    <section className="section" aria-labelledby="runtime-scan-access-title" aria-busy={pending}>
      <div className="section-heading"><h2 id="runtime-scan-access-title">Host scan access</h2><button type="button" className="button button--quiet" disabled={pending || grantsQuery.loading} onClick={reload}>Refresh runtime scans</button></div>
      <p>Scan access is separate from heartbeat and inventory. The local operator supplies approved binary, cache and socket paths. The server requests an exact local image configuration; it cannot supply commands or pull an image.</p>
      {admin && <>
        <AsyncState loading={profilesQuery.loading} error={profilesQuery.error ?? (!profilesQuery.loading && profilesQuery.data !== null && !profiles ? invalid() : null)} onRetry={profilesQuery.reload} />
        <label className="field"><span id="runtime-grant-profile-label">Profile for a new scan grant</span><select aria-labelledby="runtime-grant-profile-label" value={chosenProfile?.profileId ?? ""} disabled={pending || profilesQuery.loading || issued !== null} onChange={event => setProfileId(event.target.value)}><option value="">Select an approved profile</option>{approvedProfiles.map(item => <option key={item.profileId} value={item.profileId}>{item.manifest.profileName} · DB {item.manifest.database.vulnerability.updatedAt} · {item.profileId}</option>)}</select></label>
        {profiles && approvedProfiles.length === 0 && <p>No unrevoked profiles on this page.</p>}
        <ScanPages label="grant profiles" offset={profileOffset} next={profiles?.nextOffset ?? null} busy={pending || profilesQuery.loading || issued !== null}
          navigate={offset => { setProfileOffset(offset); setProfileId(""); }} />
        <button type="button" className="button button--primary" disabled={pending || !chosenProfile || profilesQuery.loading || issued !== null} onClick={createGrant}>Create host scan credential</button>
        {issued && <div className="card" role="status"><h3>Scan credential shown once</h3><p>Grant <ShortId value={issued.grantId} /> for profile <ShortId value={issued.profileId} />. Transfer it securely to this Collector using <code className="code">scan-enroll --profile-config /your/local-profile.json --token-stdin</code>. Leaving this view or disconnecting clears the displayed credential.</p><label className="field"><span id="runtime-scan-secret-label">Host scan credential</span><textarea aria-labelledby="runtime-scan-secret-label" className="control-input" value={issued.scanCredential} readOnly autoComplete="off" spellCheck={false} rows={3} /></label><button className="button button--quiet" type="button" onClick={() => setIssued(null)}>Clear host scan credential</button></div>}
      </>}
      <AsyncState loading={grantsQuery.loading} error={grantsQuery.error ?? (!grantsQuery.loading && grantsQuery.data !== null && !grants ? invalid() : null)} onRetry={grantsQuery.reload} empty={grants?.items.length === 0} emptyMessage="No scan grants on this host page. An administrator must approve a profile and create a separate grant." />
      {grants && <><ul className="stack">{grants.items.map(grant => <ScanGrantCard key={`${grant.grantId}\u0000${grant.revokedAt ?? 'active'}`} grant={grant} admin={admin} onChanged={reload} />)}</ul><ScanPages label="scan grants" offset={grantOffset} next={grants.nextOffset} busy={pending || grantsQuery.loading} navigate={setGrantOffset} /></>}
    </section>
    <section className="section" aria-labelledby="runtime-scan-request-title" aria-busy={pending}>
      <div className="section-heading"><h2 id="runtime-scan-request-title">Request local vulnerability scans</h2></div>
      <p>This profile assesses OS and library vulnerabilities only. Secrets, configuration and license absence remain unassessed. A new image does not resolve a Finding on the old image.</p>
      {!fresh && <p>Requests require a fresh, complete inventory from the active Collector generation. Refresh inventory before requesting scans.</p>}
      {allowed ? <form onSubmit={event => { event.preventDefault(); requestScans(); }}>
        <label className="field"><span id="runtime-request-profile-label">Active host scan profile</span><select aria-labelledby="runtime-request-profile-label" value={chosenGrant?.profileId ?? ""} disabled={pending || !fresh} onChange={event => setRequestProfileId(event.target.value)}><option value="">Select an active host grant</option>{activeGrants.map(grant => <option key={grant.grantId} value={grant.profileId}>Profile {grant.profileId} · generation {grant.credentialGeneration}</option>)}</select></label>
        <label className="field"><span id="runtime-scan-selection-label">Image selection</span><select aria-labelledby="runtime-scan-selection-label" value={mode} disabled={pending || !fresh} onChange={event => setMode(event.target.value === "selected" ? "selected" : "running")}><option value="running">Unique images of workloads reported running</option><option value="selected">Selected local image configuration digests</option></select></label>
        {mode === "selected" && <label className="field"><span id="runtime-config-digests-label">Local image configuration digests</span><textarea aria-labelledby="runtime-config-digests-label" className="control-input" rows={4} maxLength={40000} value={digests} disabled={pending || !fresh} onChange={event => setDigests(event.target.value)} placeholder="sha256:…" autoComplete="off" spellCheck={false} /></label>}
        {formError && <p role="alert">{formError}</p>}
        <button className="button button--primary" type="submit" disabled={pending || !fresh || !snapshotId || !chosenGrant}>{pending ? "Requesting…" : "Request runtime vulnerability scans"}</button>
      </form> : <p>Human security analysts and administrators can request scans. Other authorised viewers can inspect retained outcomes.</p>}
      {message && <p role="status">{message}</p>}
      {receipt.length > 0 && <RequestedJobs jobs={receipt} />}
      <AsyncState loading={false} error={error} />
    </section>
    <section className="section" aria-labelledby="runtime-scan-jobs-title">
      <div className="section-heading"><h2 id="runtime-scan-jobs-title">Runtime scan jobs</h2></div>
      <AsyncState loading={jobsQuery.loading} error={jobsQuery.error ?? (!jobsQuery.loading && jobsQuery.data !== null && !jobs ? invalid() : null)} onRetry={jobsQuery.reload} empty={jobs?.items.length === 0} emptyMessage="No runtime scan jobs on this page." />
      {jobs && <><ul className="stack">{jobs.items.map(job => <ScanJobCard key={`${job.jobId}\u0000${job.status}`} job={job} allowed={allowed} onChanged={reload} />)}</ul><ScanPages label="runtime jobs" offset={jobOffset} next={jobs.nextOffset} busy={jobsQuery.loading} navigate={setJobOffset} /></>}
    </section>
    <section className="section" aria-labelledby="runtime-findings-title">
      <div className="section-heading"><h2 id="runtime-findings-title">Verified runtime vulnerability observations</h2></div>
      <p>Finding state is current; affected workloads come from the last complete inventory. No rows does not establish a clean host or complete coverage of other finding types.</p>
      <AsyncState loading={findingsQuery.loading} error={findingsQuery.error ?? (!findingsQuery.loading && findingsQuery.data !== null && !findings ? invalid() : null)} onRetry={reload} empty={findings?.items.length === 0} emptyMessage="No verified runtime findings on this page. Images may be unscanned, scans may be pending, or this vulnerability-only profile may have no observations." />
      {findings && <>
        <ul className="stack">{findings.items.map(item => {
          const artifactHref = snapshot ? runtimeArtifactPage(collectorId, snapshot.snapshotId, item.configDigest, componentId, artifactDigest, snapshot.manifestDigest, sbomId) : null;
          return <li key={`${item.configDigest}:${item.findingId}`} className="card">
            <p><Link href={`/findings/${item.findingId}`}>Finding <ShortId value={item.findingId} /></Link> · <StateBadge state={item.severity} /> · <StateBadge state={item.status} /></p>
            <p>Image configuration <code className="code">{item.configDigest}</code></p>
            <p><Link href={`/scans/${item.scanId}`}>Verified scan <ShortId value={item.scanId} /></Link> · {item.workloadIds.length} workload{item.workloadIds.length === 1 ? "" : "s"} reported running</p>
            {artifactHref && <p><Link href={artifactHref}>Verify image content and matching SBOMs</Link></p>}
            <p className="muted">{item.workloadIds.map(id => <span key={id}><ShortId value={id} />{" "}</span>)}</p>
          </li>;
        })}</ul>
        <ScanPages label="runtime findings" offset={findingOffset} next={findings.nextOffset} busy={findingsQuery.loading} navigate={setFindingOffset} />
      </>}
    </section>
  </>;
}
function ScanPages({ label, offset, next, busy, navigate }: { label: string; offset: number; next: number | null; busy: boolean; navigate: (offset: number) => void }) {
  return <div className="pagination" aria-label={`${label} pages`}>{offset > 0 && <button className="button button--quiet" type="button" disabled={busy} onClick={() => navigate(Math.max(0, offset - 25))}>Previous {label}</button>}{next !== null && <button className="button button--quiet" type="button" disabled={busy} onClick={() => navigate(next)}>Next {label}</button>}</div>;
}

function RequestedJobs({ jobs }: { jobs: RuntimeScanJob[] }) {
  const [offset, setOffset] = useState(0);
  return <details open={jobs.length === 1}>
    <summary>Requested jobs ({jobs.length})</summary>
    <ul className="stack">{jobs.slice(offset, offset + 25).map(job => <li key={job.jobId}>
      <Link href={runtimeScanJobPage(job.collectorId, job.jobId)!} prefetch={false} target="_blank" rel="noopener">Open job <ShortId value={job.jobId} /> (new tab)</Link>
      {" · "}<code className="code">{job.configDigest}</code>
    </li>)}</ul>
    <ScanPages label="requested jobs" offset={offset} next={offset + 25 < jobs.length ? offset + 25 : null} busy={false} navigate={setOffset} />
  </details>;
}

export function RuntimeScanJobScreen({ collectorId, jobId, requestedAttemptId }: {
  collectorId: string; jobId: string; requestedAttemptId?: string;
}) {
  const valid = runtimeScanJobPage(collectorId, jobId) !== null;
  const query = useApiQuery<unknown>(valid ? `/api/v1/collectors/${collectorId}/scans/${jobId}` : null);
  const job = query.loading || query.error ? null : readRuntimeJob(query.data, collectorId, jobId);
  const observation = job ? readRuntimeJobObservation(query.data, job) : null;
  const attempts = job ? readRuntimeJobAttempts(query.data, job) : null;
  const selectedAttempt = attempts?.find(attempt => attempt.attemptId === requestedAttemptId)?.attemptId;
  useEffect(() => {
    if (selectedAttempt) document.getElementById(`scan-attempt-${selectedAttempt}`)?.focus();
  }, [selectedAttempt]);
  const inventory = observation ? runtimeInventoryPage(observation.collectorId, observation.snapshotId,
    null, observation.configDigest, null, observation.manifestDigest) : null;
  const nexus = observation ? runtimeNexusObservationPage(observation) : null;
  const artifact = observation ? runtimeArtifactPage(observation.collectorId, observation.snapshotId,
    observation.configDigest, null, null, observation.manifestDigest) : null;
  return <div className="workspace-page">
    <PageHeader title="Runtime scan job" description="Current status of this exact runtime scan request."
      actions={<><Link className="button button--quiet" href={valid ? `/runtime/${collectorId}` : "/runtime"}>Back to host inventory</Link>
        <AuditRecordLink targetId={job?.jobId} />
        {valid && <button type="button" className="button button--quiet" disabled={query.loading} onClick={query.reload}>Refresh job status</button>}</>} />
    {!valid ? <p role="alert">The job link must identify a Collector and a scan job.</p> :
      <AsyncState loading={query.loading} error={query.error ?? (query.data !== null && !job ? invalid() : null)} onRetry={query.reload} />}
    {job && <>
      <ul className="stack"><ScanJobCard job={job} allowed={false} onChanged={query.reload} detailLink={false} /></ul>
      <section className="section" aria-labelledby="runtime-job-inventory-title">
        <h2 id="runtime-job-inventory-title">Inventory recorded for this request</h2>
        {observation && inventory ? <>
          <dl className="key-values">
            <div><dt>Snapshot</dt><dd><ShortId value={observation.snapshotId} /></dd></div>
            <div><dt>Inventory manifest digest</dt><dd><code className="code">{observation.manifestDigest}</code></dd></div>
          </dl>
          <ul className="stack">
            <li><Link href={inventory} prefetch={false}>Open the inventory recorded for this job</Link></li>
            {nexus && <li><Link href={nexus} prefetch={false}>Focus the recorded configuration in Runtime Nexus</Link></li>}
            {artifact && <li><Link href={artifact} prefetch={false}>Verify artifact content for the recorded configuration</Link></li>}
          </ul>
        </> : <p>The inventory recorded for this job is unavailable.</p>}
      </section>
      <section className="section" aria-labelledby="runtime-job-attempts-title">
        <h2 id="runtime-job-attempts-title">Recorded scan attempts</h2>
        {requestedAttemptId !== undefined && !selectedAttempt && <p role="status">The linked attempt is unavailable for this job.</p>}
        {attempts === null ? <p>Attempt history is unavailable for this job.</p>
          : attempts.length === 0 ? <p>No attempt has been recorded for this job.</p>
          : <div className="table-wrap"><table className="data-table">
            <thead><tr><th scope="col">Attempt</th><th scope="col">Lease deadline</th><th scope="col">Closed</th><th scope="col">Report accepted</th></tr></thead>
            <tbody>{attempts.map(attempt => <tr key={attempt.attemptId} id={`scan-attempt-${attempt.attemptId}`}
              className={attempt.attemptId === selectedAttempt ? "is-selected" : undefined}
              tabIndex={attempt.attemptId === selectedAttempt ? -1 : undefined} aria-current={attempt.attemptId === selectedAttempt ? "true" : undefined}>
              <th scope="row">{attempt.number} · <ShortId value={attempt.attemptId} /><br /><AuditRecordLink targetId={attempt.attemptId} label={`Audit history for attempt ${attempt.number}`} /></th>
              <td>{formatTimestamp(attempt.leaseExpiresAt)}</td>
              <td>{attempt.closedAt ? formatTimestamp(attempt.closedAt) : "Open record"}</td>
              <td>{attempt.acceptedAt ? formatTimestamp(attempt.acceptedAt) : "No acceptance recorded"}</td>
            </tr>)}</tbody>
          </table></div>}
      </section>
    </>}
  </div>;
}
function ScanGrantCard({ grant, admin, onChanged }: { grant: RuntimeScanGrant; admin: boolean; onChanged: () => void }) {
  const { send } = useConnection();
  const [review, setReview] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const revoke = () => {
    if (!review || !admin || pending) return;
    setError(null);
    void run(signal => send<unknown>(`/api/v1/collectors/${grant.collectorId}/scan-grants/${grant.grantId}/revoke`, { schemaVersion: "runtime-scan-grant-revoke-v1" }, signal), {
      onSuccess: response => { const changed = readRuntimeGrant(response, grant.collectorId, grant.hostIdentity); if (!changed || changed.grantId !== grant.grantId || changed.profileId !== grant.profileId || changed.profileDigest !== grant.profileDigest || changed.credentialGeneration !== grant.credentialGeneration || changed.active || changed.revokedAt === null) throw invalid(); setReview(false); onChanged(); }, onError: setError,
    });
  };
  return <li className="card" aria-busy={pending}><p>Grant <ShortId value={grant.grantId} /> · <StateBadge state={grant.revokedAt ? "revoked" : grant.active ? "enabled" : "disabled"} /></p><p>Profile <ShortId value={grant.profileId} /> · inventory generation <ShortId value={grant.credentialGeneration} /> · created {formatTimestamp(grant.createdAt)}</p>
    {admin && grant.revokedAt === null && (review ? <div><p>Revoke this scan credential and its unaccepted jobs? Heartbeat, inventory and accepted scan evidence remain available.</p><button className="button button--primary" type="button" disabled={pending} onClick={revoke}>Confirm revoke scan credential</button>{" "}<button className="button button--quiet" type="button" disabled={pending} onClick={() => { setReview(false); setError(null); }}>Keep scan credential</button></div> : <button className="button button--quiet" type="button" onClick={() => setReview(true)}>Revoke scan credential</button>)}
    <AsyncState loading={false} error={error} onRetry={revoke} />
  </li>;
}
function ScanJobCard({ job, allowed, onChanged, detailLink = true }: { job: RuntimeScanJob; allowed: boolean; onChanged: () => void; detailLink?: boolean }) {
  const { send } = useConnection();
  const [review, setReview] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const cancel = () => {
    if (!review || !allowed || pending) return;
    setError(null);
    void run(signal => send<unknown>(`/api/v1/collectors/${job.collectorId}/scans/${job.jobId}/cancel`, { schemaVersion: "runtime-scan-cancel-v1" }, signal), {
      onSuccess: response => { const changed = readRuntimeJob(response, job.collectorId); if (!changed || changed.jobId !== job.jobId || changed.configDigest !== job.configDigest || changed.profileId !== job.profileId || changed.scanId !== null || !['cancelled', 'expired'].includes(changed.status)) throw invalid(); setReview(false); onChanged(); }, onError: setError, onSettled: onChanged,
    });
  };
  return <li className="card" aria-busy={pending}><p>Job <ShortId value={job.jobId} /> · <StateBadge state={job.status} /> · attempt {job.attempt}</p><p><code className="code">{job.configDigest}</code></p><p className="muted">Created {formatTimestamp(job.createdAt)} · request expires {formatTimestamp(job.expiresAt)} · profile <ShortId value={job.profileId} /></p>
    {detailLink && <p><Link href={runtimeScanJobPage(job.collectorId, job.jobId)!} prefetch={false}>Open job status</Link></p>}
    {job.sourceCollectorId && <p className="muted">Original Collector <ShortId value={job.sourceCollectorId} /></p>}
    {job.scanId && <p><Link href={`/scans/${job.scanId}`}>Open accepted scan <ShortId value={job.scanId} /></Link>. Ingest acceptance and completed scan processing are distinct states.</p>}
    {job.errorCode && <p>{humanize(job.errorCode)}</p>}
    {allowed && ['queued', 'leased'].includes(job.status) && (review ? <div><p>Cancel this unaccepted scan request? A concurrent ingest acceptance keeps its durable evidence.</p><button className="button button--primary" type="button" disabled={pending} onClick={cancel}>Confirm cancel runtime scan</button>{" "}<button className="button button--quiet" type="button" disabled={pending} onClick={() => { setReview(false); setError(null); }}>Keep runtime scan</button></div> : <button className="button button--quiet" type="button" onClick={() => setReview(true)}>Cancel runtime scan</button>)}
    <AsyncState loading={false} error={error} onRetry={cancel} />
  </li>;
}
