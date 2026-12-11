"use client";

import Link from "next/link";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { readAssessmentProfiles } from "../../lib/assessments";
import {
  canManageWatches, DECISION_TEXT, intervalText, readRepositoryWatch, readRepositoryWatches, STATE_TEXT, WATCH_DEFAULT_INTERVAL, WATCH_INTERVALS,
  WATCH_REMOVE_BODY, WATCH_SCAN_BODY, watchActionPath, watchCreateBody, watchesPath, watchUpdateBody, type RepositoryWatch,
} from "../../lib/repository-watches";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, ShortId, StateBadge } from "../ui";

function invalid() { return new ApiError("The repository watch response could not be verified. Refresh before retrying.", 502, "INVALID_WATCH_RESPONSE"); }

/**
 * Watched repositories. With a project, administrators and security analysts can add a
 * repository URL + branch + interval; everyone who reads assessments sees the list.
 */
export function RepositoryWatches({ projectId }: { projectId?: string }) {
  const { connection, sessionVersion } = useConnection();
  return <WatchesPanel key={`${sessionVersion}\u0000${projectId ?? ""}`} projectId={projectId} manage={canManageWatches(connection?.actor)} isAdministrator={connection?.actor.role === "administrator"} />;
}

function WatchesPanel({ projectId, manage, isAdministrator }: { projectId?: string; manage: boolean; isAdministrator: boolean }) {
  const { send } = useConnection();
  const query = useApiQuery<unknown>(watchesPath(projectId));
  const watches = query.data === null ? null : readRepositoryWatches(query.data, projectId);
  const [error, setError] = useState<ApiError | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const act = (watch: RepositoryWatch, action: "settings" | "scan" | "remove", body: unknown) => {
    const path = watchActionPath(watch.watchId, action);
    if (!manage || pending || !path || body === null) return;
    setError(null);
    void run(async signal => {
      const raw = await send<unknown>(path, body, signal);
      if (action === "remove" ? !(raw !== null && typeof raw === "object" && (raw as Record<string, unknown>).watchId === watch.watchId) : !readRepositoryWatch(raw, watch.watchId)) throw invalid();
      return raw;
    }, { onSuccess: () => setRemoving(null), onError: setError, onSettled: query.reload });
  };
  return <section className="section" aria-labelledby="repository-watches-title">
    <div className="section-heading"><h2 id="repository-watches-title">Watched repositories</h2>
      <button className="button button--quiet" type="button" disabled={pending || query.loading} onClick={query.reload}>Refresh watches</button></div>
    <p>Each watch queues an ordinary repository assessment on its interval, with the same isolated executor and limits. It skips a run while the previous assessment is still running, and when the branch head has not changed since the last completed assessment (a full refresh still runs after seven intervals). Findings appear on the assessment it queued.</p>
    {projectId && manage && <AddWatchForm projectId={projectId} isAdministrator={isAdministrator} onCreated={query.reload} />}
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !watches ? invalid() : null)} onRetry={query.reload} empty={watches?.items.length === 0} emptyMessage="No repositories are watched yet." />
    <AsyncState loading={false} error={error} />
    {watches && <ul className="stack">{watches.items.map(watch => <li className="card" key={watch.watchId}>
      <h3>{watch.repositoryUrl} <span className="muted">· {watch.branch}</span></h3>
      <p><StateBadge state={watch.enabled ? "scheduled" : "paused"} /> {STATE_TEXT[watch.state]} · {intervalText(watch.intervalSeconds)} · {watch.provider === "gitea" ? "Gitea" : "GitHub"}</p>
      <dl className="key-values">
        <div><dt>Next run</dt><dd>{watch.nextDueAt ? formatTimestamp(watch.nextDueAt) : "Not scheduled"}</dd></div>
        <div><dt>Last check</dt><dd>{watch.lastCheckedAt ? `${formatTimestamp(watch.lastCheckedAt)} · ${watch.lastDecision ? DECISION_TEXT[watch.lastDecision] : "No decision"}` : "Not checked yet"}</dd></div>
        <div><dt>Last scan</dt><dd>{watch.lastAssessment ? <><StateBadge state={watch.lastAssessment.status} /> <Link href={`/assessments/${watch.lastAssessment.jobId}`}>Open assessment and findings</Link> · requested {formatTimestamp(watch.lastAssessment.createdAt)}{watch.lastAssessment.errorCode && <> · <code className="code">{watch.lastAssessment.errorCode}</code></>}</> : "No assessment yet"}</dd></div>
        <div><dt>Last completed revision</dt><dd>{watch.lastCompletedSha ? <><code className="code">{watch.lastCompletedSha}</code> · {watch.lastCompletedAt && formatTimestamp(watch.lastCompletedAt)}</> : "None yet"}</dd></div>
        {!projectId && <div><dt>Project</dt><dd><Link href={`/projects/${watch.projectId}`}>Open project</Link></dd></div>}
      </dl>
      <p className="muted">Watch <ShortId value={watch.watchId} /> · repository <ShortId value={watch.repositoryId} /></p>
      {manage && <div className="finding-hero__actions">
        <button className="button button--primary" type="button" disabled={pending} onClick={() => act(watch, "scan", WATCH_SCAN_BODY)}>Scan now</button>
        <button className="button button--quiet" type="button" disabled={pending} onClick={() => act(watch, "settings", watchUpdateBody({ enabled: !watch.enabled }))}>{watch.enabled ? "Pause" : "Resume"}</button>
        <label className="field"><span>Interval</span><select value={watch.intervalSeconds} disabled={pending} onChange={event => act(watch, "settings", watchUpdateBody({ intervalSeconds: Number(event.target.value) }))}>
          {!WATCH_INTERVALS.some(item => item.seconds === watch.intervalSeconds) && <option value={watch.intervalSeconds}>{intervalText(watch.intervalSeconds)}</option>}
          {WATCH_INTERVALS.map(item => <option key={item.seconds} value={item.seconds}>{item.label}</option>)}</select></label>
        {removing === watch.watchId
          ? <><button className="button button--quiet" type="button" disabled={pending} onClick={() => act(watch, "remove", WATCH_REMOVE_BODY)}>Confirm remove</button><button className="button button--quiet" type="button" disabled={pending} onClick={() => setRemoving(null)}>Keep watch</button></>
          : <button className="button button--quiet" type="button" disabled={pending} onClick={() => setRemoving(watch.watchId)}>Remove watch</button>}
      </div>}
    </li>)}</ul>}
    {removing && <p role="status">Removing a watch stops future runs. Assessments it already queued and their findings remain.</p>}
  </section>;
}

function AddWatchForm({ projectId, isAdministrator, onCreated }: { projectId: string; isAdministrator: boolean; onCreated: () => void }) {
  const { send } = useConnection();
  const profileQuery = useApiQuery<unknown>("/api/v1/external-assessments/profiles?limit=100&offset=0");
  const profiles = profileQuery.data === null ? null : readAssessmentProfiles(profileQuery.data);
  const active = profiles?.items.filter(item => item.revokedAt === null) ?? [];
  const [url, setUrl] = useState(""), [branch, setBranch] = useState("main"), [interval, setIntervalSeconds] = useState(WATCH_DEFAULT_INTERVAL), [profileId, setProfileId] = useState("");
  const [formError, setFormError] = useState<string | null>(null), [error, setError] = useState<ApiError | null>(null), [notice, setNotice] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const submit = () => {
    if (pending) return;
    const body = watchCreateBody({ projectId, repositoryUrl: url, branch, intervalSeconds: interval, profileId: profileId || active[0]?.profileId || "" });
    if (!body) { setFormError("Enter a github.com or operator-allowed Gitea repository URL, a branch name and an approved assessment profile."); return; }
    setFormError(null); setError(null); setNotice(null);
    void run(async signal => {
      const watch = readRepositoryWatch(await send<unknown>("/api/v1/external-assessments/watches", body, signal));
      if (!watch || watch.repositoryUrl !== body.repositoryUrl || watch.branch !== body.branch || watch.projectId !== projectId || watch.intervalSeconds !== body.intervalSeconds) throw invalid();
      return watch;
    }, { onSuccess: watch => { setUrl(""); setNotice(`Watching ${watch.repositoryUrl} (${watch.branch}). The first assessment is queued on the next scheduler pass.`); onCreated(); }, onError: setError });
  };
  return <details className="inventory-registration"><summary>Add repository</summary>
    <p>Paste a repository URL to have it assessed on a schedule. {isAdministrator ? "A repository record is registered in this project if it does not exist yet." : "Security analysts can watch repositories already registered in this project; an administrator registers new ones."}</p>
    <AsyncState loading={profileQuery.loading} error={profileQuery.error ?? (!profileQuery.loading && profileQuery.data !== null && !profiles ? invalid() : null)} onRetry={profileQuery.reload} />
    <form className="settings-form" onSubmit={event => { event.preventDefault(); submit(); }} aria-busy={pending}>
      <label className="field"><span>Repository URL</span><input className="control-input" value={url} maxLength={512} disabled={pending} onChange={event => { setUrl(event.target.value); setFormError(null); }} placeholder="https://github.com/owner/repository" autoComplete="off" spellCheck={false} /><span className="muted">github.com (public) or a Gitea origin the operator allowed. No credentials, query or fragment.</span></label>
      <label className="field"><span>Branch</span><input className="control-input" value={branch} maxLength={200} disabled={pending} onChange={event => { setBranch(event.target.value); setFormError(null); }} autoComplete="off" spellCheck={false} /></label>
      <label className="field"><span>Interval</span><select value={interval} disabled={pending} onChange={event => setIntervalSeconds(Number(event.target.value))}>{WATCH_INTERVALS.map(item => <option key={item.seconds} value={item.seconds}>{item.label}</option>)}</select></label>
      <label className="field"><span>Assessment profile</span><select value={profileId || active[0]?.profileId || ""} disabled={pending || profileQuery.loading} onChange={event => setProfileId(event.target.value)}>{active.length === 0 && <option value="">No approved profile</option>}{active.map(item => <option key={item.profileId} value={item.profileId}>{item.manifest.profileName} · {item.executionStatus} · {item.profileId}</option>)}</select></label>
      {formError && <p role="alert">{formError}</p>}<AsyncState loading={false} error={error} />{notice && <p role="status">{notice}</p>}
      <button className="button button--primary" type="submit" disabled={pending || !url.trim() || active.length === 0}>{pending ? "Adding…" : "Watch repository"}</button>
    </form></details>;
}
