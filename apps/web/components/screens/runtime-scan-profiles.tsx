"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import { RUNTIME_PROFILE_PAGE_SIZE, readRuntimeManifest, readRuntimeProfile, readRuntimeProfiles, runtimeProfilePagePath, sameRuntimeManifest, verifyRuntimeProfile, type RuntimeProfileManifest, type RuntimeScanProfile } from "../../lib/runtime-scans";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, ShortId } from "../ui";

function invalid() { return new ApiError("The runtime profile could not be verified.", 502, "INVALID_RUNTIME_PROFILE"); }
export function RuntimeScanProfiles() {
  const { connection, send } = useConnection();
  const admin = connection?.actor.actor_type === "user" && connection.actor.role === "administrator";
  const [offset, setOffset] = useState(0);
  const [draft, setDraft] = useState("");
  const [reviewed, setReviewed] = useState<RuntimeProfileManifest | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const query = useApiQuery<unknown>(runtimeProfilePagePath(offset));
  const profiles = readRuntimeProfiles(query.data, offset);
  const approveVerified = () => {
    if (!reviewed || pending || !admin) return;
    const manifest = reviewed;
    setError(null); setMessage(null);
    void run(async signal => {
      const response = await send<unknown>("/api/v1/runtime/scan-profiles", { schemaVersion: "runtime-scan-profile-approval-v1", manifest }, signal);
      const profile = readRuntimeProfile(response);
      if (!profile || profile.revokedAt !== null || !sameRuntimeManifest(profile.manifest, manifest) || !await verifyRuntimeProfile(profile)) throw invalid();
      return profile;
    }, {
      onSuccess: profile => { setMessage(`Approved runtime profile ${profile.profileId}. Host access still requires a separate scan grant.`); setReviewed(null); setDraft(""); setOffset(0); },
      onError: setError, onSettled: query.reload,
    });
  };
  return <section className="section" aria-labelledby="runtime-profiles-title">
    <div className="section-heading"><h2 id="runtime-profiles-title">Approved runtime scan profiles</h2><button className="button button--quiet" type="button" disabled={query.loading || pending} onClick={query.reload}>Refresh runtime profiles</button></div>
    <p>The first profile assesses OS and library vulnerabilities offline. It does not establish coverage for secrets, misconfiguration or licenses. Approval pins the executable and local database files; scanning requires a separate host grant and local operator setup.</p>
    {admin && <>
      <details><summary>Approve a measured local profile</summary>
        <p>On the Collector, run <code className="code">python -m repocheck_collector.main prepare-scan-profile --binary /usr/local/bin/trivy --cache /your/private/cache</code>. Paste its public manifest below. Local paths and credentials are excluded from approval.</p>
        <form onSubmit={event => {
          event.preventDefault(); if (pending) return;
          let manifest: RuntimeProfileManifest | null = null;
          try { if (draft.length <= 8192) manifest = readRuntimeManifest(JSON.parse(draft)); } catch { /* Fixed validation copy below. */ }
          setReviewed(manifest); setMessage(null); setError(null);
          setFormError(manifest ? null : "Paste a valid runtime-vuln-offline-v1 public manifest with the fixed scanner, database hashes and limits.");
        }}>
          <label className="field"><span id="runtime-manifest-label">Public runtime scan profile manifest</span><textarea className="control-input" aria-labelledby="runtime-manifest-label" rows={8} maxLength={8192} autoComplete="off" spellCheck={false} disabled={pending} value={draft} onChange={event => { setDraft(event.target.value); setReviewed(null); setFormError(null); }} /></label>
          <button className="button button--quiet" type="submit" disabled={pending || !draft.trim()}>Review runtime profile</button>
        </form>
        {formError && <p role="alert">{formError}</p>}
        {reviewed && <div className="card"><h3>Review before approval</h3><ManifestFacts manifest={reviewed} /><p>This authorizes this exact measured profile for later host grants. Database or executable changes require a new approval.</p><button className="button button--primary" type="button" disabled={pending} onClick={approveVerified}>{pending ? "Approving…" : "Approve reviewed runtime profile"}</button></div>}
      </details>
    </>}
    {message && <p role="status">{message}</p>}
    <AsyncState loading={false} error={error} />
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !profiles ? invalid() : null)} onRetry={query.reload} empty={profiles?.items.length === 0} emptyMessage="No approved runtime profiles on this page." />
    {profiles && <><ul className="stack">{profiles.items.map(profile => <RuntimeProfileCard key={`${profile.profileId}\u0000${profile.revokedAt ?? 'active'}`} profile={profile} admin={admin} onChanged={query.reload} />)}</ul><div className="pagination" aria-label="Runtime profile pages">
      {offset > 0 && <button className="button button--quiet" type="button" disabled={query.loading || pending} onClick={() => setOffset(Math.max(0, offset - RUNTIME_PROFILE_PAGE_SIZE))}>Previous runtime profiles</button>}
      {profiles.nextOffset !== null && <button className="button button--quiet" type="button" disabled={query.loading || pending} onClick={() => setOffset(profiles.nextOffset!)}>Next runtime profiles</button>}
    </div></>}
  </section>;
}
function ManifestFacts({ manifest }: { manifest: RuntimeProfileManifest }) {
  return <dl className="key-values">
    <div><dt>Scanner</dt><dd>Trivy {manifest.scanner.version} · <code className="code">{manifest.scanner.binarySha256}</code></dd></div>
    <div><dt>Vulnerability database</dt><dd>Updated {formatTimestamp(manifest.database.vulnerability.updatedAt)}; next update {formatTimestamp(manifest.database.vulnerability.nextUpdate)}<div><code className="code">{manifest.database.vulnerability.databaseSha256}</code></div></dd></div>
    <div><dt>Java database</dt><dd>Updated {formatTimestamp(manifest.database.java.updatedAt)}; next update {formatTimestamp(manifest.database.java.nextUpdate)}<div><code className="code">{manifest.database.java.databaseSha256}</code></div></dd></div>
    <div><dt>Limits</dt><dd>300 seconds · report 16 MiB · image 2 GiB · offline, local Docker source only</dd></div>
  </dl>;
}
function RuntimeProfileCard({ profile, admin, onChanged }: { profile: RuntimeScanProfile; admin: boolean; onChanged: () => void }) {
  const { send } = useConnection();
  const [review, setReview] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const revoke = () => {
    if (!review || !admin || pending) return;
    setError(null);
    void run(async signal => {
      const response = await send<unknown>(`/api/v1/runtime/scan-profiles/${profile.profileId}/revoke`, { schemaVersion: "runtime-scan-profile-revoke-v1" }, signal);
      const changed = readRuntimeProfile(response);
      if (!changed || changed.profileId !== profile.profileId || changed.profileDigest !== profile.profileDigest || changed.manifestDigest !== profile.manifestDigest || changed.revokedAt === null || !await verifyRuntimeProfile(changed)) throw invalid();
      return changed;
    }, { onSuccess: () => { setReview(false); onChanged(); }, onError: setError });
  };
  return <li className="card" aria-busy={pending}><h3>{profile.manifest.profileName} · <ShortId value={profile.profileId} /></h3><p>Approved {formatTimestamp(profile.approvedAt)}{profile.revokedAt && <> · revoked {formatTimestamp(profile.revokedAt)}</>}</p><ManifestFacts manifest={profile.manifest} />
    <p>Profile digest <code className="code">{profile.profileDigest}</code></p>
    {admin && profile.revokedAt === null && (review ? <div><p>Revoke this profile for all new claims and uploads? Accepted scan evidence remains retained.</p><button className="button button--primary" type="button" disabled={pending} onClick={revoke}>Confirm revoke runtime profile</button>{" "}<button className="button button--quiet" type="button" disabled={pending} onClick={() => setReview(false)}>Keep runtime profile</button></div> : <button className="button button--quiet" type="button" onClick={() => setReview(true)}>Revoke runtime profile</button>)}
    <AsyncState loading={false} error={error} onRetry={revoke} />
  </li>;
}
