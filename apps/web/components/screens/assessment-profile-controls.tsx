"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import { readAssessmentManifest, readAssessmentProfile, readAssessmentProfiles, readAssessmentQualification, readAssessmentQualifications, readImportedQualification, readQualificationEnvelope, sameAssessmentManifest, verifyAssessmentProfile, type AssessmentManifest, type AssessmentProfile, type AssessmentQualification, type QualificationReview } from "../../lib/assessments";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, ShortId, StateBadge } from "../ui";

function invalid() { return new ApiError("The assessment profile response could not be verified. Refresh before retrying.", 502, "INVALID_ASSESSMENT_RESPONSE"); }
export function AssessmentProfileControls({ onChanged }: { onChanged: () => void }) {
  const { connection, send } = useConnection();
  const admin = connection?.actor.actor_type === "user" && connection.actor.role === "administrator";
  const [offset, setOffset] = useState(0), [qualificationOffset, setQualificationOffset] = useState(0);
  const query = useApiQuery<unknown>(`/api/v1/external-assessments/profiles?limit=25&offset=${offset}`);
  const value = query.data === null ? null : readAssessmentProfiles(query.data);
  const profiles = value && (value.nextOffset === null || value.nextOffset === offset + 25) ? value : null;
  const qualificationQuery = useApiQuery<unknown>("/api/v1/external-assessments/qualifications?limit=25&offset=" + qualificationOffset);
  const parsedQualifications = qualificationQuery.data === null ? null : readAssessmentQualifications(qualificationQuery.data);
  const qualifications = parsedQualifications && (parsedQualifications.nextOffset === null || parsedQualifications.nextOffset === qualificationOffset + 25) ? parsedQualifications : null;
  const [draft, setDraft] = useState("");
  const [reviewed, setReviewed] = useState<AssessmentManifest | null>(null);
  const [qualificationProfile, setQualificationProfile] = useState<AssessmentProfile | null>(null);
  const [envelope, setEnvelope] = useState("");
  const [reviewedQualification, setReviewedQualification] = useState<QualificationReview | null>(null);
  const [credential, setCredential] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [profileFormError, setProfileFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const refresh = () => { query.reload(); qualificationQuery.reload(); onChanged(); };
  const approve = () => {
    if (!admin || !reviewed || pending || credential !== null) return;
    const manifest = reviewed;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>("/api/v1/external-assessments/profiles", { schemaVersion: "assessment-profile-approval-v1", manifest }, signal);
      const profile = readAssessmentProfile(raw);
      if (!profile || !sameAssessmentManifest(profile.manifest, manifest) || !await verifyAssessmentProfile(profile)) throw invalid();
      return profile;
    }, { onSuccess: profile => { setDraft(""); setReviewed(null); setOffset(0); setQualificationProfile(profile); setReviewedQualification(null); setMessage("Profile approved. Execution still requires authentic signed qualification for this exact image, executor and isolation environment."); }, onError: setError, onSettled: refresh });
  };
  const importQualification = () => {
    if (!admin || !qualificationProfile || !reviewedQualification || pending || credential !== null) return;
    const profile = qualificationProfile, reviewed = reviewedQualification;
    setError(null); setMessage(null);
    void run(async signal => {
      if (!await verifyAssessmentProfile(profile)) throw invalid();
      const raw = await send<unknown>("/api/v1/external-assessments/qualifications", { schemaVersion: "assessment-qualification-import-v1", envelope: reviewed.envelope }, signal);
      const imported = readImportedQualification(raw, { qualificationId: reviewed.qualificationId, profile, keyId: reviewed.keyId });
      if (!imported) throw invalid();
      return imported;
    }, { onSuccess: imported => { setCredential(imported.executorCredential); setEnvelope(""); setReviewedQualification(null); setQualificationOffset(0); setMessage(imported.executorCredential ? "Signed qualification retained. The executor credential is shown once; connection and every job claim recheck current execution authority." : "This qualification was already retained. Its existing credential cannot be retrieved; use a new signed qualification to enroll a replacement executor."); }, onError: setError, onSettled: refresh });
  };
  return <>
    <section className="section" aria-labelledby="assessment-profiles-title"><div className="section-heading"><h2 id="assessment-profiles-title">Approved assessment profiles</h2><button type="button" className="button button--quiet" disabled={pending || query.loading} onClick={refresh}>Refresh assessment profiles</button></div>
      <p>Approval pins the scanner image, binary, offline databases, executor code and isolation environment. It grants no execution authority by itself.</p>
      {admin && <details><summary>Approve an assessment executor profile</summary><p>Paste the public manifest produced by the operator's <code>prepare-profile</code> command. It contains measurements, without a credential or signing key.</p>
        <form onSubmit={event => { event.preventDefault(); setProfileFormError(null); setReviewed(null); try { const value = readAssessmentManifest(JSON.parse(draft)); if (!value) throw invalid(); setReviewed(value); } catch { setProfileFormError("Enter a valid pinned assessment executor manifest with all fixed limits and both database measurements."); } }}>
          <label className="field"><span id="assessment-manifest-label">Public assessment executor manifest</span><textarea aria-labelledby="assessment-manifest-label" className="control-input" rows={8} value={draft} maxLength={8192} disabled={pending || credential !== null} autoComplete="off" spellCheck={false} onChange={event => { setDraft(event.target.value); setReviewed(null); setProfileFormError(null); }} /></label><button className="button button--quiet" type="submit" disabled={pending || !draft.trim() || credential !== null}>Review assessment profile</button>
        </form>{profileFormError && <p role="alert">{profileFormError}</p>}{reviewed && <div className="card"><h3>Review before approval</h3><ManifestFacts manifest={reviewed} /><button className="button button--primary" type="button" disabled={pending || credential !== null} onClick={approve}>Approve reviewed assessment profile</button></div>}
      </details>}
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !profiles ? invalid() : null)} onRetry={query.reload} empty={profiles?.items.length === 0} emptyMessage="No approved assessment profiles on this page." />
      {profiles && <><ul className="stack">{profiles.items.map(profile => <ProfileCard key={`${profile.profileId}\u0000${profile.revokedAt ?? 'active'}`} profile={profile} admin={admin} onChanged={refresh} onSelect={() => { if (credential !== null || pending) return; setQualificationProfile(profile); setReviewedQualification(null); setFormError(null); }} />)}</ul><Pages label="assessment profiles" offset={offset} next={profiles.nextOffset} busy={pending || query.loading} navigate={setOffset} /></>}
    </section>
    <section className="section" aria-labelledby="assessment-qualifications-title"><div className="section-heading"><h2 id="assessment-qualifications-title">Executor qualifications</h2></div><p>A purpose-specific trusted issuer signs retained native isolation evidence. This page imports that proof; it cannot create a qualification or a signing key. Dispatch remains unavailable while any required authority or native evidence is missing. If the verification history reaches its bounded budget, revoke unavailable qualifications in the history below.</p>
      {admin && <><p>Selected profile: {qualificationProfile ? <ShortId value={qualificationProfile.profileId} /> : "Select a profile from the history above"}</p>
        <form onSubmit={event => { event.preventDefault(); setFormError(null); setReviewedQualification(null); try { if (!qualificationProfile || !connection) throw invalid(); const value = readQualificationEnvelope(JSON.parse(envelope), qualificationProfile, connection.organisation.id); if (!value) throw invalid(); setReviewedQualification(value); } catch { setFormError("The signed envelope must bind this organisation and selected profile, with native evidence references and all required isolation checks."); } }}>
          <label className="field"><span id="assessment-qualification-envelope-label">Signed native qualification envelope</span><textarea aria-labelledby="assessment-qualification-envelope-label" className="control-input" rows={8} value={envelope} maxLength={8192} disabled={pending || credential !== null} onChange={event => { setEnvelope(event.target.value); setReviewedQualification(null); setFormError(null); }} autoComplete="off" spellCheck={false} /></label><button type="submit" className="button button--quiet" disabled={pending || !qualificationProfile || !envelope.trim() || credential !== null}>Review qualification import</button>
        </form>{reviewedQualification && <div className="card"><h3>Review signed qualification</h3><p>Issuer key {reviewedQualification.keyId} · native execution {formatTimestamp(reviewedQualification.executedAt)} · expires {formatTimestamp(reviewedQualification.expiresAt)} · {reviewedQualification.evidenceCount} retained evidence references.</p><p>The server verifies the issuer purpose, signature, current profile and actual retained evidence bytes.</p><button className="button button--primary" type="button" disabled={pending || credential !== null} onClick={importQualification}>Import reviewed qualification</button></div>}
        {credential && <div className="card" role="status"><h3>Executor credential shown once</h3><p>Transfer it through <code>enroll --token-stdin</code> to the operator's assessment executor. Leaving this view or disconnecting clears the displayed credential.</p><label className="field"><span id="assessment-executor-credential-label">Assessment executor credential</span><textarea aria-labelledby="assessment-executor-credential-label" className="control-input" rows={3} value={credential} readOnly autoComplete="off" spellCheck={false} /></label><button className="button button--quiet" type="button" onClick={() => setCredential(null)}>Clear assessment executor credential</button></div>}
      </>}
      {formError && <p role="alert">{formError}</p>}<AsyncState loading={false} error={error} />{message && <p role="status">{message}</p>}
      <AsyncState loading={qualificationQuery.loading} error={qualificationQuery.error ?? (!qualificationQuery.loading && qualificationQuery.data !== null && !qualifications ? invalid() : null)} onRetry={qualificationQuery.reload} empty={qualifications?.items.length === 0} emptyMessage="No retained executor qualifications on this page." />
      {qualifications && <><ul className="stack">{qualifications.items.map(item => <QualificationCard key={`${item.qualificationId}\u0000${item.revokedAt ?? 'active'}`} qualification={item} admin={admin} onChanged={refresh} />)}</ul><Pages label="executor qualifications" offset={qualificationOffset} next={qualifications.nextOffset} busy={pending || qualificationQuery.loading} navigate={setQualificationOffset} /></>}
    </section>
  </>;
}
function ManifestFacts({ manifest }: { manifest: AssessmentManifest }) {
  return <dl className="key-values"><div><dt>Pinned image</dt><dd><code className="code">{manifest.imageReference}</code></dd></div><div><dt>Executor code</dt><dd><code className="code">{manifest.executorArtifactDigest}</code></dd></div><div><dt>Isolation environment</dt><dd>{manifest.isolationProfile}<div><code className="code">{manifest.isolationEnvironmentDigest}</code></div></dd></div><div><dt>Scanner</dt><dd>Trivy {manifest.scanner.version}<div><code className="code">{manifest.scanner.binarySha256}</code></div></dd></div><div><dt>Offline databases</dt><dd>Vulnerability DB next update {formatTimestamp(manifest.database.vulnerability.nextUpdate)} · Java DB next update {formatTimestamp(manifest.database.java.nextUpdate)}</dd></div><div><dt>Bounds</dt><dd>300 seconds · archive 64 MiB · source 256 MiB · 20,000 files · report 16 MiB · diagnostic output 64 KiB</dd></div></dl>;
}
function ProfileCard({ profile, admin, onChanged, onSelect }: { profile: AssessmentProfile; admin: boolean; onChanged: () => void; onSelect: () => void }) {
  const { send } = useConnection();
  const [review, setReview] = useState(false), [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const revoke = () => {
    if (!admin || !review || pending) return;
    void run(async signal => {
      const raw = await send<unknown>(`/api/v1/external-assessments/profiles/${profile.profileId}/revoke`, { schemaVersion: 'assessment-revoke-v1' }, signal);
      const value = readAssessmentProfile(raw);
      if (!value || value.profileId !== profile.profileId || value.manifestDigest !== profile.manifestDigest || value.revokedAt === null || !await verifyAssessmentProfile(value)) throw invalid();
      return value;
    }, { onSuccess: () => { setReview(false); onChanged(); }, onError: setError });
  };
  return <li className="card" aria-busy={pending}><h3>{profile.manifest.profileName} · <ShortId value={profile.profileId} /></h3><p><StateBadge state={profile.revokedAt ? 'revoked' : profile.executionStatus} /> · approved {formatTimestamp(profile.approvedAt)}{profile.revokedAt && ` · revoked ${formatTimestamp(profile.revokedAt)}`}</p><ManifestFacts manifest={profile.manifest} />
    {admin && profile.revokedAt === null && <><button type="button" className="button button--quiet" disabled={pending} onClick={onSelect}>Use profile for qualification import</button>{review ? <div><p>Revoke this profile for new execution? Accepted scan evidence remains retained.</p><button type="button" className="button button--primary" disabled={pending} onClick={revoke}>Confirm revoke assessment profile</button>{" "}<button type="button" className="button button--quiet" disabled={pending} onClick={() => setReview(false)}>Keep assessment profile</button></div> : <button type="button" className="button button--quiet" disabled={pending} onClick={() => setReview(true)}>Revoke assessment profile</button>}</>}
    <AsyncState loading={false} error={error} />
  </li>;
}
function QualificationCard({ qualification, admin, onChanged }: { qualification: AssessmentQualification; admin: boolean; onChanged: () => void }) {
  const { send } = useConnection();
  const [review, setReview] = useState(false), [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const revoke = () => {
    if (!admin || !review || pending) return;
    void run(signal => send<unknown>(`/api/v1/external-assessments/qualifications/${qualification.qualificationId}/revoke`, { schemaVersion: 'assessment-revoke-v1' }, signal), { onSuccess: raw => {
      const value = readAssessmentQualification(raw);
      if (!value || value.qualificationId !== qualification.qualificationId || value.profileId !== qualification.profileId || value.keyId !== qualification.keyId || value.revokedAt === null || value.active) throw invalid();
      setReview(false); onChanged();
    }, onError: setError });
  };
  return <li className="card" aria-busy={pending}><p>Qualification <ShortId value={qualification.qualificationId} /> · profile <ShortId value={qualification.profileId} /> · <StateBadge state={qualification.revokedAt ? 'revoked' : qualification.active ? 'active' : 'unavailable'} /></p><p>Issuer {qualification.keyId} · executed {formatTimestamp(qualification.executedAt)} · expires {formatTimestamp(qualification.expiresAt)}</p>
    {admin && qualification.revokedAt === null && (review ? <div><p>Revoke this executor credential and prevent further claims, renewals and uploads? Accepted evidence remains retained.</p><button type="button" className="button button--primary" disabled={pending} onClick={revoke}>Confirm revoke assessment qualification</button>{" "}<button type="button" className="button button--quiet" disabled={pending} onClick={() => setReview(false)}>Keep assessment qualification</button></div> : <button type="button" className="button button--quiet" onClick={() => setReview(true)}>Revoke assessment qualification</button>)}<AsyncState loading={false} error={error} />
  </li>;
}
function Pages({ label, offset, next, busy, navigate }: { label: string; offset: number; next: number | null; busy: boolean; navigate: (value: number) => void }) {
  return <div className="pagination" aria-label={`${label} pages`}>{offset > 0 && <button type="button" className="button button--quiet" disabled={busy} onClick={() => navigate(Math.max(0, offset - 25))}>Previous {label}</button>}{next !== null && <button type="button" className="button button--quiet" disabled={busy} onClick={() => navigate(next)}>Next {label}</button>}</div>;
}
