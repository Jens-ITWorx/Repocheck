"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { LAB_BODY_BYTES, labOffset, matchesLabRegistration, readLabChallenge, readLabChallenges, reviewLabRegistration, verifyLabChallenge, type LabRegistrationReview } from "../../lib/agent-lab";
import { canActivate } from "../../lib/policy";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId } from "../ui";

function invalid() { return new ApiError("The challenge metadata could not be verified. Refresh before continuing.", 502, "INVALID_LAB_RESPONSE"); }
export function LabChallengesScreen() {
  const search = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <LabCatalogue key={`${sessionVersion}\u0000${search}`} search={search} />;
}
function LabCatalogue({ search }: { search: string }) {
  const router = useRouter();
  const { connection, send } = useConnection();
  const admin = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const offset = labOffset(search);
  const query = useApiQuery<unknown>(offset === null ? null : `/api/v1/lab/challenges?limit=25&offset=${offset}`);
  const catalogue = query.data === null || offset === null ? null : readLabChallenges(query.data, offset);
  const [draft, setDraft] = useState("");
  const [review, setReview] = useState<LabRegistrationReview | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const changeDraft = (value: string) => { setDraft(value); setReview(null); setFormError(null); setError(null); };
  const loadFile = (file: File) => {
    if (pending || !admin) return;
    setReview(null); setFormError(null); setError(null);
    if (file.size > LAB_BODY_BYTES) { setFormError("Choose a UTF-8 registration JSON file no larger than 2 MiB."); return; }
    void run(async () => {
      const raw = new Uint8Array(await file.arrayBuffer());
      if (raw.length > LAB_BODY_BYTES) throw invalid();
      return new TextDecoder("utf-8", { fatal: true }).decode(raw);
    }, { onSuccess: changeDraft, onError: () => setFormError("The file could not be read as bounded UTF-8 registration JSON.") });
  };
  const inspect = () => {
    if (!admin || pending || !draft.trim()) return;
    setReview(null); setFormError(null); setError(null);
    void run(async () => {
      const checked = await reviewLabRegistration(draft);
      if (!checked) throw invalid();
      return checked;
    }, { onSuccess: setReview, onError: () => setFormError("The curated registration must use the supported challenge definition, fixed suites and limits, with safe UTF-8 source paths, at most 128 files, 64 KiB per file and a canonical source bundle of at most 1 MiB. Unknown fields and duplicate JSON keys are rejected.") });
  };
  const register = () => {
    if (!admin || pending || !review || !connection) return;
    const selected = review, organisationId = connection.organisation.id;
    setError(null); setFormError(null);
    void run(async signal => {
      const raw = await send<unknown>("/api/v1/lab/challenges", selected.payload, signal);
      const challenge = readLabChallenge(raw, organisationId);
      if (!challenge || !matchesLabRegistration(challenge, selected) || !await verifyLabChallenge(challenge)) throw invalid();
      return challenge;
    }, { onSuccess: challenge => { setDraft(""); setReview(null); router.push(`/lab/challenges/${challenge.challengeVersionId}`); }, onError: setError, onSettled: query.reload });
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Agent Lab · challenge inventory" title="Lab challenges" description="Curated immutable source manifests and separate functional and security case contracts." actions={<><Link className="button button--primary" href="/lab/runs">Provided-candidate runs</Link><button className="button button--quiet" type="button" disabled={pending || query.loading} onClick={query.reload}>Refresh challenge catalogue</button></>} />
    <p>Executor readiness: unqualified (LAB_EXECUTOR_UNQUALIFIED). Registration retains a challenge; it does not run code, contact a model provider or produce a score. Functional and security case counts describe the evaluation contract.</p>
    {admin && <section className="section" aria-labelledby="lab-registration-title"><div className="section-heading"><h2 id="lab-registration-title">Register a curated challenge version</h2></div>
      <p>Import the curated registration JSON, review its metadata, then register the same reviewed payload. Source contents stay in this local form until registration; the server returns metadata only. This form does not store source in browser storage.</p>
      <label className="field"><span id="lab-registration-file-label">Curated registration JSON file (maximum 2 MiB)</span><input aria-labelledby="lab-registration-file-label" type="file" accept="application/json,.json" disabled={pending} onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; if (file) loadFile(file); }} /></label>
      <form onSubmit={event => { event.preventDefault(); inspect(); }}>
        <label className="field"><span id="lab-registration-json-label">Curated registration JSON</span><textarea aria-labelledby="lab-registration-json-label" className="control-input" rows={8} maxLength={LAB_BODY_BYTES} value={draft} disabled={pending} onChange={event => changeDraft(event.target.value)} autoComplete="off" spellCheck={false} /></label>
        <button type="submit" className="button button--quiet" disabled={pending || !draft.trim()}>Review challenge metadata</button>{" "}<button type="button" className="button button--quiet" disabled={pending || !draft} onClick={() => changeDraft("")}>Clear local source</button>
      </form>
      {formError && <p role="alert">{formError}</p>}
      {review && <div className="card"><h3>Review {review.payload.definition.title} · version {review.payload.definition.version}</h3>
        <dl className="key-values"><div><dt>Challenge key</dt><dd>{review.payload.definition.challengeKey}</dd></div><div><dt>Source</dt><dd>{review.sourceFiles.length} files · {review.sourceBytes} UTF-8 content bytes · {review.sourceEvidenceBytes} canonical bundle bytes</dd></div><div><dt>Starting tree digest</dt><dd><code className="code">{review.startingTreeDigest}</code></dd></div><div><dt>Case contracts</dt><dd>{review.payload.definition.functionalSuite.caseIds.length} functional cases · {review.payload.definition.securitySuite.caseIds.length} security cases · no cases executed</dd></div><div><dt>Allowed candidate output</dt><dd>app.py only</dd></div></dl>
        <details><summary>Public task and fixed bounds</summary><p className="code" style={{ whiteSpace: "pre-wrap" }}>{review.payload.definition.task}</p><dl>{Object.entries(review.payload.definition.limits).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl></details>
        <div className="table-wrap"><table className="data-table"><caption>Reviewed source file metadata; source contents are not displayed here.</caption><thead><tr><th scope="col">Path</th><th scope="col">UTF-8 bytes</th><th scope="col">SHA-256</th></tr></thead><tbody>{review.sourceFiles.map(file => <tr key={file.path}><th scope="row"><code>{file.path}</code></th><td>{file.bytes}</td><td><code className="code">{file.sha256}</code></td></tr>)}</tbody></table></div>
        <p>Registration is immutable. The API validates the source, suite contracts and evidence independently. This action grants no execution authority.</p><button className="button button--primary" type="button" disabled={pending} onClick={register}>{pending ? "Working…" : "Register reviewed challenge version"}</button>
      </div>}
      <AsyncState loading={false} error={error} />
    </section>}
    {!admin && <p>Only human administrators register or withdraw challenge versions.</p>}
    <section className="section" aria-labelledby="lab-catalogue-title"><div className="section-heading"><h2 id="lab-catalogue-title">Challenge catalogue</h2></div>
      {offset === null ? <p role="alert">This catalogue URL has an invalid offset. <Link href="/lab/challenges">Open recent challenges</Link>.</p> : <>
        <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !catalogue ? invalid() : null)} onRetry={query.reload} empty={catalogue?.items.length === 0} emptyMessage="No challenge versions registered on this page." />
        {catalogue && <><div className="table-wrap"><table className="data-table"><caption>Immutable challenge versions. Withdrawn versions remain readable; every executor is unqualified.</caption><thead><tr><th scope="col">Challenge version</th><th scope="col">Source metadata</th><th scope="col">Case counts</th><th scope="col">Registration / withdrawal</th><th scope="col">Readiness</th></tr></thead><tbody>{catalogue.items.map(item => <tr key={item.challengeVersionId}><th scope="row"><Link href={`/lab/challenges/${item.challengeVersionId}`}>{item.title}</Link><div>{item.challengeKey} · v{item.version} · <ShortId value={item.challengeVersionId} /></div></th><td>{item.sourceFileCount} files · {item.sourceBytes} bytes<div><code className="code">{item.startingTreeDigest}</code></div><div>Manifest <code className="code">{item.manifestDigest}</code></div></td><td>{item.functionalCaseCount} functional · {item.securityCaseCount} security<br />Not executed</td><td>Registered {formatTimestamp(item.registeredAt)}<br />{item.withdrawnAt ? `Withdrawn ${formatTimestamp(item.withdrawnAt)}` : "Retained · not withdrawn"}</td><td>Unqualified<br />LAB_EXECUTOR_UNQUALIFIED</td></tr>)}</tbody></table></div>
          <div className="pagination" aria-label="Lab challenge catalogue pages">{offset > 0 && <button className="button button--quiet" type="button" disabled={pending || query.loading} onClick={() => router.push(`/lab/challenges?offset=${Math.max(0, offset - 25)}`)}>Previous challenges</button>}{catalogue.nextOffset !== null && <button className="button button--quiet" type="button" disabled={pending || query.loading} onClick={() => router.push(`/lab/challenges?offset=${catalogue.nextOffset}`)}>Next challenges</button>}</div>
        </>}
      </>}
    </section>
  </div>;
}
