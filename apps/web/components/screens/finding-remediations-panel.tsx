"use client";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { useId, useState } from "react";

import { ApiError } from "../../lib/api";
import { canReadAudit } from "../../lib/audit";
import {
  REASON_LABELS, STATUS_LABELS, cancelBody, createBody, fixBody, normaliseRevision,
  pullRequestProblem, readFindingRemediations, readRemediationChangeConfirmation, readRemediationSelection, remediationAttemptPage, verifyBody,
  type Remediation, type RemediationChange,
} from "../../lib/finding-remediations";
import { scanComparisonPage } from "../../lib/scan-comparison";
import { appendQuery, formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, ShortId } from "../ui";
import { useFindingAccess } from "../finding-access-provider";
import { RemediationRegression } from "./remediation-regression";

function invalidResponse(): ApiError {
  return new ApiError("The remediation response could not be verified.", 502, "INVALID_REMEDIATION_RESPONSE");
}

export function FindingRemediationsPanel({ findingId }: { findingId: string }) {
  const { connection, send } = useConnection();
  const access = useFindingAccess();
  const [before, setBefore] = useState<string | null>(null);
  const pathname = usePathname();
  const search = useSearchParams();
  const selection = readRemediationSelection(search);
  const selected = selection.id !== null || selection.invalid;
  const newest = !selected && before === null;
  const queryParams = new URLSearchParams();
  if (selection.id) queryParams.set("remediationId", selection.id);
  else if (before) queryParams.set("before", before);
  const historyParams = new URLSearchParams(search.toString());
  historyParams.delete("remediationId");
  const query = useApiQuery<unknown>(
    selection.invalid ? null : appendQuery(`/api/v1/findings/${findingId}/remediations`, queryParams),
  );
  const data = query.data === null ? null : readFindingRemediations(query.data, findingId, selection.id);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalidResponse() : null);
  const [strategy, setStrategy] = useState("");
  const [revision, setRevision] = useState("");
  const [pullRequest, setPullRequest] = useState("");
  const [note, setNote] = useState("");
  const { pending, run } = useApiOperation();
  const [result, setResult] = useState<{ tone: "ok" | "error"; message: string } | null>(null);
  const ids = { strategy: useId(), revision: useId(), pull: useId(), note: useId() };

  const actorId = connection?.actor.actor_id ?? null;
  const auditAllowed = canReadAudit(connection?.actor.role, connection?.actor.actor_type);
  const permissions = access.permissions;
  const manage = permissions.canCreateRemediation || permissions.canRecordFix || permissions.canVerifyRemediation || permissions.canCancelRemediation;
  const canCancel = (item: Remediation) => permissions.canCancelRemediation && (connection?.actor.role !== 'developer' || item.createdBy.userId === actorId);
  const open = data?.items.find((item) => item.status === "planned" || item.status === "verification_pending") ?? null;
  const older = !selected && data?.truncated ? data.items.at(-1)?.remediationId ?? null : null;
  const commit = normaliseRevision(revision);
  const linkProblem = pullRequestProblem(pullRequest);

  const submit = (
    path: string, body: Record<string, unknown>, change: RemediationChange,
    done: (item: Remediation) => string, after?: () => void,
  ) => {
    if (pending || query.loading || !data || !actorId) return;
    setResult(null);
    void run(signal => send<unknown>(path, body, signal), {
      onSuccess: response => {
        const item = readRemediationChangeConfirmation(response, findingId, actorId, change);
        if (!item) throw invalidResponse();
        after?.();
        setResult({ tone: "ok", message: done(item) });
      },
      onError: error => setResult({ tone: "error", message: error.message }),
      onSettled: () => { query.reload(); access.reload(); },
    });
  };

  const outcome = (item: Remediation | null) => {
    const last = item?.verifications.at(-1);
    if (!item || !last) return "Saved.";
    if (last.result === "verified") return "Verified: the rescan at the fix commit no longer finds this.";
    if (last.result === "failed") return "Not fixed: the rescan at the fix commit still finds this.";
    return `Not decided yet. ${REASON_LABELS[last.reason] ?? last.reason}`;
  };

  return <section className="section" aria-labelledby="finding-remediation-title" aria-busy={query.loading || pending}>
    <div className="section-heading"><h2 id="finding-remediation-title">{selected ? "Retained remediation attempt" : "Remediation"}</h2>
      {selected
        ? <Link href={`${appendQuery(pathname, historyParams)}#finding-remediation-title`} onClick={() => setBefore(null)}>All remediation attempts</Link>
        : <Link className="button button--quiet" href={`/nexus/remediation?finding=${findingId}`}>Explore Remediation Flow</Link>}
    </div>
    {selection.invalid && <p role="alert">The link must identify exactly one valid remediation attempt.</p>}
    <p className="muted">A fix counts only when Repocheck sees it: a newer, complete scan with the same profile at the exact fix commit. A pull request or a description never marks anything fixed.</p>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload}
      empty={!selected && before !== null && data?.items.length === 0} emptyMessage="No older attempts on this page." />
    {data && !data.supported && <p>Only repository Findings can be remediated here. Image and artifact fixes create a new artifact and are verified with component matching in a later release.</p>}
    {data && <>
      {data.items.length > 0 && <ol className="stack" aria-label="Remediation attempts">
        {data.items.map((item) => {
          const attemptHref = selected ? null : remediationAttemptPage(findingId, item.remediationId, search.toString());
          return <li key={item.remediationId} className="panel">
          <div className="section-heading"><h3>Attempt from {formatTimestamp(item.createdAt)}</h3>
            <span className="state-badge" data-remediation-status={item.status}>{STATUS_LABELS[item.status]}</span>
            {attemptHref && <Link href={attemptHref} prefetch={false}>Open attempt</Link>}
            {selected && auditAllowed && <Link href={`/audit?${new URLSearchParams({ targetId: item.remediationId })}`} prefetch={false}>Audit events for this attempt</Link>}
          </div>
          <RemediationRegression findingId={findingId} item={item} />
          <p>{item.strategy}</p>
          <dl className="key-values">
            <div><dt>Planned by</dt><dd>{item.createdBy.userId === actorId ? "you" : item.createdBy.displayName ?? "a member"}</dd></div>
            <div><dt>Fixed versions reported</dt><dd>{item.fixVersions.length ? item.fixVersions.join(", ") : "None reported by the scanner"}</dd></div>
            <div><dt>Fix commit</dt><dd>{item.fixRevision ? <code className="code">{item.fixRevision.slice(0, 12)}</code> : "Not submitted yet"}</dd></div>
            {item.baselineScanId && <div><dt>Baseline scan</dt><dd><Link href={`/scans/${item.baselineScanId}`}><ShortId value={item.baselineScanId} /></Link></dd></div>}
            {item.pullRequestUrl && <div><dt>Pull request (context only)</dt><dd><a href={item.pullRequestUrl} rel="noreferrer noopener" target="_blank">{item.pullRequestUrl}</a></dd></div>}
          </dl>
          {item.verifications.length > 0 && <div className="table-wrap"><table className="data-table"><caption className="muted">Verification decisions, oldest first</caption>
            <thead><tr><th scope="col">When</th><th scope="col">Result</th><th scope="col">Why</th><th scope="col">Checked commit and scan</th></tr></thead>
            <tbody>{item.verifications.map((verification) => {
              const checkedScanId = verification.scanId ?? verification.incompleteScanId;
              const comparison = scanComparisonPage(item.baselineScanId, checkedScanId);
              return <tr key={verification.sequence}>
                <td>{formatTimestamp(verification.createdAt)}</td>
                <td>{verification.result}</td>
                <td>{REASON_LABELS[verification.reason] ?? verification.reason}</td>
                <td><code className="code">{verification.fixRevision}</code><div className="inline-links">
                  {checkedScanId ? <Link href={`/scans/${checkedScanId}`} prefetch={false}>
                    {verification.incompleteScanId ? "Scan with incomplete coverage " : "Scan "}<ShortId value={checkedScanId} />
                  </Link> : "No scan recorded"}
                  {comparison && <Link href={comparison} prefetch={false}>Compare with baseline</Link>}
                </div></td>
              </tr>;
            })}</tbody></table></div>}
          {newest && manage && item === open && <div className="stack">
            {permissions.canRecordFix && <form className="stack" onSubmit={(event) => {
              event.preventDefault();
              if (commit && !linkProblem) submit(`/api/v1/remediations/${item.remediationId}/fix`, fixBody(item.version, commit, pullRequest),
                { action: "fix_submitted", previous: item, revision: commit, pullRequestUrl: pullRequest },
                () => "Fix commit recorded. Verify once a scan has run at that commit.", () => { setRevision(""); setPullRequest(""); });
            }}>
              <div className="field"><label htmlFor={ids.revision}>Fix commit (full SHA){item.fixRevision ? ", replaces the current one" : ""}</label>
                <input id={ids.revision} className="control-input" spellCheck={false} value={revision} disabled={pending} onChange={(event) => setRevision(event.target.value)} /></div>
              <div className="field"><label htmlFor={ids.pull}>Pull request link (optional, context only)</label>
                <input id={ids.pull} className="control-input" type="url" value={pullRequest} disabled={pending} onChange={(event) => setPullRequest(event.target.value)} /></div>
              {revision && !commit && <p className="muted">Paste the full 40- or 64-character commit SHA.</p>}
              {linkProblem && <p className="muted">{linkProblem}</p>}
              <button type="submit" className="button button--quiet" disabled={pending || !commit || linkProblem !== null}>Record fix commit</button>
            </form>}
            {permissions.canVerifyRemediation && item.status === "verification_pending" && <button type="button" className="button" disabled={pending}
              onClick={() => submit(`/api/v1/remediations/${item.remediationId}/verify`, verifyBody(item.version),
                { action: "verification_recorded", previous: item }, outcome)}>Check scan evidence</button>}
            {canCancel(item) && <><div className="field"><label htmlFor={ids.note}>Reason to cancel (optional)</label>
              <input id={ids.note} className="control-input" maxLength={500} value={note} disabled={pending} onChange={(event) => setNote(event.target.value)} /></div>
            <button type="button" className="button button--quiet" disabled={pending}
              onClick={() => submit(`/api/v1/remediations/${item.remediationId}/cancel`, cancelBody(item.version, note),
                { action: "cancelled", previous: item }, () => "Attempt cancelled.")}>Cancel attempt</button></>}
          </div>}
          </li>;
        })}
      </ol>}
      {newest && data.supported && data.findingState !== "active" && !open && <p className="muted">This Finding is not active, so there is nothing to remediate now. A regression reopens it.</p>}
      {newest && permissions.canCreateRemediation && data.supported && data.findingState === "active" && !open && <form className="stack panel" onSubmit={(event) => {
        event.preventDefault();
        if (strategy.trim()) submit(`/api/v1/findings/${findingId}/remediations`, createBody(strategy),
          { action: "created", strategy }, () => "Attempt planned. Record the fix commit when it exists.", () => setStrategy(""));
      }}>
        <div className="field"><label htmlFor={ids.strategy}>Plan a remediation attempt</label>
          <textarea id={ids.strategy} className="control-input" rows={2} maxLength={2000} value={strategy} disabled={pending} onChange={(event) => setStrategy(event.target.value)} /></div>
        <button type="submit" className="button" disabled={pending || !strategy.trim()}>Plan attempt</button>
      </form>}
    </>}
    {!selected && (before !== null || older !== null) && <nav className="pagination" aria-label="Remediation attempts">
      {before !== null && <button type="button" className="button button--quiet" onClick={() => setBefore(null)}>Newest attempts</button>}
      {older !== null && <button type="button" className="button button--quiet" disabled={pending || query.loading} onClick={() => setBefore(older)}>Older attempts</button>}
    </nav>}
    {newest && data && !manage && <p className="muted">Write actions require current permissions for this Finding. Verification also requires qualifying scan evidence.</p>}
    {newest && result && <p role={result.tone === "error" ? "alert" : "status"}>{result.message}</p>}
  </section>;
}
