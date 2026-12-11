"use client";

import { useId, useState } from "react";

import { ApiError } from "../../lib/api";
import {
  EXCEPTION_KINDS, KIND_LABELS, VEX_JUSTIFICATIONS, VEX_LABELS, confirmsExceptionDecision, confirmsExceptionRequest, decisionBody,
  draftProblem, exceptionRecordsForDisplay, exceptionRequestBody, localDay, readFindingExceptions, revokeBody,
  type ExceptionDraft, type ExceptionKind, type FindingExceptionRecord, type VexJustification,
} from "../../lib/finding-exceptions";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState } from "../ui";
import { useFindingAccess } from "../finding-access-provider";
import { FindingExceptionRecordCard, exceptionPersonName } from "./finding-exception-record";

function invalidResponse(): ApiError {
  return new ApiError("The exception response could not be verified.", 502, "INVALID_EXCEPTION_RESPONSE");
}

const EMPTY_DRAFT: ExceptionDraft = {
  kind: "accepted_risk", justification: "", vexJustification: "", compensatingControls: "", expiresOn: "", reviewOn: "",
};

export function FindingExceptionsPanel({ findingId }: { findingId: string }) {
  const { connection, send } = useConnection();
  const access = useFindingAccess();
  const [before, setBefore] = useState<string | null>(null);
  const newest = before === null;
  const query = useApiQuery<unknown>(
    `/api/v1/findings/${findingId}/exceptions${before ? `?${new URLSearchParams({ before })}` : ""}`,
  );
  const data = query.data === null ? null : readFindingExceptions(query.data, findingId);
  const items = data ? exceptionRecordsForDisplay(data, newest) : [];
  const older = data?.truncated ? data.items.at(-1)?.exceptionId ?? null : null;
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalidResponse() : null);
  const [draft, setDraft] = useState<ExceptionDraft>(EMPTY_DRAFT);
  const [note, setNote] = useState("");
  const { pending, run } = useApiOperation();
  const [result, setResult] = useState<{ tone: "ok" | "error"; message: string } | null>(null);
  const ids = { kind: useId(), why: useId(), vex: useId(), controls: useId(), expires: useId(), review: useId(), note: useId() };

  const actorId = connection?.actor.actor_id ?? null;
  const canRequest = access.permissions.canRequestException;
  const canDecide = access.permissions.canDecideException;
  const manage = canRequest || canDecide;
  const hasPending = data?.items.some((item) => item.effectiveStatus === "requested") ?? false;

  const submit = (
    path: string, body: Record<string, unknown>, confirmed: (response: unknown) => boolean,
    done: string, after?: () => void,
  ) => {
    if (pending || query.loading || !data) return;
    setResult(null);
    void run(signal => send(path, body, signal), {
      onSuccess: response => {
        if (!confirmed(response)) throw invalidResponse();
        after?.();
        setNote("");
        setResult({ tone: "ok", message: done });
      },
      onError: error => setResult({ tone: "error", message: error.message }),
      onSettled: () => { query.reload(); access.reload(); },
    });
  };

  const today = localDay();
  const problem = draftProblem(draft, today);
  const setField = <K extends keyof ExceptionDraft>(key: K, value: ExceptionDraft[K]) => setDraft((current) => ({ ...current, [key]: value }));
  const requestException = () => {
    if (problem || !actorId || !canRequest || !newest || hasPending) return;
    const body = exceptionRequestBody(draft);
    submit(`/api/v1/findings/${findingId}/exceptions`, body,
      response => confirmsExceptionRequest(response, findingId, actorId, body),
      "Exception requested. Another authorized reviewer must decide it.", () => setDraft(EMPTY_DRAFT));
  };

  const actions = (item: FindingExceptionRecord) => {
    if (!newest || !manage || !actorId) return null;
    const path = `/api/v1/exceptions/${item.exceptionId}`;
    const decide = (approve: boolean) => submit(`${path}/decision`, decisionBody(item.version, approve, note),
      response => confirmsExceptionDecision(response, item, actorId, approve ? "active" : "rejected"),
      approve ? "Exception approved." : "Exception rejected.");
    const revoke = (message: string) => submit(`${path}/revoke`, revokeBody(item.version, note),
      response => confirmsExceptionDecision(response, item, actorId, "revoked"), message);
    if (item.effectiveStatus === "requested") {
      const own = item.requestedBy.userId === actorId;
      return <div className="stack">
        {own
          ? <span className="muted">You requested this, so another authorized reviewer must decide it.</span>
          : canDecide ? <>
              <button type="button" className="button" disabled={pending}
                onClick={() => decide(true)}>Approve</button>
              <button type="button" className="button button--quiet" disabled={pending}
                onClick={() => decide(false)}>Reject</button>
            </> : null}
        {(canDecide || own && canRequest) && <button type="button" className="button button--quiet" disabled={pending}
          onClick={() => revoke("Request withdrawn.")}>Withdraw request</button>}
      </div>;
    }
    if (canDecide && item.effectiveStatus === "active") {
      return <button type="button" className="button button--quiet" disabled={pending || !note.trim()}
        title={note.trim() ? undefined : "Write a note explaining why"}
        onClick={() => revoke("Exception revoked.")}>Revoke early (needs a note)</button>;
    }
    return null;
  };

  return <section className="section" aria-labelledby="finding-exceptions-title" aria-busy={query.loading || pending}>
    <div className="section-heading"><h2 id="finding-exceptions-title">Exceptions</h2>
      {data && <span className="state-badge" data-state-tone={data.effective ? "stale" : "verified"}>{data.effective ? KIND_LABELS[data.effective.kind] : "No exception"}</span>}</div>
    <p className="muted">An exception is an explicit, expiring decision about this Finding. It never changes the Finding, its evidence or its risk score, and it stops counting the moment it expires.</p>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload}
      empty={!newest && items.length === 0 && data !== null} emptyMessage="No older exceptions on this page." />
    {data && <>
      {data.effective
        ? <p><strong>{KIND_LABELS[data.effective.kind]}</strong> until {formatTimestamp(data.effective.expiresAt)}, owned by {exceptionPersonName(data.effective.owner, actorId)}.</p>
        : <p>No exception is in effect.</p>}

      {newest && manage && <div className="field"><label htmlFor={ids.note}>Note for decisions (optional; required to revoke early)</label>
        <input id={ids.note} className="control-input" maxLength={500} value={note} onChange={(event) => setNote(event.target.value)} disabled={pending} /></div>}

      {items.length > 0 && <ol className="stack" aria-label="Exception records">
        {items.map((item) => <li key={item.exceptionId}>
          <FindingExceptionRecordCard item={item} actorId={actorId} actions={actions(item)} />
        </li>)}
      </ol>}
      {newest && canRequest && !hasPending && <details className="panel">
        <summary>{data.effective ? "Request a renewal" : "Request an exception"}</summary>
        <form className="stack" onSubmit={(event) => {
          event.preventDefault();
          requestException();
        }}>
          <div className="field"><label htmlFor={ids.kind}>Decision</label>
            <select id={ids.kind} className="control-input" value={draft.kind} onChange={(event) => setField("kind", event.target.value as ExceptionKind)}>
              {EXCEPTION_KINDS.map((kind) => <option key={kind} value={kind}>{KIND_LABELS[kind]}</option>)}
            </select></div>
          <div className="field"><label htmlFor={ids.why}>Justification</label>
            <textarea id={ids.why} className="control-input" maxLength={2000} rows={3} value={draft.justification} onChange={(event) => setField("justification", event.target.value)} /></div>
          {draft.kind === "not_affected" && <div className="field"><label htmlFor={ids.vex}>Not affected because</label>
            <select id={ids.vex} className="control-input" value={draft.vexJustification} onChange={(event) => setField("vexJustification", event.target.value as VexJustification | "")}>
              <option value="">Choose a reason</option>
              {VEX_JUSTIFICATIONS.map((value) => <option key={value} value={value}>{VEX_LABELS[value]}</option>)}
            </select></div>}
          <div className="field"><label htmlFor={ids.controls}>Compensating controls{draft.kind === "accepted_risk" ? "" : " (optional)"}</label>
            <textarea id={ids.controls} className="control-input" maxLength={2000} rows={2} value={draft.compensatingControls} onChange={(event) => setField("compensatingControls", event.target.value)} /></div>
          <div className="field"><label htmlFor={ids.expires}>Expires at the end of (your local date, at most 365 days)</label>
            <input id={ids.expires} className="control-input" type="date" min={today} value={draft.expiresOn} onChange={(event) => setField("expiresOn", event.target.value)} /></div>
          <div className="field"><label htmlFor={ids.review}>Review on (optional)</label>
            <input id={ids.review} className="control-input" type="date" min={today} value={draft.reviewOn} onChange={(event) => setField("reviewOn", event.target.value)} /></div>
          {problem && <p className="muted">{problem}</p>}
          <button type="submit" className="button" disabled={pending || problem !== null}>Request exception</button>
        </form>
      </details>}
    </>}
    {newest && result && <p role={result.tone === "error" ? "alert" : "status"}>{result.message}</p>}
    {(before !== null || older !== null) && <nav className="pagination" aria-label="Exception history">
      {!newest && <button type="button" className="button button--quiet" onClick={() => setBefore(null)}>Newest exceptions</button>}
      {older !== null && <button type="button" className="button button--quiet" disabled={query.loading || pending} onClick={() => setBefore(older)}>Older exceptions</button>}
    </nav>}
  </section>;
}
