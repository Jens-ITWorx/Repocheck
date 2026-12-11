"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { artifactPassportsPage, artifactProvenancePage } from "../../lib/artifact-digest";
import { KIND_LABELS, findingExceptionPath } from "../../lib/finding-exceptions";
import { canEvaluate } from "../../lib/policy";
import {
  ARTIFACT_CATALOGUE_PAGE_SIZE, normaliseDigest, readExceptionExpiry, readReadiness, readVerifiedReleaseEvaluation, readReleaseCataloguePage, readReleaseSearch,
  readinessPath, recordBody, releaseCataloguePage, releaseEvaluationPage, releaseRecordsPath,
} from "../../lib/releases";
import { sbomArtifactDetailUrl } from "../../lib/sboms";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { ReleaseRules } from "./release-rules";
import { ReleasePolicyControls } from "./release-policy-controls";
import { ReleaseTrustDetails } from "./release-trust";

function invalid(): ApiError {
  return new ApiError("The release response could not be verified.", 502, "INVALID_RELEASE_RESPONSE");
}

export function ReleasesScreen() {
  const search = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <ReleasesWorkspace key={`${sessionVersion}\u0000${search}`} search={search} />;
}

function ReleasesWorkspace({ search }: { search: string }) {
  const router = useRouter();
  const { connection, send } = useConnection();
  const { digest, invalidDigest, offset } = readReleaseSearch(search);
  const [draft, setDraft] = useState(digest ?? "");
  const [formError, setFormError] = useState<string | null>(invalidDigest ? "The artifact digest in this link is invalid." : null);
  const readiness = useApiQuery<unknown>(digest ? readinessPath(digest) : null);
  const data = readiness.data === null || digest === null ? null : readReadiness(readiness.data, digest);
  const sbomHref = sbomArtifactDetailUrl(data?.sbomId, data?.artifactDigest);
  const provenanceHref = artifactProvenancePage(digest);
  const passportsHref = artifactPassportsPage(digest);
  const records = useApiQuery<unknown>(invalidDigest ? null : releaseRecordsPath(digest, offset));
  const recent = invalidDigest || records.data === null ? null : readReleaseCataloguePage(records.data, digest, offset);
  const nextOffset = recent?.nextOffset ?? null;
  const expiry = useApiQuery<unknown>("/api/v1/releases/exception-expiry");
  const expiring = expiry.data === null ? null : readExceptionExpiry(expiry.data);
  const { pending, run } = useApiOperation();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string; evaluationHref?: string } | null>(null);
  const allowed = canEvaluate(connection?.actor.role, connection?.actor.actor_type);
  const setOffset = (value: number) => router.push(releaseCataloguePage(digest, value));

  const record = () => {
    if (!digest || pending) return;
    setMessage(null);
    void run(async signal => {
      const response = await send<unknown>("/api/v1/releases/evaluations", recordBody(digest), signal);
      const id = typeof response === "object" && response !== null && "evaluationId" in response ? response.evaluationId : null;
      const saved = typeof id === "string" ? await readVerifiedReleaseEvaluation(response, id) : null;
      if (!saved || saved.artifactDigest !== digest) throw invalid();
      return saved;
    }, {
      onSuccess: saved => setMessage({ tone: "ok", text: "Recorded an immutable decision for this digest.", evaluationHref: releaseEvaluationPage(saved, { digest, offset }) }),
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: () => { readiness.reload(); records.reload(); },
    });
  };

  return <div className="workspace-page">
    <PageHeader eyebrow="Governance" title="Release readiness"
      description="Inspect one exact artifact digest, retain its decision and follow the evidence and exceptions behind it."
      actions={passportsHref ? <Link href={passportsHref} className="button button--quiet">Security Passports for this digest</Link> : undefined} />
    <ReleasePolicyControls onActivated={readiness.reload} />
    <section className="section" aria-labelledby="release-digest-title">
      <div className="section-heading"><h2 id="release-digest-title">Artifact</h2></div>
      <form className="filter-bar" onSubmit={event => {
        event.preventDefault();
        const value = normaliseDigest(draft);
        if (!value) { setFormError("Enter sha256: followed by 64 hex characters. Tags are not accepted."); return; }
        router.push(releaseCataloguePage(value, 0));
      }}>
        <div className="field"><label htmlFor="release-digest">Digest</label>
          <input id="release-digest" className="control-input" value={draft} onChange={event => setDraft(event.target.value)} placeholder="sha256:…" autoComplete="off" spellCheck={false} /></div>
        <button type="submit" className="button button--primary">Check readiness</button>
        {digest && <Link className="button button--quiet" href="/releases">All recorded decisions</Link>}
      </form>
      {formError && <p role="alert">{formError}</p>}
      {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text} {message.evaluationHref && <Link href={message.evaluationHref}>Open recorded decision</Link>}</p>}
    </section>

    {digest && <section className="section" aria-labelledby="readiness-title" aria-busy={readiness.loading || pending}>
      <div className="section-heading"><h2 id="readiness-title">Current readiness</h2><button className="button button--quiet" type="button" disabled={readiness.loading || pending} onClick={readiness.reload}>Refresh readiness</button></div>
      <AsyncState loading={readiness.loading} error={readiness.error ?? (!readiness.loading && readiness.data !== null && !data ? invalid() : null)} onRetry={readiness.reload} />
      {data && <>
        <p><StateBadge state={data.decision} /> <code className="code">{data.artifactDigest}</code></p>
        <p className="muted">Preview under <code className="code">{data.version}</code> at {formatTimestamp(data.evaluatedAt)}. Recording evaluates the latest evidence again and stores that result; a preview is not a release approval.</p>
        <dl className="key-values">
          <div><dt>Before exceptions</dt><dd><StateBadge state={data.preExceptionDecision} /></dd></div>
          <div><dt>Scan</dt><dd>{data.scanId ? <><Link href={`/scans/${data.scanId}`}><ShortId value={data.scanId} /></Link> · completed {formatTimestamp(data.scanCompletedAt)} · {data.findingCount} findings</> : "No completed scan of this digest"}</dd></div>
          <div><dt>SBOM</dt><dd>{sbomHref && data.sbomId ? <Link href={sbomHref}>Current SBOM <ShortId value={data.sbomId} /></Link> : "None registered for this digest"}</dd></div>
          <div><dt>Provenance</dt><dd>{data.provenance?.latest
            ? <><Link href={`/provenance/${data.provenance.latest.provenanceId}`}>Open newest statement</Link> · last verification {data.provenance.trust?.latestResult ?? "unverified"} · builder {data.provenance.latest.builderId ?? "not identified"}.</>
            : "No statement available"}
            {provenanceHref && <div><Link href={provenanceHref}>Browse statements for this digest</Link></div>}</dd></div>
          <div><dt>Newest recorded decision</dt><dd>{data.recorded ? <><Link href={releaseEvaluationPage(data.recorded, { digest, offset })}>{humanize(data.recorded.decision)} under {data.recorded.version}</Link> at {formatTimestamp(data.recorded.evaluatedAt)}{data.changedSinceRecorded ? " · evidence, policy or decision has changed since" : " · still matches current evidence"}</> : "Never recorded"}</dd></div>
        </dl>
        <ReleaseTrustDetails trust={data.trust} assessed={data.trustAssessed} />
        {data.expiringSoon.length > 0 && <div role="status"><p>These exceptions used in this preview expire within 7 days:</p><ul>{data.expiringSoon.map(item => <li key={item.exceptionId}><Link href={findingExceptionPath(item.findingId, item.exceptionId)}>Exception <ShortId value={item.exceptionId} /></Link> · {formatTimestamp(item.expiresAt)}</li>)}</ul></div>}
        <ReleaseRules rules={data.rules} />
        {allowed ? <button type="button" className="button button--primary" disabled={pending} onClick={record}>{pending ? "Recording…" : "Record latest decision"}</button>
          : <p className="muted">Security analysts and administrators can record a release decision.</p>}
      </>}
    </section>}

    <section className="section" aria-labelledby="release-records-title">
      <div className="section-heading"><h2 id="release-records-title">Recorded decisions</h2><span className="muted">{digest ? "For the selected digest" : "All artifacts"} · newest first</span></div>
      <AsyncState loading={records.loading} error={records.error ?? (!records.loading && records.data !== null && !recent ? invalid() : null)} onRetry={records.reload}
        empty={recent?.items.length === 0} emptyMessage="No release decisions on this page." />
      {recent && recent.items.length > 0 && <ul className="stack">
        {recent.items.map(item => <li key={item.evaluationId}>
          <StateBadge state={item.decision} /> <Link href={releaseEvaluationPage(item, { digest, offset })}><code className="code">{item.artifactDigest}</code></Link>
          <span className="muted"> · {item.version} · {formatTimestamp(item.evaluatedAt)}</span>
        </li>)}
      </ul>}
      {recent?.atLimit && <p role="status">More decisions are recorded beyond the available pages.</p>}
      {!invalidDigest && (offset > 0 || nextOffset !== null) && <div className="pagination" aria-label="Release decision pagination">
        {offset > ARTIFACT_CATALOGUE_PAGE_SIZE && <button className="button button--quiet" type="button" onClick={() => setOffset(offset - ARTIFACT_CATALOGUE_PAGE_SIZE)}>Previous decisions</button>}
        {nextOffset !== null && <button className="button button--quiet" type="button" disabled={records.loading} onClick={() => setOffset(nextOffset)}>Next decisions</button>}
        {offset > 0 && <button className="button button--quiet" type="button" onClick={() => setOffset(0)}>First decisions</button>}
      </div>}
    </section>

    <section className="section" aria-labelledby="exception-expiry-title">
      <div className="section-heading"><h2 id="exception-expiry-title">Exception expiry</h2><button type="button" className="button button--quiet" disabled={expiry.loading} onClick={expiry.reload}>Refresh exceptions</button></div>
      <p className="muted">Approved exceptions expiring within 7 days or expired in the last 30 days. Expiry takes effect immediately; the worker notice is not required.</p>
      <AsyncState loading={expiry.loading} error={expiry.error ?? (!expiry.loading && expiry.data !== null && !expiring ? invalid() : null)} onRetry={expiry.reload}
        empty={expiring?.items.length === 0} emptyMessage="No exceptions returned in this expiry window." />
      {expiring && <><p className="muted">Assessed {formatTimestamp(expiring.assessedAt)} · bounded to the earliest 100 exceptions.</p>
        {expiring.items.length > 0 && <ul className="stack">{expiring.items.map(item => <li key={item.exceptionId}>
          <StateBadge state={item.state} /> <Link href={findingExceptionPath(item.findingId, item.exceptionId)}>{KIND_LABELS[item.kind]} <ShortId value={item.exceptionId} /></Link> · {formatTimestamp(item.expiresAt)}
        </li>)}</ul>}</>}
    </section>
  </div>;
}
