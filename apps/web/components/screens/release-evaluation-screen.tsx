"use client";

import Link from "next/link";
import { artifactReleasePage, artifactRuntimePage } from "../../lib/artifact-digest";
import { useEffect, useState } from "react";
import { ApiError } from "../../lib/api";
import { canReadAudit } from "../../lib/audit";
import { findingExceptionPath } from "../../lib/finding-exceptions";
import { readReleaseReplay, readVerifiedReleaseEvaluation, type VerifiedReleaseEvaluation, type ReleaseReplay } from "../../lib/releases";
import { riskEvaluationPage } from "../../lib/risk-evaluation";
import { sbomArtifactDetailUrl } from "../../lib/sboms";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { ReleaseRules } from "./release-rules";
import { ReleaseTrustDetails } from "./release-trust";
import { IssuePassport } from "./issue-passport";

function invalid(expectedDigest?: string | null) {
  const message = expectedDigest
    ? "The recorded release decision could not be matched to the selected decision SHA-256."
    : "The recorded release decision could not be verified.";
  return new ApiError(message, 502, "INVALID_RELEASE_RESPONSE");
}

type Selection = { evaluationId: string; expectedDigest?: string | null; catalogueHref?: string | null };

export function ReleaseEvaluationScreen(selection: Selection) {
  const { request, sessionVersion, connection } = useConnection();
  // Dynamic route reuse must not retain another decision's replay result.
  const digestKey = selection.expectedDigest === null ? "invalid" : selection.expectedDigest ?? "";
  return <ReleaseEvaluationWorkspace key={`${sessionVersion}\u0000${selection.evaluationId}\u0000${digestKey}`} {...selection} request={request} auditAllowed={canReadAudit(connection?.actor.role, connection?.actor.actor_type)} />;
}

function ReleaseEvaluationWorkspace({ evaluationId, expectedDigest, catalogueHref, request, auditAllowed }: Selection & { request: ReturnType<typeof useConnection>["request"]; auditAllowed: boolean }) {
  const query = useApiQuery<unknown>(expectedDigest === null ? null : `/api/v1/releases/evaluations/${evaluationId}`);
  const [checked, setChecked] = useState<{ raw: unknown; value: VerifiedReleaseEvaluation | null } | null>(null);
  useEffect(() => {
    if (expectedDigest === null || query.data === null) return;
    const raw = query.data;
    let current = true;
    void readVerifiedReleaseEvaluation(raw, evaluationId, expectedDigest).then(value => {
      if (current) setChecked({ raw, value });
    });
    return () => { current = false; };
  }, [query.data, evaluationId, expectedDigest]);
  const verification = query.data !== null && checked?.raw === query.data ? checked : null;
  const data = !query.loading ? verification?.value ?? null : null;
  const verifying = query.data !== null && verification === null;
  const error = query.error ?? (!query.loading && verification && !data ? invalid(expectedDigest) : null);
  const [replay, setReplay] = useState<ReleaseReplay | null>(null);
  const [replayError, setReplayError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();

  const runReplay = () => {
    if (!data) return;
    setReplay(null);
    setReplayError(null);
    void run(signal => request<unknown>(`/api/v1/releases/evaluations/${evaluationId}/replay`, signal), {
      onSuccess: response => {
        const checked = readReleaseReplay(response, data);
        if (!checked) throw invalid();
        setReplay(checked);
      },
      onError: setReplayError,
    });
  };

  const runtimeHref = artifactRuntimePage(data?.artifactDigest);
  const sbomHref = sbomArtifactDetailUrl(data?.sbomId, data?.artifactDigest);
  return <div className="workspace-page">
    <PageHeader eyebrow="Recorded release decision" title={data ? `${humanize(data.decision)} · ${data.title}` : "Release decision"}
      description="An immutable decision for one artifact, evaluated from the retained policy and evidence at the recorded instant."
      actions={<><Link className="button button--quiet" href={artifactReleasePage(data?.artifactDigest) ?? "/releases"}>Current readiness</Link>
        {catalogueHref && <Link className="button button--quiet" href={catalogueHref}>Back to recorded decisions</Link>}
        {data && auditAllowed && <Link className="button button--quiet" href={`/audit?${new URLSearchParams({ targetId: data.evaluationId })}`}>Audit history</Link>}</>} />
    {expectedDigest === null
      ? <p role="alert">The release decision link must specify one valid decision SHA-256.</p>
      : <AsyncState loading={query.loading || verifying} error={error} onRetry={query.reload} />}
    {data && <>
      <section className="section" aria-labelledby="release-decision-title">
        <div className="section-heading"><h2 id="release-decision-title">Retained decision</h2><StateBadge state={data.decision} /></div>
        <p className="muted">New scans, policy changes and expired exceptions do not rewrite this record. Check current readiness before releasing now.</p>
        <dl className="key-values">
          <div><dt>Artifact digest</dt><dd><code className="code">{data.artifactDigest}</code>
            {runtimeHref && <div><Link href={runtimeHref}>Verify this artifact against a runtime observation</Link></div>}</dd></div>
          <div><dt>Before exceptions</dt><dd><StateBadge state={data.preExceptionDecision} /></dd></div>
          <div><dt>After exceptions</dt><dd><StateBadge state={data.decision} /></dd></div>
          <div><dt>Evaluated</dt><dd>{formatTimestamp(data.evaluatedAt)} by {humanize(data.actorType)} <ShortId value={data.actorId} /></dd></div>
          <div><dt>Policy</dt><dd>{data.version} · version <ShortId value={data.policyVersionId} /> · {data.activationSequence === 0 ? "default policy" : `activation ${data.activationSequence}`}</dd></div>
          <div><dt>Scan</dt><dd>{data.scanId ? <><Link href={`/scans/${data.scanId}`}><ShortId value={data.scanId} /></Link> · completed {formatTimestamp(data.scanCompletedAt)}</> : "No completed scan in this decision"}</dd></div>
          <div><dt>SBOM</dt><dd>{sbomHref && data.sbomId ? <Link href={sbomHref}><ShortId value={data.sbomId} /></Link> : "No SBOM in this decision"}</dd></div>
          <div><dt>Finding input</dt><dd>{data.findingCount} retained findings{data.findingsTruncated ? " · input truncated; not all findings were assessed" : ""}</dd></div>
        </dl>
      </section>
      <ReleaseFindingInputs decision={data} />
      <section className="section" aria-labelledby="release-decision-rules-title">
        <div className="section-heading"><h2 id="release-decision-rules-title">Rule outcomes at evaluation time</h2></div>
        <ReleaseRules rules={data.rules} />
        <ReleaseTrustDetails trust={data.trust} assessed={data.trustAssessed} />
      </section>
      <IssuePassport evaluationId={data.evaluationId} artifactDigest={data.artifactDigest} />
      <section className="section" aria-labelledby="release-replay-title" aria-busy={pending}>
        <div className="section-heading"><h2 id="release-replay-title">Reproducibility</h2></div>
        <p>Replay runs the recorded policy on its recorded input, without storing another decision. Exception validity and evidence age use {formatTimestamp(data.asOf)}.</p>
        <dl className="key-values">
          <div><dt>Policy digest</dt><dd><code className="code">{data.definitionDigest}</code></dd></div>
          <div><dt>Input digest</dt><dd><code className="code">{data.inputDigest}</code></dd></div>
          <div><dt>Evidence digest</dt><dd><code className="code">{data.evidenceDigest}</code></dd></div>
          <div><dt>Decision digest</dt><dd><code className="code">{data.evaluationDigest}</code></dd></div>
        </dl>
        <button className="button button--quiet" type="button" onClick={runReplay} disabled={pending}>{pending ? "Replaying…" : "Replay release decision"}</button>
        {replay?.storedEvaluationDigest === data.evaluationDigest && <div role={replay.reproducible ? "status" : "alert"}>
          <p>{replay.reproducible ? `Reproduced: ${humanize(replay.replayedDecision)} with an identical decision digest.` : `Not reproduced: replay gives ${humanize(replay.replayedDecision)}. Investigate this record before relying on it.`}</p>
          <p>Replayed digest: <code className="code">{replay.replayedEvaluationDigest}</code></p>
        </div>}
        <AsyncState loading={false} error={replayError} onRetry={runReplay} />
      </section>
    </>}
  </div>;
}

const INPUT_PAGE_SIZE = 25;
function ReleaseFindingInputs({ decision }: { decision: VerifiedReleaseEvaluation }) {
  const [offset, setOffset] = useState(0);
  if (decision.findings.length === 0) return null;
  const end = Math.min(offset + INPUT_PAGE_SIZE, decision.findings.length);
  const links = { prefetch: false, target: "_blank", rel: "noopener" } as const;
  return <section className="section" aria-labelledby="release-finding-input-title">
    <h2 id="release-finding-input-title">Findings used in this decision</h2>
    <p>These values were recorded at evaluation time. Detail links open in a new tab.</p>
    {decision.findingsTruncated && <p>Only the retained subset is available.</p>}
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Retained release Finding inputs">
      <table className="data-table">
        <thead><tr><th scope="col">Finding</th><th scope="col">Scanner severity</th><th scope="col">Recorded risk</th><th scope="col">Known exploitation</th><th scope="col">Recorded exception</th></tr></thead>
        <tbody>{decision.findings.slice(offset, end).map(item => {
          const riskHref = riskEvaluationPage(item.findingId, item.riskEvaluationId);
          return <tr key={item.findingId}>
            <th scope="row"><Link href={`/findings/${item.findingId}`} {...links}>Finding <ShortId value={item.findingId} /></Link><div>{humanize(item.type)}</div></th>
            <td><StateBadge state={item.severity} /></td>
            <td>{riskHref ? <Link href={riskHref} {...links}>{humanize(item.riskBand)} risk evaluation</Link> : "Risk unavailable"}</td>
            <td>{item.knownExploited === null ? "Unknown" : item.knownExploited ? "Known exploited" : "Not recorded as exploited"}</td>
            <td>{item.exception ? <><Link href={findingExceptionPath(item.findingId, item.exception.exceptionId)} {...links}>Exception <ShortId value={item.exception.exceptionId} /></Link><div>Expires {formatTimestamp(item.exception.expiresAt)}</div></> : "None recorded"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    <div className="pagination" aria-label="Retained release Finding pages">
      <button type="button" className="button button--quiet" disabled={offset === 0} onClick={() => setOffset(previous => Math.max(0, previous - INPUT_PAGE_SIZE))}>Previous Findings</button>
      <span role="status">{offset + 1}–{end} of {decision.findings.length}</span>
      <button type="button" className="button button--quiet" disabled={end === decision.findings.length} onClick={() => setOffset(end)}>Next Findings</button>
    </div>
  </section>;
}
