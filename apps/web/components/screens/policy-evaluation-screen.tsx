"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { ApiError } from "../../lib/api";
import { findingExceptionPath } from "../../lib/finding-exceptions";
import {
  DECISION_TEXT, REASON_LABELS, RULE_LABELS, readVerifiedEvaluation, readReplay, type Evaluation, type Replay, type RuleResult,
} from "../../lib/policy";
import { riskEvaluationPage } from "../../lib/risk-evaluation";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The policy decision could not be verified.", 502, "INVALID_POLICY_RESPONSE");
}

const FINDING_PAGE_SIZE = 25;

function IntroducedFindings({ decision }: { decision: Evaluation }) {
  const [offset, setOffset] = useState(0);
  const count = decision.introduced.length;
  if (count === 0 && !decision.introducedTruncated) return null;
  const end = Math.min(offset + FINDING_PAGE_SIZE, count);
  const links = { prefetch: false, target: "_blank", rel: "noopener" } as const;
  return <section className="section" aria-labelledby="policy-finding-input-title">
    <h2 id="policy-finding-input-title">Findings used in this decision</h2>
    <p>Values were recorded at evaluation time. Detail links open in a new tab.</p>
    {decision.introducedTruncated && <p>The decision records only a subset of the introduced findings.</p>}
    {count > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Recorded policy Finding inputs">
      <table className="data-table">
        <thead><tr><th scope="col">Finding</th><th scope="col">Classification</th><th scope="col">Scanner severity</th><th scope="col">Recorded risk</th><th scope="col">Known exploitation</th><th scope="col">Recorded exception</th></tr></thead>
        <tbody>{decision.introduced.slice(offset, end).map(item => {
          const riskHref = riskEvaluationPage(item.findingId, item.riskEvaluationId);
          const risk = item.riskBand === null ? "Unknown" : humanize(item.riskBand);
          return <tr key={item.findingId}>
            <th scope="row"><Link href={`/findings/${item.findingId}`} {...links}>Finding <ShortId value={item.findingId} /></Link><div>{humanize(item.type)}</div></th>
            <td>{humanize(item.classification)}</td>
            <td><StateBadge state={item.severity} /></td>
            <td>{riskHref ? <Link href={riskHref} {...links}>{risk} · Risk evaluation</Link> : risk}</td>
            <td>{item.knownExploited === null ? "Unknown" : item.knownExploited ? "Known exploited" : "Not recorded as exploited"}</td>
            <td>{item.exceptionId ? <Link href={findingExceptionPath(item.findingId, item.exceptionId)} {...links}>Exception <ShortId value={item.exceptionId} /></Link> : "None recorded"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>}
    {count > FINDING_PAGE_SIZE && <div className="pagination" aria-label="Recorded policy Finding pages">
      <button type="button" className="button button--quiet" disabled={offset === 0} onClick={() => setOffset(offset - FINDING_PAGE_SIZE)}>Previous Findings</button>
      <span role="status">{offset + 1}–{end} of {count}</span>
      <button type="button" className="button button--quiet" disabled={end === count} onClick={() => setOffset(end)}>Next Findings</button>
    </div>}
  </section>;
}

function RuleRow({ rule, riskEvaluations }: { rule: RuleResult; riskEvaluations: ReadonlyMap<string, string | null> }) {
  return <tr>
    <th scope="row">{RULE_LABELS[rule.key]}
      <p className="muted">{rule.effect === "off" ? "Off in this version" : `${DECISION_TEXT[rule.effect]}s${rule.key === "evidence" ? "" : rule.waivable ? "; an exception can waive it" : "; exceptions cannot waive it"}`}</p>
    </th>
    <td><StateBadge state={rule.preExceptionOutcome} /></td>
    <td><StateBadge state={rule.outcome} /></td>
    <td>
      {rule.violationCount === 0 ? <span className="muted">None</span> : <ul className="stack">
        {rule.violations.map((item, index) => {
          const riskEvaluationId = item.findingId ? riskEvaluations.get(item.findingId) : null;
          return <li key={`${item.findingId ?? "scan"}-${item.reason}-${index}`}>
            {item.findingId && <><Link href={`/findings/${item.findingId}`}>Finding <ShortId value={item.findingId} /></Link>{" · "}</>}
            {REASON_LABELS[item.reason] ?? humanize(item.reason)}
            {riskEvaluationId && <Link href={`/findings/${item.findingId}?riskEvaluationId=${riskEvaluationId}`}> · Recorded risk evaluation</Link>}
            {item.waivedByExceptionId && item.findingId && <> · <Link href={findingExceptionPath(item.findingId, item.waivedByExceptionId)}>Waiving exception <ShortId value={item.waivedByExceptionId} /></Link></>}
          </li>;
        })}
      </ul>}
      {rule.violationsTruncated && <p className="muted">Showing {rule.violations.length} of {rule.violationCount}.</p>}
      {rule.waivedCount > 0 && <p className="muted">{rule.waivedCount} waived by a valid exception.</p>}
    </td>
  </tr>;
}

export function PolicyEvaluationScreen({ evaluationId, expectedDigest }: { evaluationId: string; expectedDigest?: string | null }) {
  const { request } = useConnection();
  const query = useApiQuery<unknown>(expectedDigest === null ? null : `/api/v1/policy-evaluations/${evaluationId}`);
  const [checked, setChecked] = useState<{ raw: unknown; evaluationId: string; expectedDigest: string | undefined; value: Evaluation | null } | null>(null);
  useEffect(() => {
    if (expectedDigest === null || query.data === null) return;
    const raw = query.data;
    let current = true;
    void readVerifiedEvaluation(raw, evaluationId, expectedDigest).then(value => {
      if (current) setChecked({ raw, evaluationId, expectedDigest, value });
    });
    return () => { current = false; };
  }, [query.data, evaluationId, expectedDigest]);
  const verification = query.data !== null && checked !== null && checked.raw === query.data
    && checked.evaluationId === evaluationId && checked.expectedDigest === expectedDigest ? checked : null;
  const data = !query.loading ? verification?.value ?? null : null;
  const verifying = query.data !== null && verification === null;
  const error = query.error ?? (verification?.value === null ? invalid() : null);
  const [replayState, setReplay] = useState<{ digest: string; value: Replay } | null>(null);
  const replay = data && replayState?.digest === data.evaluationDigest ? replayState.value : null;
  const [replayError, setReplayError] = useState<string | null>(null);
  const { pending: replaying, run } = useApiOperation();

  const runReplay = () => {
    if (!data || replaying) return;
    setReplay(null);
    setReplayError(null);
    void run(signal => request<unknown>(`/api/v1/policy-evaluations/${evaluationId}/replay`, signal), {
      onSuccess: response => {
        const checked = readReplay(response, evaluationId);
        if (!checked || checked.decision !== data.decision || typeof response !== "object" || response === null || !("storedEvaluationDigest" in response) || response.storedEvaluationDigest !== data.evaluationDigest) throw invalid();
        setReplay({ digest: data.evaluationDigest, value: checked });
      },
      onError: error => setReplayError(error.message),
    });
  };

  const waived = data !== null && data.preExceptionDecision !== data.decision;
  const riskEvaluations = new Map(data?.introduced.map(item => [item.findingId, item.riskEvaluationId]));
  return <div className="workspace-page">
    <PageHeader eyebrow="Policy decision" title={data ? `${DECISION_TEXT[data.decision]} · ${data.policy.title}` : "Policy decision"}
      description="Why the policy reached this decision: which rule, on which evidence, and which exception applied."
      actions={<Link className="button button--quiet" href="/policies">Policies</Link>} />
    {expectedDigest === null
      ? <p role="alert">The decision link must specify one valid evaluation SHA-256.</p>
      : <AsyncState loading={query.loading || verifying} error={error} onRetry={query.reload} />}
    {data && <>
      <section className="section" aria-labelledby="decision-title">
        <div className="section-heading"><h2 id="decision-title">Decision</h2><StateBadge state={data.decision} /></div>
        <dl className="key-values">
          <div><dt>Before exceptions</dt><dd><StateBadge state={data.preExceptionDecision} /></dd></div>
          <div><dt>After exceptions</dt><dd><StateBadge state={data.decision} />{waived && <span className="muted"> Exceptions changed the outcome; the waived rules stay listed below.</span>}</dd></div>
          <div><dt>Policy version</dt><dd><code className="code">{data.policy.version}</code> ({data.policy.origin === "builtin" ? "built in" : "registered"}){data.activationSequence === 0 ? " · default, never activated" : ` · activation ${data.activationSequence}`}</dd></div>
          <div><dt>Evaluated</dt><dd>{formatTimestamp(data.evaluatedAt)} by a {data.actorType}</dd></div>
          <div><dt>Scans</dt><dd className="inline-links">
            <Link href={`/scans/${data.baselineScanId}`}>Baseline <ShortId value={data.baselineScanId} /></Link>
            <Link href={`/scans/${data.targetScanId}`}>Target <ShortId value={data.targetScanId} /></Link>
            <Link href={`/scans/compare?${new URLSearchParams({ baselineScanId: data.baselineScanId, targetScanId: data.targetScanId }).toString()}`}>Open comparison</Link>
          </dd></div>
          <div><dt>Comparison</dt><dd>{data.comparisonStatus === null ? "Not available: a scan did not complete" : data.comparisonStatus === "authoritative" ? "Authoritative" : "Observed only — newness is not proven"}</dd></div>
          <div><dt>Introduced findings</dt><dd>{data.introduced.length}{data.introducedTruncated ? " (input truncated)" : ""} new or regressed; baseline debt is not judged</dd></div>
        </dl>
      </section>

      <IntroducedFindings key={`${data.evaluationId}:${data.evaluationDigest}`} decision={data} />

      <section className="section" aria-labelledby="rules-title">
        <div className="section-heading"><h2 id="rules-title">Rules</h2><span className="muted">Raw outcome, then after valid exceptions</span></div>
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Policy rules">
          <table className="data-table">
            <caption>Rule outcomes for this decision</caption>
            <thead><tr><th scope="col">Rule</th><th scope="col">Before exceptions</th><th scope="col">Outcome</th><th scope="col">Why</th></tr></thead>
            <tbody>{data.rules.map((rule) => <RuleRow key={rule.key} rule={rule} riskEvaluations={riskEvaluations} />)}</tbody>
          </table>
        </div>
      </section>

      <section className="section" aria-labelledby="reproduce-title">
        <div className="section-heading"><h2 id="reproduce-title">Reproducibility</h2></div>
        <p className="muted">The decision is bound to the exact policy definition and recorded input. Replaying re-runs that version on that input without changing anything.</p>
        <dl className="key-values">
          <div><dt>Policy digest</dt><dd><code className="code">{data.policy.definitionDigest}</code></dd></div>
          <div><dt>Input digest</dt><dd><code className="code">{data.inputDigest}</code></dd></div>
          <div><dt>Decision digest</dt><dd><code className="code">{data.evaluationDigest}</code></dd></div>
          <div><dt>Recorded at</dt><dd>{formatTimestamp(data.asOf)}; exception expiry and evidence age are judged at this instant</dd></div>
        </dl>
        <button type="button" className="button button--quiet" onClick={runReplay} disabled={replaying}>{replaying ? "Replaying…" : "Replay decision"}</button>
        {replay && <p role="status">{replay.reproducible ? `Reproduced: the same version and input give ${DECISION_TEXT[replay.replayedDecision]} with an identical digest.` : `Not reproduced: replay gives ${DECISION_TEXT[replay.replayedDecision]}. Report this decision.`}</p>}
        {replayError && <p role="alert">{replayError}</p>}
      </section>
    </>}
  </div>;
}
