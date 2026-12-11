"use client";

import Link from "next/link";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import {
  DECISION_TEXT, RULE_LABELS, activationBody, canActivate, evaluationsPath, policyEvaluationPage, readActivations, readEvaluationList, readPolicies,
  type PolicyVersion,
} from "../../lib/policy";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The policy response could not be verified.", 502, "INVALID_POLICY_RESPONSE");
}

function Rules({ version }: { version: PolicyVersion }) {
  return <ul className="card-grid" aria-label={`Rules of ${version.version}`}>
    {version.rules.map((rule) => <li key={rule.key} className={`rule-card rule-card--${rule.effect}`}>
      <span className="rule-card__head"><strong>{RULE_LABELS[rule.key]}</strong><StateBadge state={rule.effect} /></span>
      <span className="muted">{rule.key === "evidence" ? `Scans older than ${version.maxEvidenceAgeHours} h count as stale`
        : rule.effect === "off" ? "Not evaluated" : rule.waivable ? "An exception can waive it" : "Not waivable"}</span>
    </li>)}
  </ul>;
}

export function PoliciesScreen() {
  const { connection, send } = useConnection();
  const policies = useApiQuery<unknown>("/api/v1/policies");
  const activations = useApiQuery<unknown>("/api/v1/policies/activations");
  const [offset, setOffset] = useState(0);
  const evaluations = useApiQuery<unknown>(evaluationsPath(null, offset));
  const data = policies.data === null ? null : readPolicies(policies.data);
  const history = activations.data === null ? null : readActivations(activations.data);
  const recent = evaluations.data === null ? null : readEvaluationList(evaluations.data);
  const { pending, run } = useApiOperation();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const admin = canActivate(connection?.actor.role, connection?.actor.actor_type);

  const activate = (version: PolicyVersion) => {
    if (!data || pending) return;
    setMessage(null);
    void run(signal => send<unknown>("/api/v1/policies/activations", activationBody(version.policyVersionId, data.active.activationSequence), signal), {
      onSuccess: () => setMessage({ tone: "ok", text: `${version.version} is now active for new decisions. Earlier decisions keep their version.` }),
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: () => { policies.reload(); activations.reload(); },
    });
  };

  return <div className="workspace-page">
    <PageHeader eyebrow="Governance" title="Policies"
      description="Versioned pull request policies. A decision always records the exact version it used; activating another version only affects later decisions." />
    <AsyncState loading={policies.loading} error={policies.error ?? (!policies.loading && policies.data !== null && !data ? invalid() : null)} onRetry={policies.reload} />
    {data && <section className="section" aria-labelledby="active-policy-title">
      <div className="section-heading"><h2 id="active-policy-title">Active: {data.active.title}</h2>
        <span className="muted"><code className="code">{data.active.version}</code> · {data.active.activationSequence === 0 ? "default, never activated" : `activated ${formatTimestamp(data.active.activatedAt ?? "")}`}</span></div>
      <Rules version={data.active} />
    </section>}

    {data && <section className="section" aria-labelledby="versions-title">
      <div className="section-heading"><h2 id="versions-title">Versions</h2>
        <span className="muted">{admin ? "Rolling back means activating an earlier version" : "Only administrators activate versions"}</span></div>
      {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text}</p>}
      <ul className="stack">
        {data.versions.map((version) => <li key={version.policyVersionId}>
          <details>
            <summary><strong>{version.title}</strong> <code className="code">{version.version}</code> · {version.origin === "builtin" ? "built in" : "registered"}
              {version.policyVersionId === data.active.policyVersionId && <> · <StateBadge state="active" /></>}</summary>
            <Rules version={version} />
            <p className="muted">Digest <code className="code">{version.definitionDigest}</code></p>
          </details>
          {admin && version.policyVersionId !== data.active.policyVersionId && <button type="button" className="button button--quiet" disabled={pending} onClick={() => void activate(version)}>Activate {version.version}</button>}
        </li>)}
      </ul>
    </section>}

    <section className="section" aria-labelledby="activation-history-title">
      <div className="section-heading"><h2 id="activation-history-title">Activation history</h2></div>
      <AsyncState loading={activations.loading} error={activations.error ?? (!activations.loading && activations.data !== null && !history ? invalid() : null)} onRetry={activations.reload}
        empty={history?.length === 0} emptyMessage="No activation yet: the built-in default applies." />
      {history && history.length > 0 && <ol className="stack" aria-label="Activations, newest first">
        {history.map((item) => <li key={item.activationId}>#{item.sequence} · <code className="code">{item.version}</code>
          {item.previousVersion && <span className="muted"> replaced {item.previousVersion}</span>} · {formatTimestamp(item.activatedAt)} by <ShortId value={item.actorId} /></li>)}
      </ol>}
    </section>

    <section className="section" aria-labelledby="recent-decisions-title">
      <div className="section-heading"><h2 id="recent-decisions-title">Recent decisions</h2><span className="muted">Start one from a scan comparison</span></div>
      <AsyncState loading={evaluations.loading} error={evaluations.error ?? (!evaluations.loading && evaluations.data !== null && !recent ? invalid() : null)} onRetry={evaluations.reload}
        empty={recent?.items.length === 0} emptyMessage="No policy decisions yet." />
      {recent && recent.items.length > 0 && <ul className="stack">
        {recent.items.map((item) => <li key={item.evaluationId}>
          <Link href={policyEvaluationPage(item)}>{DECISION_TEXT[item.decision]}</Link>
          {item.preExceptionDecision !== item.decision && <span className="muted"> ({DECISION_TEXT[item.preExceptionDecision]} before exceptions)</span>}
          <span className="muted"> · {item.policy.version} · target <ShortId value={item.targetScanId} /> · {formatTimestamp(item.evaluatedAt)}</span>
        </li>)}
      </ul>}
      <div className="stack">
        {offset > 0 && <button type="button" className="button button--quiet" onClick={() => setOffset(0)}>Newest</button>}
        {recent?.nextOffset != null && <button type="button" className="button button--quiet" onClick={() => setOffset(recent.nextOffset ?? 0)}>Older decisions</button>}
      </div>
    </section>
  </div>;
}
