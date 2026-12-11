"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import { activationBody, canActivate } from "../../lib/policy";
import { readReleasePolicies, matchesReleaseActivation, RELEASE_RULE_LABELS } from "../../lib/releases";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, StateBadge } from "../ui";

export function ReleasePolicyControls({ onActivated }: { onActivated: () => void }) {
  const { connection, send } = useConnection();
  const query = useApiQuery<unknown>("/api/v1/policies?kind=release");
  const data = query.data === null ? null : readReleasePolicies(query.data);
  const [selected, setSelected] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const version = data?.versions.find(item => item.policyVersionId === selected);
  const allowed = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const activate = () => {
    if (!data || !version || pending || !allowed || version.policyVersionId === data.active.policyVersionId) return;
    const chosen = version;
    setMessage(null); setError(null);
    void run(signal => send<unknown>("/api/v1/policies/activations", activationBody(chosen.policyVersionId, data.active.activationSequence), signal), {
      onSuccess: response => {
        if (!matchesReleaseActivation(response, chosen, data.active)) throw new ApiError("The activation response did not match the selected release policy. Refresh to check the current policy before retrying.", 502, "INVALID_RELEASE_RESPONSE");
        setMessage(`${chosen.version} is active for new release decisions. Retained decisions keep their original policy and trust evidence.`); setSelected(""); onActivated();
      },
      onError: setError,
      onSettled: query.reload,
    });
  };
  return <section className="section" aria-labelledby="release-policy-title" aria-busy={pending}>
    <div className="section-heading"><h2 id="release-policy-title">Release policy</h2></div>
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? new ApiError("The release policies could not be verified.", 502, "INVALID_RELEASE_RESPONSE") : null)} onRetry={query.reload} />
    {data && <>
      <p>Active: <strong>{data.active.title}</strong> · <code className="code">{data.active.version}</code></p>
      {data.truncated && <p className="muted">The version history is limited to 100 entries. Built-in versions and the active policy remain available below.</p>}
      {allowed ? <>
        <label className="field"><span id="release-policy-version-label">Release policy version</span><select aria-labelledby="release-policy-version-label" value={selected} disabled={pending || query.loading} onChange={event => { setSelected(event.target.value); setMessage(null); setError(null); }}>
          <option value="">Select a version to review</option>
          {data.versions.map(item => <option key={item.policyVersionId} value={item.policyVersionId}>{item.title} ({item.version})</option>)}
        </select></label>
        {version && <><ul className="stack" aria-label="Selected release policy effects">{version.effects.map(rule => <li key={rule.key}>{RELEASE_RULE_LABELS[rule.key]} <StateBadge state={rule.effect} /></li>)}</ul>
          <p className="muted">Activation affects the whole organisation's future release decisions. Existing records remain unchanged.</p>
          <button type="button" className="button button--primary" disabled={pending || query.loading || version.policyVersionId === data.active.policyVersionId} onClick={activate}>{pending ? "Activating…" : "Activate selected release policy"}</button></>}
      </> : <p className="muted">Only human administrators can activate a release policy.</p>}
    </>}
    {message && <p role="status">{message}</p>}
    <AsyncState loading={false} error={error} onRetry={activate} />
  </section>;
}
