"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import { ESTATE_RULE_LABELS, ESTATE_RULES, matchesEstateActivation, readEstateDefinition, readEstatePolicies, readEstatePolicy, verifyEstateDefinition, type EstateDefinition } from "../../lib/estate";
import { activationBody, canActivate } from "../../lib/policy";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, StateBadge } from "../ui";

function invalid() { return new ApiError("The estate policy response could not be verified. Refresh before retrying.", 502, "INVALID_ESTATE_RESPONSE"); }
export function EstatePolicyControls({ onChanged }: { onChanged: () => void }) {
  const { connection, send } = useConnection();
  const query = useApiQuery<unknown>("/api/v1/policies?kind=estate");
  const policies = query.data === null ? null : readEstatePolicies(query.data);
  const allowed = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const [selected, setSelected] = useState("");
  const [draft, setDraft] = useState("");
  const [reviewed, setReviewed] = useState<EstateDefinition | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const chosen = policies?.versions.find(item => item.policyVersionId === selected);
  const activate = () => {
    if (!allowed || !policies || !chosen || pending || chosen.policyVersionId === policies.active.policyVersionId) return;
    const current = policies.active, version = chosen;
    setError(null); setMessage(null);
    void run(async signal => {
      if (!await verifyEstateDefinition(version)) throw invalid();
      const response = await send<unknown>("/api/v1/policies/activations", activationBody(version.policyVersionId, current.activationSequence), signal);
      if (!matchesEstateActivation(response, version, current)) throw invalid();
      return version;
    }, { onSuccess: value => { setMessage(`${value.version} is active for future estate decisions. Retained decisions keep their original policy.`); setSelected(""); onChanged(); }, onError: setError, onSettled: query.reload });
  };
  const register = () => {
    if (!allowed || !reviewed || pending) return;
    const definition = reviewed;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>("/api/v1/policies/versions", { schemaVersion: "policy-version-registration-v1", definition }, signal);
      const value = readEstatePolicy(raw);
      if (!value || JSON.stringify(value.definition) !== JSON.stringify(definition) || !await verifyEstateDefinition(value)) throw invalid();
      return value;
    }, { onSuccess: value => { setSelected(value.policyVersionId); setReviewed(null); setDraft(""); setMessage(`${value.version} was registered. Review and activate it separately to change future decisions.`); }, onError: setError, onSettled: query.reload });
  };
  return <section className="section" aria-labelledby="estate-policy-title" aria-busy={pending}>
    <div className="section-heading"><h2 id="estate-policy-title">Estate policy version</h2></div>
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !policies ? invalid() : null)} onRetry={query.reload} />
    {policies && <><p>Active: <strong>{policies.active.title}</strong> · <code className="code">{policies.active.version}</code> · scan freshness {policies.active.definition.rules.evidence.maxScanAgeHours} hours</p>
      {policies.truncated && <p>The recent version list is bounded to 100 records; the active and built-in policies remain available.</p>}
      {allowed && <><label className="field"><span id="estate-policy-version-label">Estate policy version to review</span><select aria-labelledby="estate-policy-version-label" disabled={pending || query.loading} value={selected} onChange={event => { setSelected(event.target.value); setError(null); setMessage(null); }}><option value="">Select a policy version</option>{policies.versions.map(item => <option key={item.policyVersionId} value={item.policyVersionId}>{item.title} ({item.version})</option>)}</select></label>
        {chosen && <><DefinitionRules definition={chosen.definition} /><p>Activation changes future estate decisions throughout this organisation. Existing recorded decisions retain their definition and evidence.</p><button type="button" className="button button--primary" disabled={pending || query.loading || chosen.policyVersionId === policies.active.policyVersionId} onClick={activate}>Activate selected estate policy</button></>}
      </>}
    </>}
    {allowed ? <details><summary>Register an estate policy version</summary><p>Use a new immutable version and review every rule. Registration does not activate it. Evidence, unknown-intelligence and expired-exception constraints are enforced by the server.</p>
      {policies && <button className="button button--quiet" type="button" disabled={pending} onClick={() => { setDraft(JSON.stringify({ ...policies.active.definition, version: "custom-estate-v1" }, null, 2)); setReviewed(null); setFormError(null); }}>Copy active estate policy as a starting point</button>}
      <form onSubmit={event => { event.preventDefault(); setFormError(null); setReviewed(null); try { const value = readEstateDefinition(JSON.parse(draft)); if (!value) throw invalid(); setReviewed(value); } catch { setFormError("Enter a valid vulnerability-only estate policy definition with all six rules."); } }}>
        <label className="field"><span id="estate-policy-definition-label">Estate policy definition JSON</span><textarea aria-labelledby="estate-policy-definition-label" className="control-input" rows={8} value={draft} maxLength={8192} disabled={pending} autoComplete="off" spellCheck={false} onChange={event => { setDraft(event.target.value); setReviewed(null); setFormError(null); }} /></label><button type="submit" className="button button--quiet" disabled={pending || !draft.trim()}>Review estate policy definition</button>
      </form>{formError && <p role="alert">{formError}</p>}{reviewed && <div className="card"><h3>Review {reviewed.title} ({reviewed.version})</h3><DefinitionRules definition={reviewed} /><button type="button" className="button button--primary" disabled={pending} onClick={register}>Register reviewed estate policy</button></div>}
    </details> : <p>Only human administrators register and activate policy versions.</p>}
    {message && <p role="status">{message}</p>}<AsyncState loading={false} error={error} />
  </section>;
}
function DefinitionRules({ definition }: { definition: EstateDefinition }) {
  return <ul className="stack" aria-label="Selected estate policy rules">{ESTATE_RULES.map(key => <li key={key}>{ESTATE_RULE_LABELS[key]} <StateBadge state={definition.rules[key].effect} /> · {key === "evidence" ? `scans older than ${definition.rules[key].maxScanAgeHours} hours are stale` : definition.rules[key].waivable ? "approved exceptions may waive this rule" : "not waivable"}</li>)}</ul>;
}
