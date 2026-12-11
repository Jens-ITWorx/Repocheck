"use client";

import Link from "next/link";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { canRevokeAgents, canViewAgents, readAgentAccess, type AgentIdentity } from "../../lib/agents";
import { PROJECT_SUMMARY_SCOPE } from "../../lib/settings";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The agent access response could not be verified.", 502, "INVALID_AGENT_RESPONSE");
}

export function AgentsScreen() {
  const { connection, send } = useConnection();
  const allowed = canViewAgents(connection?.actor.role, connection?.actor.actor_type);
  const query = useApiQuery<unknown>(allowed ? "/api/v1/agents" : null);
  const data = query.data === null ? null : readAgentAccess(query.data);
  const admin = canRevokeAgents(connection?.actor.role, connection?.actor.actor_type);
  const { pending, run } = useApiOperation();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  const revoke = (identity: AgentIdentity) => {
    if (pending) return;
    setMessage(null);
    void run(signal => send<unknown>(`/api/v1/agents/identities/${identity.identityId}/revoke`, {}, signal), {
      onSuccess: () => setMessage({ tone: "ok", text: `${identity.name} is revoked; its tokens no longer work.` }),
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: query.reload,
    });
  };

  return <div className="workspace-page">
    <PageHeader eyebrow="Integrations" title="Agents"
      description="Security context and bounded remediation tools for coding agents over MCP. Each agent uses its own identity, scopes and expiring task capabilities." />
    {!allowed && <p role="status">Security analysts and administrators can see agent access.</p>}
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null)} onRetry={query.reload} />
    {data && <>
      <section className="section" aria-labelledby="agent-endpoint-title">
        <div className="section-heading"><h2 id="agent-endpoint-title">Endpoint</h2><StateBadge state={data.enabled ? "enabled" : "disabled"} /></div>
        <p><code className="code">POST {data.endpoint}</code> · MCP over streamable HTTP · bearer token of an agent identity with <code className="code">agent:read</code></p>
        <p className="muted">Read tools need <code className="code">agent:read</code>; task tools (context, start, link, lessons, feedback) also need <code className="code">agent:remediate</code> and only work on tasks a person prepared. Scanner and repository text always reaches agents marked as untrusted data.</p>
        <p><Link className="button button--quiet" href="/settings?section=access">Create an agent identity</Link></p>
      </section>
      <section className="section" aria-labelledby="agent-tools-title">
        <div className="section-heading"><h2 id="agent-tools-title">Tools</h2><span className="muted">{data.tools.filter((tool) => tool.enabled).length} of {data.tools.length} enabled</span></div>
        <ul className="card-grid">
          {data.tools.map((tool) => <li key={tool.name} className={`tool-card${tool.enabled ? "" : " tool-card--off"}`}>
            <span className="rule-card__head"><code className="code">{tool.name}</code>{!tool.enabled && <StateBadge state="off" />}</span>
            <span className="muted">{tool.description}</span>
          </li>)}
        </ul>
      </section>
      <section className="section" aria-labelledby="agent-identities-title">
        <div className="section-heading"><h2 id="agent-identities-title">Agent identities</h2></div>
        {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text}</p>}
        <AsyncState loading={false} error={null} empty={data.identities.length === 0}
          emptyMessage="No agent identity yet. An administrator creates one per integration with kind agent and scope agent:read." />
        {data.identities.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Agent identities">
          <table className="data-table">
            <caption>Service identities of kind agent</caption>
            <thead><tr><th scope="col">Name</th><th scope="col">Access</th><th scope="col">Last used</th><th scope="col">Action</th></tr></thead>
            <tbody>{data.identities.map((identity) => <tr key={identity.identityId}>
              <th scope="row">{identity.name}</th>
              <td>{identity.revokedAt ? <>Revoked {formatTimestamp(identity.revokedAt)}</> : identity.canUseTools ? "Can read tools" : identity.scopes.includes(PROJECT_SUMMARY_SCOPE) ? "Bound project summary" : "Missing MCP read scope"}</td>
              <td>{identity.lastUsedAt ? formatTimestamp(identity.lastUsedAt) : "Never"}</td>
              <td>{admin && !identity.revokedAt
                ? <button type="button" className="button button--quiet" disabled={pending} onClick={() => void revoke(identity)}>Revoke</button>
                : <span className="muted">—</span>}</td>
            </tr>)}</tbody>
          </table>
        </div>}
      </section>
    </>}
  </div>;
}
