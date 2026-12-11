"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";

import { ApiError } from "../../lib/api";
import { evidenceUuid } from "../../lib/artifact-evidence";
import { readBindings, readIntegrationStatus } from "../../lib/gitea-checks";
import { DECISION_TEXT, RULE_KEYS, RULE_LABELS, activationBody, readPolicies, type Effect } from "../../lib/policy";
import {
  CRITICALITIES,
  DEFAULT_BAND_DAYS,
  IDENTITY_KINDS,
  MAX_EVIDENCE_AGE_HOURS,
  PROJECT_SUMMARY_SCOPE,
  SECTION_TEXT,
  SLA_BANDS,
  bindingBody,
  bindingProblems,
  createIdentityBody,
  disableBindingBody,
  draftFrom,
  draftProblems,
  parseLifetime,
  policyRegistrationBody,
  readAccess,
  readServiceIdentityAccess,
  readServiceIdentitySelection,
  readServiceTokenHistory,
  readServiceTokenIssuance,
  readIssuedToken,
  accessOverviewPath,
  isServiceIdentityRevocation,
  type ExpectedTokenIssue,
  readPlatform,
  readRegisteredVersion,
  readSection,
  revokeBody,
  rotateBody,
  serviceIdentityAccessPath,
  serviceIdentityHref,
  serviceTokenHistoryPath,
  serviceTokenIssuancePath,
  slaBody,
  slaProblems,
  type Criticality,
  type IdentityKind,
  type IssuedToken,
  type PolicyDraft,
  type SettingsSection,
  type ServiceTokenHistoryItem,
  type SlaBand,
} from "../../lib/settings";
import { looksLikePublicKey, parseBuilderIds, readTrustRoots, revokeRootBody, trustRootBody } from "../../lib/provenance";
import { readProjectSlaPolicy, readSlaProjectPage, SLA_PROJECT_PAGE_SIZE } from "../../lib/sla";
import { applyPreference, readPreference, type ThemePreference } from "../../lib/theme";
import type { Page, ProjectDTO, RepositoryDTO } from "../../lib/types";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { IntelligenceSettings } from "./intelligence-settings";
import { HumanAccessSettings } from "./human-access-settings";
import { NotificationSettings } from "./notification-settings";
import { AsyncState, PageHeader, Pagination, ShortId, StateBadge } from "../ui";

type Notice = { tone: "ok" | "error"; text: string } | null;

function invalid(what: string): ApiError {
  return new ApiError(`The ${what} response could not be verified.`, 502, "INVALID_SETTINGS_RESPONSE");
}

function NoticeLine({ notice }: { notice: Notice }) {
  if (!notice) return null;
  return <p className={`settings-notice settings-notice--${notice.tone}`} role={notice.tone === "error" ? "alert" : "status"}>{notice.text}</p>;
}

function Card({ title, description, children, actions }: { title: string; description?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="settings-card panel">
      <div className="settings-card__heading">
        <div>
          <h2>{title}</h2>
          {description ? <p className="muted">{description}</p> : null}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

function AdminOnly() {
  return <p className="settings-notice" role="note">Only administrators can change these settings. You can still read what applies to your organisation elsewhere in the workspace.</p>;
}

// --- Platform ---------------------------------------------------------------

function PlatformSection() {
  const query = useApiQuery<unknown>("/api/v1/admin/platform");
  const data = query.data === null ? null : readPlatform(query.data);
  const areas = useMemo(() => {
    const grouped = new Map<string, typeof data extends null ? never : NonNullable<typeof data>["switches"]>();
    for (const item of data?.switches ?? []) grouped.set(item.area, [...(grouped.get(item.area) ?? []), item]);
    return [...grouped.entries()];
  }, [data]);
  return (
    <>
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid("platform") : null)} onRetry={query.reload} />
      {data ? (
        <>
          <div className="settings-facts">
            <div><span>Environment</span><strong>{humanize(data.environment)}</strong></div>
            <div><span>Sign-in</span><strong>{data.authentication === "oidc" ? "Single sign-on (OIDC)" : "API tokens"}</strong></div>
            <div><span>Enabled capabilities</span><strong>{data.switches.filter((item) => item.enabled).length} of {data.switches.length}</strong></div>
            <div><span>SBOM formats</span><strong>{data.sbomAdapters.length}</strong></div>
          </div>
          <details className="settings-disclosure">
            <summary>Platform capabilities</summary>
            <p className="muted">The operator configures these capabilities through environment variables. Changes take effect after redeployment.</p>
            {areas.map(([area, switches]) => (
            <section className="settings-capabilities" key={area}>
              <h3>{area}</h3>
              <ul className="switch-list">
                {switches.map((item) => (
                  <li key={item.key} className="switch-row">
                    <span className={`switch-indicator${item.enabled ? " switch-indicator--on" : ""}`} aria-hidden="true" />
                    <span className="switch-row__text">
                      <strong>{item.description}</strong>
                      <code>{item.environmentVariable}</code>
                    </span>
                    <StateBadge state={item.enabled ? "enabled" : "disabled"} />
                  </li>
                ))}
              </ul>
            </section>
            ))}
            {data.disabledAgentTools.length > 0 ? <p className="muted">Disabled agent tools: {data.disabledAgentTools.join(", ")}</p> : null}
          </details>
          <details className="settings-disclosure">
            <summary>Connection status</summary>
            <ul className="switch-list">
              {Object.entries(data.integrations).map(([key, present]) => (
                <li key={key} className="switch-row">
                  <span className={`switch-indicator${present ? " switch-indicator--on" : ""}`} aria-hidden="true" />
                  <span className="switch-row__text"><strong>{humanize(key.replace(/Configured$/, "").replace(/([a-z])([A-Z])/g, "$1 $2"))}</strong></span>
                  <StateBadge state={present ? "configured" : "not_configured"} />
                </li>
              ))}
            </ul>
          </details>
        </>
      ) : null}
    </>
  );
}

// --- Access -----------------------------------------------------------------

function TokenReveal({ issued, onDone }: { issued: IssuedToken; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => setCopied(false), [issued]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(issued.token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div className="token-reveal" role="status">
      <p><strong>Token for {issued.name}</strong> — copy it now. It is shown once; Repocheck keeps only its hash.</p>
      <div className="token-reveal__value">
        <code>{issued.token}</code>
        <button type="button" className="button" onClick={() => void copy()}>{copied ? "Copied" : "Copy"}</button>
      </div>
      <p className="muted">Scopes: {issued.scopes.join(", ")} · {issued.tokenExpiresAt ? `expires ${formatTimestamp(issued.tokenExpiresAt)}` : "does not expire"}</p>
      {issued.projectSummaryId && <p className="muted">Project <code>{issued.projectSummaryId}</code></p>}
      <button type="button" className="button button--quiet" onClick={onDone}>I stored the token</button>
    </div>
  );
}

function AccessSection({ admin, selected, issuanceEvent }: { admin: boolean; selected: string | null | undefined; issuanceEvent: string | null | undefined }) {
  const { connection, send } = useConnection();
  const [cursor, setCursor] = useState<string | null>(null);
  const [showTokenHistory, setShowTokenHistory] = useState(false);
  const query = useApiQuery<unknown>(!admin || selected === null ? null : selected ? serviceIdentityAccessPath(selected) : accessOverviewPath(cursor));
  const data = useMemo(() => {
    if (query.loading || query.error || query.data === null || selected === null) return null;
    if (selected) return readServiceIdentityAccess(query.data, selected);
    const parsed = readAccess(query.data);
    return parsed?.nextCursor !== undefined && (cursor === null || cursor !== parsed.nextCursor) ? parsed : null;
  }, [cursor, query.data, query.error, query.loading, selected]);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<IdentityKind>("ci");
  const [chosen, setChosen] = useState<string[]>([]);
  const [projectSummaryId, setProjectSummaryId] = useState("");
  const [lifetime, setLifetime] = useState("90");
  const [issued, setIssued] = useState<IssuedToken | null>(null);
  const [notice, setNotice] = useState<Notice>(null);
  const { pending, run: operate } = useApiOperation();
  const allowed = data?.kinds.find((item) => item.kind === kind)?.scopes ?? [];
  const summaryOnly = kind === "agent" && chosen.includes(PROJECT_SUMMARY_SCOPE);

  useEffect(() => setChosen((current) => current.filter((scope) => allowed.includes(scope))), [kind]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!admin) return <AdminOnly />;

  async function run(path: string, body: Record<string, unknown>, done: string, expected: ExpectedTokenIssue | { revokedIdentityId: string }) {
    if (issued) return false;
    setNotice(null);
    return operate(signal => send<unknown>(path, body, signal), {
      onSuccess: result => {
        if ("revokedIdentityId" in expected) {
          if (!isServiceIdentityRevocation(result, expected.revokedIdentityId)) throw invalid("access");
        } else {
          const token = readIssuedToken(result, expected);
          if (!token) throw invalid("token");
          setIssued(token);
        }
        setNotice({ tone: "ok", text: done });
      },
      onError: error => setNotice({ tone: "error", text: error.message }),
      onSettled: query.reload,
    });
  }

  async function create(event: FormEvent) {
    event.preventDefault();
    const days = parseLifetime(lifetime, data?.maxLifetimeDays ?? 365);
    if (days === "invalid") return setNotice({ tone: "error", text: `Lifetime is 1–${data?.maxLifetimeDays ?? 365} days, or empty for no expiry.` });
    if (!name.trim() || chosen.length === 0) return setNotice({ tone: "error", text: "Give the identity a name and at least one scope." });
    const project = summaryOnly ? projectSummaryId.trim() : undefined;
    if (summaryOnly && !evidenceUuid(project)) return setNotice({ tone: "error", text: "Enter a valid project UUID." });
    if (await run("/api/v1/admin/access/identities", createIdentityBody(name, kind, chosen, days, project), `Created ${name.trim()}.`, {
      name: name.trim(), kind, scopes: chosen, projectSummaryId: project, expires: days !== null,
    })) {
      setName("");
      setChosen([]);
      setProjectSummaryId("");
      setCursor(null);
    }
  }

  return (
    <>
      <NoticeLine notice={notice} />
      {issued ? <TokenReveal issued={issued} onDone={() => setIssued(null)} /> : null}
      {selected !== undefined && !pending && !issued && <Link href="/settings?section=access" prefetch={false}>Back to all service identities</Link>}
      {selected === null && <p role="alert">The service identity link must specify one valid identity UUID.</p>}
      {issuanceEvent !== undefined && (!issuanceEvent || !selected) && <p role="alert">The token issuance link requires one valid identity UUID and one valid audit event UUID.</p>}
      {selected !== null && <Card title={selected ? "Selected service identity" : "Create a service identity"} description={selected ? undefined : "Machine access for CI, collectors, agents and integrations. Each kind can only hold the scopes its job needs."}>
        <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid("access") : null)} onRetry={query.reload} />
        {data && selected === undefined ? (
          <form className="settings-form" onSubmit={(event) => void create(event)}>
            <div className="settings-form__row">
              <label className="field"><span>Name</span><input disabled={pending} className="control-input" value={name} maxLength={120} onChange={(event) => setName(event.target.value)} placeholder="e.g. release-pipeline" /></label>
              <label className="field"><span>Kind</span>
                <select disabled={pending} className="control-input" value={kind} onChange={(event) => setKind(event.target.value as IdentityKind)}>
                  {data.kinds.map((item) => <option key={item.kind} value={item.kind}>{item.label}</option>)}
                </select>
              </label>
              <label className="field"><span>Token lifetime (days)</span><input disabled={pending} className="control-input" inputMode="numeric" value={lifetime} onChange={(event) => setLifetime(event.target.value)} placeholder="empty = no expiry" /></label>
            </div>
            <fieldset className="scope-grid">
              <legend>Scopes</legend>
              {data.scopes.filter((item) => allowed.includes(item.scope)).map((item) => (
                <label key={item.scope} className="scope-option">
                  <input disabled={pending || (summaryOnly && item.scope !== PROJECT_SUMMARY_SCOPE)} type="checkbox" checked={chosen.includes(item.scope)}
                    onChange={(event) => {
                      const checked = event.target.checked;
                      setChosen(current => {
                        if (!checked) return current.filter(scope => scope !== item.scope);
                        if (item.scope === PROJECT_SUMMARY_SCOPE) return [item.scope];
                        return [...current, item.scope];
                      });
                    }} />
                  <span><code>{item.scope}</code><small>{item.description}</small></span>
                </label>
              ))}
            </fieldset>
            {summaryOnly && <label className="field"><span>Project UUID</span>
              <input required disabled={pending} className="control-input" value={projectSummaryId} maxLength={36}
                onChange={event => setProjectSummaryId(event.target.value)} />
            </label>}
            <div><button type="submit" className="button button--primary" disabled={pending || issued !== null}>Create identity and token</button></div>
            {issued && <p className="muted">Store the displayed token before issuing another.</p>}
          </form>
        ) : null}
        {selected && data?.identities.some(identity => !identity.revokedAt) && <label className="field"><span>Rotation token lifetime (days)</span><input disabled={pending || issued !== null} className="control-input" inputMode="numeric" value={lifetime} onChange={(event) => setLifetime(event.target.value)} placeholder="empty = no expiry" /></label>}
      </Card>}
      {data ? (
        <Card title="Service identities" description="Rotating issues a new token and expires the old ones at once.">
          {data.identities.length === 0 ? <p className="muted">No service identities yet.</p> : (
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Service identities">
              <table className="data-table">
                <thead><tr><th scope="col">Identity</th><th scope="col">Scopes</th><th scope="col">Token</th><th scope="col">Last used</th><th scope="col"><span className="visually-hidden">Actions</span></th></tr></thead>
                <tbody>{data.identities.map((item) => (
                  <tr key={item.identityId}>
                    <th scope="row"><strong>{item.name}</strong><br /><span className="muted">{(IDENTITY_KINDS as readonly string[]).includes(item.kind) ? humanize(item.kind) : item.kind} · {selected === undefined && !pending && !issued ? <Link href={serviceIdentityHref(item.identityId)!} prefetch={false} title="Open this service identity"><ShortId value={item.identityId} /></Link> : <ShortId value={item.identityId} />}</span></th>
                    <td><span className="scope-chips">{item.scopes.map((scope) => <code key={scope}>{scope}</code>)}</span>
                      {item.projectSummaryId && <div className="muted">Project <code>{item.projectSummaryId}</code></div>}
                      {!item.revokedAt && item.rotationScopes && (item.activeTokens === 0 || item.rotationScopes.length !== item.scopes.length) &&
                        <div className="muted">{item.rotationScopes.length ? `Rotation scopes: ${item.rotationScopes.join(", ")}` : "No scopes eligible for rotation"}</div>}</td>
                    <td>{item.revokedAt ? <StateBadge state="revoked" /> : item.activeTokens === 0 ? <StateBadge state="expired" /> : item.tokenExpiresAt ? `Expires ${formatTimestamp(item.tokenExpiresAt)}` : "No expiry"}</td>
                    <td>{item.lastUsedAt ? formatTimestamp(item.lastUsedAt) : "Never"}</td>
                    <td className="settings-actions">
                      {!pending && !issued && <Link className="button button--quiet" href={`/audit?${new URLSearchParams({ targetId: item.identityId })}`} prefetch={false} aria-label={`Audit history for ${item.name}`}>History</Link>}
                      {item.revokedAt ? null : <>
                        <button type="button" className="button" disabled={pending || issued !== null || item.rotationScopes?.length === 0}
                          onClick={() => {
                            const days = parseLifetime(lifetime, data.maxLifetimeDays);
                            if (days === "invalid") { setNotice({ tone: "error", text: `Lifetime is 1–${data.maxLifetimeDays} days, or empty for no expiry.` }); return; }
                            const allowedScopes = data.kinds.find(option => option.kind === item.kind)?.scopes ?? [];
                            const scopes = item.rotationScopes ?? (item.activeTokens > 0 ? allowedScopes.filter(scope => item.scopes.includes(scope)) : allowedScopes);
                            void run(`/api/v1/admin/access/identities/${item.identityId}/rotate`, rotateBody(days), `Rotated ${item.name}.`, {
                              identityId: item.identityId, name: item.name, kind: item.kind, scopes,
                              projectSummaryId: item.projectSummaryId, expires: days !== null,
                            });
                          }}>Rotate</button>
                        <button type="button" className="button button--quiet" disabled={pending || issued !== null}
                          onClick={() => { if (window.confirm(`Revoke ${item.name}? Its tokens stop working immediately.`)) void run(`/api/v1/admin/access/identities/${item.identityId}/revoke`, revokeBody(), `Revoked ${item.name}.`, { revokedIdentityId: item.identityId }); }}>Revoke</button>
                      </>}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
        </Card>
      ) : null}
      {selected && issuanceEvent && data && connection && <ServiceTokenIssuance organisationId={connection.organisation.id} identityId={selected} eventId={issuanceEvent} />}
      {selected && data && connection && <Card title="Token history">
        <button type="button" className="button button--quiet" aria-expanded={showTokenHistory} aria-controls="service-token-history" onClick={() => setShowTokenHistory(value => !value)}>{showTokenHistory ? 'Hide token history' : 'View token history'}</button>
        <div id="service-token-history" hidden={!showTokenHistory}>
          {showTokenHistory && <ServiceTokenHistory organisationId={connection.organisation.id} identityId={selected} />}
        </div>
      </Card>}
      <Pagination nextCursor={data?.nextCursor ?? null} loading={query.loading || pending || issued !== null}
        onNext={() => { if (data?.nextCursor) setCursor(data.nextCursor); }}
        onReset={cursor ? () => setCursor(null) : undefined} />
    </>
  );
}

function ServiceTokenHistory({ organisationId, identityId }: { organisationId: string; identityId: string }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const query = useApiQuery<unknown>(serviceTokenHistoryPath(identityId, cursor));
  const data = !query.loading && !query.error ? readServiceTokenHistory(query.data, organisationId, identityId, cursor) : null;
  return <>
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid('token history') : null)} onRetry={query.reload} empty={data?.items.length === 0} emptyMessage="No retained tokens for this identity." />
    {data && <><p>Status assessed {formatTimestamp(data.assessedAt)}.</p>
      {data.items.length > 0 && <TokenMetadataTable items={data.items} />}
    </>}
    <Pagination nextCursor={data?.nextCursor ?? null} loading={query.loading}
      onNext={() => { if (data?.nextCursor) setCursor(data.nextCursor); }}
      onReset={cursor ? () => setCursor(null) : undefined} />
  </>;
}

function ServiceTokenIssuance({ organisationId, identityId, eventId }: { organisationId: string; identityId: string; eventId: string }) {
  const query = useApiQuery<unknown>(serviceTokenIssuancePath(identityId, eventId));
  const data = !query.loading && !query.error ? readServiceTokenIssuance(query.data, organisationId, identityId, eventId) : null;
  return <Card title="Token issuance">
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid('token issuance') : null)} onRetry={query.reload} />
    {data && <>
      <p>Audit event <ShortId value={eventId} /> · {data.action === 'service_identity.created' ? 'Identity created' : 'Token rotated'}</p>
      {data.item ? <><p>Status assessed {formatTimestamp(data.assessedAt)}.</p><TokenMetadataTable items={[data.item]} /></>
        : <p>No retained token is linked to this audit event.</p>}
      <Link prefetch={false} href={`/audit?${new URLSearchParams({ targetId: identityId, action: data.action, ...(data.requestId ? { requestId: data.requestId } : {}) })}`}>View matching audit events</Link>
    </>}
  </Card>;
}

function TokenMetadataTable({ items }: { items: ServiceTokenHistoryItem[] }) {
  return <div className="table-wrap" role="region" aria-label="Retained token metadata" tabIndex={0}>
    <table className="data-table"><thead><tr><th scope="col">Token ID</th><th scope="col">Issued</th><th scope="col">Expires</th><th scope="col">Last recorded use</th><th scope="col">Status</th></tr></thead>
      <tbody>{items.map(item => <tr key={item.tokenId}>
        <th scope="row"><ShortId value={item.tokenId} /></th>
        <td>{formatTimestamp(item.issuedAt)}</td>
        <td>{item.expiresAt ? formatTimestamp(item.expiresAt) : 'No expiry'}</td>
        <td>{item.lastUsedAt ? formatTimestamp(item.lastUsedAt) : 'Never recorded'}</td>
        <td><StateBadge state={item.state} /></td>
      </tr>)}</tbody>
    </table>
  </div>;
}

// --- Policies ---------------------------------------------------------------

const EFFECT_OPTIONS: readonly Effect[] = ["off", "warn", "block"];

function PoliciesSection({ admin }: { admin: boolean }) {
  const { send } = useConnection();
  const query = useApiQuery<unknown>("/api/v1/policies");
  const data = query.data === null ? null : readPolicies(query.data);
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [activate, setActivate] = useState(true);
  const [notice, setNotice] = useState<Notice>(null);
  const { pending, run } = useApiOperation();

  useEffect(() => {
    if (data && draft === null) setDraft(draftFrom(data.active));
  }, [data, draft]);

  const existing = data?.versions.map((item) => item.version) ?? [];
  const problems = draft ? draftProblems(draft, existing) : [];

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!draft || !data || pending || problems.length > 0) return;
    setNotice(null);
    let registered = false;
    await run(async signal => {
      const created = readRegisteredVersion(await send<unknown>("/api/v1/policies/versions", policyRegistrationBody(draft), signal));
      if (!created) throw invalid("policy");
      registered = true;
      if (activate) await send<unknown>("/api/v1/policies/activations", activationBody(created, data.active.activationSequence), signal);
    }, {
      onSuccess: () => {
        setNotice({ tone: "ok", text: activate ? `Policy ${draft.version} is registered and active for new decisions.` : `Policy ${draft.version} is registered; activate it on the Policies page when ready.` });
        setDraft(null);
      },
      onError: error => setNotice({ tone: "error", text: registered ? `Policy ${draft.version} was registered, but activation failed. Activate the saved version on the Policies page. ${error.message}` : error.message }),
      onSettled: query.reload,
    });
  }

  function setRule(key: keyof PolicyDraft["rules"], change: Partial<{ effect: Effect; waivable: boolean }>) {
    setDraft((current) => current && { ...current, rules: { ...current.rules, [key]: { ...current.rules[key], ...change } } });
  }

  return (
    <>
      <NoticeLine notice={notice} />
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid("policy") : null)} onRetry={query.reload} />
      {data && draft ? (
        <Card title="Design a pull request policy" description={`Starts from the active policy ${data.active.version}. Versions are immutable: saving registers a new one, and earlier decisions keep the version they used.`}
          actions={<Link className="button button--quiet" href="/policies">Version history</Link>}>
          {!admin ? <AdminOnly /> : null}
          <form className="settings-form" onSubmit={(event) => void save(event)}>
            <div className="settings-form__row">
              <label className="field"><span>Version name</span><input className="control-input" value={draft.version} onChange={(event) => setDraft({ ...draft, version: event.target.value })} placeholder="e.g. pull-request-v2" disabled={!admin || pending} /></label>
              <label className="field settings-form__wide"><span>Title</span><input className="control-input" value={draft.title} maxLength={120} onChange={(event) => setDraft({ ...draft, title: event.target.value })} disabled={!admin || pending} /></label>
            </div>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Policy rules">
              <table className="data-table policy-matrix">
                <thead><tr><th scope="col">Rule</th>{EFFECT_OPTIONS.map((effect) => <th scope="col" key={effect}>{humanize(effect)}</th>)}<th scope="col">Exception can waive</th></tr></thead>
                <tbody>
                  {RULE_KEYS.filter((key) => key !== "evidence").map((key) => {
                    const ruleKey = key as keyof PolicyDraft["rules"];
                    const rule = draft.rules[ruleKey];
                    return (
                      <tr key={key}>
                        <th scope="row">{RULE_LABELS[key]}</th>
                        {EFFECT_OPTIONS.map((effect) => (
                          <td key={effect}>
                            <label className={`effect-choice effect-choice--${effect}`}>
                              <input type="radio" name={`rule-${key}`} checked={rule.effect === effect} onChange={() => setRule(ruleKey, { effect })} disabled={!admin || pending} />
                              <span className="visually-hidden">{RULE_LABELS[key]}: {effect}</span>
                            </label>
                          </td>
                        ))}
                        <td><input type="checkbox" aria-label={`${RULE_LABELS[key]} can be waived by an exception`} checked={rule.waivable} disabled={!admin || pending || rule.effect === "off"} onChange={(event) => setRule(ruleKey, { waivable: event.target.checked })} /></td>
                      </tr>
                    );
                  })}
                  <tr>
                    <th scope="row">{RULE_LABELS.evidence}<br /><span className="muted">Missing or stale evidence can never be switched off</span></th>
                    <td><span className="muted">—</span></td>
                    {(["warn", "block"] as const).map((effect) => (
                      <td key={effect}>
                        <label className={`effect-choice effect-choice--${effect}`}>
                          <input type="radio" name="rule-evidence" checked={draft.evidenceEffect === effect} onChange={() => setDraft({ ...draft, evidenceEffect: effect })} disabled={!admin || pending} />
                          <span className="visually-hidden">Scan evidence: {effect}</span>
                        </label>
                      </td>
                    ))}
                    <td><label className="field field--inline"><span>Max age (h)</span><input className="control-input" type="number" min={1} max={MAX_EVIDENCE_AGE_HOURS} value={draft.maxEvidenceAgeHours}
                      onChange={(event) => setDraft({ ...draft, maxEvidenceAgeHours: Number(event.target.value) })} disabled={!admin || pending} /></label></td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p className="muted">Decision rules: any blocking violation → {DECISION_TEXT.block}; otherwise any warning → {DECISION_TEXT.warn}; otherwise {DECISION_TEXT.pass}.</p>
            {problems.length > 0 && draft.version !== "" ? <ul className="settings-problems">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul> : null}
            {admin ? (
              <div className="settings-form__footer">
                <label className="checkbox-line"><input type="checkbox" disabled={pending} checked={activate} onChange={(event) => setActivate(event.target.checked)} /> Activate immediately</label>
                <button type="button" className="button button--quiet" onClick={() => setDraft(draftFrom(data.active))} disabled={pending}>Reset to active</button>
                <button type="submit" className="button button--primary" disabled={pending || problems.length > 0}>Register version</button>
              </div>
            ) : null}
          </form>
        </Card>
      ) : null}
    </>
  );
}

// --- SLA --------------------------------------------------------------------

function SlaProject({ project, admin }: { project: ProjectDTO; admin: boolean }) {
  const { send } = useConnection();
  const [open, setOpen] = useState(false);
  const query = useApiQuery<unknown>(open ? `/api/v1/projects/${project.projectId}/sla-policy` : null);
  const data = !query.loading && !query.error ? readProjectSlaPolicy(query.data, project.projectId) : null;
  const error = query.error ?? (query.data !== null && !data ? invalid("SLA policy") : null);
  const [editing, setEditing] = useState(false);
  const [version, setVersion] = useState("");
  const [criticality, setCriticality] = useState<Criticality>("normal");
  const [days, setDays] = useState<Record<SlaBand, number>>({ ...DEFAULT_BAND_DAYS });
  const [notice, setNotice] = useState<Notice>(null);
  const problems = slaProblems(version, days);
  const { pending, run } = useApiOperation();

  function start() {
    if (!admin || !data || pending) return;
    const policy = data.policy;
    setVersion(policy ? `${policy.version}-next`.slice(0, 64) : "sla-v1");
    setCriticality((policy?.criticality as Criticality | undefined) ?? "normal");
    setDays(policy ? { ...DEFAULT_BAND_DAYS, ...policy.bandDays } : { ...DEFAULT_BAND_DAYS });
    setEditing(true);
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!admin || !data || pending || problems.length > 0) return;
    setNotice(null);
    const body = slaBody(version, criticality, days);
    await run(async signal => {
      const raw = await send<unknown>(`/api/v1/admin/projects/${project.projectId}/sla-policy`, body, signal);
      const saved = readProjectSlaPolicy(raw, project.projectId)?.policy;
      if (!saved || saved.version !== body.version || saved.criticality !== body.criticality ||
        SLA_BANDS.some(band => saved.bandDays[band] !== body.bandDays[band])) throw invalid("saved SLA policy");
    }, {
      onSuccess: () => { setNotice({ tone: "ok", text: "SLA targets saved; deadlines follow them from now on." }); setEditing(false); },
      onError: error => setNotice({ tone: "error", text: error.message }),
      onSettled: query.reload,
    });
  }

  return (
    <li className="sla-project">
      <div className="sla-project__summary">
        <strong>{project.name}</strong>
        <button type="button" className="button button--quiet" aria-expanded={open} disabled={editing || pending}
          onClick={() => { setOpen(value => !value); setNotice(null); }}>
          {open ? "Hide SLA policy" : "Inspect SLA policy"} <span className="sr-only">for {project.name}</span>
        </button>
      </div>
      {open && <>
        <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
        {data && <div className="sla-project__summary">
          <span className="muted">{data.policy ? `${data.policy.version} · ${humanize(data.policy.criticality)} criticality` : "No SLA configured"}</span>
          {data?.status === "active" && data.policy ? (
            <ol className="sla-bands" aria-label={`SLA targets for ${project.name}`}>
              {SLA_BANDS.map((band) => <li key={band} className={`sla-band sla-band--${band}`}><span>{humanize(band)}</span><strong>{data.policy?.bandDays[band]} d</strong></li>)}
            </ol>
          ) : null}
          {admin && !editing ? <button type="button" className="button" onClick={start}>{data?.status === "active" ? "Change targets" : "Configure"}</button> : null}
        </div>}
        <NoticeLine notice={notice} />
        {editing && !data && <button type="button" className="button button--quiet" onClick={() => setEditing(false)}>Cancel edit</button>}
        {editing && data ? (
          <form className="settings-form" onSubmit={(event) => void save(event)}>
            <div className="settings-form__row">
              <label className="field"><span>Version name</span><input disabled={pending} className="control-input" value={version} onChange={(event) => setVersion(event.target.value)} /></label>
              <label className="field"><span>Project criticality</span>
                <select disabled={pending} className="control-input" value={criticality} onChange={(event) => setCriticality(event.target.value as Criticality)}>
                  {CRITICALITIES.map((item) => <option key={item} value={item}>{humanize(item)}</option>)}
                </select>
              </label>
            </div>
            <div className="settings-form__row">
              {SLA_BANDS.map((band) => (
                <label key={band} className="field"><span>{humanize(band)} (days)</span>
                  <input disabled={pending} className="control-input" type="number" min={1} max={3650} value={days[band]} onChange={(event) => setDays({ ...days, [band]: Number(event.target.value) })} />
                </label>
              ))}
            </div>
            {problems.length > 0 ? <ul className="settings-problems">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul> : null}
            <div className="settings-form__footer">
              <button type="button" className="button button--quiet" disabled={pending} onClick={() => setEditing(false)}>Cancel</button>
              <button type="submit" className="button button--primary" disabled={pending || problems.length > 0}>Save targets</button>
            </div>
          </form>
        ) : null}
      </>}
    </li>
  );
}

function SlaSection({ admin, organisationId }: { admin: boolean; organisationId: string | undefined }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const params = new URLSearchParams({ limit: String(SLA_PROJECT_PAGE_SIZE) });
  if (cursor !== null) params.set("cursor", cursor);
  const query = useApiQuery<unknown>(organisationId ? `/api/v1/projects?${params}` : null);
  const page = organisationId && !query.loading && !query.error ? readSlaProjectPage(query.data, organisationId, cursor) : null;
  const error = query.error ?? (query.data !== null && !page ? invalid("SLA projects") : null);
  return (
    <Card title="Remediation targets" description="How many days each risk band may stay open, per project. Deadlines and the action queue follow the active version.">
      <AsyncState loading={query.loading} error={error} onRetry={query.reload} empty={page?.items.length === 0} emptyMessage="No projects on this page." />
      {page && page.items.length > 0 && (
        <ul className="sla-projects">{page.items.map((project) => <SlaProject key={project.projectId} project={project} admin={admin} />)}</ul>
      )}
      <Pagination nextCursor={page?.nextCursor ?? null} loading={query.loading}
        onNext={() => { if (page?.nextCursor) setCursor(page.nextCursor); }}
        onReset={cursor === null ? undefined : () => setCursor(null)} />
    </Card>
  );
}

// --- Integrations -----------------------------------------------------------

function repositoryPickerPage(raw: Page<RepositoryDTO> | null, organisationId: string | undefined): Page<RepositoryDTO> | null {
  if (!raw || !organisationId || !Array.isArray(raw.items) || raw.items.length > 25 ||
      raw.nextCursor !== null && (typeof raw.nextCursor !== "string" || raw.nextCursor.length === 0 || raw.nextCursor.length > 4096 || /[\u0000-\u001f\u007f]/.test(raw.nextCursor))) return null;
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const ids = new Set<string>();
  for (const item of raw.items) {
    if (!item || typeof item.repositoryId !== "string" || !uuid.test(item.repositoryId) || ids.has(item.repositoryId) || item.organisationId !== organisationId || typeof item.projectId !== "string" || !uuid.test(item.projectId) ||
        item.displayUri !== null && (typeof item.displayUri !== "string" || item.displayUri.length > 2048) || typeof item.createdAt !== "string") return null;
    ids.add(item.repositoryId);
  }
  return raw;
}

function IntegrationsSection({ admin }: { admin: boolean }) {
  const { send, connection } = useConnection();
  const status = useApiQuery<unknown>("/api/v1/integrations/gitea");
  const bindings = useApiQuery<unknown>("/api/v1/integrations/gitea/bindings");
  const [repositoryCursors, setRepositoryCursors] = useState<(string | null)[]>([null]);
  const repositoryCursor = repositoryCursors[repositoryCursors.length - 1];
  const repositories = useApiQuery<Page<RepositoryDTO>>(admin ? `/api/v1/repositories?limit=25${repositoryCursor === null ? "" : `&cursor=${encodeURIComponent(repositoryCursor)}`}` : null);
  const repositoryPage = repositoryPickerPage(repositories.data, connection?.organisation.id);
  const cursorLoops = repositoryPage?.nextCursor !== null && repositoryPage?.nextCursor !== undefined && repositoryCursors.includes(repositoryPage.nextCursor);
  const repositoryError = repositories.error ?? (!repositories.loading && repositories.data !== null && (!repositoryPage || cursorLoops) ? invalid("repository picker") : null);
  const statusData = status.data === null ? null : readIntegrationStatus(status.data);
  const bindingData = bindings.data === null ? null : readBindings(bindings.data);
  const [selectedRepository, setSelectedRepository] = useState<{ repositoryId: string; label: string } | null>(null);
  const repositoryId = selectedRepository?.repositoryId ?? "";
  const [giteaId, setGiteaId] = useState("");
  const [fullName, setFullName] = useState("");
  const [notice, setNotice] = useState<Notice>(null);
  const { pending, run } = useApiOperation();
  const repositoryBusy = pending || repositories.loading || repositoryError !== null || repositoryPage === null;
  const problems = bindingProblems(repositoryId, giteaId, fullName);
  const repositoryName = (id: string) => selectedRepository?.repositoryId === id ? selectedRepository.label : repositoryPage?.items.find((item) => item.repositoryId === id)?.displayUri ?? id.slice(0, 8);

  async function change(path: string, body: Record<string, unknown>, done: string) {
    setNotice(null);
    return run(signal => send<unknown>(path, body, signal), {
      onSuccess: () => setNotice({ tone: "ok", text: done }),
      onError: error => setNotice({ tone: "error", text: error.message }),
      onSettled: bindings.reload,
    });
  }

  return (
    <>
      <NoticeLine notice={notice} />
      <Card title="Gitea" description="Signed webhooks bring pull requests in; Repocheck publishes one commit status per pull request head.">
        <AsyncState loading={status.loading} error={status.error ?? (!status.loading && status.data !== null && !statusData ? invalid("integration") : null)} onRetry={status.reload} />
        {statusData ? (
          <div className="settings-facts">
            <div><span>Integration</span><strong>{statusData.enabled ? "Enabled" : "Disabled by operator"}</strong></div>
            <div><span>Webhook secret</span><strong>{statusData.webhookConfigured ? "Configured" : "Missing"}</strong></div>
            <div><span>Status publishing</span><strong>{statusData.publishingPaused ? "Paused" : statusData.publishingConfigured ? "Active" : "Not configured"}</strong></div>
            <div><span>Deliveries</span><strong>{statusData.delivered} sent · {statusData.queued} queued · {statusData.failed} failed</strong></div>
          </div>
        ) : null}
      </Card>
      <Card title="Connected repositories" description="Bind a Repocheck repository to its Gitea repository so its pull requests get checks.">
        <AsyncState loading={bindings.loading} error={bindings.error ?? (!bindings.loading && bindings.data !== null && !bindingData ? invalid("binding") : null)} onRetry={bindings.reload} />
        {bindingData ? (bindingData.length === 0 ? <p className="muted">No repositories connected yet.</p> : (
          <ul className="switch-list">
            {bindingData.map((item) => (
              <li key={item.bindingId} className="switch-row">
                <span className={`switch-indicator${item.disabledAt ? "" : " switch-indicator--on"}`} aria-hidden="true" />
                <span className="switch-row__text"><strong>{item.fullName}</strong><span className="muted">Gitea #{item.giteaRepositoryId} → {repositoryName(item.repositoryId)}</span></span>
                {item.disabledAt ? <StateBadge state="disabled" /> : admin ? (
                  <button type="button" className="button button--quiet" disabled={pending} onClick={() => { if (window.confirm(`Disconnect ${item.fullName}? New pull requests get no checks.`)) void change(`/api/v1/integrations/gitea/bindings/${item.bindingId}/disable`, disableBindingBody(), `Disconnected ${item.fullName}.`); }}>Disconnect</button>
                ) : <StateBadge state="active" />}
              </li>
            ))}
          </ul>
        )) : null}
        {admin ? (
          <form className="settings-form" onSubmit={(event) => { event.preventDefault(); if (!repositoryBusy && problems.length === 0) void change("/api/v1/integrations/gitea/bindings", bindingBody(repositoryId, giteaId, fullName), `Connected ${fullName}.`).then((ok) => { if (ok) { setGiteaId(""); setFullName(""); } }); }}>
            <AsyncState loading={repositories.loading} error={repositoryError} empty={!repositories.loading && !repositoryError && repositoryPage?.items.length === 0} emptyMessage="No repositories were returned on this page." onRetry={repositories.reload} />
            <div className="settings-form__row">
              <label className="field"><span>Repocheck repository</span>
                <select disabled={repositoryBusy} className="control-input" value={repositoryId} onChange={(event) => {
                  if (repositoryBusy) return;
                  const id = event.target.value;
                  if (!id) { setSelectedRepository(null); return; }
                  const item = repositoryPage?.items.find((row) => row.repositoryId === id);
                  if (item) setSelectedRepository({ repositoryId: item.repositoryId, label: item.displayUri ?? item.repositoryId });
                }}>
                  <option value="">Choose…</option>
                  {selectedRepository && !repositoryPage?.items.some((item) => item.repositoryId === repositoryId) && <option value={repositoryId}>{selectedRepository.label} (selected on another page)</option>}
                  {!repositoryError && repositoryPage?.items.map((item) => <option key={item.repositoryId} value={item.repositoryId}>{item.displayUri ?? item.repositoryId}</option>)}
                </select>
              </label>
              <label className="field"><span>Gitea repository ID</span><input disabled={pending} className="control-input" inputMode="numeric" value={giteaId} onChange={(event) => setGiteaId(event.target.value)} /></label>
              <label className="field"><span>Gitea name</span><input disabled={pending} className="control-input" value={fullName} onChange={(event) => setFullName(event.target.value)} placeholder="owner/repository" /></label>
            </div>
            <div className="button-row">
              <button type="button" className="button button--quiet" disabled={pending || repositories.loading || repositoryCursors.length === 1} onClick={() => { if (!pending && !repositories.loading) setRepositoryCursors((current) => current.slice(0, -1)); }}>Previous repositories</button>
              <button type="button" className="button button--quiet" disabled={repositoryBusy || !repositoryPage?.nextCursor} onClick={() => { if (!repositoryBusy && repositoryPage?.nextCursor) setRepositoryCursors((current) => [...current, repositoryPage.nextCursor!]); }}>Next repositories</button>
              <button type="button" className="button button--quiet" disabled={pending || repositories.loading || repositoryCursors.length === 1} onClick={() => { if (!pending && !repositories.loading) setRepositoryCursors([null]); }}>First repository page</button>
            </div>
            {repositoryPage && !repositoryError && <p className="muted">{repositoryPage.items.length} repositories on this page. {repositoryPage.nextCursor ? "More repositories are available on the next page." : "No further repositories on this page sequence."} Selections remain until you change them or reconnect.</p>}
            {selectedRepository && <p className="muted">Selected repository: {selectedRepository.label} · <ShortId value={repositoryId} /></p>}
            {problems.length > 0 && (giteaId || fullName) ? <ul className="settings-problems">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul> : null}
            <div><button type="submit" className="button button--primary" disabled={repositoryBusy || problems.length > 0}>Connect repository</button></div>
          </form>
        ) : <AdminOnly />}
      </Card>
    </>
  );
}

// --- Trust (provenance signing keys) ---------------------------------------

const ROOT_STATE_TEXT = { active: "Active", key_revoked: "Revoked", key_expired: "Expired", key_not_yet_valid: "Not yet valid" } as const;

function TrustSection({ admin }: { admin: boolean }) {
  const { send } = useConnection();
  const query = useApiQuery<unknown>("/api/v1/provenance/trust-roots");
  const roots = query.data === null ? null : readTrustRoots(query.data);
  const [name, setName] = useState("");
  const [pem, setPem] = useState("");
  const [builders, setBuilders] = useState("");
  const [until, setUntil] = useState("");
  const [notice, setNotice] = useState<Notice>(null);
  const { pending, run } = useApiOperation();

  async function change(path: string, body: Record<string, unknown>, done: string) {
    setNotice(null);
    return run(signal => send<unknown>(path, body, signal), {
      onSuccess: () => setNotice({ tone: "ok", text: done }),
      onError: error => setNotice({ tone: "error", text: error.message }),
      onSettled: query.reload,
    });
  }

  async function add(event: FormEvent) {
    event.preventDefault();
    const builderIds = parseBuilderIds(builders);
    if (!name.trim() || !looksLikePublicKey(pem) || builderIds === null) {
      setNotice({ tone: "error", text: "Give a name, one PEM public key and at most 20 builder ids (one per line)." });
      return;
    }
    const validUntil = until ? new Date(`${until}T23:59:59Z`).toISOString() : null;
    if (await change("/api/v1/provenance/trust-roots", trustRootBody(name, pem, builderIds, validUntil), `Added ${name.trim()}.`)) {
      setName(""); setPem(""); setBuilders(""); setUntil("");
    }
  }

  return (
    <>
      <NoticeLine notice={notice} />
      <Card title="Trust roots" description="Public keys allowed to sign build provenance. A statement is trusted only when a valid signature comes from an active key that may vouch for its builder. Revoking never rewrites earlier decisions.">
        <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !roots ? invalid("trust") : null)} onRetry={query.reload} />
        {roots ? (roots.length === 0 ? <p className="muted">No trust roots yet: every signed statement stays untrusted.</p> : (
          <ul className="switch-list">
            {roots.map((root) => (
              <li key={root.trustRootId} className="switch-row">
                <span className={`switch-indicator${root.state === "active" ? " switch-indicator--on" : ""}`} aria-hidden="true" />
                <span className="switch-row__text">
                  <strong>{root.name}</strong>
                  <span className="muted">{root.algorithm} · <code>{root.keyId.slice(0, 23)}…</code> · {root.builderIds.length ? `builders: ${root.builderIds.join(", ")}` : "any builder"}{root.validUntil ? ` · until ${formatTimestamp(root.validUntil)}` : ""}</span>
                </span>
                <StateBadge state={root.state === "active" ? "enabled" : ROOT_STATE_TEXT[root.state].toLowerCase()} />
                {admin && root.state !== "key_revoked" ? (
                  <button type="button" className="button button--quiet" disabled={pending}
                    onClick={() => { if (window.confirm(`Revoke ${root.name}? New verifications will no longer trust it.`)) void change(`/api/v1/provenance/trust-roots/${root.trustRootId}/revoke`, revokeRootBody(), `Revoked ${root.name}.`); }}>Revoke</button>
                ) : null}
              </li>
            ))}
          </ul>
        )) : null}
      </Card>
      {admin ? (
        <Card title="Add a trust root" description="Paste the public key of your release signing key (for example cosign.pub). Supported: ECDSA P-256 and Ed25519. Rotate by adding the new key and revoking the old one.">
          <form className="settings-form" onSubmit={(event) => void add(event)}>
            <div className="settings-form__row">
              <label className="field"><span>Name</span><input disabled={pending} className="control-input" value={name} maxLength={120} onChange={(event) => setName(event.target.value)} placeholder="e.g. release-signing-2026" /></label>
              <label className="field"><span>Valid until (optional)</span><input disabled={pending} className="control-input" type="date" value={until} onChange={(event) => setUntil(event.target.value)} /></label>
            </div>
            <label className="field"><span>Public key (PEM)</span>
              <textarea disabled={pending} className="control-input code-input" rows={5} value={pem} onChange={(event) => setPem(event.target.value)} placeholder={"-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----"} spellCheck={false} />
            </label>
            <label className="field"><span>Builder ids this key may vouch for (optional, one per line)</span>
              <textarea disabled={pending} className="control-input code-input" rows={2} value={builders} onChange={(event) => setBuilders(event.target.value)} spellCheck={false} />
            </label>
            <div><button type="submit" className="button button--primary" disabled={pending}>Add trust root</button></div>
          </form>
        </Card>
      ) : <AdminOnly />}
    </>
  );
}

// --- Appearance -------------------------------------------------------------

function AppearanceSection() {
  const [preference, setPreference] = useState<ThemePreference>("system");
  const [systemLight, setSystemLight] = useState(false);
  useEffect(() => {
    setPreference(readPreference());
    setSystemLight(matchMedia("(prefers-color-scheme: light)").matches);
  }, []);
  const options: { value: ThemePreference; label: string; detail: string }[] = [
    { value: "system", label: `System (currently ${systemLight ? "light" : "dark"})`, detail: "Follows your operating system, including automatic day/night switching." },
    { value: "light", label: "Light", detail: "Always light in this browser." },
    { value: "dark", label: "Dark", detail: "Always dark in this browser." },
  ];
  return (
    <Card title="Colour scheme" description="Stored in this browser only.">
      <fieldset className="theme-options">
        <legend className="visually-hidden">Colour scheme</legend>
        {options.map((option) => (
          <label key={option.value} className={`theme-option theme-option--${option.value}${preference === option.value ? " theme-option--selected" : ""}`}>
            <input type="radio" name="theme" checked={preference === option.value} onChange={() => { applyPreference(option.value); setPreference(option.value); }} />
            <span className="theme-option__swatch" aria-hidden="true" />
            <span><strong>{option.label}</strong><small>{option.detail}</small></span>
          </label>
        ))}
      </fieldset>
    </Card>
  );
}

// --- Screen -----------------------------------------------------------------

const SETTINGS_GROUPS = [
  { label: "Workspace", sections: ["platform", "appearance"] },
  { label: "Identity and access", sections: ["human-access", "access", "trust"] },
  { label: "Security workflows", sections: ["policies", "sla", "intelligence", "integrations", "notifications"] },
] as const satisfies readonly { label: string; sections: readonly SettingsSection[] }[];

function settingsHref(section: SettingsSection) {
  return section === "platform" ? "/settings" : `/settings?section=${section}`;
}

export function SettingsScreen() {
  const { connection, sessionVersion } = useConnection();
  const router = useRouter();
  const search = useSearchParams();
  const section = readSection(search.get("section"));
  const selectedIdentity = section === "access" ? readServiceIdentitySelection(search) : undefined;
  const issuanceEvent = section === "access" ? readServiceIdentitySelection(search, "issuanceEventId") : undefined;
  const admin = connection?.actor.actor_type === "user" && connection.actor.role === "administrator";

  return (
    <div className="workspace-page">
      <PageHeader compact title="Settings"
        description="Manage access, policies, integrations and appearance."
        actions={<Link href="/runtime" className="button button--quiet">Manage Collectors</Link>} />
      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {SETTINGS_GROUPS.map((group) => (
            <div className="settings-nav__group" key={group.label}>
              <p>{group.label}</p>
              {group.sections.map((item) => (
                <Link key={item} href={settingsHref(item)} replace scroll={false}
                  className={`settings-nav__item${item === section ? " settings-nav__item--active" : ""}`}
                  aria-current={item === section ? "page" : undefined}>{SECTION_TEXT[item].label}</Link>
              ))}
            </div>
          ))}
        </nav>
        <div className="field settings-section-picker">
          <label htmlFor="settings-section-picker">Settings section</label>
          <select id="settings-section-picker" className="control-input" value={section} onChange={(event) => router.replace(settingsHref(readSection(event.target.value)), { scroll: false })}>
            {SETTINGS_GROUPS.map((group) => (
              <optgroup key={group.label} label={group.label}>
                {group.sections.map((item) => <option key={item} value={item}>{SECTION_TEXT[item].label}</option>)}
              </optgroup>
            ))}
          </select>
        </div>
        <section className="settings-content" aria-labelledby="settings-section-title">
          <header className="settings-section-heading">
            <h2 id="settings-section-title">{SECTION_TEXT[section].label}</h2>
            <p className="muted">{SECTION_TEXT[section].description}</p>
          </header>
          {section === "platform" ? (admin ? <PlatformSection /> : <AdminOnly />) : null}
          {section === "access" ? <AccessSection key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_id, selectedIdentity ?? (selectedIdentity === null ? 'invalid' : 'list'), issuanceEvent ?? (issuanceEvent === null ? 'invalid' : 'none')])} admin={admin} selected={selectedIdentity} issuanceEvent={issuanceEvent} /> : null}
          {section === "human-access" ? <HumanAccessSettings /> : null}
          {section === "policies" ? <PoliciesSection admin={admin} /> : null}
          {section === "sla" ? <SlaSection key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_id])} admin={admin} organisationId={connection?.organisation.id} /> : null}
          {section === "intelligence" ? <IntelligenceSettings /> : null}
          {section === "integrations" ? <IntegrationsSection key={sessionVersion} admin={admin} /> : null}
          {section === "notifications" ? (admin ? <NotificationSettings key={JSON.stringify([sessionVersion, connection?.organisation.id])} organisationId={connection?.organisation.id} /> : <AdminOnly />) : null}
          {section === "trust" ? <TrustSection admin={admin} /> : null}
          {section === "appearance" ? <AppearanceSection /> : null}
        </section>
      </div>
    </div>
  );
}
