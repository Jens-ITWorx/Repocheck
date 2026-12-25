'use client';

import { useState } from 'react';
import { ApiError } from '../../lib/api';
import { epssSelection, intelligenceConfigurationPath, intelligenceConfigurationRequest, matchesIntelligenceConfiguration, parseIntelligenceCves, readIntelligenceManagement, readProviderSnapshot, type IntelligenceManagement, type IntelligenceProvider, type IntelligenceProviderState } from '../../lib/intelligence-management';
import { canActivate } from '../../lib/policy';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, ShortId, StateBadge } from '../ui';

const PROVIDER_NAMES = { 'cisa-kev': 'CISA Known Exploited Vulnerabilities', 'first-epss': 'FIRST Exploit Prediction Scoring System (EPSS)' } as const;
function invalid() { return new ApiError('The intelligence configuration response could not be verified. Refresh and review the latest configuration before retrying.', 502, 'INVALID_INTELLIGENCE_MANAGEMENT_RESPONSE'); }
interface Draft { base: IntelligenceManagement; enabled: boolean; cves: string }

function ProviderSnapshot({ organisationId, provider, snapshotId }: { organisationId: string; provider: IntelligenceProvider; snapshotId: string }) {
  const [open, setOpen] = useState(false);
  const query = useApiQuery<unknown>(open ? `/api/v1/intelligence/providers/${provider}/snapshots/${snapshotId}` : null);
  const snapshot = readProviderSnapshot(query.data, organisationId, provider, snapshotId);
  const error = query.error ?? (query.data !== null && !snapshot
    ? new ApiError('The retained feed snapshot could not be verified.', 502, 'INVALID_INTELLIGENCE_SNAPSHOT_RESPONSE') : null);
  return <div>
    <button type="button" className="button button--quiet" aria-expanded={open} onClick={() => setOpen(value => !value)}>
      {open ? 'Hide retained snapshot' : 'Inspect retained snapshot'} <span className="sr-only">for {provider}</span>
    </button>
    {open && <>
      <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
      {snapshot && <dl className="key-values">
        <div><dt>Source freshness</dt><dd>{snapshot.status === 'fresh' ? 'Fresh' : 'Stale'} at <time dateTime={snapshot.asOf}>{snapshot.asOf}</time></dd></div>
        <div><dt>Source time</dt><dd><time dateTime={snapshot.sourceTime}>{snapshot.sourceTime}</time></dd></div>
        <div><dt>Fetched at</dt><dd><time dateTime={snapshot.fetchedAt} title={snapshot.fetchedAt}>{formatTimestamp(snapshot.fetchedAt)}</time></dd></div>
        <div><dt>Content digest</dt><dd><code className="code">{snapshot.contentDigest}</code></dd></div>
      </dl>}
    </>}
  </div>;
}

export function IntelligenceSettings() {
  const { connection, sessionVersion } = useConnection();
  if (!connection) return <p>Connect to inspect intelligence feed configuration.</p>;
  return <IntelligenceWorkspace key={`${sessionVersion}:${connection.organisation.id}:${connection.organisation.mode}`} organisationId={connection.organisation.id} />;
}
function IntelligenceWorkspace({ organisationId }: { organisationId: string }) {
  const { connection, send } = useConnection();
  const canRead = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const editable = canRead && canActivate(connection?.actor.role, connection?.actor.actor_type) && connection?.organisation.mode === 'real';
  const query = useApiQuery<unknown>(canRead ? '/api/v1/intelligence/providers' : null);
  const management = query.data === null ? null : readIntelligenceManagement(query.data, organisationId);
  const [drafts, setDrafts] = useState<Partial<Record<IntelligenceProvider, Draft>>>({});
  const [blocked, setBlocked] = useState<Partial<Record<IntelligenceProvider, boolean>>>({});
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const refresh = () => { setDrafts({}); setBlocked({}); setError(null); setMessage(null); query.reload(); };
  const edit = (provider: IntelligenceProviderState, changes: Partial<Pick<Draft, 'enabled' | 'cves'>>) => {
    if (!management || pending) return;
    setDrafts(current => ({ ...current, [provider.provider]: { ...(current[provider.provider] ?? { base: management, enabled: provider.enabled, cves: provider.requestedCves.join('\n') }), ...changes } }));
    setError(null); setMessage(null);
  };
  const save = (provider: IntelligenceProviderState) => {
    const draft = drafts[provider.provider];
    if (!editable || pending || !draft || blocked[provider.provider]) return;
    const path = intelligenceConfigurationPath(provider.provider);
    const values = parseIntelligenceCves(draft.cves);
    const previous = draft.base.providers.find(item => item.provider === provider.provider)!;
    const body = values === null ? null : intelligenceConfigurationRequest(provider.provider, previous.revision, draft.enabled, values);
    setError(null); setMessage(null);
    if (!path || !body) { setError(new ApiError('A fixed EPSS selection holds at most 100 unique canonical CVE identifiers and 2000 comma-separated characters. Leave it empty to follow the active findings. CISA KEV uses no CVE selection.', 400, 'INTELLIGENCE_CONFIGURATION_INVALID')); return; }
    const actorId = connection!.actor.actor_id;
    void run(async signal => {
      const raw = await send<unknown>(path, body, signal);
      const updated = matchesIntelligenceConfiguration(raw, draft.base, provider.provider, body, actorId);
      if (!updated) throw invalid();
      return updated;
    }, {
      onSuccess: updated => {
        setDrafts(current => { const next = { ...current }; delete next[provider.provider]; return next; });
        setMessage(body.enabled ? updated.dispatchAvailable ? `${PROVIDER_NAMES[provider.provider]} is configured for the next eligible worker refresh. Existing cache and retry limits apply.` : `${PROVIDER_NAMES[provider.provider]} is configured, awaiting operator activation of intelligence dispatch.` : `${PROVIDER_NAMES[provider.provider]} refresh is disabled. Retained intelligence remains available.`);
        query.reload();
      },
      onError: cause => { setError(cause); if (cause.code === 'INTELLIGENCE_CONFIGURATION_CONFLICT' || cause.code === 'INVALID_INTELLIGENCE_MANAGEMENT_RESPONSE' || cause.status === 0) setBlocked(current => ({ ...current, [provider.provider]: true })); },
    });
  };
  return <section className="section" aria-labelledby="intelligence-settings-title" aria-busy={pending}>
    <h2 id="intelligence-settings-title">Intelligence feeds</h2>
    <p>Configure the official CISA KEV and FIRST EPSS feeds. Providers and HTTPS endpoints are fixed; no URL, token or application credential is supplied here. Reading this page never fetches a feed or recalculates risk.</p>
    {!canRead ? <p>Human project owners, security analysts and administrators may inspect feed configuration.</p> : <>
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !management ? invalid() : null)} onRetry={refresh} />
      {management && <>
        <p role="status">{management.dispatchAvailable ? 'Intelligence dispatch is enabled by the operator. Enabled feeds refresh only when due; saving does not force a request.' : 'Intelligence dispatch is disabled by the operator. Enabled configurations await operator activation; saving does not fetch a feed.'}</p>
        {connection?.organisation.mode === 'demo' ? <p>Demo feed configuration is read only. No public-provider request can be enabled from this synthetic workspace.</p> : !editable && <p>Only human administrators change feed configuration.</p>}
        {management.providers.map(provider => {
          const draft = drafts[provider.provider];
          const values = draft ? parseIntelligenceCves(draft.cves) : provider.requestedCves;
          const changed = draft && (draft.enabled !== provider.enabled || values === null || values.join(',') !== provider.requestedCves.join(','));
          return <section className="card" key={provider.provider} aria-labelledby={`intel-${provider.provider}-title`}>
            <h3 id={`intel-${provider.provider}-title`}>{PROVIDER_NAMES[provider.provider]}</h3>
            <p><StateBadge state={provider.enabled ? 'enabled' : 'disabled'} /> · configuration revision {provider.revision}{provider.refreshInProgress && ' · Refresh in progress'}</p>
            <dl className="key-values"><div><dt>Last successful refresh</dt><dd>{provider.lastSuccessfulRefreshAt ? <time dateTime={provider.lastSuccessfulRefreshAt} title={provider.lastSuccessfulRefreshAt}>{formatTimestamp(provider.lastSuccessfulRefreshAt)}</time> : 'Never refreshed'}</dd></div><div><dt>Next eligible attempt</dt><dd>{provider.nextAttemptAt ? <time dateTime={provider.nextAttemptAt} title={provider.nextAttemptAt}>{formatTimestamp(provider.nextAttemptAt)}</time> : 'No provider attempt recorded'}</dd></div><div><dt>Retained snapshot</dt><dd>{provider.snapshotId ? <ShortId value={provider.snapshotId} /> : 'No retained snapshot'}</dd></div>{provider.provider === 'first-epss' && <div><dt>Looked-up CVEs</dt><dd>{epssSelection(provider)}</dd></div>}<div><dt>Last provider error</dt><dd>{provider.lastErrorCode ?? 'None recorded'}</dd></div>{provider.updatedAt && <div><dt>Configuration changed</dt><dd><time dateTime={provider.updatedAt} title={provider.updatedAt}>{formatTimestamp(provider.updatedAt)}</time> by human user <ShortId value={provider.updatedBy!.actorId} /></dd></div>}</dl>
            {provider.snapshotId && <ProviderSnapshot key={provider.snapshotId} organisationId={organisationId} provider={provider.provider} snapshotId={provider.snapshotId} />}
            {editable ? <form onSubmit={event => { event.preventDefault(); save(provider); }}><fieldset disabled={pending || query.loading || blocked[provider.provider] === true}><legend>Configure {provider.provider}</legend>
              <label className="field"><span>Enable {provider.provider} refresh</span><input type="checkbox" checked={draft?.enabled ?? provider.enabled} onChange={event => edit(provider, { enabled: event.target.checked })} /></label>
              {provider.provider === 'first-epss' ? <label className="field"><span>EPSS CVE selection</span><textarea className="control-input" rows={5} maxLength={4096} autoComplete="off" spellCheck={false} value={draft?.cves ?? provider.requestedCves.join('\n')} onChange={event => edit(provider, { cves: event.target.value })} aria-describedby="intel-epss-selection-help" /></label> : <p>CISA KEV refreshes its fixed bounded catalogue; no CVE selection is sent.</p>}
              {provider.provider === 'first-epss' && <p id="intel-epss-selection-help">Leave this empty to follow the active findings: new CVE findings are then looked up within about an hour and all of them once a day. Or enter a fixed selection of unique canonical IDs such as CVE-2024-1234, separated by commas or whitespace. Enabling this feed sends the CVE identifiers it looks up to FIRST. At most 100 IDs and 2000 comma-separated characters are sent per lookup.</p>}
              <button className="button button--primary" type="submit" disabled={!changed}>Save {provider.provider} configuration</button>
            </fieldset></form> : null}
            {blocked[provider.provider] && <p role="alert">This revision changed or the save outcome could not be verified. Refresh feed configuration, review the latest values and apply your change again. The previous revision cannot overwrite another administrator’s change.</p>}
          </section>;
        })}
      </>}
      <button className="button button--quiet" type="button" disabled={pending} onClick={refresh}>Refresh feed configuration</button>
    </>}
    {message && <p role="status">{message}</p>}<AsyncState loading={false} error={error} />
  </section>;
}
