"use client";

import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../lib/api";
import { COLLECTOR_PAGE_SIZE, collectorEnrollmentHref, collectorPagePath, collectorSetupCommands, enrollmentBody, isCollectorHostIdentity, readCollector, readCollectorEnrollmentSelection, readCollectorHostFilter, readCollectorPage, readEnrollment, readEnrollmentHeartbeat, readEnrollmentStatus, type Collector, type CollectorEnrollment, type CollectorEnrollmentHeartbeat, type CollectorEnrollmentReceipt, type CollectorEnrollmentState } from "../../lib/runtime";
import { readReleaseSearch } from "../../lib/releases";
import { runtimeArtifactContext, runtimeInventoryPage } from "../../lib/runtime-artifact-links";
import { readEnrollmentInventory, type EnrollmentInventory, type InventorySummary } from "../../lib/runtime-inventory";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { RuntimeScanProfiles } from "./runtime-scan-profiles";

function invalid() { return new ApiError("The Collector response could not be verified. Refresh before retrying.", 502, "INVALID_COLLECTOR_RESPONSE"); }
export function RuntimeScreen() {
  const search = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <RuntimeWorkspace key={`${sessionVersion}\u0000${search}`} search={search} />;
}
function RuntimeWorkspace({ search }: { search: string }) {
  const { connection } = useConnection();
  const router = useRouter();
  const filter = readCollectorHostFilter(search);
  const offset = filter.host === null ? readReleaseSearch(search).offset : 0;
  const context = runtimeArtifactContext(new URLSearchParams(search));
  const [host, setHost] = useState(filter.host ?? "");
  const [invalidHost, setInvalidHost] = useState(false);
  const query = useApiQuery<unknown>(filter.invalid ? null : collectorPagePath(offset, filter.host));
  const data = readCollectorPage(query.data, offset, filter.host);
  const admin = connection?.actor.actor_type === "user" && connection.actor.role === "administrator";
  const savedEnrollmentId = readCollectorEnrollmentSelection(search);
  const navigate = (next: number, hostIdentity = filter.host) => {
    const params = new URLSearchParams();
    if (next) params.set("offset", String(next));
    if (hostIdentity) params.set("hostIdentity", hostIdentity);
    if (!context.invalid) {
      if (context.componentId) params.set("componentId", context.componentId);
      if (context.artifactDigest) params.set("artifactDigest", context.artifactDigest);
      if (context.sbomId) params.set("sbomId", context.sbomId);
    }
    router.push(params.size ? `/runtime?${params}` : "/runtime");
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Runtime estate" title="Collectors" description="Register a Collector for one host and inspect its reported health. Heartbeat registration does not establish workload inventory or a completed image scan." />
    {context.invalid ? <p role="alert">The runtime proof selection is invalid. <Link href="/runtime">Clear selection</Link>.</p> : <>
      {context.componentId && <p>Inspect runtime content links for <Link href={`/components/${context.componentId}`}>component <ShortId value={context.componentId} /></Link>. Choose a host, then an observed image.</p>}
      {context.artifactDigest && <p>Selected artifact <code className="code">{context.artifactDigest}</code>. Choose a host and an observed image configuration, then supply manifest proof for this digest.</p>}
      {context.sbomId && <p>Selected declaration <Link href={`/sboms/${context.sbomId}`}>SBOM <ShortId value={context.sbomId} /></Link>.</p>}
    </>}
    {admin && savedEnrollmentId === null && <p role="alert">The enrollment link must contain one valid enrollment ID.</p>}
    {admin && savedEnrollmentId !== null && <EnrollmentForm savedEnrollmentId={savedEnrollmentId} onCreated={query.reload} />}
    {connection?.actor.actor_type === "user" && ["security_analyst", "project_owner", "administrator"].includes(connection.actor.role ?? "") && <RuntimeScanProfiles />}
    <section className="section" aria-labelledby="collectors-title">
      <div className="section-heading"><h2 id="collectors-title">Registered Collectors</h2><button className="button button--quiet" type="button" disabled={filter.invalid || query.loading} onClick={query.reload}>Refresh Collectors</button></div>
      <form className="filter-bar" onSubmit={event => {
        event.preventDefault();
        const value = host.trim();
        const valid = isCollectorHostIdentity(value);
        setInvalidHost(!valid);
        if (valid) navigate(0, value);
      }}>
        <label className="field"><span>Exact host identity</span><input className="control-input" type="search" value={host} maxLength={128} autoComplete="off" aria-invalid={invalidHost} required onChange={event => { setHost(event.target.value); setInvalidHost(false); }} /></label>
        <button className="button button--quiet" type="submit">Find Collector</button>
        {(filter.host || filter.invalid) && <button className="button button--quiet" type="button" onClick={() => navigate(0, null)}>Clear host filter</button>}
      </form>
      {(invalidHost || filter.invalid) && <p role="alert">Enter a valid stable host identity.</p>}
      <p className="muted">The server assesses contact health: stale after 180 seconds, offline after 900 seconds. Refresh to see the latest assessment.{data && <> Assessed {formatTimestamp(data.assessedAt)}.</>}</p>
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null)} onRetry={query.reload} empty={data?.items.length === 0} emptyTitle={filter.host || offset ? undefined : "No Collectors yet"} emptyMessage={filter.host ? "No Collector matches this host identity." : offset ? "No Collectors on this page." : "A Collector runs on one Docker host and reports heartbeats, and when enabled, host inventory and offline runtime image scans. Registered Collectors and their contact health will appear here. An administrator creates a host enrollment above."} emptyAction={filter.host || offset ? undefined : <Link href="/help#sources">What Collectors do</Link>} />
      {data && <>
        <ul className="stack">{data.items.map(item => <CollectorCard key={`${item.collectorId}\u0000${item.revokedAt ?? "active"}`} collector={item} admin={admin} inventoryHref={(!context.invalid && runtimeInventoryPage(item.collectorId, null, context.componentId, null, context.artifactDigest, null, context.sbomId)) || `/runtime/${item.collectorId}`} onChanged={query.reload} />)}</ul>
        <div className="pagination" aria-label="Collector pages">
          {offset > 0 && <button className="button button--quiet" type="button" disabled={query.loading} onClick={() => navigate(Math.max(0, offset - COLLECTOR_PAGE_SIZE))}>Previous Collectors</button>}
          {data.nextOffset !== null && <button className="button button--quiet" type="button" disabled={query.loading} onClick={() => navigate(data.nextOffset!)}>Next Collectors</button>}
        </div>
      </>}
    </section>
  </div>;
}
function EnrollmentForm({ savedEnrollmentId, onCreated }: { savedEnrollmentId?: string; onCreated: () => void }) {
  const { request, send } = useConnection();
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [origin, setOrigin] = useState("");
  const [inventory, setInventory] = useState(false);
  const tokenHeading = useRef<HTMLHeadingElement>(null);
  const enrollmentHeading = useRef<HTMLHeadingElement>(null);
  const statusButton = useRef<HTMLButtonElement>(null);
  const [issued, setIssued] = useState<CollectorEnrollment | null>(null);
  const [receipt, setReceipt] = useState<CollectorEnrollmentReceipt | null>(null);
  const [enrollmentState, setEnrollmentState] = useState<CollectorEnrollmentState | null>(null);
  const [heartbeat, setHeartbeat] = useState<CollectorEnrollmentHeartbeat | null>(null);
  const [inventoryReceipt, setInventoryReceipt] = useState<EnrollmentInventory | null>(null);
  const [cancelReview, setCancelReview] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const commands = collectorSetupCommands(origin, inventory);
  const invalidOrigin = origin.trim() !== "" && commands === null;

  function checkEnrollment(cancel = false) {
    const id = receipt?.enrollmentId ?? savedEnrollmentId;
    if (!id || cancel && (!receipt || !cancelReview)) return;
    setError(null);
    setEnrollmentState(null);
    setHeartbeat(null);
    setInventoryReceipt(null);
    void run(async signal => {
      const path = `/api/v1/collectors/enrollments/${id}`;
      const response = cancel
        ? await send<unknown>(`${path}/cancel`, { schemaVersion: 'collector-enrollment-cancel-v1' }, signal)
        : await request<unknown>(path, signal);
      const status = readEnrollmentStatus(response, id, receipt ?? undefined);
      if (status === null || cancel && status.state === 'pending') throw invalid();
      return status;
    }, {
      onSuccess: ({ state, ...checkedReceipt }) => {
        setReceipt(checkedReceipt);
        setEnrollmentState(state);
        if (state !== 'pending') {
          setIssued(null);
          setRevealed(false);
          setCancelReview(false);
        }
      },
      onError: setError,
    });
  }

  function checkHeartbeat() {
    if (!receipt || enrollmentState !== 'exchanged' || pending) return;
    setError(null);
    setHeartbeat(null);
    void run(async signal => {
      const result = readEnrollmentHeartbeat(
        await request<unknown>(`/api/v1/collectors/enrollments/${receipt.enrollmentId}/heartbeat`, signal), receipt
      );
      if (!result) throw invalid();
      return result;
    }, { onSuccess: result => {
      if (result.state === 'superseded') setInventoryReceipt(null);
      setHeartbeat(result);
    }, onError: setError });
  }

  function checkInventory() {
    if (!receipt || enrollmentState !== 'exchanged' || pending) return;
    setError(null);
    setInventoryReceipt(null);
    void run(async signal => {
      const result = readEnrollmentInventory(
        await request<unknown>(`/api/v1/collectors/enrollments/${receipt.enrollmentId}/inventory`, signal), receipt
      );
      if (!result) throw invalid();
      return result;
    }, { onSuccess: result => {
      if (result.state === 'superseded') setHeartbeat(null);
      setInventoryReceipt(result);
    }, onError: setError });
  }

  useEffect(() => {
    if (!issued) return;
    const clear = () => { setIssued(null); setRevealed(false); };
    const checkVisibility = () => {
      if (Date.now() >= Date.parse(issued.expiresAt)) clear();
      else if (document.hidden) setRevealed(false);
    };
    const timer = window.setTimeout(clear, Math.min(15 * 60_000, Date.parse(issued.expiresAt) - Date.now()));
    document.addEventListener("visibilitychange", checkVisibility);
    window.addEventListener("pagehide", clear);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", checkVisibility);
      window.removeEventListener("pagehide", clear);
    };
  }, [issued]);

  return <section className="section" aria-labelledby="collector-enrollment-title" aria-busy={pending}>
    <div className="section-heading"><h2 id="collector-enrollment-title" ref={enrollmentHeading} tabIndex={-1}>{savedEnrollmentId ? 'Enrollment status' : 'Enroll one host'}</h2>{savedEnrollmentId && <Link href="/runtime">Enroll a host</Link>}</div>
    {!savedEnrollmentId && <>
    <p>Choose the stable identity used by the Collector on this host. Enrollment expires after 15 minutes and can be exchanged only once.</p>
    <details><summary>Set up the Collector</summary>
      <p>Run these commands on the Collector host. Run the route probe before creating a token. Use <code className="code">python -m repocheck_collector.main identity</code> to obtain the stable host identity.</p>
      <label className="field">
        <span>Approved Collector API origin</span>
        <input className="control-input" value={origin} maxLength={2048} autoComplete="off" spellCheck={false} placeholder="https://collector.example.com"
          aria-invalid={invalidOrigin} aria-describedby={invalidOrigin ? "collector-origin-error" : undefined}
          onChange={event => setOrigin(event.target.value)} />
      </label>
      {invalidOrigin && <p id="collector-origin-error" role="alert">Enter an HTTPS origin without a path, query or credentials.</p>}
      {commands && <div className="stack">
        <details><summary>Check an existing Collector before upgrade</summary>
          <p>Run these checks with the candidate image and the existing private state volume. Compare the host and Collector IDs with the current installation. Once they match, stop the current process before running a heartbeat or inventory check with the candidate.</p>
          <label className="field"><span>Check the installed Collector version</span>
            <input className="control-input" readOnly value={commands.version} onFocus={event => event.currentTarget.select()} /></label>
          <label className="field"><span>Verify the stored Collector server offline</span>
            <input className="control-input" readOnly value={commands.localStatus} onFocus={event => event.currentTarget.select()} /></label>
        </details>
        <label className="field"><span>Probe enrollment and heartbeat routes{inventory ? " and inventory" : ""}</span>
          <input className="control-input" readOnly value={commands.probe} onFocus={event => event.currentTarget.select()} /></label>
        {commands.socketProbe && <label className="field"><span>Check the local inventory socket before enrollment</span>
          <input className="control-input" readOnly value={commands.socketProbe} aria-describedby="collector-socket-help" onFocus={event => event.currentTarget.select()} /></label>}
        <label className="field"><span>Exchange the one-time token through stdin</span>
          <input className="control-input" readOnly value={commands.enroll} onFocus={event => event.currentTarget.select()} /></label>
        <label className="field"><span>Check the first authenticated heartbeat</span>
          <input className="control-input" readOnly value={commands.heartbeat} onFocus={event => event.currentTarget.select()} /></label>
        {commands.inventoryCheck && <>
          <p id="collector-socket-help">Replace <code className="code">/operator/provisioned/socket</code> with the Docker socket provisioned for this Collector. Stop continuous reporting before this check. After <code className="code">Collector inventory: complete</code>, enter the printed snapshot ID and manifest SHA-256 under Snapshot history in the host inventory.</p>
          <label className="field"><span>Submit the first Docker inventory</span>
            <input className="control-input" readOnly value={commands.inventoryCheck} aria-describedby="collector-socket-help" onFocus={event => event.currentTarget.select()} /></label>
        </>}
        <label className="field"><span>Start continuous Collector reporting</span>
          <input className="control-input" readOnly value={commands.start} aria-describedby={commands.inventoryCheck ? "collector-socket-help" : undefined} onFocus={event => event.currentTarget.select()} /></label>
        <p>Keep the local state file private. Start continuous reporting after the checks pass, using the same state file as enrollment.</p>
      </div>}
    </details>
    <form className="filter-bar" onSubmit={event => {
      event.preventDefault(); if (pending || issued) return;
      let body: ReturnType<typeof enrollmentBody>;
      try { body = enrollmentBody(name.trim(), host.trim(), inventory); }
      catch { setError(new ApiError("Enter a name and a valid stable host identity.", 400, "INVALID_COLLECTOR_FORM")); return; }
      setError(null); setReceipt(null); setEnrollmentState(null); setHeartbeat(null); setInventoryReceipt(null); setCancelReview(false);
      void run(signal => send<unknown>("/api/v1/collectors/enrollments", body, signal), {
        onSuccess: response => {
          const value = readEnrollment(response, body.displayName, body.hostIdentity, body.schemaVersion === "collector-enrollment-request-v2");
          if (!value || Date.now() >= Date.parse(value.expiresAt)) throw invalid();
          setIssued(value);
          setReceipt({ enrollmentId: value.enrollmentId, hostIdentity: value.hostIdentity, expiresAt: value.expiresAt });
          onCreated();
        },
        onError: setError,
      });
    }}>
      <label className="field"><span>Collector name</span><input className="control-input" value={name} maxLength={120} required disabled={pending} autoComplete="off" onChange={event => setName(event.target.value)} /></label>
      <label className="field"><span>Stable host identity</span><input className="control-input" value={host} maxLength={128} required pattern="[A-Za-z0-9][A-Za-z0-9._:\-]*" disabled={pending} autoComplete="off" onChange={event => setHost(event.target.value)} placeholder="production-host-01" /></label>
      <label className="field"><span><input type="checkbox" checked={inventory} disabled={pending || issued !== null} onChange={event => setInventory(event.target.checked)} /> Allow Docker inventory for this host</span><span className="muted">Grants the docker-list-v1 metadata profile. The operator must separately opt in to a local socket. Existing heartbeat credentials keep their current rights.</span></label>
      <button className="button button--primary" type="submit" disabled={pending || issued !== null}>{pending ? "Creating enrollment…" : "Create host enrollment"}</button>
    </form>
    </>}
    {issued && <div className="card">
      <h3 ref={tokenHeading} tabIndex={-1}>One-time enrollment token</h3><p>Host <code className="code">{issued.hostIdentity}</code> · expires {formatTimestamp(issued.expiresAt)}. Transfer it privately to the Collector. This page clears it on expiry, navigation or disconnect.</p>
      {issued.inventoryProfile && <p>Docker inventory is enabled for this token. Use <code className="code">enroll --inventory</code> and select the socket locally when collecting inventory. No socket is mounted or discovered by this page.</p>}
      {revealed ? <label className="field"><span>Enrollment token</span><textarea className="control-input" readOnly value={issued.enrollmentToken} autoComplete="off" spellCheck={false} rows={3} /></label>
        : <button className="button button--quiet" type="button" onClick={() => {
          if (!document.hidden && Date.now() < Date.parse(issued.expiresAt)) {
            tokenHeading.current?.focus();
            setRevealed(true);
          }
        }}>Reveal enrollment token</button>}
      <button className="button button--quiet" type="button" onClick={() => {
        const target = statusButton.current;
        (target && !target.disabled ? target : enrollmentHeading.current)?.focus();
        setIssued(null);
        setRevealed(false);
      }}>Clear enrollment token</button>
    </div>}
    {savedEnrollmentId && receipt && <p>Host <code className="code">{receipt.hostIdentity}</code> · expires {formatTimestamp(receipt.expiresAt)}.</p>}
    {(receipt || savedEnrollmentId) && <div className="button-row">
      <button ref={statusButton} className="button button--quiet" type="button" disabled={pending} onClick={() => checkEnrollment()}>Check enrollment status</button>
      {receipt && !savedEnrollmentId && <Link prefetch={false} href={collectorEnrollmentHref(receipt.enrollmentId)}>Open enrollment status link</Link>}
      {receipt && <Link prefetch={false} href={`/audit?${new URLSearchParams({ targetId: receipt.enrollmentId })}`}>View enrollment audit events</Link>}
      {receipt && enrollmentState === 'exchanged' && <button className="button button--quiet" type="button" disabled={pending} onClick={checkHeartbeat}>Check this host’s heartbeat</button>}
      {receipt && enrollmentState === 'exchanged' && <button className="button button--quiet" type="button" disabled={pending} onClick={checkInventory}>Check inventory for this enrollment</button>}
      {receipt && !cancelReview && (enrollmentState === 'pending' || !savedEnrollmentId && enrollmentState === null) && <button className="button button--quiet" type="button" disabled={pending} onClick={() => { setRevealed(false); setCancelReview(true); }}>Cancel pending enrollment</button>}
    </div>}
    {receipt && cancelReview && <div className="card">
      <p>Invalidate the one-time token issued for <code className="code">{receipt.hostIdentity}</code>? For a Collector that already exchanged its token, use the separate host revoke action.</p>
      <div className="button-row">
        <button className="button button--primary" type="button" disabled={pending} onClick={() => checkEnrollment(true)}>Confirm enrollment cancellation</button>
        <button className="button button--quiet" type="button" disabled={pending} onClick={() => setCancelReview(false)}>Keep enrollment</button>
      </div>
    </div>}
    {enrollmentState && <p role="status">{{
      pending: 'The Collector has yet to exchange this token.',
      exchanged: 'The Collector exchanged this token. Check the host heartbeat separately.',
      cancelled: 'This enrollment was cancelled. Create a new enrollment if the host still needs one.',
      expired: 'This enrollment expired before the Collector exchanged it.',
    }[enrollmentState]}</p>}
    {heartbeat && <div className="card" role="status">
      <h3>Enrollment heartbeat</h3>
      {heartbeat.state === 'current' ? <>
        <p><StateBadge state={heartbeat.collector.status} /> · {heartbeat.collector.lastSeenAt ? `Last contact ${formatTimestamp(heartbeat.collector.lastSeenAt)}` : 'No heartbeat received'} · Assessed {formatTimestamp(heartbeat.collector.assessedAt)}</p>
        <p>Last accepted sequence {heartbeat.collector.lastSequence}.</p>
        <Link prefetch={false} href={`/runtime?${new URLSearchParams({ hostIdentity: heartbeat.collector.hostIdentity })}`}>Open this host in the Collector registry</Link>
      </> : <p>{heartbeat.state === 'superseded'
        ? 'A later enrollment replaced this registration. Open the newer enrollment to check its heartbeat.'
        : 'No linked registration is available for this enrollment.'}</p>}
    </div>}
    {inventoryReceipt && <EnrollmentInventoryResult result={inventoryReceipt} />}
    {error?.code === "INVALID_COLLECTOR_FORM" ? <p role="alert">Enter a name and a stable host identity starting with a letter or number, followed by letters, numbers, dots, underscores, colons or hyphens.</p> : <AsyncState loading={false} error={error} />}
  </section>;
}
function EnrollmentInventoryResult({ result }: { result: EnrollmentInventory }) {
  const snapshotLink = (collectorId: string, snapshot: InventorySummary) => {
    const href = runtimeInventoryPage(collectorId, snapshot.snapshotId, null, null, null, snapshot.manifestDigest);
    return href && <Link prefetch={false} href={href}>Open snapshot <ShortId value={snapshot.snapshotId} /></Link>;
  };
  return <div className="card" role="status">
    <h3>Enrollment inventory</h3>
    {result.state === 'current' ? <>
      {result.lastAttempt ? <p>Latest attempt {formatTimestamp(result.lastAttempt.receivedAt)} · {result.lastAttempt.complete ? 'Complete' : 'Partial'} · {snapshotLink(result.collectorId, result.lastAttempt)}</p>
        : <p>No inventory received for this enrollment.</p>}
      {result.lastAttempt && !result.lastAttempt.complete && (result.lastComplete
        ? <p>Last complete observation {formatTimestamp(result.lastComplete.receivedAt)} · {snapshotLink(result.collectorId, result.lastComplete)}</p>
        : <p>No complete observation for this enrollment.</p>)}
    </> : <p>{{
      unavailable: 'No linked inventory registration is available for this enrollment.',
      superseded: 'A later enrollment replaced this registration. Check the newer enrollment for its inventory.',
      not_enabled: 'Inventory was not enabled for this registration.',
    }[result.state]}</p>}
  </div>;
}
function CollectorCard({ collector, admin, inventoryHref, onChanged }: { collector: Collector; admin: boolean; inventoryHref: string; onChanged: () => void }) {
  const { send } = useConnection();
  const { pending, run } = useApiOperation();
  const [review, setReview] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [revoked, setRevoked] = useState(false);
  const revoke = () => {
    if (!review || pending) return;
    setError(null);
    void run(signal => send<unknown>(`/api/v1/collectors/${collector.collectorId}/revoke`, { schemaVersion: "collector-revoke-v1" }, signal), {
      onSuccess: response => { const value = readCollector(response); if (!value || value.collectorId !== collector.collectorId || value.hostIdentity !== collector.hostIdentity || value.status !== "revoked") throw invalid(); setRevoked(true); setReview(false); onChanged(); },
      onError: setError,
    });
  };
  return <li className="card" aria-busy={pending}>
    <h3>{collector.displayName}</h3><p><StateBadge state={collector.status} /> · <ShortId value={collector.collectorId} /></p>
    <p><Link href={inventoryHref}>Open host inventory</Link> · {collector.inventoryProfile ? "Docker inventory enabled" : "Heartbeat only"}</p>
    {collector.status === "incompatible" && <p>Update the Collector to a client that supports protocol 1 before relying on its health reports.</p>}
    {(collector.status === "stale" || collector.status === "offline") && <p>Contact is overdue. Check the Collector process and its connection to this server; this status does not establish the health of its workloads.</p>}
    <dl className="key-values">
      <div><dt>Host</dt><dd><code className="code">{collector.hostIdentity}</code></dd></div>
      <div><dt>Last contact</dt><dd>{collector.lastSeenAt ? formatTimestamp(collector.lastSeenAt) : "No heartbeat received"}</dd></div>
      <div><dt>Client</dt><dd>{collector.collectorVersion} · protocol {collector.protocolVersion}</dd></div>
      <div><dt>Capabilities</dt><dd>{collector.capabilities.map(humanize).join(", ")}</dd></div>
      <div><dt>Last accepted sequence</dt><dd>{collector.lastSequence}</dd></div>
      {collector.revokedAt && <div><dt>Revoked</dt><dd>{formatTimestamp(collector.revokedAt)}</dd></div>}
    </dl>
    {admin && collector.status !== "revoked" && !revoked && (review ? <div>
      <p>Revoke access for {collector.displayName} on <code className="code">{collector.hostIdentity}</code>? This immediately blocks its credential. Its history remains available. Reconnecting requires a new enrollment.</p>
      <button className="button button--primary" type="button" disabled={pending} onClick={revoke}>Confirm revoke Collector</button>{" "}<button className="button button--quiet" type="button" disabled={pending} onClick={() => setReview(false)}>Cancel revocation</button>
    </div> : <button className="button button--quiet" type="button" onClick={() => setReview(true)}>Revoke Collector</button>)}
    {revoked && <p role="status">Collector access was revoked.</p>}
    <AsyncState loading={false} error={error} onRetry={revoke} />
  </li>;
}
