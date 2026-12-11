"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../lib/api";
import { isArtifactDigest } from "../../lib/artifact-digest";
import { runtimeNexusObservationPage, runtimeScenePath } from "../../lib/nexus-runtime";
import { readCollector } from "../../lib/runtime";
import { canRequestRuntimeScan, matchesCurrentRuntimeInventory, readRuntimeObservationScans, type RuntimeObservationScanScope } from "../../lib/runtime-scans";
import { runtimeArtifactPage, runtimeInventoryPage } from "../../lib/runtime-artifact-links";
import { INVENTORY_PAGE_SIZE, MAX_INVENTORY_OFFSET, OBSERVATION_SCAN_PAGE_SIZE, inventoryEventImageSnapshots, inventoryPageHref, inventorySelection, inventoryWasRetired, readCompleteInventoryReceipt, readInventoryDetail, readInventoryEvents, readInventoryHistory, readInventoryStatus, readRuntimeImages, readRuntimeWorkloads, type InventoryPage, type InventoryPageKey, type RuntimeImage, type RuntimeWorkload } from "../../lib/runtime-inventory";
import { observationScanDetailHref, type ScanReturnContext } from "../../lib/runtime-inventory";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { AuditRecordLink } from "../audit-record-link";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { RuntimeScanControls } from "./runtime-scan-controls";
import { RuntimeNormalizedHistory } from "./runtime-normalized-history";

function invalid() { return new ApiError("The host inventory could not be verified. Refresh before continuing.", 502, "INVALID_INVENTORY_RESPONSE"); }
export function RuntimeInventoryScreen({ collectorId }: { collectorId: string }) {
  const search = useSearchParams().toString();
  const workspaceScope = new URLSearchParams(search);
  workspaceScope.delete('observationScanOffset');
  workspaceScope.delete('observationScanId');
  const { sessionVersion } = useConnection();
  return <InventoryWorkspace key={`${sessionVersion}\u0000${collectorId}\u0000${workspaceScope}`} collectorId={collectorId} search={search} />;
}
function InventoryWorkspace({ collectorId, search }: { collectorId: string; search: string }) {
  const router = useRouter();
  const { connection } = useConnection();
  const selected = inventorySelection(search);
  const [snapshotInput, setSnapshotInput] = useState(selected.invalid ? "" : selected.snapshotId ?? "");
  const [manifestInput, setManifestInput] = useState(selected.invalid ? "" : selected.manifestDigest ?? "");
  const [receiptError, setReceiptError] = useState<'snapshot' | 'digest' | 'receipt' | null>(null);
  const [receiptLoaded, setReceiptLoaded] = useState(false);
  const base = `/api/v1/collectors/${collectorId}`;
  const collectorQuery = useApiQuery<unknown>(base);
  const collectorValue = collectorQuery.data === null ? null : readCollector(collectorQuery.data);
  const collector = collectorValue?.collectorId === collectorId ? collectorValue : null;
  const statusQuery = useApiQuery<unknown>(collector ? `${base}/inventory` : null);
  const status = statusQuery.data === null ? null : readInventoryStatus(statusQuery.data, collectorId, collector?.hostIdentity);
  const host = collector?.hostIdentity;
  const historyQuery = useApiQuery<unknown>(host && !selected.invalid ? `${base}/inventory/snapshots?limit=${INVENTORY_PAGE_SIZE}&offset=${selected.historyOffset}` : null);
  const history = historyQuery.data === null || !host ? null : readInventoryHistory(historyQuery.data, collectorId, host, selected.historyOffset);
  const target = selected.invalid ? null : selected.snapshotId ?? status?.lastComplete?.snapshotId ?? null;
  const needsDetail = Boolean(host && !selected.invalid && selected.snapshotId);
  const detailQuery = useApiQuery<unknown>(needsDetail ? `${base}/inventory/snapshots/${target}` : null);
  const detail = detailQuery.data === null || !host || !target ? null : readInventoryDetail(detailQuery.data, collectorId, host, target, selected.manifestDigest);
  const selectedImage = detail?.snapshot.complete && selected.configDigest
    ? detail.images.find(item => item.configDigest === selected.configDigest)
    : undefined;
  const retiredDetail = needsDetail && inventoryWasRetired(detailQuery.error);
  const summary = needsDetail ? detail?.snapshot ?? null : target ? status?.lastComplete ?? null : null;
  const latest = status?.lastComplete;
  const currentInventory = matchesCurrentRuntimeInventory(summary, latest);
  const freshInventory = status?.freshness === "fresh" && collector?.revokedAt === null && currentInventory;
  const mayScan = freshInventory && canRequestRuntimeScan(connection?.actor);
  const draftConfig = mayScan ? selectedImage?.configDigest : undefined;
  const pagePath = (kind: 'workloads' | 'images', offset: number) => `${base}/inventory/${kind}?limit=${INVENTORY_PAGE_SIZE}&offset=${offset}&snapshotId=${target}`;
  const workloadQuery = useApiQuery<unknown>(target && summary?.complete && !needsDetail ? pagePath('workloads', selected.workloadOffset) : null);
  const imageQuery = useApiQuery<unknown>(target && summary?.complete && !needsDetail ? pagePath('images', selected.imageOffset) : null);
  const fromDetail = <T,>(items: T[], offset: number): InventoryPage<T> | null => !detail ? null : ({ items: items.slice(offset, offset + INVENTORY_PAGE_SIZE), nextOffset: offset + INVENTORY_PAGE_SIZE < items.length ? offset + INVENTORY_PAGE_SIZE : null, snapshotId: target, observedAt: detail.snapshot.observedAt, receivedAt: detail.snapshot.receivedAt });
  const workloadValue = detail ? fromDetail(detail.workloads, selected.workloadOffset) : workloadQuery.data === null || !host ? null : readRuntimeWorkloads(workloadQuery.data, collectorId, host, target, selected.workloadOffset);
  const imageValue = detail ? fromDetail(detail.images, selected.imageOffset) : imageQuery.data === null || !host ? null : readRuntimeImages(imageQuery.data, collectorId, host, target, selected.imageOffset);
  const workloads = workloadValue && (!summary || workloadValue.observedAt === summary.observedAt && workloadValue.receivedAt === summary.receivedAt) ? workloadValue : null;
  const images = imageValue && (!summary || imageValue.observedAt === summary.observedAt && imageValue.receivedAt === summary.receivedAt) ? imageValue : null;
  const eventsQuery = useApiQuery<unknown>(host && !selected.invalid ? `${base}/inventory/events?limit=${INVENTORY_PAGE_SIZE}&offset=${selected.eventOffset}` : null);
  const events = eventsQuery.data === null || !host ? null : readInventoryEvents(eventsQuery.data, collectorId, host, selected.eventOffset);
  const refresh = () => { collectorQuery.reload(); statusQuery.reload(); historyQuery.reload(); detailQuery.reload(); workloadQuery.reload(); imageQuery.reload(); eventsQuery.reload(); };
  const navigate = (key: InventoryPageKey, offset: number) =>
    router.push(inventoryPageHref(collectorId, search, key, offset, summary));
  const artifactLink = (configDigest: string) => target && summary?.complete
    ? runtimeArtifactPage(collectorId, target, configDigest, selected.componentId, selected.artifactDigest, summary.manifestDigest, selected.sbomId)
    : undefined;
  const observationNexusLink = (entity: { configDigest: string } | { containerId: string }) => target && summary?.complete
    ? runtimeNexusObservationPage({ collectorId, snapshotId: target, manifestDigest: summary.manifestDigest, ...entity })
    : null;
  const configScanDraftLink = (configDigest: string) => mayScan && summary
    ? runtimeInventoryPage(collectorId, summary.snapshotId, selected.componentId, configDigest, selected.artifactDigest, summary.manifestDigest, selected.sbomId)
    : null;
  const snapshotLink = (id: string | null, digest: string | null = null) => runtimeInventoryPage(collectorId, id, selected.componentId, null, selected.artifactDigest,
    digest ?? (id === selected.snapshotId ? selected.manifestDigest : null), selected.sbomId) ?? `/runtime/${collectorId}`;
  const collectorParams = new URLSearchParams();
  if (!selected.invalid && selected.artifactDigest) collectorParams.set('artifactDigest', selected.artifactDigest);
  if (!selected.invalid && selected.componentId) collectorParams.set('componentId', selected.componentId);
  if (!selected.invalid && selected.sbomId) collectorParams.set('sbomId', selected.sbomId);
  const directory = collectorParams.size ? `/runtime?${collectorParams}` : '/runtime';
  const nexusHref = !selected.invalid && (!needsDetail || summary?.complete) ? runtimeScenePath({
    hosts: [collectorId], snapshots: needsDetail && summary?.complete ? [{ collectorId, snapshotId: summary.snapshotId, manifestDigest: summary.manifestDigest }] : [],
    findingId: null, focus: null, invalid: false,
  }) : null;
  return <div className="workspace-page">
    <PageHeader eyebrow="Runtime estate" title={collector ? `${collector.displayName} inventory` : "Host inventory"} description="Collector-reported observations. Image configuration IDs, registry manifest references and mutable tags are kept separate. Inventory is not a scan, signature verification or a release approval." actions={<><Link href={directory} className="button button--quiet">Back to Collectors</Link><AuditRecordLink targetId={collector?.collectorId} /><button className="button button--quiet" type="button" onClick={refresh}>Refresh host inventory</button></>} />
    {selected.invalid && <p role="alert">The inventory selection in this link is invalid. <Link href={`/runtime/${collectorId}`}>Open the latest host inventory</Link>.</p>}
    {!selected.invalid && selected.componentId && <p>Selected component <Link href={`/components/${selected.componentId}`}><ShortId value={selected.componentId} /></Link>. Choose an observed image below and verify its exact content proof before attributing an SBOM declaration to this snapshot.</p>}
    {!selected.invalid && selected.artifactDigest && <p>Selected artifact <code className="code">{selected.artifactDigest}</code>. Use a complete snapshot and open a configuration to verify its manifest proof.</p>}
    {!selected.invalid && selected.sbomId && <p>Selected declaration <Link href={`/sboms/${selected.sbomId}`} prefetch={false}>SBOM <ShortId value={selected.sbomId} /></Link>.</p>}
    {collector && <p><Link href={`/runtime/${collectorId}/estate`}>Open host estate policy and action queue</Link>{nexusHref && <> · <Link href={nexusHref}>Explore this inventory in Nexus</Link></>}</p>}
    <AsyncState loading={collectorQuery.loading} error={collectorQuery.error ?? (!collectorQuery.loading && collectorQuery.data !== null && !collector ? invalid() : null)} onRetry={collectorQuery.reload} />
    <AsyncState loading={statusQuery.loading} error={statusQuery.error ?? (!statusQuery.loading && statusQuery.data !== null && !status ? invalid() : null)} onRetry={statusQuery.reload} />
    {collector && status && <section className="section" aria-labelledby="inventory-status-title">
      <div className="section-heading"><h2 id="inventory-status-title">Host inventory status</h2><StateBadge state={status.freshness} /></div>
      <dl className="key-values">
        <div><dt>Host identity</dt><dd><code className="code">{collector.hostIdentity}</code></dd></div>
        <div><dt>Collector contact</dt><dd><StateBadge state={collector.status} /> · {collector.lastSeenAt ? formatTimestamp(collector.lastSeenAt) : "No heartbeat"}</dd></div>
        <div><dt>Inventory permission</dt><dd>{status.inventoryProfile ?? "Heartbeat only; inventory not enabled"}</dd></div>
        <div><dt>Assessed</dt><dd>{formatTimestamp(status.assessedAt)}</dd></div>
        <div><dt>Latest attempt</dt><dd>{status.lastAttempt ? <><Link href={snapshotLink(status.lastAttempt.snapshotId, status.lastAttempt.manifestDigest)}><ShortId value={status.lastAttempt.snapshotId} /></Link> · received {formatTimestamp(status.lastAttempt.receivedAt)} · {status.lastAttempt.complete ? "Complete enumeration" : "Partial attempt"}</> : "No inventory received"}</dd></div>
        <div><dt>Latest complete enumeration</dt><dd>{status.lastComplete ? <><Link href={snapshotLink(status.lastComplete.snapshotId, status.lastComplete.manifestDigest)}><ShortId value={status.lastComplete.snapshotId} /></Link> · observed {formatTimestamp(status.lastComplete.observedAt)}</> : "Unknown; no complete enumeration received"}</dd></div>
      </dl>
      {status.lastAttempt && !status.lastAttempt.complete && <p role="status">The latest attempt was incomplete: {status.lastAttempt.gaps.map(humanize).join(", ")}. Previously observed workloads remain retained; missing data does not establish disappearance or resolution.</p>}
      {status.freshness === "stale" && <p>Inventory is stale or the Collector is revoked. These retained observations do not establish the host's current state.</p>}
    </section>}
    {needsDetail && <p>Viewing a fixed retained snapshot. <Link href={snapshotLink(null)}>Follow the latest complete enumeration</Link>.</p>}
    {needsDetail && !retiredDetail && (selected.manifestDigest && detailQuery.data !== null && !detail
      ? <p role="alert">The retained inventory could not be matched to the supplied snapshot ID and manifest SHA-256.</p>
      : <AsyncState loading={detailQuery.loading} error={detailQuery.error ?? (!detailQuery.loading && detailQuery.data !== null && !detail ? invalid() : null)} onRetry={detailQuery.reload} />)}
    {retiredDetail && target && <RuntimeNormalizedHistory collectorId={collectorId} snapshotId={target}
      configDigest={selected.configDigest} componentId={selected.componentId} artifactDigest={selected.artifactDigest} sbomId={selected.sbomId}
      expectedManifestDigest={selected.manifestDigest ?? history?.items.find(item => item.snapshotId === target)?.manifestDigest} />}
    {summary && <section className="section" aria-labelledby="inventory-snapshot-title">
      <div className="section-heading"><h2 id="inventory-snapshot-title">Retained inventory snapshot</h2></div>
      <p><ShortId value={summary.snapshotId} /> · {summary.complete ? "Complete enumeration" : "Partial observations"} · {summary.workloadCount} workloads · {summary.imageCount} image configurations</p>
      <p className="muted">Observed {formatTimestamp(summary.observedAt)}; received {formatTimestamp(summary.receivedAt)}. Credential generation <ShortId value={summary.credentialGeneration} />; sequence {summary.sequence}.</p>
      <p>Manifest SHA-256 <code className="code">{summary.manifestDigest}</code></p>
      {selected.manifestDigest && <p role="status">Snapshot ID and manifest SHA-256 match the Collector receipt.</p>}
      {!summary.complete && <p>Gaps: {summary.gaps.map(humanize).join(", ")}. The rows below are positive observations from a partial attempt; absence has no meaning.</p>}
      <p className="muted">Started time, health details and restart policy are unavailable in docker-list-v1. No environment values, commands, mount contents or logs are included.</p>
    </section>}
    <section className="section" aria-labelledby="runtime-workloads-title">
      <div className="section-heading"><h2 id="runtime-workloads-title">Observed workloads</h2></div>
      {retiredDetail && <p>Detailed workload fields are no longer available for this historical snapshot. Retained normalized identities and states are shown above.</p>}
      {!target && status && <p>No complete inventory is available. Workload presence is unknown.</p>}
      <AsyncState loading={workloadQuery.loading} error={workloadQuery.error ?? (!workloadQuery.loading && workloadQuery.data !== null && !workloads ? invalid() : null)} onRetry={workloadQuery.reload} empty={workloads?.items.length === 0} emptyMessage="No workload observations on this snapshot page." />
      {workloads && <ul className="stack">{workloads.items.map(item => <WorkloadCard key={item.containerId} item={item} artifactHref={artifactLink(item.imageConfigDigest)} nexusHref={observationNexusLink({ containerId: item.containerId })} />)}</ul>}
      {(workloads || summary && selected.workloadOffset > 0) && <Pages label="workloads" offset={selected.workloadOffset} next={workloads?.nextOffset ?? null} loading={workloadQuery.loading} navigate={offset => navigate('workloadOffset', offset)} />}
    </section>
    <section className="section" aria-labelledby="runtime-images-title">
      <div className="section-heading"><h2 id="runtime-images-title">{selected.configDigest && !selected.invalid ? "Selected image configuration" : "Observed image configurations"}</h2></div>
      {retiredDetail && <p>Detailed image fields are unavailable for this historical snapshot. Retained configuration identities are shown in normalized history above.</p>}
      {!target && status && <p>No complete inventory is available. Local image presence is unknown.</p>}
      {selected.configDigest && !selected.invalid && target ? <>
        <p><Link href={snapshotLink(target, summary?.manifestDigest)}>Browse all configurations in this snapshot</Link></p>
        {selectedImage ? <ul className="stack"><ImageCard item={selectedImage} artifactHref={artifactLink(selectedImage.configDigest)} nexusHref={observationNexusLink({ configDigest: selectedImage.configDigest })} scanDraftHref={draftConfig ? "#runtime-scan-request-title" : null} /></ul>
          : detail && <p>{detail.snapshot.complete ? "This configuration was not recorded in the selected snapshot." : "An exact configuration link requires a complete enumeration."}</p>}
      </> : <>
        <AsyncState loading={imageQuery.loading} error={imageQuery.error ?? (!imageQuery.loading && imageQuery.data !== null && !images ? invalid() : null)} onRetry={imageQuery.reload} empty={images?.items.length === 0} emptyMessage="No image observations on this snapshot page." />
        {images && <ul className="stack">{images.items.map(item => <ImageCard key={item.configDigest} item={item} artifactHref={artifactLink(item.configDigest)} nexusHref={observationNexusLink({ configDigest: item.configDigest })} scanDraftHref={configScanDraftLink(item.configDigest)} />)}</ul>}
        {(images || summary && selected.imageOffset > 0) && <Pages label="images" offset={selected.imageOffset} next={images?.nextOffset ?? null} loading={imageQuery.loading} navigate={offset => navigate('imageOffset', offset)} />}
      </>}
    </section>
    {detail && selectedImage && !detailQuery.error && <ObservationScans scope={{collectorId, snapshotId: detail.snapshot.snapshotId, configDigest: selectedImage.configDigest, manifestDigest: detail.snapshot.manifestDigest}}
      context={selected} offset={selected.observationScanOffset} focusScanId={selected.observationScanId}
      navigate={offset => navigate('observationScanOffset', offset)} />}
    {collector && status && !selected.invalid && (!selected.snapshotId || currentInventory && (!selected.configDigest || selectedImage))
      ? <RuntimeScanControls key={`${collector.collectorId}\u0000${latest?.snapshotId ?? 'none'}\u0000${latest?.manifestDigest ?? 'none'}\u0000${collector.revokedAt ?? 'active'}\u0000${draftConfig ?? 'none'}`} collectorId={collector.collectorId} hostIdentity={collector.hostIdentity} snapshot={status.lastComplete} componentId={selected.componentId} artifactDigest={selected.artifactDigest} sbomId={selected.sbomId} fresh={freshInventory} draftConfigDigest={draftConfig} onRefreshInventory={refresh} />
      : selected.snapshotId && <p>Runtime scan controls use the latest complete inventory. <Link href={snapshotLink(null)}>Open the current host view</Link> to request or inspect current scans.</p>}
    <section className="section" aria-labelledby="inventory-history-title">
      <div className="section-heading"><h2 id="inventory-history-title">Snapshot history</h2></div>
      {collector && !selected.invalid && <form className="filter-bar" onSubmit={event => {
        event.preventDefault();
        const snapshotId = snapshotInput.trim();
        const digest = manifestInput.trim() || null;
        if (digest !== null && !isArtifactDigest(digest)) { setReceiptError('digest'); return; }
        const href = snapshotId ? runtimeInventoryPage(collectorId, snapshotId, selected.componentId, null, selected.artifactDigest, digest, selected.sbomId) : null;
        setReceiptError(href === null ? 'snapshot' : null);
        if (href) router.push(href);
      }}>
        <label className="field"><span>Inventory snapshot ID</span><input className="control-input" value={snapshotInput} required autoComplete="off" spellCheck={false}
          aria-invalid={receiptError === 'snapshot' || receiptError === 'receipt'}
          aria-describedby={receiptError === 'snapshot' || receiptError === 'receipt' ? "snapshot-receipt-help snapshot-receipt-error" : "snapshot-receipt-help"}
          onChange={event => { setSnapshotInput(event.target.value); setReceiptError(null); setReceiptLoaded(false); }}
          onPaste={event => {
            const pasted = event.clipboardData.getData('text/plain');
            if (!/[\r\n]/.test(pasted.trimEnd())) return;
            event.preventDefault();
            const receipt = readCompleteInventoryReceipt(pasted);
            setSnapshotInput(receipt?.snapshotId ?? "");
            setManifestInput(receipt?.manifestDigest ?? "");
            setReceiptError(receipt ? null : 'receipt');
            setReceiptLoaded(receipt !== null);
          }} /></label>
        <label className="field"><span>Inventory manifest SHA-256 (optional)</span><input className="control-input" value={manifestInput} autoComplete="off" spellCheck={false}
          aria-invalid={receiptError === 'digest'} aria-describedby={receiptError === 'digest' ? "snapshot-receipt-error" : undefined}
          onChange={event => { setManifestInput(event.target.value); setReceiptError(null); setReceiptLoaded(false); }} /></label>
        <button className="button button--quiet" type="submit">Open snapshot</button>
        <p id="snapshot-receipt-help">Paste the four lines from a successful Collector inventory check into the snapshot ID field, or enter the ID and digest separately.</p>
        {receiptLoaded && <p role="status">Receipt fields filled. Open the snapshot to check them against the retained inventory.</p>}
        {receiptError && <p role="alert" id="snapshot-receipt-error">{receiptError === 'receipt' ? 'Paste only the four lines from a healthy heartbeat and complete inventory.' : receiptError === 'snapshot' ? 'Enter the snapshot UUID printed by the Collector.' : 'Enter sha256: followed by the 64 lowercase hex characters printed by the Collector.'}</p>}
      </form>}
      <AsyncState loading={historyQuery.loading} error={historyQuery.error ?? (!historyQuery.loading && historyQuery.data !== null && !history ? invalid() : null)} onRetry={historyQuery.reload} empty={history?.items.length === 0} emptyMessage="No retained inventory attempts." />
      {history && <ul className="stack">{history.items.map(item => <li key={item.snapshotId}><Link href={snapshotLink(item.snapshotId, item.manifestDigest)}>Snapshot <ShortId value={item.snapshotId} /></Link> · {item.complete ? "Complete" : "Partial"} · {formatTimestamp(item.observedAt)} · {item.workloadCount} workloads · {item.gaps.map(humanize).join(", ")}</li>)}</ul>}
      {host && !selected.invalid && (history || selected.historyOffset > 0) && <Pages label="snapshots" offset={selected.historyOffset} next={history?.nextOffset ?? null} loading={historyQuery.loading} navigate={offset => navigate('historyOffset', offset)} />}
    </section>
    <section className="section" aria-labelledby="inventory-events-title">
      <div className="section-heading"><h2 id="inventory-events-title">Observed changes</h2></div>
      <p className="muted">Changes compare complete enumerations. They do not change Finding lifecycle or prove a remediation.</p>
      <AsyncState loading={eventsQuery.loading} error={eventsQuery.error ?? (!eventsQuery.loading && eventsQuery.data !== null && !events ? invalid() : null)} onRetry={eventsQuery.reload} empty={events?.items.length === 0} emptyMessage="No complete-inventory changes recorded." />
      {events && <ul className="stack">{events.items.map(item => {
          const image = inventoryEventImageSnapshots(item);
          return <li key={item.eventId} className="card">
            <p>{humanize(item.kind)} · <ShortId value={item.subjectId} /> · {formatTimestamp(item.occurredAt)}</p>
            <dl className="key-values">
              <div><dt>Before</dt><dd>
                {item.previousSnapshotId ? <Link href={snapshotLink(item.previousSnapshotId, item.previousSnapshotManifestDigest)}>Previous complete snapshot</Link> : "No previous complete snapshot"}
                {image.before && <> · <Link href={runtimeArtifactPage(collectorId, image.before, item.subjectId, selected.componentId, selected.artifactDigest, item.previousSnapshotManifestDigest, selected.sbomId)}>Verify image content before change</Link></>}
              </dd></div>
              <div><dt>After</dt><dd>
                <Link href={snapshotLink(item.snapshotId, item.snapshotManifestDigest)}>Complete snapshot recording the change</Link>
                {image.after && <> · <Link href={runtimeArtifactPage(collectorId, image.after, item.subjectId, selected.componentId, selected.artifactDigest, item.snapshotManifestDigest, selected.sbomId)}>Verify image content after change</Link></>}
              </dd></div>
            </dl>
          </li>;
        })}</ul>}
      {host && !selected.invalid && (events || selected.eventOffset > 0) && <Pages label="changes" offset={selected.eventOffset} next={events?.nextOffset ?? null} loading={eventsQuery.loading} navigate={offset => navigate('eventOffset', offset)} />}
    </section>
  </div>;
}
function Pages({ label, offset, next, loading, navigate, pageSize = INVENTORY_PAGE_SIZE }: { label: string; offset: number; next: number | null; loading: boolean; navigate: (offset: number) => void; pageSize?: number }) {
  return <div className="pagination" aria-label={`${label} pages`}>
    {offset > 0 && <button className="button button--quiet" type="button" disabled={loading} onClick={() => navigate(Math.max(0, offset - pageSize))}>Previous {label}</button>}
    {next !== null && next <= MAX_INVENTORY_OFFSET && <button className="button button--quiet" type="button" disabled={loading} onClick={() => navigate(next)}>Next {label}</button>}
    {next !== null && next > MAX_INVENTORY_OFFSET && <p role="status">More {label} were recorded beyond the available pages.</p>}
  </div>;
}
function ObservationScans({ scope, context, offset, focusScanId, navigate }: { scope: RuntimeObservationScanScope; context: ScanReturnContext; offset: number; focusScanId: string | null; navigate: (offset: number) => void }) {
  const section = useRef<HTMLElement>(null);
  useEffect(() => {
    if (window.location.hash === '#runtime-observation-scans') section.current?.scrollIntoView({ block: 'start' });
  }, []);
  const params = new URLSearchParams({ configDigest: scope.configDigest, manifestDigest: scope.manifestDigest, offset: String(offset) });
  if (focusScanId !== null) params.set('focusScanId', focusScanId);
  const request = useApiQuery<unknown>(`/api/v1/collectors/${scope.collectorId}/inventory/snapshots/${scope.snapshotId}/scans?${params}`);
  const result = request.data === null ? null : readRuntimeObservationScans(request.data, scope, offset, focusScanId);
  const error = request.error ?? (!request.loading && request.data !== null && !result ? invalid() : null);
  return <section ref={section} className="section" id="runtime-observation-scans" aria-labelledby="runtime-observation-scans-title">
    <h2 id="runtime-observation-scans-title">Completed scans from this observation</h2>
    <AsyncState loading={request.loading} error={error}
      empty={result?.items.length === 0} emptyMessage="No completed scans from this observation on this page." onRetry={request.reload} />
    {result && !request.loading && !request.error && <ul className="stack">{result.items.map(item => <li key={item.scanId}>
      <Link href={observationScanDetailHref(item.scanId, result.offset, context)} prefetch={false} aria-current={item.scanId === focusScanId ? 'true' : undefined}>Scan <ShortId value={item.scanId} /></Link> · completed {formatTimestamp(item.completedAt)}
      {item.scanId === focusScanId && ' · Returned scan'}
    </li>)}</ul>}
    {(result || focusScanId === null && offset > 0) && <Pages label="observation scans" offset={result?.offset ?? offset} next={result?.nextOffset ?? null}
      loading={request.loading} navigate={navigate} pageSize={OBSERVATION_SCAN_PAGE_SIZE} />}
    {focusScanId !== null && error && <button className="button button--quiet" type="button" onClick={() => navigate(0)}>Open first scan page</button>}
  </section>;
}

function WorkloadCard({ item, artifactHref, nexusHref }: { item: RuntimeWorkload; artifactHref?: string; nexusHref: string | null }) {
  return <li className="card"><h3>{item.name}</h3><p><StateBadge state={item.state} /> · container <ShortId value={item.containerId} /></p><dl className="key-values">
    <div><dt>Image configuration digest</dt><dd><code className="code">{item.imageConfigDigest}</code></dd></div>
    <div><dt>Created</dt><dd>{item.createdAt ? formatTimestamp(item.createdAt) : "Unknown"}</dd></div>
    <div><dt>Compose project / service</dt><dd>{item.compose.project ?? "Unknown"} / {item.compose.service ?? "Unknown"}</dd></div>
    <div><dt>Networks reported</dt><dd>{item.networkNames.join(", ") || "None reported"}</dd></div>
    <div><dt>Ports reported</dt><dd>{item.ports.length ? item.ports.map((port, index) => <div key={index}>{port.containerPort}/{port.protocol} · {port.hostPort === null ? "No published binding reported" : `${port.hostIp ?? "Unknown address"}:${port.hostPort}`}</div>) : "None reported"}</dd></div>
  </dl>{(artifactHref || nexusHref) && <p className="inline-links">
    {artifactHref && <Link href={artifactHref} prefetch={false}>Verify this workload’s image content and matching SBOMs</Link>}
    {nexusHref && <Link href={nexusHref} prefetch={false}>Focus this workload in Runtime Nexus</Link>}
  </p>}</li>;
}
function ImageCard({ item, artifactHref, nexusHref, scanDraftHref }: { item: RuntimeImage; artifactHref?: string; nexusHref: string | null; scanDraftHref: string | null }) {
  return <li className="card"><h3>Image configuration</h3><code className="code">{item.configDigest}</code><dl className="key-values">
    <div><dt>Mutable tags</dt><dd>{item.repoTags.length ? item.repoTags.map(tag => <div key={tag}><code className="code">{tag}</code></div>) : "No tags reported"}</dd></div>
    <div><dt>Observed registry manifest references</dt><dd>{item.repoDigests.length ? item.repoDigests.map(digest => <div key={digest}><code className="code">{digest}</code></div>) : "Unknown; no registry digest reported"}</dd></div>
    <div><dt>Created</dt><dd>{item.createdAt ? formatTimestamp(item.createdAt) : "Unknown"}</dd></div>
  </dl>{(artifactHref || nexusHref || scanDraftHref) && <p className="inline-links">
    {artifactHref && <Link href={artifactHref} prefetch={false}>Verify artifact content and matching SBOMs</Link>}
    {nexusHref && <Link href={nexusHref} prefetch={false}>Focus this configuration in Runtime Nexus</Link>}
    {scanDraftHref && <Link href={scanDraftHref} prefetch={false}>{scanDraftHref.startsWith("#") ? "Review the prepared scan request" : "Prepare a scan for this configuration"}</Link>}
  </p>}</li>;
}
