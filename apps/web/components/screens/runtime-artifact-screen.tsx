'use client';

import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { findFocusedNode, nexusFocus, parseNexusFocus } from '@repocheck/nexus/selection';
import type { NexusEntityRef } from '@repocheck/nexus/types';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { ApiError } from '../../lib/api';
import { readCollector } from '../../lib/runtime';
import { inventoryWasRetired, readInventoryDetail } from '../../lib/runtime-inventory';
import { ARTIFACT_IMPORT_MAX_BYTES, ARTIFACT_MANIFEST_MAX_BYTES, ARTIFACT_SBOM_MAX_OFFSET, ARTIFACT_SBOM_PAGE_SIZE, preparedRuntimeArtifactRequest, readPreparedRuntimeArtifactRequest, readRuntimeArtifactFocusOffset, readRuntimeArtifactResult, referencedManifestProofPage, referencedManifestReview, reviewRuntimeArtifactProof, runtimeArtifactPath, runtimeArtifactRequest, runtimeArtifactSelection, runtimeInventoryPage, runtimeManifestDigest, scopedRuntimeArtifactRequest, type RuntimeArtifactResult, type RuntimeArtifactReview, type RuntimeArtifactSource } from '../../lib/runtime-artifact-links';
import { sbomArtifactDetailUrl } from '../../lib/sboms';
import { sbomComponentBlastUrl } from '../../lib/nexus-component';
import { buildRuntimeArtifactScene, runtimeArtifactEntityLinks, runtimeArtifactManifestLinks, runtimeArtifactReplayScope } from '../../lib/nexus-runtime-artifacts';
import { runtimeNexusObservationPage } from '../../lib/nexus-runtime';
import { demoRuntimeArtifactExample } from '../../lib/demo-runtime-artifact';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { NexusFactScene } from '../nexus/fact-scene';
import { AsyncState, PageHeader, ShortId } from '../ui';

const INVALID = () => new ApiError('The exact runtime artifact selection or response could not be verified.', 502, 'INVALID_RUNTIME_ARTIFACT_RESPONSE');
function RetiredInventoryNotice({ href }: { href: string }) {
  return <section className="section" aria-labelledby="artifact-retired-title">
    <h2 id="artifact-retired-title">Inventory details retired</h2>
    <p>The detailed inventory for this snapshot was retired. The artifact query requires those details. The retained history still identifies the original observation.</p>
    <Link href={href} prefetch={false}>Open retained history for this snapshot</Link>
  </section>;
}
export function RuntimeArtifactScreen({ collectorId }: { collectorId: string }) {
  const search = useSearchParams();
  const scope = new URLSearchParams(search.toString()); scope.delete('focus'); scope.delete('focusOffset');
  const { connection, sessionVersion } = useConnection();
  const key = JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, collectorId, scope.toString()]);
  return <ArtifactWorkspace key={key} collectorId={collectorId} search={scope.toString()} />;
}

function ArtifactWorkspace({ collectorId, search }: { collectorId: string; search: string }) {
  const { connection } = useConnection();
  const selected = runtimeArtifactSelection(search);
  const allowed = connection?.actor.actor_type === 'user' && ['administrator', 'security_analyst', 'project_owner'].includes(connection.actor.role ?? '');
  const hostPage = runtimeInventoryPage(collectorId, null, selected.invalid ? null : selected.componentId, null, selected.invalid ? null : selected.artifactDigest, null, selected.invalid ? null : selected.sbomId);
  const snapshotPage = !selected.invalid && selected.snapshotId
    ? runtimeInventoryPage(collectorId, selected.snapshotId, selected.componentId, selected.configDigest, selected.artifactDigest, selected.manifestDigest, selected.sbomId) : null;
  const valid = snapshotPage !== null;
  const collectorQuery = useApiQuery<unknown>(valid && allowed ? `/api/v1/collectors/${collectorId}` : null);
  const collectorValue = collectorQuery.data === null ? null : readCollector(collectorQuery.data);
  const collector = collectorValue?.collectorId === collectorId && !collectorQuery.error ? collectorValue : null;
  const detailQuery = useApiQuery<unknown>(collector && valid ? `/api/v1/collectors/${collectorId}/inventory/snapshots/${selected.snapshotId}` : null);
  const detail = collector && detailQuery.data !== null && !detailQuery.error ? readInventoryDetail(detailQuery.data, collectorId, collector.hostIdentity, selected.snapshotId!, selected.manifestDigest) : null;
  const source: RuntimeArtifactSource | null = connection && detail?.snapshot.complete && detail.images.some(item => item.configDigest === selected.configDigest) ? {
    organisationId: connection.organisation.id, collectorId, snapshotId: detail.snapshot.snapshotId, sourceInventoryDigest: detail.snapshot.manifestDigest,
    observedAt: detail.snapshot.observedAt, receivedAt: detail.snapshot.receivedAt, configDigest: selected.configDigest!, observedWorkloadCount: detail.workloads.filter(item => item.imageConfigDigest === selected.configDigest).length,
  } : null;
  const verifiedInventoryPage = source ? runtimeInventoryPage(source.collectorId, source.snapshotId,
    selected.componentId, source.configDigest, selected.artifactDigest, source.sourceInventoryDigest, selected.sbomId) : null;
  return <div className="workspace-page runtime-artifact-page">
    <PageHeader eyebrow="Runtime artifact links" title="Link runtime artifacts to matching SBOMs" description="Review exact manifest bytes for one observed Docker configuration. Content relationships and SBOM declarations stay separate from signatures, execution and reachability." actions={
      <Link href={verifiedInventoryPage ?? snapshotPage ?? hostPage ?? '/runtime'} prefetch={false} className="button button--quiet">{snapshotPage ? 'Back to selected inventory configuration' : hostPage ? 'Back to host inventory' : 'Back to Collectors'}</Link>
    } />
    {!connection ? <p>Connect to inspect runtime artifact links.</p> : !allowed ? <p>Human security analysts, project owners and administrators can inspect runtime artifact links.</p> : !valid ? <p role="alert">Choose an exact complete snapshot and configuration from {hostPage ? <Link href={hostPage}>host inventory</Link> : <Link href="/runtime">the Collector directory</Link>}.</p> : inventoryWasRetired(detailQuery.error) ? <RetiredInventoryNotice href={snapshotPage} /> : <>
      <AsyncState loading={collectorQuery.loading || detailQuery.loading} error={collectorQuery.error ?? detailQuery.error ?? (!collectorQuery.loading && collectorQuery.data !== null && !collector || !detailQuery.loading && detailQuery.data !== null && !source ? INVALID() : null)} onRetry={() => { collectorQuery.reload(); detailQuery.reload(); }} />
      {source && <ArtifactProof key={JSON.stringify(source)} source={source} pinnedComponent={selected.componentId} pinnedArtifact={selected.artifactDigest} pinnedSbom={selected.sbomId}
        snapshotPage={verifiedInventoryPage ?? snapshotPage}
        demoCollector={connection?.organisation.mode === 'demo' && collector?.collectorVersion === 'demo-synthetic-1'} />}
    </>}
  </div>;
}

type LocalManifest = { name: string; bytes: Uint8Array };
function ArtifactProof({ source, pinnedComponent, pinnedArtifact, pinnedSbom: linkedSbomId, snapshotPage, demoCollector }: {
  source: RuntimeArtifactSource; pinnedComponent: string | null; pinnedArtifact: string | null; pinnedSbom: string | null; snapshotPage: string; demoCollector: boolean;
}) {
  const { send } = useConnection();
  const params = useSearchParams();
  const [importBinding, setImportBinding] = useState<{ sbomId: string; componentId: string | null } | null>(null);
  const pinnedSbom = linkedSbomId ?? importBinding?.sbomId ?? null;
  const [artifact, setArtifact] = useState(pinnedArtifact ?? ''), [component, setComponent] = useState('');
  const [files, setFiles] = useState<LocalManifest[]>([]), [review, setReview] = useState<RuntimeArtifactReview | null>(null);
  const [result, setResult] = useState<RuntimeArtifactResult | null>(null), [offset, setOffset] = useState(0);
  const [verifiedOffset, setVerifiedOffset] = useState<number | null>(null);
  const [operation, setOperation] = useState<'proof' | 'query' | null>(null);
  const [queryCancelled, setQueryCancelled] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [graphPreference, setGraphPreference] = useState<boolean | null>(null);
  const pending = operation !== null;
  const epoch = useRef(0), alive = useRef(true), busy = useRef(false), controller = useRef<AbortController | null>(null), reviewRef = useRef<RuntimeArtifactReview | null>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; epoch.current++; controller.current?.abort(); }; }, []);
  const scene = useMemo(() => result ? buildRuntimeArtifactScene(result) : null, [result]);
  const graphPath = `/runtime/${source.collectorId}/artifacts` as const;
  const graphRegion = useRef<HTMLDivElement>(null);
  const queryStatus = useRef<HTMLDivElement>(null);
  const resultTitle = useRef<HTMLHeadingElement>(null);
  const drilldownHelp = useId();
  const drilldownProps = { prefetch: false, target: '_blank', rel: 'noopener', 'aria-describedby': drilldownHelp } as const;
  const pendingGraphFocus = useRef<{ sceneId: string; focus: string; offset: number } | null>(null);
  const focusValues = params.getAll('focus');
  const graphFocus = focusValues.length === 1 ? focusValues[0] : null;
  const linkedEntity = parseNexusFocus(graphFocus).requested;
  const graphFocusOffset = !pinnedSbom && linkedEntity ? readRuntimeArtifactFocusOffset(params.getAll('focusOffset')) : 0;
  const focusedNode = scene && graphFocus ? findFocusedNode(scene, graphFocus) : null;
  const missingLinkedSbom = linkedEntity?.type === 'sbom' && result?.offset === graphFocusOffset && !focusedNode;
  const graph = graphPreference ?? Boolean(focusedNode);
  useEffect(() => {
    const request = pendingGraphFocus.current;
    if (!graph || !request || request.sceneId !== scene?.sceneId || request.focus !== graphFocus || request.offset !== graphFocusOffset) return;
    pendingGraphFocus.current = null;
    graphRegion.current?.focus();
  }, [graph, graphFocus, graphFocusOffset, scene]);
  useEffect(() => {
    if (result && document.activeElement === queryStatus.current) resultTitle.current?.focus();
  }, [result]);
  function openGraphEntity(ref: NexusEntityRef) {
    const focus = nexusFocus(ref);
    if (!result || !scene || !findFocusedNode(scene, focus)) return;
    if (graph && graphFocus === focus && graphFocusOffset === result.offset) {
      graphRegion.current?.focus();
      return;
    }
    pendingGraphFocus.current = { sceneId: scene.sceneId, focus, offset: result.offset };
    const next = new URLSearchParams(params.toString());
    next.set('focus', focus);
    if (result.offset > 0) next.set('focusOffset', String(result.offset));
    else next.delete('focusOffset');
    window.history.replaceState(null, '', `${graphPath}?${next}`);
    setGraphPreference(true);
  }
  function clearGraphFocus() {
    pendingGraphFocus.current = null;
    const next = new URLSearchParams(params.toString());
    if (!next.has('focus') && !next.has('focusOffset')) return;
    next.delete('focus');
    next.delete('focusOffset');
    window.history.replaceState(null, '', next.size ? `${graphPath}?${next}` : graphPath);
  }
  const resultInventoryPage = result ? runtimeInventoryPage(result.collectorId, result.snapshotId, result.componentId,
    result.configDigest, result.artifactDigest, result.sourceInventoryDigest, result.sbomId) : null;
  const replay = result ? runtimeArtifactReplayScope(result, graph ? focusedNode?.entityRef ?? null : null) : null;
  const nexusPage = runtimeNexusObservationPage({
    collectorId: source.collectorId, snapshotId: source.snapshotId,
    manifestDigest: source.sourceInventoryDigest, configDigest: source.configDigest,
    proof: result
      ? { artifactDigest: result.artifactDigest, componentId: result.componentId, sbomId: replay?.sbomId ?? null }
      : { artifactDigest: pinnedArtifact ?? (importBinding ? artifact : null), componentId: pinnedComponent ?? importBinding?.componentId ?? null, sbomId: pinnedSbom },
  });
  const importError = error?.code === 'INVALID_PREPARED_ARTIFACT_REQUEST';
  const reviewError = error?.code === 'INVALID_ARTIFACT_PROOF_REVIEW';
  const referenceDownloadError = error?.code === 'ARTIFACT_REFERENCE_DOWNLOAD_FAILED';
  function clear() { epoch.current++; controller.current?.abort(); reviewRef.current = null; setReview(null); setResult(null); setError(null); setOffset(0); setVerifiedOffset(null); setQueryCancelled(false); }
  function start(kind: 'proof' | 'query' = 'proof'): number | null {
    if (busy.current) return null;
    busy.current = true;
    setOperation(kind);
    setError(null);
    setQueryCancelled(false);
    return ++epoch.current;
  }
  function finish(token: number) {
    if (!alive.current || epoch.current !== token) return;
    controller.current = null;
    busy.current = false;
    setOperation(null);
  }
  async function load(selected: FileList | null) {
    if (!selected?.length || busy.current) return;
    const incoming = Array.from(selected);
    if (files.length + incoming.length > 4 || incoming.some(file => !file.size || file.size > ARTIFACT_MANIFEST_MAX_BYTES)) { clear(); setError(new ApiError('Choose one to four nonempty UTF-8 JSON manifests, each at most 1 MiB.', 400, 'INVALID_MANIFEST_FILES')); return; }
    clear(); const token = start(); if (token === null) return;
    try {
      const loaded = await Promise.all(incoming.map(async file => ({ name: file.name.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 128), bytes: new Uint8Array(await file.arrayBuffer()) })));
      if (loaded.some(file => !file.bytes.byteLength || file.bytes.byteLength > ARTIFACT_MANIFEST_MAX_BYTES)) throw INVALID();
      if (alive.current && epoch.current === token) setFiles(previous => [...previous, ...loaded]);
    } catch { if (alive.current && epoch.current === token) setError(new ApiError('The selected manifest files could not be read.', 400, 'INVALID_MANIFEST_FILES')); }
    finally { finish(token); }
  }
  async function importPrepared(file: File | undefined) {
    if (!file || busy.current || files.length) return;
    clear();
    const token = start();
    if (token === null) return;
    try {
      const imported = file.size <= ARTIFACT_IMPORT_MAX_BYTES
        ? readPreparedRuntimeArtifactRequest(new Uint8Array(await file.arrayBuffer()), source.configDigest,
          pinnedComponent, importBinding ? artifact : pinnedArtifact, source, pinnedSbom)
        : null;
      if (!imported || importBinding && imported.componentId !== importBinding.componentId) throw INVALID();
      if (alive.current && epoch.current === token) {
        setArtifact(imported.artifactDigest);
        setComponent(imported.componentId ?? '');
        if (imported.sbomId) {
          setImportBinding({ sbomId: imported.sbomId, componentId: imported.componentId });
        }
        setFiles(imported.manifests.map((bytes, index) => ({ name: `Prepared document ${index + 1}`, bytes })));
      }
    } catch {
      if (alive.current && epoch.current === token) {
        setError(new ApiError('Choose a proof matching the selected observation, artifact, configuration, component and SBOM reading.', 400, 'INVALID_PREPARED_ARTIFACT_REQUEST'));
      }
    } finally { finish(token); }
  }
  async function loadDemoExample() {
    if (!demoCollector || pinnedArtifact || pinnedComponent || busy.current || files.length || artifact || component) return;
    clear();
    const token = start();
    if (token === null) return;
    try {
      const example = await demoRuntimeArtifactExample(source.configDigest);
      if (!example) throw INVALID();
      if (alive.current && epoch.current === token) {
        setArtifact(example.artifactDigest);
        setFiles(example.files);
      }
    } catch {
      if (alive.current && epoch.current === token) {
        setError(new ApiError('A synthetic manifest example is unavailable for this configuration.', 400, 'DEMO_ARTIFACT_EXAMPLE_UNAVAILABLE'));
      }
    } finally { finish(token); }
  }
  function move(index: number, delta: number) { if (busy.current) return; clear(); setFiles(previous => { const next = [...previous]; [next[index], next[index + delta]] = [next[index + delta]!, next[index]!]; return next; }); }
  async function calculateRootDigest() {
    const first = files[0];
    if (!first || artifact.trim() || busy.current) return;
    clear();
    const token = start(); if (token === null) return;
    try {
      const digest = await runtimeManifestDigest(new Uint8Array(first.bytes));
      if (digest === null) throw INVALID();
      if (alive.current && epoch.current === token) setArtifact(digest);
    } catch {
      if (alive.current && epoch.current === token) setError(new ApiError('The first manifest SHA-256 could not be calculated.', 400, 'INVALID_MANIFEST_DIGEST'));
    } finally { finish(token); }
  }
  async function reviewFiles() {
    if (busy.current) return; clear(); const token = start(); if (token === null) return;
    try {
      const reviewed = await reviewRuntimeArtifactProof(files.map(file => file.bytes), artifact.trim(), source.configDigest, pinnedComponent ?? (component.trim() || null));
      if (alive.current && epoch.current === token) { if (!reviewed) setError(new ApiError('Check the root artifact SHA-256, optional component UUID and ordered UTF-8 manifest files. The root hash must match the first file.', 400, 'INVALID_ARTIFACT_PROOF_REVIEW')); else { reviewRef.current = reviewed; setReview(reviewed); } }
    } catch { if (alive.current && epoch.current === token) setError(INVALID()); }
    finally { finish(token); }
  }
  async function query(page: number) {
    const intent = reviewRef.current; if (!intent) return; const token = start('query'); if (token === null) return;
    queryStatus.current?.focus();
    setResult(null); setOffset(page);
    const request = new AbortController();
    controller.current = request;
    try {
      const raw = await send<unknown>(runtimeArtifactPath(source.collectorId, source.snapshotId), runtimeArtifactRequest(intent, page, pinnedSbom), request.signal);
      if (!alive.current || epoch.current !== token) return;
      const checked = readRuntimeArtifactResult(raw, source, intent, page, pinnedSbom);
      if (!checked) throw INVALID();
      setResult(checked);
      setVerifiedOffset(page);
    } catch (cause) { if (alive.current && epoch.current === token) setError(cause instanceof ApiError ? cause : INVALID()); }
    finally { finish(token); }
  }
  function cancelQuery() {
    const request = controller.current;
    if (!request) return;
    epoch.current++;
    controller.current = null;
    busy.current = false;
    request.abort();
    queryStatus.current?.focus();
    setOperation(null);
    setQueryCancelled(true);
  }
  function downloadPreparedRequest(scoped: boolean, reference?: string) {
    const intent = reviewRef.current;
    if (busy.current || !result || !intent) return;
    if (reference && (!scoped || !referencedManifestProofPage(result, reference))) return;
    const proof = reference ? referencedManifestReview(intent, reference) : intent;
    if (!proof) return;
    try {
      const sbomId = reference ? null : replay?.sbomId ?? null;
      const bytes = scoped ? scopedRuntimeArtifactRequest(proof, source, sbomId) : preparedRuntimeArtifactRequest(proof, sbomId);
      const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json;charset=utf-8' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = reference ? 'runtime-referenced-manifest-proof.json'
        : scoped ? 'runtime-artifact-observation-proof.json' : 'runtime-artifact-proof-request.json';
      try {
        document.body.append(link);
        link.click();
      } finally {
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 0);
      }
      setError(null);
    } catch {
      setError(new ApiError('The proof request could not be downloaded.', 500, reference ? 'ARTIFACT_REFERENCE_DOWNLOAD_FAILED'
        : scoped ? 'ARTIFACT_SCOPED_DOWNLOAD_FAILED' : 'ARTIFACT_REQUEST_DOWNLOAD_FAILED'));
    }
  }
  if (inventoryWasRetired(error)) return <RetiredInventoryNotice href={snapshotPage} />;
  return <>
    <section className="section" aria-labelledby="artifact-observation-title"><div className="section-heading"><h2 id="artifact-observation-title">Selected observation</h2>
      {nexusPage && <Link href={nexusPage} prefetch={false} target="_blank" rel="noopener" className="button button--quiet">Focus observation in Runtime Nexus (new tab)</Link>}
    </div><dl className="key-values runtime-artifact-scope">
      <div><dt>Organisation ID</dt><dd><code className="code">{source.organisationId}</code></dd></div>
      <div><dt>Collector ID</dt><dd><code className="code">{source.collectorId}</code></dd></div>
      <div><dt>Snapshot ID</dt><dd><code className="code">{source.snapshotId}</code></dd></div>
      <div><dt>Inventory manifest SHA-256</dt><dd><code className="code">{source.sourceInventoryDigest}</code></dd></div>
      <div><dt>Observed configuration</dt><dd><code className="code">{source.configDigest}</code>{source.observedWorkloadCount} workload observations</dd></div>
      <div><dt>Observed at</dt><dd><time dateTime={source.observedAt} title={source.observedAt}>{formatTimestamp(source.observedAt)}</time></dd></div>
      <div><dt>Received at</dt><dd><time dateTime={source.receivedAt} title={source.receivedAt}>{formatTimestamp(source.receivedAt)}</time></dd></div>
    </dl></section>
    <section className="section" aria-labelledby="artifact-proof-title">
      <h2 id="artifact-proof-title">Review the content proof</h2>
      {demoCollector && !pinnedArtifact && !pinnedComponent && !importBinding && <div className="card">
        <p>Try a synthetic OCI index and manifest for this demo configuration. The example supplies only the manifest path. Registry provenance and SBOM declarations require separate evidence.</p>
        <button type="button" className="button button--quiet" disabled={pending || files.length > 0 || Boolean(artifact || component)} onClick={() => void loadDemoExample()}>
          Load synthetic manifest example
        </button>
      </div>}
      <div className="runtime-artifact-fields"><label className="field"><span>Artifact SHA-256</span><input className="control-input" value={artifact} maxLength={71} readOnly={pinnedArtifact !== null || importBinding !== null} disabled={pending} spellCheck={false} autoComplete="off" onChange={event => { clear(); clearGraphFocus(); setArtifact(event.target.value); }} /></label>
      <label className="field"><span>{pinnedComponent || importBinding ? 'Selected component UUID' : 'Component UUID (optional)'}</span><input className="control-input" value={pinnedComponent ?? component} maxLength={36} readOnly={pinnedComponent !== null || importBinding !== null} disabled={pending} spellCheck={false} autoComplete="off" onChange={event => { clear(); clearGraphFocus(); setComponent(event.target.value); }} /></label></div>
      {pinnedSbom && <p>Selected declaration <Link href={`/sboms/${pinnedSbom}`} prefetch={false}>SBOM <code>{pinnedSbom}</code></Link>. The query returns this reading only if it is current and matches the verified subject and any selected component.</p>}
      <p>Choose original OCI / Docker schema-2 JSON files in root-to-leaf order. Local review hashes the exact bytes; the server checks duplicate keys, descriptors and the config relationship. Files remain in memory and are sent only when you query.</p>
      {pinnedArtifact || importBinding ? <p>The root manifest must match the selected artifact SHA-256.</p> :
        <p>Enter the expected artifact digest if you have it. To calculate it from the first manifest, leave the field empty and choose <strong>Use first file’s SHA-256</strong>.</p>}
      <label className="field"><span>Local manifest files · 1–4 · maximum 1 MiB each</span><input type="file" multiple accept="application/json,.json" disabled={pending || files.length === 4} onChange={event => { void load(event.target.files); event.target.value = ''; }} /></label>
      <label className="field"><span>Import an offline proof request</span><input type="file" accept="application/json,.json" disabled={pending || files.length > 0} aria-invalid={importError || undefined} aria-describedby={importError ? 'artifact-import-help artifact-import-error' : 'artifact-import-help'} onChange={event => { void importPrepared(event.target.files?.[0]); event.target.value = ''; }} /></label>
      <p id="artifact-import-help">Import a saved proof for this observation or a CLI-prepared API request before adding manifest files. Review the imported bytes before querying.</p>
      {importError && <p id="artifact-import-error" role="alert">{error?.message}</p>}
      <ol className="runtime-artifact-files">{files.map((file, index) => <li key={index}><span><strong>Manifest {index + 1}</strong> · {file.name} · {file.bytes.byteLength} bytes</span><div className="runtime-artifact-file-actions">
        <button type="button" className="button button--quiet" aria-label={`Move manifest ${index + 1} up`} disabled={pending || index === 0} onClick={() => move(index, -1)}>Up</button>
        <button type="button" className="button button--quiet" aria-label={`Move manifest ${index + 1} down`} disabled={pending || index === files.length - 1} onClick={() => move(index, 1)}>Down</button>
        <button type="button" className="button button--quiet" aria-label={`Remove manifest ${index + 1}`} disabled={pending} onClick={() => { clear(); setFiles(previous => previous.filter((_, row) => row !== index)); }}>Remove</button>
      </div></li>)}</ol>
      <div className="runtime-artifact-actions">{!pinnedArtifact && !importBinding && <button type="button" className="button button--quiet" disabled={pending || !files.length || Boolean(artifact.trim())} onClick={() => void calculateRootDigest()}>Use first file’s SHA-256</button>}
      <button type="button" className="button button--quiet" disabled={pending || !files.length || !artifact} onClick={() => void reviewFiles()}>Review proof</button>
      <button type="button" className="button button--primary" disabled={pending || !review} onClick={() => void query(graphFocusOffset)}>{pinnedSbom ? 'Query selected SBOM' : graphFocusOffset > 0 ? `Query linked SBOM page ${graphFocusOffset / ARTIFACT_SBOM_PAGE_SIZE + 1}` : 'Query matching SBOMs'}</button>
      {graphFocusOffset > 0 && <button type="button" className="button button--quiet" disabled={pending || !review} onClick={() => void query(0)}>Query first SBOM page</button>}
      <button type="button" className="button button--quiet" disabled={pending} onClick={() => {
        clear(); clearGraphFocus(); setFiles([]); setGraphPreference(null);
        if (importBinding) { setImportBinding(null); setArtifact(pinnedArtifact ?? ''); setComponent(''); }
      }}>Discard proof and results</button></div>
      {review && <div className="card"><h3 aria-live="polite">{result ? 'Reviewed bytes · content path verified' : 'Reviewed bytes · awaiting a verified result'}</h3><ol>{review.path.map((entry, index) => <li key={entry.digest}>Manifest {index + 1} · {entry.sizeBytes} bytes · {entry.mediaType}<code className="code">{entry.digest}</code></li>)}</ol><p>Editing the scope or files invalidates this review. The server verifies the content path against the selected observation.</p></div>}
      {reviewError && <p role="alert">{error?.message}</p>}
      <div ref={queryStatus} tabIndex={-1} role="group" aria-label="SBOM query status">
        <AsyncState loading={pending} error={importError || reviewError || referenceDownloadError ? null : error} onRetry={error?.code === 'ARTIFACT_REQUEST_DOWNLOAD_FAILED' || error?.code === 'ARTIFACT_SCOPED_DOWNLOAD_FAILED' ? () => downloadPreparedRequest(error.code === 'ARTIFACT_SCOPED_DOWNLOAD_FAILED') : review ? () => void query(offset) : undefined} />
        {operation === 'query' && <button type="button" className="button button--quiet" onClick={cancelQuery}>Cancel SBOM query</button>}
        {queryCancelled && <div className="runtime-artifact-actions">
          <p role="status">SBOM query cancelled. Reviewed files are still available.</p>
          <button type="button" className="button button--quiet" onClick={() => void query(offset)}>Retry cancelled SBOM page</button>
        </div>}
      </div>
      {(error || queryCancelled) && !pending && !result && review && verifiedOffset !== null && verifiedOffset !== offset &&
        <button type="button" className="button button--quiet" onClick={() => void query(verifiedOffset)}>Re-query last verified SBOM page</button>}
    </section>
    {result && <section className="section" aria-labelledby="artifact-results-title"><div className="section-heading"><div><p className="eyebrow">Content relationship verified</p><h2 id="artifact-results-title" ref={resultTitle} tabIndex={-1} aria-describedby="artifact-results-summary">Matching SBOM declarations</h2></div>
      <div className="runtime-artifact-actions">
        <button type="button" className="button button--quiet" onClick={() => downloadPreparedRequest(true)}>Download proof for this observation</button>
        <button type="button" className="button button--quiet" onClick={() => downloadPreparedRequest(false)}>Download proof request</button>
        {replay && <Link className="button button--quiet" href={replay.href} {...drilldownProps}>Open proof scope in a new tab</Link>}
        {resultInventoryPage && <Link className="button button--quiet" href={resultInventoryPage} {...drilldownProps}>Open verified inventory configuration</Link>}
        <button type="button" className="button button--quiet" aria-pressed={graph} onClick={() => setGraphPreference(!graph)}>{graph ? 'Use table view' : 'Explore content graph'}</button>
      </div>
    </div>
      <p id={drilldownHelp}>Detail links open in a new tab and keep this proof available here.</p>
      {replay?.sbomId && replay.sbomId !== result.sbomId && <p>Proof links and downloads include the focused SBOM <ShortId value={replay.sbomId} />.</p>}
      <div className="runtime-artifact-actions">
        <button type="button" className="button button--quiet" onClick={() => openGraphEntity({ type: 'runtime_image', id: `${result.collectorId}/${result.configDigest}` })}>Show observed configuration in graph</button>
        {result.componentId && <button type="button" className="button button--quiet" onClick={() => openGraphEntity({ type: 'component', id: result.componentId! })}>Show selected component in graph</button>}
      </div>
      <p id="artifact-results-summary">{pinnedSbom ? 'Selected SBOM reading' : `Page ${result.offset / result.limit + 1}`} · {result.sboms.length} {result.sboms.length === 1 ? 'SBOM' : 'SBOMs'} · Queried {formatTimestamp(result.queriedAt)} · {result.offset > 0 || result.nextOffset !== null ? 'Partial SBOM projection' : 'Complete query result for this scope'}. No matching declaration is not proof that software or risk is absent.</p>
      {missingLinkedSbom && <div className="runtime-artifact-actions">
        <p role="status">Linked SBOM <ShortId value={linkedEntity.id} /> is absent from this verified {pinnedSbom ? 'scope.' : 'page. It may be on another page.'}</p>
        {result.offset > 0 && <button type="button" className="button button--quiet" onClick={() => void query(0)}>Search from the first SBOM page</button>}
        <button type="button" className="button button--quiet" onClick={() => { clearGraphFocus(); resultTitle.current?.focus(); }}>Clear linked SBOM selection</button>
      </div>}
      {result.path.length > 1 && <p>To query SBOMs for a referenced manifest, download its proof and open its scope. Import and review the file there before querying.</p>}
      {referenceDownloadError && <p role="alert">{error?.message}</p>}
      <ol aria-label="Verified digest path">{result.path.map((entry, index) => {
        const proofHref = referencedManifestProofPage(result, entry.digest);
        return <li key={entry.digest}>Manifest {index + 1} · {entry.mediaType} · {entry.sizeBytes} bytes
          <div className="inline-links"><code className="code">{entry.digest}</code>
            {runtimeArtifactManifestLinks(entry.digest).map(link =>
              <Link key={link.href} href={link.href} {...drilldownProps}
                aria-label={`${link.label} (manifest ${index + 1})`}>{link.label}</Link>)}
            {proofHref && <>
              <button type="button" className="button button--quiet" onClick={() => downloadPreparedRequest(true, entry.digest)}>Download proof starting here</button>
              <Link href={proofHref} {...drilldownProps}>Open referenced manifest proof scope</Link>
            </>}
            <button type="button" className="button button--quiet" aria-label={`Show in content graph for manifest ${index + 1}`} onClick={() => openGraphEntity({ type: 'artifact', id: entry.digest })}>Show in content graph</button>
          </div>
        </li>;
      })}</ol>
      <div className="table-wrap"><table className="data-table"><thead><tr><th>SBOM identity</th><th>Format / adapter</th><th>Declared components</th><th>Registered</th><th>Actions</th></tr></thead><tbody>{result.sboms.map(row => {
        const pathsHref = sbomComponentBlastUrl(result.componentId, row.sbomId);
        const detail = sbomArtifactDetailUrl(row.sbomId, result.artifactDigest, row.evidenceId);
        return <tr key={row.sbomId}><th scope="row">{detail ? <Link href={detail} {...drilldownProps}><ShortId value={row.sbomId} /></Link> : <ShortId value={row.sbomId} />}</th><td>{row.format}<br />{row.adapterVersion}</td><td>{row.componentCount}</td><td>{formatTimestamp(row.registeredAt)}</td><td><div className="inline-links">
          <Link href={`/evidence/${row.evidenceId}`} {...drilldownProps}>Evidence identity</Link>
          {pathsHref && <Link href={pathsHref} {...drilldownProps}>Declared component paths</Link>}
          <button type="button" className="button button--quiet" aria-label={`Show in content graph for SBOM ${row.sbomId}`} onClick={() => openGraphEntity({ type: 'sbom', id: row.sbomId })}>Show in content graph</button>
        </div></td></tr>;
      })}</tbody></table></div>
      {!result.sboms.length && <p>{pinnedSbom ? 'The selected SBOM did not match a current declaration in this scope.' : 'No matching current SBOM declarations on this page.'}</p>}
      {!pinnedSbom && <div className="runtime-artifact-actions"><button type="button" className="button button--quiet" disabled={pending || result.offset === 0} onClick={() => void query(Math.max(0, result.offset - result.limit))}>Previous SBOM page</button><button type="button" className="button button--quiet" disabled={pending || result.nextOffset === null || result.nextOffset > ARTIFACT_SBOM_MAX_OFFSET} onClick={() => result.nextOffset !== null && void query(result.nextOffset)}>Next SBOM page</button></div>}
      {result.nextOffset !== null && result.nextOffset > ARTIFACT_SBOM_MAX_OFFSET && <p>The bounded page limit was reached. Results beyond this limit are unknown.</p>}
      <p>Collector-reported at snapshot · SBOM declarations only · signature, source, test execution and reachability not assessed · proof not retained.</p>
    </section>}
    {graph && scene && result && <div ref={graphRegion} tabIndex={-1} role="group" aria-label="Content graph"><NexusFactScene scene={scene} path={graphPath} focusOffset={result.offset} entityLinks={node => runtimeArtifactEntityLinks(node, result)} ephemeral /></div>}
  </>;
}
