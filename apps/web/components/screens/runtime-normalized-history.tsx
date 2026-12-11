'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { canReadAudit } from '../../lib/audit';
import { runtimeInventoryPage } from '../../lib/runtime-artifact-links';
import { encodeRuntimeHistoryReceipt, encodeRuntimeRetirementBundle, readRuntimeHistory, readRuntimeInventoryRetirement, runtimeHistoryConfiguration, runtimeHistoryPath, verifyRuntimeHistory, type RuntimeHistoryReceipt } from '../../lib/runtime-history';
import { formatTimestamp, humanize } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { RuntimeRetirementFacts } from '../runtime-retirement-facts';
import { AsyncState, ShortId, StateBadge } from '../ui';

interface Props {
  collectorId: string;
  snapshotId: string;
  expectedManifestDigest?: string;
  configDigest: string | null;
  componentId: string | null;
  artifactDigest: string | null;
  sbomId?: string | null;
}
function invalid() { return new ApiError('The normalized inventory receipt, selected source or canonical projection digest could not be verified.', 502, 'INVALID_RUNTIME_HISTORY_RESPONSE'); }
function downloadHistoryFile(bytes: Uint8Array<ArrayBuffer>, name: string) {
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json;charset=utf-8' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  try { anchor.click(); }
  finally {
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}
/** Parent mounts this only after the selected raw-detail endpoint returns HTTP 410. */
export function RuntimeNormalizedHistory(props: Props) {
  const { connection, sessionVersion } = useConnection();
  return <HistoryWorkspace key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type,
    connection?.actor.actor_id, connection?.actor.role, props.collectorId, props.snapshotId, props.expectedManifestDigest, props.configDigest])} {...props} />;
}
function HistoryWorkspace({ collectorId, snapshotId, expectedManifestDigest, configDigest, componentId, artifactDigest, sbomId }: Props) {
  const { connection } = useConnection();
  const allowed = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const path = runtimeHistoryPath(collectorId, snapshotId), org = connection?.organisation.id ?? '';
  const query = useApiQuery<unknown>(allowed ? path : null);
  const parsed = useMemo(() => query.data === null ? null : readRuntimeHistory(query.data, org, collectorId, snapshotId, expectedManifestDigest), [query.data, org, collectorId, snapshotId, expectedManifestDigest]);
  const [checked, setChecked] = useState<{ raw: unknown; value: RuntimeHistoryReceipt | null } | null>(null);
  const [workloadOffset, setWorkloadOffset] = useState(0), [imageOffset, setImageOffset] = useState(0);
  useEffect(() => { let current = true; if (parsed) void verifyRuntimeHistory(parsed).then(ok => { if (current) setChecked({ raw: query.data, value: ok ? parsed : null }); }).catch(() => { if (current) setChecked({ raw: query.data, value: null }); }); return () => { current = false; }; }, [parsed, query.data]);
  const checking = parsed !== null && checked?.raw !== query.data;
  const data = !query.loading && checked?.raw === query.data ? checked?.value ?? null : null;
  const selected = data && runtimeHistoryConfiguration(data.projection, configDigest);
  const inventoryLink = (digest: string | null) => data
    ? runtimeInventoryPage(collectorId, snapshotId, componentId, digest, artifactDigest, data.projection.source.manifestDigest, sbomId) : null;
  const allHref = configDigest ? inventoryLink(null) : null;
  const error = path === null ? invalid() : query.error ?? (!query.loading && !checking && query.data !== null && !data ? invalid() : null);
  const download = () => {
    if (!data || !allowed || query.error) return;
    downloadHistoryFile(encodeRuntimeHistoryReceipt(data), `inventory-history-${data.snapshotId}.json`);
  };
  return <section className="section" aria-labelledby="runtime-normalized-history-title">
    <h2 id="runtime-normalized-history-title">Retained normalized inventory history</h2>
    <p>The selected raw detail is unavailable. This is a retained, normalized historical Collector observation. It is not current raw proof, a new scan, an assessment of current risk or evidence of a clean state.</p>
    {!connection ? <p>Connect to inspect retained inventory history.</p> : !allowed ? <p>Human project owners, security analysts and administrators may inspect this history.</p> : <>
      <AsyncState loading={query.loading || checking} error={error} onRetry={query.reload} />
      {data && selected && <>
        <button type="button" className="button button--quiet" onClick={download}>Download full normalized receipt</button>
        <dl className="key-values">
          <div><dt>Snapshot</dt><dd><ShortId value={data.snapshotId} /></dd></div>
          <div><dt>Collector / host</dt><dd><ShortId value={data.collectorId} /> / <ShortId value={data.projection.scope.hostId} /></dd></div>
          <div><dt>Historical credential generation</dt><dd><ShortId value={data.projection.scope.credentialGeneration} /></dd></div>
          <div><dt>Sequence / revision</dt><dd>{data.projection.sequence} / {data.projection.revision}</dd></div>
          <div><dt>Collection started</dt><dd>{formatTimestamp(data.projection.collectionStartedAt)}</dd></div>
          <div><dt>Observed by Collector</dt><dd>{formatTimestamp(data.projection.observedAt)}</dd></div>
          <div><dt>Originally received by server</dt><dd>{formatTimestamp(data.projection.receivedAt)}</dd></div>
          <div><dt>Enumeration</dt><dd><StateBadge state={data.projection.complete ? 'complete' : 'partial'} /> · {data.projection.workloads.length} workloads / {data.projection.images.length} images</dd></div>
          <div><dt>Collection gaps</dt><dd>{data.projection.gaps.length ? data.projection.gaps.map(humanize).join(', ') : 'None reported in this historical enumeration'}</dd></div>
          <div><dt>Previous complete snapshot</dt><dd>{data.projection.previousCompleteSnapshotId ? <ShortId value={data.projection.previousCompleteSnapshotId} /> : 'None retained in this reference'}</dd></div>
          <div><dt>Receipt issued</dt><dd>{formatTimestamp(data.createdAt)}</dd></div>
          <div><dt>Minimum retention until</dt><dd>{formatTimestamp(data.minimumRetentionUntil)} · original receipt plus 365 days; this is not an expiry or availability deadline</dd></div>
        </dl>
        {canReadAudit(connection.actor.role, connection.actor.actor_type) &&
          <RetirementRecord receipt={data} />}
        <details><summary>Retained integrity bindings</summary><p>The canonical projection SHA-256 was checked before display. Full-record digests bind omitted original record fields; those original bytes are not re-read or independently verified by this view. Event count and set digest are retained bindings, not a list of newly observed events.</p><dl className="key-values"><div><dt>Projection SHA-256</dt><dd><code className="code">{data.projectionDigest}</code></dd></div><div><dt>Original manifest SHA-256</dt><dd><code className="code">{data.projection.source.manifestDigest}</code></dd></div><div><dt>Original source metadata SHA-256</dt><dd><code className="code">{data.projection.source.metadataDigest}</code></dd></div><div><dt>Retained event count / set SHA-256</dt><dd>{data.projection.eventCount}<code className="code">{data.projection.eventSetDigest}</code></dd></div></dl></details>
        {configDigest && <div className="section-heading">
          <h3>Selected historical configuration <code className="code">{configDigest}</code></h3>
          {allHref && <Link href={allHref} prefetch={false}>Browse this snapshot’s retained inventory</Link>}
        </div>}
        <h3>Historical workload identities</h3>
        {selected.workloads.length === 0 ? <p>{configDigest
          ? 'No workload for this configuration was recorded in this snapshot.'
          : 'No workloads were recorded in this historical enumeration.'}</p> : <>
          <div className="table-wrap"><table className="data-table">
            <caption>At most 25 of {selected.workloads.length} retained workload identities per page</caption>
            <thead><tr><th scope="col">Container ID</th><th scope="col">Image configuration digest</th><th scope="col">Historical state</th><th scope="col">Full original record digest</th></tr></thead>
            <tbody>{selected.workloads.slice(workloadOffset, workloadOffset + 25).map(item => <tr key={item.containerId}>
              <th scope="row"><code className="code">{item.containerId}</code></th><td><code className="code">{item.imageConfigDigest}</code></td>
              <td><StateBadge state={item.state} /></td><td><code className="code">{item.recordDigest}</code></td>
            </tr>)}</tbody>
          </table></div>
          {selected.workloads.length > 25 && <Pages label="Normalized workload history pages" offset={workloadOffset} count={selected.workloads.length} onPage={setWorkloadOffset} />}
        </>}
        <h3>Historical image identities</h3>
        {selected.images.length === 0 ? <p>{configDigest
          ? 'No image record for this configuration was retained in this snapshot.'
          : 'No images were recorded in this historical enumeration.'}</p> : <>
          <div className="table-wrap"><table className="data-table">
            <caption>At most 25 of {selected.images.length} retained image identities per page</caption>
            <thead><tr><th scope="col">Image configuration digest</th><th scope="col">Full original record digest</th></tr></thead>
            <tbody>{selected.images.slice(imageOffset, imageOffset + 25).map(item => {
              const href = configDigest ? null : inventoryLink(item.configDigest);
              return <tr key={item.configDigest}>
                <th scope="row">{href ? <Link href={href} prefetch={false}><code className="code">{item.configDigest}</code></Link>
                  : <code className="code">{item.configDigest}</code>}</th>
                <td><code className="code">{item.recordDigest}</code></td>
              </tr>;
            })}</tbody>
          </table></div>
          {selected.images.length > 25 && <Pages label="Normalized image history pages" offset={imageOffset} count={selected.images.length} onPage={setImageOffset} />}
        </>}
        <p>Names, ports, networks, Compose labels, image tags and registry references are omitted from normalized history. A complete enumeration describes that collection only.</p>
      </>}
      <button type="button" className="button button--quiet" disabled={query.loading || checking} onClick={query.reload}>Refresh retained history</button>
    </>}
  </section>;
}
function Pages({ label, offset, count, onPage }: { label: string; offset: number; count: number; onPage: (n: number) => void }) { return <div className="pagination" aria-label={label}><button type="button" className="button button--quiet" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - 25))}>Previous page</button><button type="button" className="button button--quiet" disabled={offset + 25 >= count} onClick={() => onPage(offset + 25)}>Next page</button></div>; }

function RetirementRecord({ receipt }: { receipt: RuntimeHistoryReceipt }) {
  const [open, setOpen] = useState(false);
  const history = runtimeHistoryPath(receipt.collectorId, receipt.snapshotId);
  const query = useApiQuery<unknown>(open && history ? `${history}/retirement` : null);
  const record = readRuntimeInventoryRetirement(query.data, receipt);
  const error = query.error ?? (!query.loading && query.data !== null && !record ? invalid() : null);
  return <div className="card">
    <button type="button" className="button button--quiet" aria-expanded={open} aria-controls="inventory-retirement-record"
      onClick={() => setOpen(value => !value)}>{open ? 'Hide retirement record' : 'Inspect retirement record'}</button>
    <div id="inventory-retirement-record" hidden={!open}>
      {open && <AsyncState loading={query.loading} error={error} onRetry={query.reload} />}
      {open && record && !query.loading && !query.error && <>
        <RuntimeRetirementFacts record={record} />
        <button type="button" className="button button--quiet" onClick={() =>
          downloadHistoryFile(encodeRuntimeRetirementBundle(receipt, record), `inventory-retirement-${record.retirementId}.json`)
        }>Download retirement record and receipt</button>
      </>}
    </div>
  </div>;
}
