"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";

import { ApiError } from "../../lib/api";
import { readArtifactDigestSearch } from "../../lib/artifact-digest";
import { componentUsagePath, formatLabel, normalisePurl, readComponentUsage, readSbomCatalogue, sbomArtifactDetailUrl, sbomCataloguePath, subjectLabel } from "../../lib/sboms";
import { componentLabel, readShared, sharedPath } from "../../lib/software-graph";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader } from "../ui";

function invalid(): ApiError {
  return new ApiError("The SBOM response could not be verified.", 502, "INVALID_SBOM_RESPONSE");
}

export function SbomsScreen() {
  const { connection, sessionVersion } = useConnection();
  const { artifactDigest, invalid: invalidDigest } = readArtifactDigestSearch(useSearchParams());
  if (invalidDigest) return <div className="workspace-page">
    <PageHeader eyebrow="Supply chain" title="SBOMs for an artifact"
      actions={<Link className="button button--quiet" href="/sboms">All SBOMs</Link>} />
    <p role="alert">The artifact filter must contain exactly one valid SHA-256 digest.</p>
  </div>;
  return <SbomsWorkspace artifactDigest={artifactDigest} key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, artifactDigest])} />;
}

function SbomsWorkspace({ artifactDigest }: { artifactDigest: string | null }) {
  const { connection } = useConnection();
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const list = useApiQuery<unknown>(sbomCataloguePath(after, artifactDigest));
  const page = connection && list.data !== null && !list.error ? readSbomCatalogue(list.data, connection.organisation.id, after, artifactDigest) : null;
  const data = page?.nextCursor && cursors.includes(page.nextCursor) ? null : page;
  const [search, setSearch] = useState("");
  const [purl, setPurl] = useState<string | null>(null);
  const usage = useApiQuery<unknown>(purl ? componentUsagePath(purl) : null);
  const usageData = usage.data === null || purl === null ? null : readComponentUsage(usage.data, purl);
  const [nameQuery, setNameQuery] = useState("");
  const [appliedName, setAppliedName] = useState("");
  const [sharedOffset, setSharedOffset] = useState(0);
  const shared = useApiQuery<unknown>(artifactDigest === null ? sharedPath(appliedName, sharedOffset) : null);
  const sharedData = shared.data === null ? null : readShared(shared.data);

  const findUsage = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPurl(normalisePurl(search));
  };

  return <div className="workspace-page">
    <PageHeader eyebrow="Supply chain" title={artifactDigest ? "SBOMs for an artifact" : "SBOMs and components"}
      description={artifactDigest
        ? "Current CycloneDX and SPDX readings for the exact digest. They describe declared inventory."
        : "Retained CycloneDX and SPDX documents and the components they list. A listed component is inventory: it is not a finding and does not show that vulnerable code is reachable."}
      actions={artifactDigest ? <Link className="button button--quiet" href="/sboms">All SBOMs</Link> : undefined} />
    {artifactDigest && <p><code className="code">{artifactDigest}</code></p>}

    {artifactDigest === null && <section className="section" aria-labelledby="sbom-usage-title">
      <div className="section-heading"><h2 id="sbom-usage-title">Where is a component used?</h2></div>
      <form className="filter-bar" onSubmit={findUsage}>
        <div className="field"><label htmlFor="sbom-usage-purl">Package URL</label>
          <input id="sbom-usage-purl" className="control-input" spellCheck={false} placeholder="pkg:pypi/requests@2.32.3" value={search} onChange={(event) => setSearch(event.target.value)} /></div>
        <button type="submit" className="button button--primary" disabled={!normalisePurl(search)}>Search</button>
      </form>
      <p className="muted">Exact package URL match, including the version.</p>
      {purl && <>
        <AsyncState loading={usage.loading} error={usage.error ?? (!usage.loading && usage.data !== null && !usageData ? invalid() : null)} onRetry={usage.reload}
          empty={usageData?.items.length === 0} emptyMessage="No retained SBOM lists this exact package URL." />
        {usageData && usageData.items.length > 0 && <ul className="stack" aria-label="SBOMs listing this component">
          {usageData.items.map((item) => <li key={`${item.sbomId}-${item.subjectIdentity}`}>
            <Link href={`/sboms/${item.sbomId}`}>{subjectLabel(item)}</Link>
            <span className="muted"> · {item.direct === null ? "direct use unknown" : item.direct ? "direct dependency" : "transitive"} · registered {formatTimestamp(item.registeredAt)}</span>
          </li>)}
        </ul>}
        {usageData?.truncated && <p className="muted">Showing the newest 200 occurrences.</p>}
      </>}
    </section>}

    {artifactDigest === null && <section className="section" aria-labelledby="sbom-shared-title">
      <div className="section-heading"><h2 id="sbom-shared-title">Most shared components</h2><span className="muted">By number of subjects whose current SBOM declares them</span></div>
      <form className="filter-bar" onSubmit={(event) => { event.preventDefault(); setSharedOffset(0); setAppliedName(nameQuery); }}>
        <div className="field"><label htmlFor="sbom-shared-name">Name or package URL contains</label>
          <input id="sbom-shared-name" className="control-input" value={nameQuery} onChange={(event) => setNameQuery(event.target.value)} /></div>
        <button type="submit" className="button button--quiet">Filter</button>
      </form>
      <AsyncState loading={shared.loading} error={shared.error ?? (!shared.loading && shared.data !== null && !sharedData ? invalid() : null)} onRetry={shared.reload}
        empty={sharedData?.items.length === 0} emptyMessage="No components match." />
      {sharedData && sharedData.items.length > 0 && <ol className="stack" aria-label="Most shared components" start={sharedOffset + 1}>
        {sharedData.items.map((item) => <li key={item.componentId}>
          <Link href={`/components/${item.componentId}`}>{componentLabel(item)}</Link>
          <span className="muted"> · {item.ecosystem} · {item.subjects} subject{item.subjects === 1 ? "" : "s"}</span>
        </li>)}
      </ol>}
      <div className="stack">
        {sharedOffset > 0 && <button type="button" className="button button--quiet" onClick={() => setSharedOffset(0)}>First page</button>}
        {sharedData?.nextOffset != null && <button type="button" className="button button--quiet" onClick={() => setSharedOffset(sharedData.nextOffset ?? 0)}>More components</button>}
      </div>
    </section>}

    <section className="section" aria-labelledby="sbom-list-title">
      <div className="section-heading"><h2 id="sbom-list-title">Registered SBOMs</h2><span className="muted">Newest first</span></div>
      <AsyncState loading={list.loading} error={list.error ?? (!list.loading && list.data !== null && !data ? invalid() : null)} onRetry={list.reload}
        empty={data?.items.length === 0} emptyMessage={after ? "No current readings remain on this page. Refresh the catalogue to start at the newest readings." : artifactDigest ? "No current SBOM readings match this artifact digest." : "No SBOMs are registered yet. CI registers them through the API after uploading the document as evidence."} />
      {data && data.items.length > 0 && <div className="table-wrap"><table className="data-table">
        <caption className="muted">Each row is the current reading of one document bound to one subject</caption>
        <thead><tr><th scope="col">Subject</th><th scope="col">Format</th><th scope="col">Components</th><th scope="col">Dependencies</th><th scope="col">Notes</th><th scope="col">Registered</th></tr></thead>
        <tbody>{data.items.map((item) => <tr key={item.sbomId}>
          <th scope="row"><Link href={sbomArtifactDetailUrl(item.sbomId, artifactDigest, item.evidenceId) ?? `/sboms/${item.sbomId}`}>{subjectLabel(item)}</Link></th>
          <td>{formatLabel(item)}</td>
          <td>{item.componentCount}{item.skippedCount ? <div className="muted">{item.skippedCount} skipped</div> : null}</td>
          <td>{item.dependencyCount}{item.cycleCount ? <div className="muted">{item.cycleCount} cycle(s)</div> : null}</td>
          <td>{item.warnings.length ? `${item.warnings.length} note(s)` : "—"}</td>
          <td>{formatTimestamp(item.createdAt)}</td>
        </tr>)}</tbody>
      </table></div>}
      <nav className="filter-bar" aria-label="SBOM pages">
        <button type="button" className="button button--quiet" disabled={list.loading || cursors.length === 0} onClick={() => setCursors(current => current.slice(0, -1))}>Previous page</button>
        <span className="muted" role="status">Page {cursors.length + 1}</span>
        <button type="button" className="button button--quiet" disabled={list.loading || !data?.nextCursor || cursors.includes(data.nextCursor)} onClick={() => { if (data?.nextCursor && !cursors.includes(data.nextCursor)) setCursors(current => [...current, data.nextCursor!]); }}>Next page</button>
        <button type="button" className="button button--quiet" disabled={list.loading} onClick={() => { setCursors([]); list.reload(); }}>Refresh catalogue</button>
      </nav>
      <p className="muted">25 current readings per page, newest first. Registration and reprocessing can change the catalogue; refresh to see the latest readings.</p>
    </section>
  </div>;
}
