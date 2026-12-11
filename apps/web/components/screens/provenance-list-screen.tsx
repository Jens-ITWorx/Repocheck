"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { readArtifactDigestSearch } from "../../lib/artifact-digest";
import { provenanceCataloguePath, readProvenanceCatalogue } from "../../lib/provenance";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The provenance response could not be verified.", 502, "INVALID_PROVENANCE_RESPONSE");
}

export function ProvenanceListScreen() {
  const { artifactDigest, invalid: invalidDigest } = readArtifactDigestSearch(useSearchParams());
  const { connection, sessionVersion } = useConnection();
  const organisationId = connection?.organisation.id ?? null;
  const scope = JSON.stringify([sessionVersion, organisationId, connection?.actor.actor_id, artifactDigest, invalidDigest]);
  return <ProvenanceCatalogue key={scope} artifactDigest={artifactDigest} invalidDigest={invalidDigest} organisationId={organisationId} />;
}

function ProvenanceCatalogue({ artifactDigest, invalidDigest, organisationId }: { artifactDigest: string | null; invalidDigest: boolean; organisationId: string | null }) {
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const query = useApiQuery<unknown>(invalidDigest || organisationId === null ? null : provenanceCataloguePath(artifactDigest, after));
  const data = query.data === null || query.loading || query.error || organisationId === null ? null : readProvenanceCatalogue(query.data, organisationId, artifactDigest, after);
  const trusted = data?.items.filter((item) => item.latestResult === "trusted").length ?? 0;
  const next = data?.nextCursor ?? null;
  return <div className="workspace-page">
    <PageHeader eyebrow="Governance" title="Build provenance"
      description="How each artifact says it was built, and whether a key this organisation trusts signed that statement."
      actions={<>
        {(artifactDigest || invalidDigest) && <Link className="button button--quiet" href="/provenance">All provenance</Link>}
        <Link className="button button--quiet" href="/settings?section=trust">Trust roots</Link>
      </>} />
    {artifactDigest && <p>Artifact digest <code className="code">{artifactDigest}</code></p>}
    {invalidDigest && <p role="alert">The artifact filter must contain exactly one valid SHA-256 digest.</p>}
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null)} onRetry={query.reload} />
    {!invalidDigest && organisationId && <section className="section" aria-labelledby="provenance-list-title" aria-busy={query.loading}>
      <div className="section-heading">
        <h2 id="provenance-list-title">Statements</h2>
        {data && <span className="muted">{data.items.length} on this page · {trusted} trusted</span>}
      </div>
      {data && (data.items.length === 0 ? <div className="empty-state"><span className="empty-state__anchor" aria-hidden="true" />
        {after ? <p>No older statements on this page.</p> : artifactDigest
          ? <p>No provenance statements match this artifact digest.</p>
          : <p>No provenance yet. CI uploads build attestations with the <code>provenance:ingest</code> scope.</p>}
      </div> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Provenance statements">
          <table className="data-table">
            <thead><tr><th scope="col">Artifact</th><th scope="col">Predicate</th><th scope="col">Builder</th><th scope="col">Trust</th><th scope="col">Registered</th></tr></thead>
            <tbody>{data.items.map((item) => <tr key={item.provenanceId}>
              <th scope="row"><Link href={`/provenance/${item.provenanceId}`}><code className="code">{item.artifactDigest.slice(0, 19)}…</code></Link></th>
              <td>{item.predicateType.replace("https://slsa.dev/", "SLSA ")}</td>
              <td>{item.builderId ?? <span className="muted">Not identified</span>}</td>
              <td><StateBadge state={item.latestResult ?? "unverified"} /></td>
              <td>{formatTimestamp(item.createdAt)}</td>
            </tr>)}</tbody>
          </table>
        </div>
      ))}
      <nav className="filter-bar" aria-label="Provenance pages">
        <button type="button" className="button button--quiet" disabled={query.loading || !after} onClick={() => setCursors(current => current.slice(0, -1))}>Previous page</button>
        <span className="muted" role="status">Page {cursors.length + 1}</span>
        <button type="button" className="button button--quiet" disabled={query.loading || !next || cursors.includes(next)} onClick={() => { if (next) setCursors(current => current.includes(next) ? current : [...current, next]); }}>Next page</button>
        <button type="button" className="button button--quiet" disabled={query.loading} onClick={() => { if (after) setCursors([]); else query.reload(); }}>Refresh catalogue</button>
      </nav>
    </section>}
  </div>;
}
