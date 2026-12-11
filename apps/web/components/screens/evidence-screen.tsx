"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { evidenceUuid } from "../../lib/artifact-evidence";
import { readEvidenceDigestSearch, readEvidenceMetadata } from "../../lib/evidence-links";
import { useApiQuery } from "../connection-provider";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { EvidenceRawAvailability } from "./evidence-raw-availability";

export function EvidenceScreen({ evidenceId }: { evidenceId: string }) {
  const { digest, invalid } = readEvidenceDigestSearch(useSearchParams());
  const evidence = useApiQuery<unknown>(
    !invalid && evidenceUuid(evidenceId) ? `/api/v1/evidence/${evidenceId}/metadata` : null,
  );
  const data = readEvidenceMetadata(evidence.data, evidenceId, digest);
  const mismatch = evidence.data !== null && !data;

  return (
    <div className="workspace-page">
      <PageHeader eyebrow="Evidence custody" title="Evidence metadata" description="Retained evidence identity and custody metadata. Raw evidence bytes are not served from this screen." actions={<Link className="button button--quiet" href="/scans">Scan history</Link>} />
      {invalid || !evidenceUuid(evidenceId) ? <p role="alert">The evidence link must name one exact evidence record and at most one valid SHA-256 digest.</p>
        : mismatch ? <p role="alert">The metadata does not match the requested evidence identity or digest.</p>
          : <AsyncState loading={evidence.loading} error={evidence.error} onRetry={evidence.reload} />}
      {data && (
        <>
          <section className="section" aria-labelledby="evidence-record-title">
            <div className="section-heading"><h2 id="evidence-record-title">Evidence identity</h2><StateBadge state={data.immutable ? "immutable" : "mutable"} /></div>
            <dl className="key-values">
              <div><dt>Evidence identifier</dt><dd><ShortId value={data.evidenceId} /></dd></div>
              <div><dt>SHA-256</dt><dd><code className="code">{data.sha256}</code></dd></div>
              <div><dt>Original size</dt><dd>{data.sizeBytes.toLocaleString()} bytes</dd></div>
              <div><dt>Content type</dt><dd>{data.contentType}</dd></div>
              <div><dt>Evidence class</dt><dd>{humanize(data.evidenceClass)}</dd></div>
              <div><dt>Immutability</dt><dd>{data.immutable ? "Immutable" : "Not marked immutable"}</dd></div>
              <div><dt>Source identity</dt><dd><code className="code">{data.sourceIdentity}</code></dd></div>
              <div><dt>Stored</dt><dd>{formatTimestamp(data.createdAt)}</dd></div>
              <div><dt>Retention until</dt><dd>{data.retentionUntil ? formatTimestamp(data.retentionUntil) : "No retention deadline supplied"}</dd></div>
            </dl>
          </section>
          <EvidenceRawAvailability evidenceId={data.evidenceId} />
          <section className="section" aria-labelledby="evidence-navigation-title">
            <div className="section-heading"><h2 id="evidence-navigation-title">Continue investigation</h2></div>
            <p>Return to the record that references this evidence to continue the investigation.</p>
          </section>
        </>
      )}
    </div>
  );
}
