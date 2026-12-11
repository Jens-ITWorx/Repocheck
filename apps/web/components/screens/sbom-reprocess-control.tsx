"use client";

import Link from 'next/link';
import { useState } from 'react';
import { ApiError } from '../../lib/api';
import { canReprocessSbom, readSbomReprocessResponse, sbomArtifactDetailUrl, sbomReprocessBody, sbomReprocessPath, type SbomDetail } from '../../lib/sboms';
import { useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';

export function SbomReprocessControl({ data, artifactDigest, evidenceId, onReload }: { data: SbomDetail | null; artifactDigest: string | null; evidenceId: string | null; onReload: () => void }) {
  const { connection, send } = useConnection();
  const [result, setResult] = useState<SbomDetail | null>(null);
  const [message, setMessage] = useState<{ error: boolean; text: string } | null>(null);
  const { pending, run } = useApiOperation();
  if (!canReprocessSbom(connection?.actor.role, connection?.actor.actor_type) || !data && !message && !result) return null;
  const readingHref = (id: string) => sbomArtifactDetailUrl(id, artifactDigest, evidenceId) ?? `/sboms/${id}`;
  const bound = data && (data.subjectKind !== 'repository_revision' || typeof data.repositoryId === 'string');
  const reprocess = () => {
    if (pending || !data || !bound || data.supersededBySbomId || result) return;
    setMessage(null);
    void run(signal => send<unknown>(sbomReprocessPath(data.sbomId), sbomReprocessBody(), signal), {
      onSuccess: response => {
        const next = readSbomReprocessResponse(response, data);
        if (!next) throw new ApiError('The new reading could not be bound to this retained document and subject. Refresh the recorded history before retrying.', 502, 'INVALID_SBOM_REPROCESS_RESPONSE');
        setResult(next);
        setMessage({ error: false, text: 'A new reading was recorded. This page continues to show the previous reading and its unchanged graph.' });
      },
      onError: error => setMessage({ error: !['SBOM_ALREADY_CURRENT', 'SBOM_SUPERSEDED'].includes(error.code), text: error.code === 'SBOM_ALREADY_CURRENT' ? 'This document already uses the adapter selected by the server. No new reading was needed.' : error.code === 'SBOM_SUPERSEDED' ? 'Another reading has already superseded this one. Refreshed document metadata links to the newer reading.' : error.message }),
      onSettled: onReload,
    });
  };
  return <section className="section" aria-labelledby="sbom-reprocess-title">
    <div className="section-heading"><h2 id="sbom-reprocess-title">Read with the enabled adapter</h2></div>
    <p>Reprocess the retained document with the adapter selected by the server. A changed adapter creates a new immutable reading; the original document, earlier components and graph stay available. This creates no Findings or execution/trust proof.</p>
    {!data ? <p>Document metadata is being refreshed or could not be loaded. The recorded action result remains below.</p> : !bound ? <p role="alert">The repository identity is missing from this reading. Refresh verified document metadata before reprocessing.</p> : data.supersededBySbomId ? <p>This reading has been superseded. <Link href={readingHref(data.supersededBySbomId)}>Open the newer reading</Link>.</p> : <button type="button" className="button button--quiet" disabled={pending || result !== null} onClick={reprocess}>{pending ? 'Reading retained SBOM…' : 'Reprocess retained document'}</button>}
    {message && <p role={message.error ? 'alert' : 'status'}>{message.text}</p>}
    {result && <p><Link href={readingHref(result.sbomId)}>Open new reading with {result.adapterVersion}</Link> · {result.componentCount} components · {result.dependencyCount} declared dependencies.</p>}
  </section>;
}
