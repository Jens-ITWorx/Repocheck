"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useApiQuery, useConnection } from "../../../../components/connection-provider";
import { RuntimeRetirementFacts } from "../../../../components/runtime-retirement-facts";
import { AsyncState, PageHeader } from "../../../../components/ui";
import { ApiError } from "../../../../lib/api";
import { canReadAudit } from "../../../../lib/audit";
import { runtimeInventoryPage } from "../../../../lib/runtime-artifact-links";
import { readRuntimeRetirementRecord, runtimeRetirementPath } from "../../../../lib/runtime-history";

export default function RuntimeRetirementPage() {
  const { retirementId } = useParams<{ retirementId: string }>();
  const { connection } = useConnection();
  const allowed = canReadAudit(connection?.actor.role, connection?.actor.actor_type);
  const path = runtimeRetirementPath(retirementId);
  const query = useApiQuery<unknown>(allowed ? path : null);
  const record = allowed && connection && !query.loading && !query.error
    ? readRuntimeRetirementRecord(query.data, connection.organisation.id, retirementId) : null;
  const href = record ? runtimeInventoryPage(record.collectorId, record.snapshotId, null, null, null, record.manifestDigest) : null;
  const error = query.error ?? (!query.loading && query.data !== null && !record
    ? new ApiError("The retirement record could not be verified.", 502, "INVALID_RUNTIME_RETIREMENT") : null);
  return <div className="workspace-page">
    <PageHeader eyebrow="Runtime inventory" title="Inventory retirement" />
    {!allowed ? <p>Human administrators can inspect retained inventory retirement records.</p>
      : !path ? <p role="alert">Choose a valid retirement record.</p>
      : <AsyncState loading={query.loading} error={error} onRetry={query.reload} />}
    {record && <section className="section" aria-label="Verified inventory retirement">
      <RuntimeRetirementFacts record={record} />
      <dl className="key-values">
        <div><dt>Original manifest SHA-256</dt><dd><code className="code">{record.manifestDigest}</code></dd></div>
        <div><dt>Retained projection SHA-256</dt><dd><code className="code">{record.projectionDigest}</code></dd></div>
      </dl>
      {href && <Link href={href} prefetch={false}>Open the exact retained snapshot</Link>}
    </section>}
  </div>;
}
