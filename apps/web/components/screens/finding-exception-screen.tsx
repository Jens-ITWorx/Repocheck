"use client";

import Link from "next/link";
import { ApiError } from "../../lib/api";
import { findingExceptionPath, readFindingException } from "../../lib/finding-exceptions";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId } from "../ui";
import { FindingExceptionRecordCard } from "./finding-exception-record";

export function FindingExceptionScreen({ findingId, exceptionId }: {
  findingId: string;
  exceptionId: string;
}) {
  const { connection } = useConnection();
  const query = useApiQuery<unknown>(`/api/v1${findingExceptionPath(findingId, exceptionId)}`);
  const data = query.data === null ? null : readFindingException(query.data, findingId, exceptionId);
  const error = query.error ?? (!query.loading && query.data !== null && !data
    ? new ApiError("The exception response could not be verified.", 502, "INVALID_EXCEPTION_RESPONSE") : null);

  return <div className="workspace-page">
    <PageHeader eyebrow="Finding exception" title="Exception record"
      description="Current exception status and retained decision history. A policy evaluation records whether this exception was valid when the evaluation ran."
      actions={<Link className="button button--quiet" href={`/findings/${findingId}#finding-exceptions-title`}>Open Finding</Link>} />
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <section className="section" aria-labelledby="exact-finding-exception-title">
      <h2 id="exact-finding-exception-title">Exception <ShortId value={data.exceptionId} /></h2>
      <FindingExceptionRecordCard item={data} actorId={connection?.actor.actor_id ?? null} />
    </section>}
  </div>;
}
