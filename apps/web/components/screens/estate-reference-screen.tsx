"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { ApiError } from "../../lib/api";
import { estateDecisionReferencePath, readEstateDecisionReference } from "../../lib/estate";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader } from "../ui";

export function EstateReferenceScreen({ evaluationId }: { evaluationId: string }) {
  const router = useRouter();
  const { connection } = useConnection();
  const path = estateDecisionReferencePath(evaluationId);
  const query = useApiQuery<unknown>(connection ? path : null);
  const href = connection && !query.loading && !query.error
    ? readEstateDecisionReference(query.data, connection.organisation.id, evaluationId) : null;
  const error = query.error ?? (!query.loading && query.data !== null && !href
    ? new ApiError("The retained estate decision reference could not be verified.", 502, "INVALID_ESTATE_REFERENCE") : null);

  useEffect(() => {
    if (href) router.replace(href);
  }, [href, router]);

  return <div className="workspace-page">
    <PageHeader title="Retained estate decision" />
    {!path && <p role="alert">The link must identify one valid estate decision.</p>}
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {href && <Link href={href} prefetch={false}>Open retained decision</Link>}
  </div>;
}
