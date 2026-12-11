"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect } from "react";
import { useApiQuery } from "../../../components/connection-provider";
import { AsyncState, PageHeader } from "../../../components/ui";
import { ApiError } from "../../../lib/api";
import { readRemediationReference, remediationReferencePath } from "../../../lib/finding-remediations";

export default function Page() {
  const { remediationId } = useParams<{ remediationId: string }>();
  const router = useRouter();
  const path = remediationReferencePath(remediationId);
  const reference = useApiQuery<unknown>(path);
  const href = readRemediationReference(reference.data, remediationId);
  const error = reference.error ?? (reference.data !== null && !href
    ? new ApiError("The reference could not be verified for this attempt.", 502, "INVALID_REMEDIATION_REFERENCE")
    : null);

  useEffect(() => {
    if (href) router.replace(href);
  }, [href, router]);

  return <div className="workspace-page">
    <PageHeader title="Remediation attempt" />
    {!path && <p role="alert">The link must identify one valid remediation attempt.</p>}
    <AsyncState loading={reference.loading} error={error} onRetry={reference.reload} />
    {href && <Link href={href} prefetch={false}>Open retained attempt</Link>}
  </div>;
}
