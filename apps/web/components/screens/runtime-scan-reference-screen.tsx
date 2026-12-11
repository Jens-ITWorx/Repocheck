"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader } from "../ui";
import { ApiError } from "../../lib/api";
import { readRuntimeScanAttemptReference, readRuntimeScanJobReference, runtimeScanAttemptReferencePath, runtimeScanJobReferencePath } from "../../lib/runtime-scans";

export function RuntimeScanReferenceScreen({ referenceId, kind }: { referenceId: string; kind: 'job' | 'attempt' }) {
  const router = useRouter();
  const { connection } = useConnection();
  const isAttempt = kind === 'attempt';
  const path = (isAttempt ? runtimeScanAttemptReferencePath : runtimeScanJobReferencePath)(referenceId);
  const read = isAttempt ? readRuntimeScanAttemptReference : readRuntimeScanJobReference;
  const reference = useApiQuery<unknown>(connection ? path : null);
  const href = connection && !reference.loading && !reference.error
    ? read(reference.data, connection.organisation.id, referenceId) : null;
  const error = reference.error ?? (!reference.loading && reference.data !== null && !href
    ? new ApiError("The retained runtime scan reference could not be verified.", 502, "INVALID_RUNTIME_SCAN_REFERENCE") : null);

  useEffect(() => {
    if (href) router.replace(href);
  }, [href, router]);

  return <div className="workspace-page">
    <PageHeader title={isAttempt ? "Runtime scan attempt" : "Runtime scan job"} />
    {!path && <p role="alert">The link must identify one valid runtime scan {kind}.</p>}
    <AsyncState loading={reference.loading} error={error} onRetry={reference.reload} />
    {href && <Link href={href} prefetch={false}>Open retained scan {kind}</Link>}
  </div>;
}
