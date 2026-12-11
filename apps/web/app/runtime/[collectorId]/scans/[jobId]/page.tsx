import { RuntimeScanJobScreen } from "../../../../../components/screens/runtime-scan-controls";
import { pageMetadata } from "../../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/[collectorId]/scans/[jobId]");

export default async function RuntimeScanJobPage({ params, searchParams }: {
  params: Promise<{ collectorId: string; jobId: string }>;
  searchParams: Promise<{ attemptId?: string | string[] }>;
}) {
  const [{ collectorId, jobId }, { attemptId }] = await Promise.all([params, searchParams]);
  return <RuntimeScanJobScreen collectorId={collectorId} jobId={jobId}
    requestedAttemptId={Array.isArray(attemptId) ? "" : attemptId} />;
}
