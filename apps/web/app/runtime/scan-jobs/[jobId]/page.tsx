import { RuntimeScanReferenceScreen } from "../../../../components/screens/runtime-scan-reference-screen";
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/scan-jobs/[jobId]");

export default async function RuntimeScanJobReferencePage({ params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return <RuntimeScanReferenceScreen kind="job" referenceId={jobId} />;
}
