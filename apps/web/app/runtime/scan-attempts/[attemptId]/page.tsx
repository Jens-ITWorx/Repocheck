import { RuntimeScanReferenceScreen } from "../../../../components/screens/runtime-scan-reference-screen";
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/scan-attempts/[attemptId]");

export default async function RuntimeScanAttemptPage({ params }: { params: Promise<{ attemptId: string }> }) {
  const { attemptId } = await params;
  return <RuntimeScanReferenceScreen kind="attempt" referenceId={attemptId} />;
}
