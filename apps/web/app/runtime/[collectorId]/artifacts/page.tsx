import { RuntimeArtifactScreen } from '../../../../components/screens/runtime-artifact-screen';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/[collectorId]/artifacts");

export default async function RuntimeArtifactsPage({ params }: { params: Promise<{ collectorId: string }> }) {
  const { collectorId } = await params;
  return <RuntimeArtifactScreen collectorId={collectorId} />;
}
