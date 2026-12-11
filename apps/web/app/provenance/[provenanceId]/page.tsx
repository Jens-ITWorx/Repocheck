import { ProvenanceScreen } from "../../../components/screens/provenance-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/provenance/[provenanceId]");

export default async function Page({ params }: { params: Promise<{ provenanceId: string }> }) {
  const { provenanceId } = await params;
  return <ProvenanceScreen provenanceId={provenanceId} />;
}
