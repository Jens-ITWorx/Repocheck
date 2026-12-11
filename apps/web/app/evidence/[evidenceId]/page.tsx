import { EvidenceScreen } from "../../../components/screens/evidence-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/evidence/[evidenceId]");

export default async function Page({ params }: { params: Promise<{ evidenceId: string }> }) {
  const { evidenceId } = await params;
  return <EvidenceScreen evidenceId={evidenceId} />;
}
