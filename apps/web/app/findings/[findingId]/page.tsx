import { FindingScreen } from "../../../components/screens/finding-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/findings/[findingId]");

export default async function Page({ params }: { params: Promise<{ findingId: string }> }) {
  const { findingId } = await params;
  return <FindingScreen findingId={findingId} />;
}
