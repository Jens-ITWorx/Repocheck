import { RuntimeInventoryScreen } from "../../../components/screens/runtime-inventory-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/[collectorId]");

export default async function RuntimeInventoryPage({ params }: { params: Promise<{ collectorId: string }> }) {
  const { collectorId } = await params;
  return <RuntimeInventoryScreen collectorId={collectorId} />;
}
