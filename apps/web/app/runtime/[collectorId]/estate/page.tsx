import { EstateScreen } from "../../../../components/screens/estate-screen";
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/[collectorId]/estate");

export default async function EstatePage({ params }: { params: Promise<{ collectorId: string }> }) {
  const { collectorId } = await params;
  return <EstateScreen collectorId={collectorId} />;
}
