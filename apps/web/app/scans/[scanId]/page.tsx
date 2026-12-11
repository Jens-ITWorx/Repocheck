import { ScanScreen } from "../../../components/screens/scan-screen";
import { readObservationScanReturn } from "../../../lib/runtime-inventory";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/scans/[scanId]");

export default async function Page({ params, searchParams }: PageProps<"/scans/[scanId]">) {
  const [{ scanId }, search] = await Promise.all([params, searchParams]);
  return <ScanScreen scanId={scanId} observationScanReturn={readObservationScanReturn(search)} />;
}
