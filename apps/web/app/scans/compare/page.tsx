import { ScanComparisonScreen } from "../../../components/screens/scan-comparison-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/scans/compare");

export default function Page() {
  return <ScanComparisonScreen />;
}
