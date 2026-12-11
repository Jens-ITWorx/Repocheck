import { ScansScreen } from "../../components/screens/scans-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/scans");

export default function Page() {
  return <ScansScreen />;
}
