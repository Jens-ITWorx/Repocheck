import { OverviewScreen } from "../components/screens/overview-screen";
import { pageMetadata } from "../lib/page-titles";

export const metadata = pageMetadata("/");

export default function Page() {
  return <OverviewScreen />;
}
