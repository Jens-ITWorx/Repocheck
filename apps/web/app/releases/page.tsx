import { ReleasesScreen } from "../../components/screens/releases-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/releases");

export default function Page() {
  return <ReleasesScreen />;
}
