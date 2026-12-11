import { SbomsScreen } from "../../components/screens/sboms-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/sboms");

export default function Page() {
  return <SbomsScreen />;
}
