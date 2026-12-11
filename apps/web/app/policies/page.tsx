import { PoliciesScreen } from "../../components/screens/policies-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/policies");

export default function Page() {
  return <PoliciesScreen />;
}
