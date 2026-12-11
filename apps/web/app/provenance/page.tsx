import { ProvenanceListScreen } from "../../components/screens/provenance-list-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/provenance");

export default function Page() {
  return <ProvenanceListScreen />;
}
