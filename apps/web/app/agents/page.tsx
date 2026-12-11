import { AgentsScreen } from "../../components/screens/agents-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/agents");

export default function Page() {
  return <AgentsScreen />;
}
