import { ActionQueueScreen } from "../../components/screens/action-queue-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/actions");

export default function Page() {
  return <ActionQueueScreen />;
}
