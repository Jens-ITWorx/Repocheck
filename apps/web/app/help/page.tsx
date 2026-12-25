import { HelpScreen } from "../../components/screens/help-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/help");

export default function Page() {
  return <HelpScreen />;
}
