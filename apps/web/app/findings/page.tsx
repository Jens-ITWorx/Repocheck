import { FindingsScreen } from "../../components/screens/findings-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/findings");

export default function Page() {
  return <FindingsScreen />;
}
