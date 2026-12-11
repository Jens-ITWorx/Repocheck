import { AuditScreen } from "../../components/screens/audit-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/audit");

export default function Page() {
  return <AuditScreen />;
}
