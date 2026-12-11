import { SettingsScreen } from "../../components/screens/settings-screen";

import "./settings.css";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/settings");

export default function Page() {
  return <SettingsScreen />;
}
