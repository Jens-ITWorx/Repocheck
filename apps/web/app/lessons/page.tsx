import { LessonsScreen } from "../../components/screens/lessons-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/lessons");

export default function Page() {
  return <LessonsScreen />;
}
