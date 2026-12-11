import { ProjectsScreen } from "../../components/screens/projects-screen";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/projects");

export default function Page() {
  return <ProjectsScreen />;
}
